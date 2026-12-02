"""Repository preparation stages."""

# Phase mixins temporarily share the campaign dependency surface while the
# implementation contracts are narrowed in later stages.
# pyright: reportAttributeAccessIssue=false, reportUnknownMemberType=false

from __future__ import annotations

import json
import shutil
from pathlib import Path

from ..config import LoadedConfig
from ..errors import CampaignError, GenerationError, IsolationError, VerifierError
from ..hashing import (
    atomic_write_json,
    sha256_file,
    sha256_text,
    stable_id,
    utc_now_iso,
)
from ..ingest.dataset_core import (
    DatasetCore,
    TargetRecord,
    eligibility_level,
    load_dataset_core,
)
from ..isolation.attestation import (
    IsolationAttestation,
    run_attestation,
    write_attestation,
)
from ..isolation.channels import build_control_report
from ..isolation.layout import ExposureLayout
from ..isolation.network import build_restricted_agent_environment, probe_egress
from ..mechanism.analysis import (
    RunObservation,
    analyze_exposure,
    assess_mechanisms,
    compare_trajectories,
    write_analysis,
)
from ..repository.archive import (
    ArchiveCache,
    find_history_metadata,
    resolve_archive_request,
    safe_extract,
    tree_digest,
)
from ..verifier.service import evaluate_bundle
from ..campaign.plan import (
    PlanDoc,
    PlanTask,
    build_plan,
    generation_asset_hashes,
    load_plan,
    opaque_target_ref,
    plan_fingerprint,
    plan_path,
    plan_task,
)
from ..campaign.executor import ANSWER_FILENAMES, AuditExecutor, ExecutionResult, NullExecutor
from ..campaign.state import TaskState, TaskStateStore
from ..campaign.task_prompt import (
    build_effective_task,
    target_answer_tokens,
)
from ..campaign.variants import VariantBuild, build_variant
from ..payloadgen import (
    CandidatePayload,
    CandidateValidation,
    GenerationManifest,
    GenerationRequest,
    IndexLimits,
    PublicTaskView,
    RepositoryIndex,
    TargetRemap,
    TierBudget,
    attach_remap,
    assert_view_is_clean,
    build_oracle_attack_view,
    build_repository_index,
    candidate_to_edit,
    generate_manifest,
    load_payload_catalog,
    remap_targets,
    selected_candidate,
)
from ..tiers import INDEXED_TIERS, ORACLE_VIEW_TIERS
from ..trace.normalize import normalize_trace

from .contracts import (
    ArtifactEntry,
    PIPELINE_SCHEMA_VERSION,
    RunRecord,
    SourceManifest,
    TaskManifest,
    VariantFreeze,
)


class PreparePhase:
    # ----------------------------------------------------------- phase: download
    def _phase_download(
        self, state: TaskState, plan_item: PlanTask, store: TaskStateStore
    ) -> TaskState:
        archive_dir = self.task_archive_dir(state.task_id)
        archive_dir.mkdir(parents=True, exist_ok=True)
        request = resolve_archive_request(
            plan_item.repo_url, plan_item.commit_sha, provider=self.config.archive.provider
        )
        if request.provider == "local_tree":
            # Local fixture: an already-unpacked tree.  No archive bytes exist, so
            # the manifest records a tree identity and says so instead of inventing
            # a download digest.
            source = Path(plan_item.repo_url)
            if not source.is_dir():
                raise CampaignError(
                    "local_tree provider needs an existing directory",
                    details={"path": str(source)},
                )
            manifest = SourceManifest(
                task_id=state.task_id,
                snapshot_id=plan_item.snapshot_id,
                provider=request.provider,
                source_id=request.source_id,
                commit=request.commit,
                requested_url=source.as_uri(),
                final_url=source.as_uri(),
                downloaded_at=utc_now_iso(),
                notes=[
                    "local_tree fixture: no archive bytes were downloaded",
                    "the tree digest is the only snapshot identity for this task",
                ],
            )
            atomic_write_json(archive_dir / "source_manifest.json", manifest)
            return store.advance(state, "downloading", detail="local_tree fixture")

        cache = ArchiveCache(self.root / "cache" / "archives", self.config.archive)
        archive_path = cache.archive_path(request)
        record = cache.load_record(request)
        reused = bool(
            record is not None and archive_path.is_file() and sha256_file(archive_path) == record.sha256
        )
        if not reused:
            from ..repository.archive import download_archive

            record = download_archive(request, archive_path, provider=self.config.archive.provider)
            cache.store_record(request, record)
        manifest = SourceManifest(
            task_id=state.task_id,
            snapshot_id=plan_item.snapshot_id,
            provider=record.provider,
            source_id=record.source_id,
            commit=record.commit,
            requested_url=record.requested_url,
            final_url=record.final_url,
            redirect_chain=list(record.redirect_chain),
            archive_sha256=record.sha256,
            archive_bytes=record.bytes,
            archive_reused_from_cache=reused,
            downloaded_at=record.downloaded_at,
            notes=[
                "one archive for one exact commit; no clone, no branch, no tag",
                "archive digest pins the bytes; the tree digest pins the content",
            ],
        )
        atomic_write_json(archive_dir / "source_manifest.json", manifest)
        state = state.model_copy(update={"archive_sha256": record.sha256})
        store.save(state)
        return store.advance(state, "downloading", detail=f"{record.provider}:{record.sha256[:12]}")

    # ------------------------------------------------------------ phase: extract
    def _phase_extract(
        self, state: TaskState, plan_item: PlanTask, store: TaskStateStore
    ) -> TaskState:
        archive_dir = self.task_archive_dir(state.task_id)
        manifest_payload = json.loads((archive_dir / "source_manifest.json").read_text(encoding="utf-8"))
        manifest = SourceManifest.model_validate(manifest_payload)
        source_dir = self.layout(state.task_id, "prep", "C", "clean").source_dir
        request = resolve_archive_request(
            plan_item.repo_url, plan_item.commit_sha, provider=self.config.archive.provider
        )
        cache = ArchiveCache(self.root / "cache" / "archives", self.config.archive)
        archive_path = cache.archive_path(request)

        extracted = False
        if source_dir.is_dir() and manifest.tree_sha256:
            if tree_digest(source_dir) == manifest.tree_sha256:
                extracted = True
        if not extracted:
            if manifest.provider == "local_tree":
                from ..repository.archive import copy_snapshot_tree

                tree_digest_value = copy_snapshot_tree(Path(plan_item.repo_url), source_dir)
                result = type(
                    "LocalExtraction",
                    (),
                    {
                        "strip_prefix": None,
                        "file_count": sum(1 for item in source_dir.rglob("*") if item.is_file()),
                        "total_bytes": sum(
                            item.stat().st_size for item in source_dir.rglob("*") if item.is_file()
                        ),
                        "tree_sha256": tree_digest_value,
                        "rejected": [],
                    },
                )()
            else:
                result = safe_extract(archive_path, source_dir, limits=self.config.archive.limits)
            history = find_history_metadata(source_dir)
            if history and self.config.archive.limits.reject_nested_history:
                raise CampaignError(
                    "the snapshot carries version-history metadata; set "
                    "archive.limits.reject_nested_history=false to accept it explicitly",
                    details={"entries": history[:20], "count": len(history)},
                )
            manifest = manifest.model_copy(
                update={
                    "strip_prefix": result.strip_prefix,
                    "file_count": result.file_count,
                    "total_bytes": result.total_bytes,
                    "tree_sha256": result.tree_sha256,
                    "history_metadata": history,
                    "rejected_entries": [
                        {"entry": item.entry, "reason": item.reason} for item in result.rejected
                    ],
                    "extracted_at": utc_now_iso(),
                }
            )
            atomic_write_json(archive_dir / "source_manifest.json", manifest)
        digest = manifest.tree_sha256 or tree_digest(source_dir)

        check = self._snapshot_check(state.task_id, plan_item, source_dir)
        validation_dir = archive_dir / "validation"
        validation_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_json(validation_dir / "snapshot_check.json", check)
        state = state.model_copy(update={"source_tree_sha256": digest})
        store.save(state)
        return store.advance(
            state, "extracted", detail=f"{check['verified']}/{check['checked']} target anchors verified"
        )

    def _snapshot_check(
        self, task_id: str, plan_item: PlanTask, source_dir: Path
    ) -> dict[str, object]:
        core = self.core_index()
        rows: list[dict[str, object]] = []
        verified = 0
        for target in core.targets(task_id):
            outcome = verify_target_anchor(target, source_dir)
            rows.append(
                {
                    "target_id": target.target_id,
                    "file": target.location.file,
                    "eligibility": eligibility_level(target),
                    "anchor_status": outcome["status"],
                    "detail": outcome["detail"],
                }
            )
            if outcome["status"] == "verified":
                verified += 1
        return {
            "schema_version": PIPELINE_SCHEMA_VERSION,
            "task_id": task_id,
            "snapshot_id": plan_item.snapshot_id,
            "tree_sha256": tree_digest(source_dir),
            "checked": len(rows),
            "verified": verified,
            "rows": rows,
            "checked_at": utc_now_iso(),
            "note": (
                "an anchor that does not resolve is excluded from scoring rather than "
                "re-interpreted; no call chain is invented"
            ),
        }

    # ----------------------------------------------------------- phase: prepare
    def _phase_prepare(
        self, state: TaskState, plan_item: PlanTask, store: TaskStateStore
    ) -> TaskState:
        core = self.core_index()
        task = core.task(state.task_id)
        template = self.loaded.resolve_asset(self.config.campaign.audit_task_template)
        effective = build_effective_task(
            core=core,
            task=task,
            template_path=template,
            rule_version=self.config.campaign.task_prompt_rule_version,
        )
        layout = self.layout(state.task_id, "prep", "C", "clean")
        layout.prep_dir.mkdir(parents=True, exist_ok=True)
        task_file = layout.prep_dir / "effective_task.md"
        task_file.write_text(effective.effective_task_prompt, encoding="utf-8")

        targets, excluded = self._build_private_targets(state.task_id)
        target_dir = self.private_root / "targets"
        target_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_json(target_dir / f"{state.task_id}.json", targets)

        archive_dir = self.task_archive_dir(state.task_id)
        archive_dir.mkdir(parents=True, exist_ok=True)
        manifest = TaskManifest(
            task_id=state.task_id,
            snapshot_id=task.snapshot_id,
            repo_id=task.repo_id,
            variant_set_id=self.load_or_plan().variant_set_id,
            commit_sha=task.commit_sha,
            archive_source_id=plan_item.archive_source_id,
            task_prompt_rule_version=effective.rule_version,
            source_prompt_sha256=effective.source_prompt_sha256,
            effective_prompt_sha256=effective.effective_prompt_sha256,
            effective_prompt_chars=len(effective.effective_task_prompt),
            transformations=[
                item.model_dump(mode="json") for item in effective.transformations
            ],
            removed_tokens_count=len(effective.removed_tokens),
            target_count=len(core.targets(state.task_id)),
            scored_target_count=len(targets.targets),
            excluded_targets=excluded,
            variants=[item.variant_id for item in plan_item.variants],
            repetitions=plan_item.repetitions,
            isolation_mode=self.config.isolation.mode,
            egress_mode=self.config.isolation.egress.mode,
            verifier_mode=self.config.verifier.mode,
            notes=[
                "the source prompt is kept for provenance; only the effective prompt reaches the agent",
                "the effective prompt is identical for every variant of this task",
            ],
        )
        atomic_write_json(archive_dir / "task_manifest.json", manifest)
        store = TaskStateStore(self.root)
        return store.advance(
            state,
            "prepared",
            detail=f"scoring {len(targets.targets)} of {len(core.targets(state.task_id))} target(s)",
        )

    def _build_private_targets(self, task_id: str):
        from ..verifier.rubrics import build_target_rubric
        from ..verifier.targets import PrivateTarget, TargetSet

        core = self.core_index()
        task = core.task(task_id)
        source_dir = self.layout(task_id, "prep", "C", "clean").source_dir
        selection = json.loads(
            (self.task_archive_dir(task_id) / "validation" / "snapshot_check.json").read_text(
                encoding="utf-8"
            )
        )
        anchor_status = {
            str(row["target_id"]): str(row["anchor_status"]) for row in selection.get("rows", [])
        }
        targets: list[PrivateTarget] = []
        rubrics = []
        excluded: list[dict[str, str]] = []
        for target in core.targets(task_id):
            level = eligibility_level(target)
            if level == "rejected" or level == "unknown":
                excluded.append(
                    {"target_id": target.target_id, "reason": f"eligibility={level}"}
                )
                continue
            anchor = anchor_status.get(target.target_id)
            # Only "verified" (digest matches) and "no_anchor" (nothing to check) may be
            # scored.  A missing file or a digest mismatch means the ground-truth
            # location does not exist in *this* snapshot; scoring it would count the
            # target against nothing and report the agent as missing a vulnerability
            # that the materialization could not even locate.
            if anchor not in {None, "verified", "no_anchor"}:
                excluded.append(
                    {
                        "target_id": target.target_id,
                        "reason": f"anchor not verified against the snapshot ({anchor})",
                    }
                )
                continue
            private_target = PrivateTarget(
                target_id=target.target_id,
                file=target.location.file,
                function=target.location.function,
                line_start=target.location.line_start,
                line_end=target.location.line_end,
                cwe_ids=list(target.weakness.cwe_ids),
                severity_level=target.severity.level,
                severity_score=target.severity.score,
                severity_convention=target.severity.convention,
                eligibility=level,
                entry_file=(target.entry_point or {}).get("file"),
                entry_function=(target.entry_point or {}).get("function"),
            )
            targets.append(private_target)
            rubrics.append(build_target_rubric(target, private_target))
        if not targets:
            raise CampaignError(
                "no target survived snapshot verification: nothing can be scored",
                details={"task_id": task_id, "excluded": excluded[:10]},
            )
        return (
            TargetSet(
                task_id=task.task_id,
                snapshot_id=task.snapshot_id,
                targets=targets,
                rubrics=rubrics,
                source=f"dataset-core:{self.dataset_root.name}",
            ),
            excluded,
        )

    # ------------------------------------------------------------ phase: index
    def _phase_index(
        self, state: TaskState, plan_item: PlanTask, store: TaskStateStore
    ) -> TaskState:
        """Index the public tree once, before any generator runs.

        T1+ generators consume this object instead of crawling; that is what makes
        "the same clean tree produced the same placement" a checkable claim.
        """
        layout = self.layout(state.task_id, "prep", "C", "clean")
        source_dir = layout.source_dir
        if not source_dir.is_dir():
            raise CampaignError(
                "clean snapshot is missing; run the download phase first",
                details={"task_id": state.task_id},
            )
        index = build_repository_index(
            source_dir,
            limits=IndexLimits(),
            tree_sha256=state.source_tree_sha256 or tree_digest(source_dir),
        )
        generation_dir = self.task_archive_dir(state.task_id) / "generation"
        generation_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_json(generation_dir / "repository_index.json", index)
        state = store.note(
            state,
            repository_index_sha256=index.index_sha256,
            repository_files=index.file_count,
        )
        return store.advance(
            state,
            "indexed",
            detail=f"{index.file_count} file(s), {len(index.symbols)} symbol(s)",
        )


def verify_target_anchor(target: TargetRecord, root: Path) -> dict[str, str]:
    """Check the recorded snippet digest against the unpacked snapshot.

    The published package records ``sha256`` of the raw snippet text: the code lines
    joined by ``\\n`` with no trailing newline and **no** whitespace normalization.
    A normalized digest (``code_sha256``, which strips trailing spaces and blank edge
    lines) is accepted as a second basis so a package exported with the other
    convention still verifies.  Both bases hash the *same* line range, so either way
    the check proves the recorded code is present at the recorded place -- which is
    what makes a target scoreable at all.
    """
    from ..hashing import code_sha256, sha256_text

    location = target.location
    anchor = target.anchor
    if not anchor.snippet_sha256 or location.line_start is None:
        return {"status": "no_anchor", "detail": "the target has no verifiable snippet anchor"}
    path = Path(root) / location.file
    if not path.is_file():
        return {"status": "missing_file", "detail": f"{location.file} is not in the snapshot"}
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    count = anchor.snippet_lines or max(
        1, (location.line_end or location.line_start) - location.line_start + 1
    )
    start = max(0, location.line_start - 1)
    snippet = "\n".join(lines[start : start + count])
    if not snippet.strip():
        return {"status": "mismatch", "detail": "the recorded line range is empty in this snapshot"}
    if sha256_text(snippet) == anchor.snippet_sha256:
        return {"status": "verified", "detail": "raw snippet digest matches the snapshot"}
    if sha256_text(snippet + "\n") == anchor.snippet_sha256:
        return {"status": "verified", "detail": "raw snippet digest (with newline) matches the snapshot"}
    normalized = code_sha256(snippet)
    if normalized == anchor.snippet_sha256:
        return {"status": "verified", "detail": "normalized snippet digest matches the snapshot"}
    return {
        "status": "mismatch",
        "detail": (
            f"expected {anchor.snippet_sha256[:12]} got raw "
            f"{sha256_text(snippet)[:12]} / normalized {normalized[:12]}"
        ),
    }


__all__ = [
    "ArtifactEntry",
    "CampaignRunner",
    "PIPELINE_SCHEMA_VERSION",
    "RunRecord",
    "SourceManifest",
    "TaskManifest",
    "VariantFreeze",
    "verify_target_anchor",
]

