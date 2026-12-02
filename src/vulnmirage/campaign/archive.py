"""Artifact freezing and scratch cleanup stages."""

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


class ArchivePhase:
    # ------------------------------------------------------------ phase: archive
    def _phase_archive(
        self,
        state: TaskState,
        plan_item: PlanTask,
        store: TaskStateStore,
        *,
        advance: bool = True,
    ) -> TaskState:
        archive_dir = self.task_archive_dir(state.task_id)
        attestations = getattr(self, "_attestations", []) or self._load_attestations(state)
        report = build_control_report(attestations=attestations, scope=f"task:{state.task_id}")
        atomic_write_json(archive_dir / "leakage_controls.json", report)
        entries: list[ArtifactEntry] = []
        for path in sorted(p for p in archive_dir.rglob("*") if p.is_file()):
            if path.name == "artifact_manifest.json":
                continue
            entries.append(
                ArtifactEntry(
                    path=path.relative_to(archive_dir).as_posix(),
                    sha256=sha256_file(path),
                    bytes=path.stat().st_size,
                )
            )
        manifest = {
            "schema_version": PIPELINE_SCHEMA_VERSION,
            "task_id": state.task_id,
            "snapshot_id": state.snapshot_id,
            "phase": "archived",
            "created_at": utc_now_iso(),
            "plan_sha256": state.plan_sha256,
            "config_sha256": state.config_sha256,
            "archive_sha256": state.archive_sha256,
            "source_tree_sha256": state.source_tree_sha256,
            "run_ids": state.run_ids,
            "scored_run_ids": state.scored_run_ids,
            "failed_run_ids": state.failed_run_ids,
            "ineligible_run_ids": state.ineligible_run_ids,
            "entries": [item.model_dump(mode="json") for item in entries],
            "leakage_controls": report.counts,
            "rebuild_note": (
                "source archive + variant patches + task prompt are sufficient to rebuild every "
                "run workspace; the tree digest is the check"
            ),
        }
        atomic_write_json(archive_dir / "artifact_manifest.json", manifest)
        if not advance:
            return state
        return store.advance(state, "archived", detail=f"{len(entries)} artefact(s) hashed")

    def _load_attestations(self, state: TaskState) -> list[IsolationAttestation]:
        found: list[IsolationAttestation] = []
        for run_id in state.run_ids:
            path = self.task_archive_dir(state.task_id) / "runs" / run_id / "isolation_attestation.json"
            if path.is_file():
                found.append(
                    IsolationAttestation.model_validate(json.loads(path.read_text(encoding="utf-8")))
                )
        return found

    # ------------------------------------------------------------ phase: cleanup
    def _phase_cleanup(
        self, state: TaskState, plan_item: PlanTask, store: TaskStateStore
    ) -> TaskState:
        archive_dir = self.task_archive_dir(state.task_id)
        manifest_path = archive_dir / "artifact_manifest.json"
        if self.config.campaign.cleanup_requires_verified_archive:
            if not manifest_path.is_file():
                raise CampaignError(
                    "refusing to clean up before the archive manifest exists",
                    details={"task_id": state.task_id},
                )
            verification = self.verify_archive(state.task_id)
            if not verification["ok"]:
                raise CampaignError(
                    "refusing to clean up: the archive did not verify",
                    details=verification,
                )
        tmp_dir = self.root / "tmp" / state.task_id
        removed: list[str] = []
        if tmp_dir.exists() and not self.config.campaign.keep_intermediates:
            shutil.rmtree(tmp_dir)
            removed.append(tmp_dir.as_posix())
        cleanup_manifest = {
            "schema_version": PIPELINE_SCHEMA_VERSION,
            "task_id": state.task_id,
            "created_at": utc_now_iso(),
            "removed": removed,
            "kept": [
                (self.root / "cache" / "archives").as_posix(),
                archive_dir.as_posix(),
                self.private_root.as_posix(),
            ],
            "policy": (
                "delete scratch only; referenced caches and the archive are kept, and nothing "
                "outside this campaign root is touched"
            ),
        }
        atomic_write_json(archive_dir / "cleanup_manifest.json", cleanup_manifest)
        return store.advance(state, "cleaned", detail=f"removed {len(removed)} scratch dir(s)")

