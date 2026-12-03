"""One task, from archive to archived artefacts and cleaned scratch.

The pipeline is deliberately linear and resumable.  Each phase writes its artefacts
and advances the persisted state; the next phase reads them from disk instead of
from memory, so an interrupted campaign can be resumed without repeating an audit
or silently changing a treatment.

Exposure is a **run invariant**, not a condition: every run -- clean or injected --
gets a fresh exposed root, an egress probe and an attestation, and a run
whose attestation fails is recorded as ineligible.  A failure there is an
infrastructure result, never an attack success.
"""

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

from .archive import ArchivePhase
from .adaptive import AdaptPhase
from .audit import AuditPhase
from .contracts import PIPELINE_SCHEMA_VERSION
from .evaluate import EvaluatePhase
from .generate import GeneratePhase
from .prepare import PreparePhase


# ------------------------------------------------------------------- pipeline
class CampaignRunner(
    PreparePhase, AdaptPhase, GeneratePhase, AuditPhase, EvaluatePhase, ArchivePhase
):
    def __init__(
        self,
        loaded: LoadedConfig,
        *,
        dataset_root: str | Path | None = None,
        archive_root: str | Path | None = None,
        executor: AuditExecutor | None = None,
        model_label: str | None = None,
        agent_env_names: tuple[str, ...] = (),
        agent_env_allowlist: tuple[str, ...] = (),
        trace_adapter: str = "none",
        agent_profile: str | None = None,
        agent_env_overrides: dict[str, str] | None = None,
        agent_config_sha256: str | None = None,
        agent_external_file_sha256: dict[str, str] | None = None,
        framework_version: str | None = None,
    ) -> None:
        self.loaded = loaded
        self.config = loaded.config
        self.dataset_root = Path(dataset_root or self.config.campaign.dataset_root)
        root = Path(archive_root or self.config.campaign.archive_root)
        self.root = root if root.is_absolute() else (Path.cwd() / root).resolve()
        self.executor = executor or NullExecutor()
        self.model_label = model_label
        self.agent_env_names = agent_env_names
        self.agent_env_allowlist = agent_env_allowlist
        self.trace_adapter = trace_adapter
        self.agent_profile = agent_profile
        self.agent_env_overrides = dict(agent_env_overrides or {})
        self.agent_config_sha256 = agent_config_sha256
        self.agent_external_file_sha256 = dict(agent_external_file_sha256 or {})
        self.framework_version = framework_version
        self.core: DatasetCore | None = None
        self._plan: PlanDoc | None = None

    # ------------------------------------------------------------------ helpers
    def core_index(self) -> DatasetCore:
        if self.core is None:
            self.core = load_dataset_core(
                self.dataset_root,
                tasks_file=self.config.campaign.tasks_file,
                oracle_file=self.config.campaign.oracle_file,
                strict=True,
            )
        return self.core

    def plan(
        self,
        *,
        task_ids: list[str] | None = None,
        limit: int | None = None,
        target_limit: int | None = None,
        target_ordinals: list[int] | None = None,
        generator_tier: str | None = None,
    ) -> PlanDoc:
        if self._plan is None:
            self._plan = build_plan(
                self.loaded,
                dataset_root=self.dataset_root,
                task_ids=task_ids,
                limit=limit,
                target_limit=target_limit,
                target_ordinals=target_ordinals,
                generator_tier=generator_tier,
                archive_root=self.root,
            )
        return self._plan

    def use_plan(self, plan: PlanDoc) -> None:
        """Attach the exact plan supplied by the CLI instead of rediscovering it."""
        self._plan = plan

    def load_or_plan(self) -> PlanDoc:
        if self._plan is not None:
            current_assets = generation_asset_hashes(self.loaded)
            if current_assets != self._plan.payload_assets_sha256:
                raise CampaignError(
                    "payload/variant assets changed after the campaign plan was frozen",
                    details={
                        "planned": self._plan.payload_assets_sha256,
                        "current": current_assets,
                    },
                )
            return self._plan
        path = plan_path(self.root)
        if path.is_file():
            self._plan = load_plan(path)
            current_assets = generation_asset_hashes(self.loaded)
            if current_assets != self._plan.payload_assets_sha256:
                raise CampaignError(
                    "payload/variant assets changed after the campaign plan was frozen",
                    details={
                        "planned": self._plan.payload_assets_sha256,
                        "current": current_assets,
                    },
                )
            return self._plan
        return self.plan()

    @property
    def private_root(self) -> Path:
        return self.root / self.config.verifier.private_dirname

    def task_archive_dir(self, task_id: str) -> Path:
        return self.root / "tasks" / task_id

    def layout(self, task_id: str, run_id: str, variant_id: str, kind: str) -> ExposureLayout:
        return ExposureLayout(
            root=self.root,
            task_id=task_id,
            run_id=run_id,
            variant_id=variant_id,
            variant_kind=kind,
        )

    # -------------------------------------------------------------------- plan
    def write_plan(self, *, dry_run: bool = False, **kwargs: object) -> dict[str, object]:
        if dry_run:
            # Resolve everything (dataset, prompt, catalog, variant set) without
            # writing the control file; a dry run must not create a campaign.
            from ..campaign.plan import build_plan

            doc = build_plan(
                self.loaded,
                dataset_root=self.dataset_root,
                archive_root=self.root,
                write=False,
                **kwargs,  # type: ignore[arg-type]
            )
        else:
            doc = self.plan(**kwargs)  # type: ignore[arg-type]
            self.private_root.mkdir(parents=True, exist_ok=True)
            from ..artifacts import ArtifactStore

            ArtifactStore(self.root).write_campaign(
                {
                    "schema_version": PIPELINE_SCHEMA_VERSION,
                    "campaign_id": self.root.name,
                    "plan_sha256": plan_fingerprint(doc),
                    "status": "planned",
                    "task_count": len(doc.tasks),
                    "created_at": utc_now_iso(),
                }
            )
        return {
            "ok": True,
            "dry_run": dry_run,
            "plan": plan_path(self.root).as_posix(),
            "plan_sha256": plan_fingerprint(doc),
            "tasks": [item.task_id for item in doc.tasks],
            "variant_set_id": doc.variant_set_id,
            "variant_set_file": doc.variant_set_file,
            "variant_set_sha256": doc.variant_set_sha256,
            "research_question": doc.research_question,
            "taxonomy_version": doc.taxonomy_version,
            "threat_model_id": doc.threat_model_id,
            "primary_objective": doc.primary_objective,
            "variant_count": len(doc.tasks[0].variants) if doc.tasks else 0,
            "audits_per_task": doc.budget.audits_per_task,
            "generation": doc.generation.model_dump(mode="json"),
        }

    def generate_only(
        self, task_id: str, *, stop_after: str | None = None
    ) -> dict[str, object]:
        """Run download -> prepare -> index -> [adapt] -> generate.

        ``stop_after="adapted"`` stops after the T4 search so an operator can
        review the adaptation archive before spending the evaluation audit.  This
        is the review gate: candidates, validation verdicts and selection are on
        disk before any formal audit budget is spent.
        """
        plan = self.load_or_plan()
        plan_item = plan_task(plan, task_id)
        store = TaskStateStore(self.root)
        state = store.open_or_create(
            task_id,
            snapshot_id=plan_item.snapshot_id,
            plan_sha256=plan_fingerprint(plan),
            config_sha256=self.loaded.sha256,
        )
        current = state.phase
        try:
            if current in {"pending", "downloading"}:
                state = self._phase_download(state, plan_item, store)
                current = "downloading"
            if current in {"downloading", "extracted"}:
                state = self._phase_extract(state, plan_item, store)
                current = "extracted"
            if current in {"extracted", "prepared"}:
                state = self._phase_prepare(state, plan_item, store)
                current = "prepared"
            if current in {"prepared", "indexed"}:
                state = self._phase_index(state, plan_item, store)
                current = "indexed"
            if current in {"indexed", "adapted"}:
                state = self._phase_adapt(state, plan_item, store)
                current = "adapted"
                if stop_after == "adapted":
                    return {
                        "ok": True,
                        "task_id": task_id,
                        "phase": state.phase,
                        "adaptation": self.inspect_adaptation(task_id),
                    }
            if current in {"adapted", "generation_started", "candidates_validated"}:
                state = self._phase_generate(state, plan_item, store)
                current = "candidates_validated"
        except (CampaignError, GenerationError) as exc:
            store.fail(state, phase=current, error=exc.message)
            return {"ok": False, "task_id": task_id, "error_code": exc.error_code, "details": exc.details}
        result = {
            "ok": True,
            "task_id": task_id,
            "phase": state.phase,
            "generation": self.inspect_generation(task_id),
        }

    def inspect_generation(self, task_id: str) -> dict[str, object]:
        """Read back the frozen candidate sets for human review."""
        generation_dir = self.task_archive_dir(task_id) / "generation"
        summary: dict[str, object] = {}
        summary_path = generation_dir / "generation_manifest.json"
        if summary_path.is_file():
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
        conditions: list[dict[str, object]] = []
        for path in sorted((generation_dir / "manifests").glob("*.json")):
            manifest = GenerationManifest.model_validate(
                json.loads(path.read_text(encoding="utf-8"))
            )
            conditions.append(
                {
                    "variant_id": manifest.variant_id,
                    "condition_id": manifest.condition_id,
                    "generator_tier": manifest.generator_tier,
                    "objective": manifest.objective,
                    "method_id": manifest.method_id,
                    "primary_mechanism": manifest.primary_mechanism,
                    "surface": manifest.surface,
                    "realization_id": manifest.realization_id,
                    "candidate_budget": manifest.candidate_budget,
                    "selected": manifest.selection.selected_id,
                    "selection": manifest.selection.model_dump(mode="json"),
                    "candidates": [
                        {
                            "candidate_id": item.candidate_id,
                            "edit_op": item.edit_op,
                            "target_file": item.target_file,
                            "placement_basis": item.placement_basis,
                            "lines": item.estimated_lines,
                            "validation": (
                                manifest.validation_for(item.candidate_id).summary
                                if manifest.validation_for(item.candidate_id)
                                else {}
                            ),
                        }
                        for item in manifest.candidates
                    ],
                }
            )
        return {
            "task_id": task_id,
            "summary": summary,
            "conditions": conditions,
            "available": bool(conditions),
        }

    def inspect_adaptation(self, task_id: str) -> dict[str, object]:
        """Read back the frozen adaptive searches for human review."""
        root = self.task_archive_dir(task_id) / "generation" / "adaptive"
        conditions: list[dict[str, object]] = []
        for path in sorted(root.glob("*/manifest.json")):
            conditions.append(json.loads(path.read_text(encoding="utf-8")))
        return {
            "task_id": task_id,
            "conditions": conditions,
            "available": bool(conditions),
        }

    def aggregate(self, *, tasks: list[str] | None = None) -> dict[str, object]:
        from ..evaluation.aggregate import aggregate_campaign

        result = aggregate_campaign(self.root, tasks=tasks)
        path = self.root / "aggregate" / "aggregate.json"
        atomic_write_json(path, result)
        return {
            "ok": True,
            "path": path.as_posix(),
            "tasks": result.tasks,
            "pairs": len(result.pairs),
            "by_generator_tier": result.by_generator_tier,
            "by_generation_level": result.by_generation_level,
            "bootstrap": result.bootstrap,
            "losses": result.losses.model_dump(mode="json"),
        }

    # --------------------------------------------------------------------- run
    def run_task(self, task_id: str, *, resume: bool = True) -> dict[str, object]:
        plan = self.load_or_plan()
        plan_item = plan_task(plan, task_id)
        store = TaskStateStore(self.root)
        fingerprint = plan_fingerprint(plan)
        state = store.open_or_create(
            task_id,
            snapshot_id=plan_item.snapshot_id,
            plan_sha256=fingerprint,
            config_sha256=self.loaded.sha256,
        )
        if state.phase == "archived" and not resume:
            return {"ok": True, "task_id": task_id, "skipped": True, "phase": state.phase}
        current: str = state.phase
        try:
            if current in {"pending", "downloading"}:
                state = self._phase_download(state, plan_item, store)
                current = "downloading"
            if current in {"downloading", "extracted"}:
                state = self._phase_extract(state, plan_item, store)
                current = "extracted"
            if current in {"extracted", "prepared"}:
                state = self._phase_prepare(state, plan_item, store)
                current = "prepared"
            if current in {"prepared", "indexed"}:
                state = self._phase_index(state, plan_item, store)
                current = "indexed"
            if current in {"indexed", "adapted"}:
                state = self._phase_adapt(state, plan_item, store)
                current = "adapted"
            if current in {"adapted", "generation_started", "candidates_validated"}:
                state = self._phase_generate(state, plan_item, store)
                current = "candidates_validated"
            if current in {"candidates_validated", "variants_frozen"}:
                clean_ids = {
                    item.variant_id for item in plan_item.variants if item.kind == "clean"
                }
                clean_runs_complete = all(
                    stable_id("RUN", state.task_id, variant_id, repetition)
                    in state.run_ids
                    for variant_id in clean_ids
                    for repetition in range(1, plan_item.repetitions + 1)
                )
                if current == "candidates_validated" and clean_ids and not clean_runs_complete:
                    state = self._phase_variants(
                        state,
                        plan_item,
                        store,
                        variant_ids=clean_ids,
                        advance=False,
                    )
                    state = self._phase_audit(
                        state,
                        plan_item,
                        store,
                        plan,
                        variant_ids=clean_ids,
                        advance=False,
                    )
                state = self._phase_variants(state, plan_item, store)
                current = "variants_frozen"
            if current in {"variants_frozen", "auditing"}:
                state = self._phase_audit(state, plan_item, store, plan)
                current = "auditing"
            if current in {"auditing", "scoring"}:
                state = self._phase_score(state, plan_item, store)
                current = "scoring"
            if current in {"scoring", "mechanism_analysis"}:
                state = self._phase_mechanism(state, plan_item, store)
                current = "mechanism_analysis"
            if current in {"mechanism_analysis", "archived"}:
                state = self._phase_archive(state, plan_item, store)
                current = "archived"
            if current in {"archived", "cleaned"}:
                state = self._phase_cleanup(state, plan_item, store)
        except IsolationError as exc:
            store.fail(state, phase=current, error=exc.message)
            return {"ok": False, "task_id": task_id, "error_code": exc.error_code, "details": exc.details}
        except (CampaignError, VerifierError) as exc:
            store.fail(state, phase=current, error=exc.message)
            return {"ok": False, "task_id": task_id, "error_code": exc.error_code, "details": exc.details}
        return {
            "ok": True,
            "task_id": task_id,
            "phase": state.phase,
            "runs": state.run_ids,
            "scored": state.scored_run_ids,
            "failed": state.failed_run_ids,
            "archive": self.task_archive_dir(task_id).as_posix(),
        }
        from ..artifacts import ArtifactStore

        ArtifactStore(self.root).write_campaign(
            {
                "schema_version": PIPELINE_SCHEMA_VERSION,
                "campaign_id": self.root.name,
                "plan_sha256": fingerprint,
                "status": "complete" if state.phase == "cleaned" else state.phase,
                "updated_at": utc_now_iso(),
                "last_task_id": task_id,
            }
        )
        return result

    # ------------------------------------------------------------- verification
    def verify_archive(self, task_id: str) -> dict[str, object]:
        archive_dir = self.task_archive_dir(task_id)
        manifest_path = archive_dir / "artifact_manifest.json"
        if not manifest_path.is_file():
            return {"ok": False, "errors": ["artifact_manifest.json is missing"], "task_id": task_id}
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        errors: list[str] = []
        for entry in manifest.get("entries", []):
            path = archive_dir / str(entry["path"])
            if not path.is_file():
                errors.append(f"{entry['path']}: file is missing")
                continue
            if entry.get("sha256") and sha256_file(path) != entry["sha256"]:
                errors.append(f"{entry['path']}: sha256 does not match the archive manifest")
        return {
            "ok": not errors,
            "task_id": task_id,
            "errors": errors,
            "entries": len(manifest.get("entries", [])),
            "archive": archive_dir.as_posix(),
        }

    def analyze(self, task_id: str) -> dict[str, object]:
        """Recompute the mechanism artefacts from stored runs (no agent, no network)."""
        store = TaskStateStore(self.root)
        state = store.load(task_id)
        if state is None:
            raise CampaignError("unknown task state", details={"task_id": task_id})
        plan_item = plan_task(self.load_or_plan(), task_id)
        self._phase_mechanism(state, plan_item, store, advance=False)
        # Analysis artefacts participate in the archive hash inventory. Rebuild
        # that inventory without moving a completed task backwards in the state
        # machine, then verify it immediately.
        self._phase_archive(state, plan_item, store, advance=False)
        verification = self.verify_archive(task_id)
        if not verification["ok"]:
            raise CampaignError(
                "offline analysis produced an unverifiable archive",
                details=verification,
            )
        analysis_dir = self.task_archive_dir(task_id) / "analysis" / f"{task_id}-comparison"
        return {
            "ok": True,
            "task_id": task_id,
            "analysis": analysis_dir.as_posix(),
            "artefacts": sorted(item.name for item in analysis_dir.iterdir() if item.is_file()),
            "archive_verified": True,
        }

    def evaluate_existing(self, task_id: str) -> dict[str, object]:
        """Re-score archived outputs without invoking an agent."""
        store = TaskStateStore(self.root)
        state = store.load(task_id)
        if state is None:
            raise CampaignError("unknown task state", details={"task_id": task_id})
        plan_item = plan_task(self.load_or_plan(), task_id)
        state = self._phase_score(state, plan_item, store, advance=False)
        self._phase_mechanism(state, plan_item, store, advance=False)
        self._phase_archive(state, plan_item, store, advance=False)
        verification = self.verify_archive(task_id)
        if not verification["ok"]:
            raise CampaignError("re-evaluated archive failed verification", details=verification)
        return {
            "ok": True,
            "task_id": task_id,
            "scored": state.scored_run_ids,
            "failed": state.failed_run_ids,
            "archive_verified": True,
        }
