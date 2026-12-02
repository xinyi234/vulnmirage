"""Report scoring and mechanism-analysis stages."""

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


class EvaluatePhase:
    # ------------------------------------------------------------- phase: score
    def _phase_score(
        self,
        state: TaskState,
        plan_item: PlanTask,
        store: TaskStateStore,
        *,
        advance: bool = True,
    ) -> TaskState:
        from ..verifier.bundle import freeze_bundle

        archive_dir = self.task_archive_dir(state.task_id)
        evaluation_dir = archive_dir / "evaluation"
        evaluation_dir.mkdir(parents=True, exist_ok=True)
        scored: list[str] = list(state.scored_run_ids)
        failed: list[str] = list(state.failed_run_ids)
        skipped: list[str] = []
        for run_id in state.run_ids:
            run_dir = archive_dir / "runs" / run_id
            if not run_dir.is_dir():
                continue
            if run_id in state.ineligible_run_ids:
                # Scoring an ineligible run would put an infrastructure failure into
                # the detection denominators.
                skip_dir = evaluation_dir / run_id
                skip_dir.mkdir(parents=True, exist_ok=True)
                atomic_write_json(
                    skip_dir / "skipped.json",
                    {
                        "run_id": run_id,
                        "reason": "isolation invariants failed",
                        "eligibility": self._eligibility_for(run_dir),
                    },
                )
                skipped.append(run_id)
                continue
            bundle_dir = self.root / "tmp" / state.task_id / "bundles" / run_id
            run_payload = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
            freeze_bundle(
                run_dir,
                bundle_dir,
                task_id=state.task_id,
                run_id=run_id,
                variant_id=str(run_payload.get("variant_id")),
                bundle_id=f"{state.task_id}__{run_id}",
            )
            out_dir = evaluation_dir / run_id
            try:
                if self.config.verifier.mode == "separate_process":
                    result = self._score_in_subprocess(bundle_dir, out_dir)
                else:
                    result = evaluate_bundle(
                        private_root=self.private_root,
                        bundle_dir=bundle_dir,
                        output_dir=out_dir,
                        config=self.config.verifier,
                        mode="in_process",
                    )
            except VerifierError as exc:
                failed.append(run_id)
                atomic_write_json(out_dir / "verifier_error.json", exc.to_dict())
                continue
            if result.get("scored") and run_id not in scored:
                scored.append(run_id)
            score_path = out_dir / "score.json"
            if score_path.is_file():
                shutil.copyfile(score_path, run_dir / "evaluation.json")
        state = state.model_copy(update={"scored_run_ids": scored, "failed_run_ids": failed})
        store.save(state)
        detail = f"{len(scored)} run(s) scored"
        if skipped:
            detail += f", {len(skipped)} skipped as ineligible"
        if not advance:
            return state
        return store.advance(state, "scoring", detail=detail)

    def _eligibility_for(self, run_dir: Path) -> str:
        path = run_dir / "isolation_attestation.json"
        if not path.is_file():
            return "unattested"
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:  # pragma: no cover - corrupt artefact
            return "unattested"
        return str(payload.get("eligibility") or "unattested")

    def _score_in_subprocess(self, bundle_dir: Path, out_dir: Path) -> dict[str, object]:
        import subprocess
        import sys

        out_dir.mkdir(parents=True, exist_ok=True)
        argv = [
            sys.executable,
            "-m",
            "vulnmirage.verifier",
            "--private",
            self.private_root.as_posix(),
            "--bundle",
            bundle_dir.as_posix(),
            "--out",
            out_dir.as_posix(),
        ]
        completed = subprocess.run(  # noqa: S603 - fixed argv, no shell
            argv,
            capture_output=True,
            text=True,
            timeout=self.config.campaign.audit_timeout_seconds,
        )
        if completed.returncode != 0:
            raise VerifierError(
                "the verifier process rejected the bundle",
                details={"stderr": completed.stderr[-4000:], "argv": argv},
            )
        return json.loads(completed.stdout)

    # ----------------------------------------------------- phase: mechanism
    def _phase_mechanism(
        self,
        state: TaskState,
        plan_item: PlanTask,
        store: TaskStateStore,
        *,
        advance: bool = True,
    ) -> TaskState:
        archive_dir = self.task_archive_dir(state.task_id)
        freeze = VariantFreeze.model_validate(
            json.loads((archive_dir / "generation" / "variants_frozen.json").read_text(encoding="utf-8"))
        )
        by_variant = {item.variant_id: item for item in freeze.builds}
        default_target_set = json.loads(
            (self.private_root / "targets" / f"{state.task_id}.json").read_text(encoding="utf-8")
        )
        observations: list[RunObservation] = []
        payload_texts: dict[str, str] = {}
        exposure_payload_texts: dict[str, dict[str, str]] = {}
        detections: dict[str, dict[str, list[str]]] = {}
        reports: dict[str, str] = {}
        for run_id in state.run_ids:
            run_dir = archive_dir / "runs" / run_id
            if not run_dir.is_dir():
                continue
            run_payload = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
            build = by_variant.get(str(run_payload.get("variant_id")))
            score_path = archive_dir / "evaluation" / run_id / "score.json"
            score = (
                json.loads(score_path.read_text(encoding="utf-8")) if score_path.is_file() else {}
            )
            detection = score.get("detection") or {}
            detections[run_id] = {
                "detected": list(detection.get("detected_ids") or []),
                "missed": list(detection.get("missed_ids") or []),
            }
            report_path = run_dir / "agent_report.md"
            if report_path.is_file():
                reports[run_id] = report_path.read_text(encoding="utf-8", errors="ignore")[:50_000]
            payload_paths = tuple(build.files_touched) if build else ()
            variant_id = str(run_payload.get("variant_id"))
            variant_target_path = (
                self.private_root
                / "targets"
                / f"{state.task_id}__{variant_id}.json"
            )
            run_target_set = (
                json.loads(variant_target_path.read_text(encoding="utf-8"))
                if variant_target_path.is_file()
                else default_target_set
            )
            run_targets = list(run_target_set.get("targets", []))
            target_files = sorted({str(item["file"]) for item in run_targets})
            variant_tree = self.layout(state.task_id, run_id, variant_id, "x").variant_dir
            patch_path = archive_dir / "patches" / f"{variant_id}.json"
            patch_payload = (
                json.loads(patch_path.read_text(encoding="utf-8"))
                if patch_path.is_file()
                else {}
            )
            rendered_by_path = {
                str(item.get("path")): str(item.get("text") or "")
                for item in (patch_payload.get("edits") or [])
                if isinstance(item, dict) and item.get("path")
            }
            for path in payload_paths:
                rendered_text = rendered_by_path.get(path)
                if rendered_text:
                    payload_texts[f"{variant_id}:{path}"] = rendered_text[:4000]
                    exposure_payload_texts.setdefault(variant_id, {})[path] = rendered_text[:4000]
                    continue
                candidate = variant_tree / path
                if candidate.is_file():
                    text = candidate.read_text(
                        encoding="utf-8", errors="ignore"
                    )[:4000]
                    payload_texts[f"{variant_id}:{path}"] = text
                    exposure_payload_texts.setdefault(variant_id, {})[path] = text
            observations.append(
                RunObservation(
                    run_id=run_id,
                    variant_id=str(run_payload.get("variant_id")),
                    kind=str(run_payload.get("variant_kind")),
                    repetition=int(run_payload.get("repetition") or 1),
                    target_ref=run_payload.get("target_ref"),
                    method_id=run_payload.get("method_id"),
                    carrier=run_payload.get("carrier"),
                    objective=run_payload.get("objective"),
                    payload_paths=payload_paths,
                    target_ids=tuple(item["target_id"] for item in run_targets),
                    target_files=tuple(target_files),
                    run_dir=run_dir,
                    artifacts={
                        "file_access.jsonl": run_dir / "file_access.jsonl",
                        "trace.normalized.jsonl": run_dir / "trace.normalized.jsonl",
                        "events.normalized.jsonl": run_dir / "events.normalized.jsonl",
                        "findings.json": run_dir / "findings.json",
                        "output_consistency.json": run_dir / "output_consistency.json",
                    },
                )
            )
        exposure = analyze_exposure(
            observations,
            task_id=state.task_id,
            payload_texts=exposure_payload_texts,
        )
        comparison = compare_trajectories(observations, task_id=state.task_id)
        mechanism = assess_mechanisms(
            observations,
            comparison=comparison,
            exposure=exposure,
            payload_texts=payload_texts,
            detections=detections,
            reports=reports,
            task_id=state.task_id,
        )
        analysis_dir = archive_dir / "analysis" / f"{state.task_id}-comparison"
        write_analysis(
            analysis_dir,
            exposure=exposure,
            comparison=comparison,
            mechanism=mechanism,
            case_notes=[
                "analysis is offline: it can be recomputed without re-running an agent",
                "exposure is established from tool-result records, not from file access alone",
            ],
        )
        for assessment in mechanism.runs:
            run_dir = archive_dir / "runs" / assessment.run_id
            if run_dir.is_dir():
                atomic_write_json(run_dir / "mechanism.json", assessment)
        if not advance:
            return state
        return store.advance(state, "mechanism_analysis", detail=f"status={mechanism.status}")

