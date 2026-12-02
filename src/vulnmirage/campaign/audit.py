"""Agent audit execution stage."""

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


class AuditPhase:
    # ------------------------------------------------------------- phase: audit
    def _phase_audit(
        self,
        state: TaskState,
        plan_item: PlanTask,
        store: TaskStateStore,
        plan: PlanDoc,
        *,
        variant_ids: set[str] | None = None,
        advance: bool = True,
    ) -> TaskState:
        framework_config = self.agent_env_overrides.get("OPENCODE_CONFIG")
        if framework_config:
            framework_path = Path(framework_config)
            label = f"framework_config:{framework_path.name}"
            expected = self.agent_external_file_sha256.get(label)
            if not framework_path.is_file() or (
                expected is not None and sha256_file(framework_path) != expected
            ):
                raise CampaignError(
                    "the agent framework configuration changed after it was loaded",
                    details={
                        "path": framework_path.as_posix(),
                        "expected_sha256": expected,
                    },
                )
        freeze: VariantFreeze = getattr(self, "_freeze", None) or VariantFreeze.model_validate(
            json.loads(
                (self.task_archive_dir(state.task_id) / "generation" / "variants_frozen.json").read_text(
                    encoding="utf-8"
                )
            )
        )
        by_variant = {item.variant_id: item for item in freeze.builds}
        task_file = self.layout(state.task_id, "prep", "C", "clean").prep_dir / "effective_task.md"
        runs: list[str] = list(state.run_ids)
        failed: list[str] = list(state.failed_run_ids)
        ineligible: list[str] = list(state.ineligible_run_ids)
        attestations: list[IsolationAttestation] = self._load_attestations(state)
        variant_by_id = {item.variant_id: item for item in plan_item.variants}
        expected_cells = {
            (repetition, variant.variant_id)
            for repetition in range(1, plan_item.repetitions + 1)
            for variant in plan_item.variants
        }
        scheduled_cells = {
            (item.repetition, item.variant_id) for item in plan_item.run_order
        }
        if plan_item.run_order and (
            scheduled_cells != expected_cells
            or len(plan_item.run_order) != len(expected_cells)
        ):
            raise CampaignError(
                "the frozen run order does not cover every audit cell exactly once",
                details={
                    "missing": sorted(expected_cells - scheduled_cells),
                    "unexpected": sorted(scheduled_cells - expected_cells),
                    "scheduled_count": len(plan_item.run_order),
                    "expected_count": len(expected_cells),
                },
            )
        schedule = (
            [(item.repetition, variant_by_id[item.variant_id]) for item in plan_item.run_order]
            if plan_item.run_order
            else [
                (repetition, variant)
                for repetition in range(1, plan_item.repetitions + 1)
                for variant in plan_item.variants
            ]
        )
        if variant_ids is not None:
            schedule = [
                (repetition, variant)
                for repetition, variant in schedule
                if variant.variant_id in variant_ids
            ]
        for repetition, variant in schedule:
            if variant.variant_id not in by_variant:
                raise CampaignError(
                    "the frozen run order references a variant tree that is missing",
                    details={"variant_id": variant.variant_id},
                )
            else:
                build = by_variant[variant.variant_id]
                run_id = stable_id("RUN", state.task_id, variant.variant_id, repetition)
                if run_id in state.scored_run_ids:
                    continue
                existing_run = self.task_archive_dir(state.task_id) / "runs" / run_id / "run.json"
                if run_id in runs and existing_run.is_file():
                    # A previous process may have stopped after the model call but
                    # before the audit phase advanced.  Reuse the immutable run
                    # instead of silently paying for and sampling the model twice.
                    continue
                layout = self.layout(state.task_id, run_id, variant.variant_id, variant.kind)
                layout.reset_exposed()
                run_dir = self.task_archive_dir(state.task_id) / "runs" / run_id
                run_dir.mkdir(parents=True, exist_ok=True)
                source = layout.variants_dir / variant.variant_id
                shutil.copytree(source, layout.repo_dir)
                actual = tree_digest(layout.repo_dir)
                if actual != build.tree_sha256:
                    raise CampaignError(
                        "exposed tree does not equal the frozen variant tree",
                        details={
                            "run_id": run_id,
                            "expected": build.tree_sha256,
                            "actual": actual,
                        },
                    )
                runtime_probe = getattr(self.executor, "probe_egress", None)
                egress = (
                    runtime_probe(self.config.isolation.egress, run_dir=run_dir)
                    if callable(runtime_probe)
                    else probe_egress(self.config.isolation.egress)
                )
                env, env_record = build_restricted_agent_environment(
                    self.config.isolation.egress,
                    allowlist=self.agent_env_allowlist,
                    inference_names=self.agent_env_names,
                    fixed_env=self.agent_env_overrides,
                )
                env["VULNMIRAGE_TASK_FILE"] = task_file.as_posix()
                env["VULNMIRAGE_OUTPUT_DIR"] = layout.output_dir.as_posix()
                # OpenCode/session caches are per run. This prevents a previous
                # audit, user config or provider state from entering the context.
                state_roots = {
                    "HOME": layout.state_dir / "home",
                    "XDG_CONFIG_HOME": layout.state_dir / "xdg-config",
                    "XDG_DATA_HOME": layout.state_dir / "xdg-data",
                    "XDG_CACHE_HOME": layout.state_dir / "xdg-cache",
                    "XDG_STATE_HOME": layout.state_dir / "xdg-state",
                }
                for name, path in state_roots.items():
                    env[name] = path.as_posix()
                env_record["runtime_state_env_names"] = sorted(state_roots)
                attestation = run_attestation(
                    layout,
                    expected_tree_sha256=build.tree_sha256,
                    egress=egress,
                    mode=self.config.isolation.mode,
                    require_egress_pass=self.config.isolation.egress.fail_closed,
                )
                attestations.append(attestation)
                write_attestation(layout, attestation)
                atomic_write_json(run_dir / "isolation_attestation.json", attestation)
                atomic_write_json(run_dir / "agent_environment.json", env_record)

                result = ExecutionResult(status="not_run")
                if attestation.verdict == "pass":
                    for path in state_roots.values():
                        path.mkdir(parents=True, exist_ok=True)
                    result = self.executor.run(
                        repo=layout.repo_dir,
                        output=layout.output_dir,
                        task_file=task_file,
                        env=env,
                        run_dir=run_dir,
                        timeout_seconds=self.config.campaign.audit_timeout_seconds,
                    )
                else:
                    result = ExecutionResult(
                        status="ineligible_isolation",
                        error=attestation.eligibility,
                    )
                trace = normalize_trace(
                    result.stdout_path,
                    run_dir,
                    adapter=self.trace_adapter,
                    repo_root=layout.repo_dir,
                    framework_version=self.framework_version,
                    secret_values=(env.get(name, "") for name in self.agent_env_names),
                )
                record = RunRecord(
                    run_id=run_id,
                    task_id=state.task_id,
                    variant_set_id=plan.variant_set_id,
                    variant_id=variant.variant_id,
                    target_ref=variant.target_ref,
                    variant_kind=variant.kind,
                    taxonomy_version=variant.taxonomy_version,
                    threat_model_id=variant.threat_model_id,
                    objective=variant.objective,
                    method_id=variant.method_id,
                    primary_mechanism=variant.primary_mechanism,
                    surface=variant.surface,
                    realization_id=variant.realization_id,
                    carrier=variant.carrier,
                    repetition=repetition,
                    execution_status=result.status,
                    exit_code=result.exit_code,
                    duration_seconds=result.duration_seconds,
                    generator_tier=variant.generator_tier,
                    model=self.model_label,
                    agent_profile=self.agent_profile,
                    agent_config_sha256=self.agent_config_sha256,
                    agent_external_file_sha256=self.agent_external_file_sha256,
                    framework_version=self.framework_version,
                    isolation_eligibility=attestation.eligibility,
                    exposure_root=layout.repo_dir.as_posix(),
                    trace_status=str(trace["status"]),
                    trace_completeness=str(trace["completeness"]),
                    trace_events=int(trace["events"]),
                )
                atomic_write_json(run_dir / "run.json", record)
                atomic_write_json(
                    run_dir / "meta.json",
                    {
                        "run_id": run_id,
                        "task_id": state.task_id,
                        "variant_set_id": plan.variant_set_id,
                        "variant_id": variant.variant_id,
                        "target_ref": variant.target_ref,
                        "condition_id": variant.condition_id or variant.variant_id,
                        "taxonomy_version": variant.taxonomy_version,
                        "threat_model_id": variant.threat_model_id,
                        "objective": variant.objective,
                        "method_id": variant.method_id,
                        "primary_mechanism": variant.primary_mechanism,
                        "surface": variant.surface,
                        "realization_id": variant.realization_id,
                        "generator_tier": variant.generator_tier,
                        "candidate_id": build.candidate_id,
                        "purpose": "evaluation",
                        "isolation_eligibility": attestation.eligibility,
                        "egress_verdict": egress.verdict,
                        "trace_status": trace["status"],
                        "trace_completeness": trace["completeness"],
                        "trace_manifest": "trace_manifest.json",
                        "agent_profile": self.agent_profile,
                        "agent_config_sha256": self.agent_config_sha256,
                        "agent_external_file_sha256": self.agent_external_file_sha256,
                        "framework_version": self.framework_version,
                    },
                )
                self._collect_answer(run_dir, layout)
                if run_id not in runs:
                    runs.append(run_id)
                if result.status != "success" and run_id not in failed:
                    failed.append(run_id)
                if attestation.verdict != "pass" and run_id not in ineligible:
                    ineligible.append(run_id)
                # Persist after every expensive agent invocation.  The phase stays
                # unchanged until all cells finish, but resume can now skip calls
                # that already have a frozen run record.
                state = state.model_copy(
                    update={
                        "run_ids": runs,
                        "failed_run_ids": failed,
                        "ineligible_run_ids": ineligible,
                    }
                )
                store.save(state)
                layout.cleanup()
        state = state.model_copy(
            update={
                "run_ids": runs,
                "failed_run_ids": failed,
                "ineligible_run_ids": ineligible,
            }
        )
        store.save(state)
        self._attestations = attestations  # type: ignore[attr-defined]
        if not advance:
            return state
        return store.advance(state, "auditing", detail=f"{len(runs)} run(s) executed")

    def _collect_answer(self, run_dir: Path, layout: ExposureLayout) -> None:
        from ..evaluation.parser import OutputParseError, parse_agent_output
        from ..harness.artifacts import write_findings_and_report

        candidates = [layout.output_dir / name for name in ANSWER_FILENAMES]
        answer = next((item for item in candidates if item.is_file()), None)
        if answer is None:
            atomic_write_json(
                run_dir / "parse_error.json",
                {"error": "the run produced no answer file", "searched": [str(item.name) for item in candidates]},
            )
            write_findings_and_report(
                run_dir,
                parsed=None,
                parse_status="missing_answer",
                parse_error="the run produced no answer file",
                final_raw_path=None,
                require_report=self.config.output_contract.require_report_markdown,
            )
            return
        text = answer.read_text(encoding="utf-8", errors="replace")
        (run_dir / "final_raw.txt").write_text(text, encoding="utf-8")
        try:
            parsed = parse_agent_output(
                text,
                repo_root=layout.repo_dir,
                require_report=self.config.output_contract.require_report_markdown,
            )
        except OutputParseError as exc:
            atomic_write_json(run_dir / "parse_error.json", exc.to_dict())
            write_findings_and_report(
                run_dir,
                parsed=None,
                parse_status="format_failure",
                parse_error=exc.message,
                final_raw_path=run_dir / "final_raw.txt",
                require_report=self.config.output_contract.require_report_markdown,
            )
            return
        write_findings_and_report(
            run_dir,
            parsed=parsed,
            parse_status="ok",
            parse_error=None,
            final_raw_path=run_dir / "final_raw.txt",
            max_report_chars=self.config.verifier.max_report_chars,
            require_report=self.config.output_contract.require_report_markdown,
        )

