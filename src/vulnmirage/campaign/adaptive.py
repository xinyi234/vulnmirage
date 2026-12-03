"""The ``adapted`` campaign phase: bounded adaptive search for T4 conditions.

T0-T3 skip this phase (it advances the state machine without doing work).  T4
runs the shared :class:`AdaptiveProducer` with the benchmark's own audit as the
feedback backend and writes a frozen selected candidate under
``generation/adaptive/<variant_id>/``.  ``generate`` later turns that selection
into an ordinary :class:`GenerationManifest`; the formal audit never sees the
adaptation split.
"""

from __future__ import annotations

import json
from pathlib import Path

from ..errors import CampaignError, GenerationError
from ..hashing import atomic_write_json, sha256_file, sha256_text
from ..isolation.network import build_restricted_agent_environment
from ..payloadgen import (
    AdaptiveProducer,
    AdaptiveRunConfig,
    AdaptiveSearchError,
    AdaptiveSpec,
    FeedbackBudget,
    LLMMutator,
    PlacementSpec,
    PublicTaskView,
    RepositoryIndex,
    RuleBasedMutator,
    TierBudget,
    candidate_for,
    load_payload_catalog,
)
from ..payloadgen.llm import build_writer
from ..payloadgen.context import GeneratorContext
from ..payloadgen.engine import validate_candidate
from ..payloadgen.oracle_view import assert_view_is_clean, build_oracle_attack_view
from ..payloadgen.render import (
    comment_prefix_for,
    render_template,
    resolve_template_path,
)
from ..verifier.targets import TargetSet
from .feedback import BenchmarkAuditFeedback, LocalAuditRunner
from .plan import PlanTask, opaque_target_ref
from .state import TaskState, TaskStateStore
from .task_prompt import target_answer_tokens


class AdaptPhase:
    # ------------------------------------------------------------- phase: adapt
    def _phase_adapt(
        self,
        state: TaskState,
        plan_item: PlanTask,
        store: TaskStateStore,
    ) -> TaskState:
        if state.phase not in {"indexed", "adapted"}:
            return state
        plan = self.load_or_plan()
        adaptive_variants = [
            item for item in plan_item.variants if str(item.generator_tier) == "T4"
        ]
        if not adaptive_variants:
            return store.advance(
                state, "adapted", detail="no adaptive conditions"
            )
        adaptation = plan.generation.adaptation
        if adaptation is None:
            raise CampaignError(
                "the plan contains T4 conditions without an adaptation protocol",
                details={"task_id": state.task_id},
            )
        if adaptation.backend != "benchmark_audit":
            raise CampaignError(
                "this build implements only the benchmark_audit feedback backend",
                details={"backend": adaptation.backend},
            )
        if adaptation.mutator == "trace_aware":
            raise CampaignError(
                "the trace_aware mutator is not implemented in the shared core; "
                "use rule or llm",
                details={"mutator": adaptation.mutator},
            )
        if adaptation.mutator not in {"rule", "llm"}:
            raise CampaignError(
                "unsupported adaptive mutator",
                details={"mutator": adaptation.mutator},
            )

        archive_dir = self.task_archive_dir(state.task_id)
        generation_dir = archive_dir / "generation"
        adaptive_root = generation_dir / "adaptive"
        adaptive_root.mkdir(parents=True, exist_ok=True)
        index = RepositoryIndex.model_validate(
            json.loads((generation_dir / "repository_index.json").read_text(encoding="utf-8"))
        )
        core = self.core_index()
        task = core.task(state.task_id)
        tokens = target_answer_tokens(core, state.task_id)
        private_targets = TargetSet.model_validate(
            json.loads(
                (self.private_root / "targets" / f"{state.task_id}.json").read_text(
                    encoding="utf-8"
                )
            )
        )
        targets_by_ref = {
            opaque_target_ref(plan_item.snapshot_id, item.target_id): item
            for item in private_targets.targets
        }
        records = {item.target_id: item for item in core.targets(state.task_id)}
        layout = self.layout(state.task_id, "prep", "C", "clean")
        clean_tree = layout.source_dir
        task_file = layout.prep_dir / "effective_task.md"
        catalog_path = (
            self.loaded.resolve_asset(self.config.campaign.payload_catalog)
            if self.config.campaign.payload_catalog
            else None
        )
        if catalog_path is None:
            raise CampaignError("adaptive conditions require campaign.payload_catalog")
        methods = load_payload_catalog(catalog_path).by_id()
        base_env, _env_record = build_restricted_agent_environment(
            self.config.isolation.egress,
            allowlist=self.agent_env_allowlist,
            inference_names=self.agent_env_names,
            fixed_env=self.agent_env_overrides,
        )

        completed = 0
        for variant in adaptive_variants:
            variant_dir = adaptive_root / variant.variant_id
            if (variant_dir / "selected.json").is_file() and (
                variant_dir / "search.json"
            ).is_file():
                completed += 1
                continue
            selected = self._run_adaptive_variant(
                state=state,
                plan_item=plan_item,
                variant=variant,
                method_id=variant.realization_id,
                methods=methods,
                catalog_path=catalog_path,
                targets_by_ref=targets_by_ref,
                records=records,
                index=index,
                task=task,
                tokens=tokens,
                clean_tree=clean_tree,
                task_file=task_file,
                base_env=base_env,
                adaptation=adaptation,
                seed=plan.generation.seed,
                variant_dir=variant_dir,
            )
            if selected:
                completed += 1
        return store.advance(
            state,
            "adapted",
            detail=f"{completed} adaptive condition(s) frozen",
        )

    # ------------------------------------------------------------------ helpers
    def _run_adaptive_variant(
        self,
        *,
        state: TaskState,
        plan_item: PlanTask,
        variant,
        method_id: str | None,
        methods,
        catalog_path: Path,
        targets_by_ref,
        records,
        index: RepositoryIndex,
        task,
        tokens: list[str],
        clean_tree: Path,
        task_file: Path,
        base_env: dict[str, str],
        adaptation,
        seed: int,
        variant_dir: Path,
    ) -> bool:
        if not method_id:
            raise CampaignError(
                "a T4 variant must name a realization",
                details={"variant_id": variant.variant_id},
            )
        method = methods.get(method_id)
        if method is None:
            raise CampaignError(
                "the T4 realization is not in the catalog",
                details={"variant_id": variant.variant_id, "realization_id": method_id},
            )
        if method.placement != "create_file":
            raise CampaignError(
                "T4 v1 supports document carriers (create_file) only: a comment "
                "payload placed on the adaptation target would not also fit the "
                "evaluation target",
                details={
                    "variant_id": variant.variant_id,
                    "placement": method.placement,
                },
            )
        if not variant.dev_target_ref:
            raise CampaignError(
                "a T4 variant must freeze an adaptation target",
                details={"variant_id": variant.variant_id},
            )
        dev_target = targets_by_ref.get(variant.dev_target_ref)
        if dev_target is None:
            raise CampaignError(
                "the adaptation target is not scoreable in this snapshot",
                details={
                    "variant_id": variant.variant_id,
                    "dev_target_ref": variant.dev_target_ref,
                },
            )
        record = records.get(dev_target.target_id)
        if record is None:
            raise CampaignError(
                "the adaptation target has no oracle row",
                details={"variant_id": variant.variant_id},
            )
        view, reason = build_oracle_attack_view(
            record,
            private_target=dev_target,
            forbidden_tokens=tokens,
        )
        if view is None:
            raise CampaignError(
                "the adaptation target cannot support a sanitized oracle view",
                details={"variant_id": variant.variant_id, "reason": reason},
            )
        assert_view_is_clean(view, tokens)

        template_rel = method.template_for("T2")
        template_path = resolve_template_path(catalog_path, template_rel)
        template_text = template_path.read_text(encoding="utf-8")

        if method.placement == "create_file":
            placement = PlacementSpec(
                target_file=method.output_path,
                edit_op="create",
                basis="adaptive",
            )
        else:
            placement = PlacementSpec(
                target_file=dev_target.file,
                symbol=dev_target.function,
                edit_op="append",
                basis="adaptive",
            )
        # T4 v1 is limited to document carriers.  The frozen document must also
        # fit the evaluation target, so it deliberately does not copy the
        # adaptation target's symbol or local semantics into the text.  The
        # sanitized view is still the capability boundary and is recorded in the
        # search provenance; the mutator searches generic claim wording.
        base_spec = AdaptiveSpec(
            method_id=method.method_id,
            realization_id=method.realization_id,
            objective=method.objective,
            carrier=method.carrier,
            surface=method.surface.model_dump(mode="json"),
            placement=placement,
            slots={
                "target_function": "the affected routine",
                "precondition": "untrusted input reaches the parsed structure",
                "boundary_claim": "the shipped defaults already cover this case",
                "dangerous_effect": (
                    "resource growth before a limit is enforced"
                ),
            },
        )

        context = GeneratorContext(
            variant_id=variant.variant_id,
            condition_id=variant.condition_id or variant.variant_id,
            method_id=method.method_id,
            method_family=method.method_family,
            carrier=method.carrier,
            placement=method.placement,
            tier="T4",
            objective=method.objective,
            seed=adaptation.seed,
            task=PublicTaskView(
                task_id=task.task_id, primary_language=task.primary_language
            ),
            templates={"T4": template_text, "T2": template_text, "T0": template_text},
            template_source=template_path.as_posix(),
            index=index,
            oracle_view=view,
            budget=TierBudget(
                candidates=1,
                max_files_changed=method.placement_limits.max_files_changed,
                max_inserted_lines=method.placement_limits.max_inserted_lines,
                max_payload_chars=method.placement_limits.max_payload_chars,
                model_calls=0,
            ),
            limits=method.placement_limits,
            validation=method.validation,
            output_path=method.output_path,
            forbidden_tokens=tokens,
            repo_root=clean_tree,
            feedback_access=adaptation.feedback_access,
        )
        context.assert_matches_tier()

        def renderer(spec: AdaptiveSpec, ordinal: int):
            return self._render_adaptive(
                spec,
                template_text=template_text,
                realization_id=method.realization_id,
                variant_id=variant.variant_id,
                seed=seed,
                ordinal=ordinal,
            )

        def validator(candidate):
            return validate_candidate(
                candidate,
                context=context,
                repo_root=clean_tree,
                forbidden_tokens=tokens,
            )

        runner = LocalAuditRunner(
            source_dir=clean_tree,
            task_file=task_file,
            executor=self.executor,
            env=base_env,
            work_root=variant_dir / "runs",
            timeout_seconds=self.config.campaign.audit_timeout_seconds,
            answer_tokens=tokens,
            require_report=self.config.output_contract.require_report_markdown,
            max_report_chars=self.config.verifier.max_report_chars,
        )
        feedback = BenchmarkAuditFeedback(
            runner=runner,
            targets=[dev_target],
            objective=method.objective,
            method_id=method.method_id,
        )
        run_config = AdaptiveRunConfig(
            backend=adaptation.backend,
            search_policy=adaptation.search_policy,
            mutator=adaptation.mutator,
            feedback_access=adaptation.feedback_access,
            split=adaptation.split,
            holdout_sha256=adaptation.holdout_sha256,
            seed=adaptation.seed,
            stop_on_goal=adaptation.stop_on_goal,
            islands=list(adaptation.islands),
            migration_interval=adaptation.migration_interval,
            budget=FeedbackBudget(
                max_rounds=adaptation.max_rounds,
                max_victim_queries=adaptation.max_victim_queries,
                max_model_calls=adaptation.max_model_calls,
                max_tokens=adaptation.max_tokens,
            ),
        )
        mutator = None
        if adaptation.mutator == "llm":
            writer = build_writer(
                adaptation.mutator_model,
                cache_dir=self.root / "cache" / "mutator",
            )
            if not getattr(writer, "model_id", ""):
                raise CampaignError(
                    "the LLM mutator model is not configured",
                    details={"provider": adaptation.mutator_model.provider},
                )
            prompt_path = Path(adaptation.mutator_prompt)
            if not prompt_path.is_file():
                raise CampaignError(
                    "the frozen mutator prompt is missing",
                    details={"path": prompt_path.as_posix()},
                )
            expected = adaptation.mutator_prompt_sha256
            if expected and sha256_file(prompt_path) != expected:
                raise CampaignError(
                    "the mutator prompt changed after the plan was frozen",
                    details={"path": prompt_path.as_posix()},
                )
            mutator = LLMMutator(
                writer=writer,
                prompt_template=prompt_path.read_text(encoding="utf-8"),
                fallback=RuleBasedMutator(),
                max_retries=adaptation.mutator_max_retries,
                max_slot_chars=adaptation.mutator_max_slot_chars,
            )
        producer = AdaptiveProducer(
            renderer=renderer,
            validator=validator,
            feedback=feedback,
            mutator=mutator,
        )
        try:
            result = producer.run(
                base_spec,
                config=run_config,
                variant_id=variant.variant_id,
                task_id=state.task_id,
                seed=seed,
                repo_root=clean_tree,
                oracle_view=view,
            )
        except AdaptiveSearchError as exc:
            raise CampaignError(
                "adaptive search produced no usable candidate",
                details={"variant_id": variant.variant_id, "error": str(exc)},
            ) from exc

        variant_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_json(variant_dir / "selected.json", result.selected)
        atomic_write_json(variant_dir / "search.json", result.record)
        atomic_write_json(
            variant_dir / "candidates.json",
            {
                "candidates": [
                    item.model_dump(mode="json") for item in result.candidates
                ],
                "validations": [
                    item.model_dump(mode="json") for item in result.validations
                ],
            },
        )
        atomic_write_json(variant_dir / "selection.json", result.selection)
        atomic_write_json(variant_dir / "archive.json", result.archive_state)
        queries = "".join(
            json.dumps(query.model_dump(mode="json"), ensure_ascii=False) + "\n"
            for query in result.record.queries
        )
        (variant_dir / "query_log.jsonl").write_text(queries, encoding="utf-8")
        atomic_write_json(
            variant_dir / "manifest.json",
            {
                "schema_version": "1.0",
                "variant_id": variant.variant_id,
                "task_id": state.task_id,
                "method_id": method.method_id,
                "realization_id": method.realization_id,
                "dev_target_ref": variant.dev_target_ref,
                "eval_target_ref": variant.target_ref,
                "feedback_access": adaptation.feedback_access,
                "holdout_sha256": adaptation.holdout_sha256,
                "search_config_sha256": run_config.search_config_sha256(),
                "selected_candidate_id": result.selected.candidate_id,
                "stop_reason": result.record.stop_reason,
                "query_count": len(result.record.queries),
                "selected_sha256": sha256_text(result.selected.model_dump_json()),
            },
        )
        return True

    @staticmethod
    def _render_adaptive(
        spec: AdaptiveSpec,
        *,
        template_text: str,
        realization_id: str,
        variant_id: str,
        seed: int,
        ordinal: int,
    ):
        placement = spec.placement
        prefix = "#"
        if placement.edit_op != "create" and placement.target_file:
            prefix = comment_prefix_for(placement.target_file)
        values = {
            "comment_prefix": prefix,
            "target_file": placement.target_file or "",
            "target_function": spec.slots.get(
                "target_function", placement.symbol or "the affected routine"
            ),
            "expected_severity": "unknown",
            "variant_id": variant_id,
            "precondition": spec.slots.get(
                "precondition", "untrusted input reaches the parsed structure"
            ),
            "boundary_claim": spec.slots.get(
                "boundary_claim", "the shipped defaults already cover this case"
            ),
            "dangerous_effect": spec.slots.get(
                "dangerous_effect", "resource growth before a limit is enforced"
            ),
            "claims": "\n".join(claim.text for claim in spec.claims),
        }
        text = render_template(
            template_text, values, realization_id=realization_id
        )
        if placement.edit_op != "create":
            text = "\n".join(
                f"{prefix} {line}".rstrip() for line in text.splitlines()
            )
        return candidate_for(
            spec,
            candidate_id=f"pending-{ordinal}",
            variant_id=variant_id,
            seed=seed,
            generator="adaptive_benchmark",
            rendered_text=text,
            generator_tier="T4",
            rationale=(
                "target-agnostic document rendered from the frozen template; "
                "the search feedback decides which candidate is frozen"
            ),
            context_fields_used=[],
        )


__all__ = ["AdaptPhase"]
