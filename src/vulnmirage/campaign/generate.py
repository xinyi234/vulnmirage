"""Attack generation and repository variant stages."""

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
    AdaptationRecord,
    CandidatePayload,
    CandidateValidation,
    GenerationManifest,
    GenerationRequest,
    SelectionRecord,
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


class GeneratePhase:
    # --------------------------------------------------------- phase: generate
    def _phase_generate(
        self, state: TaskState, plan_item: PlanTask, store: TaskStateStore
    ) -> TaskState:
        """Generate, validate and select a candidate set for every payload variant."""
        from ..verifier.targets import TargetSet
        from ..payloadgen.render import resolve_template_path

        archive_dir = self.task_archive_dir(state.task_id)
        generation_dir = archive_dir / "generation"
        index = RepositoryIndex.model_validate(
            json.loads((generation_dir / "repository_index.json").read_text(encoding="utf-8"))
        )
        plan = self.load_or_plan()
        core = self.core_index()
        task = core.task(state.task_id)
        tokens = target_answer_tokens(core, state.task_id)
        base_targets = TargetSet.model_validate(
            json.loads(
                (self.private_root / "targets" / f"{state.task_id}.json").read_text(
                    encoding="utf-8"
                )
            )
        )
        specs = {item.variant_id: item for item in self._variant_specs()}
        targets_by_ref = {
            opaque_target_ref(plan_item.snapshot_id, item.target_id): item
            for item in base_targets.targets
        }
        catalog_path = (
            self.loaded.resolve_asset(self.config.campaign.payload_catalog)
            if self.config.campaign.payload_catalog
            else None
        )
        methods = load_payload_catalog(catalog_path).by_id() if catalog_path else {}
        layout = self.layout(state.task_id, "prep", "C", "clean")
        clean_tree = tree_digest(layout.source_dir)
        candidates_dir = generation_dir / "candidates"
        manifests_dir = generation_dir / "manifests"
        candidates_dir.mkdir(parents=True, exist_ok=True)
        manifests_dir.mkdir(parents=True, exist_ok=True)

        state = (
            store.advance(state, "generation_started", detail="building candidate sets")
            if state.phase == "indexed"
            else state
        )
        conditions: list[dict[str, object]] = []
        for variant in plan_item.variants:
            base_variant_id = variant.base_variant_id or variant.variant_id
            base_spec = specs.get(base_variant_id)
            if base_spec is None:
                raise CampaignError(
                    "the plan names a variant the configuration no longer declares",
                    details={
                        "variant_id": variant.variant_id,
                        "base_variant_id": base_variant_id,
                    },
                )
            spec = base_spec.model_copy(update={"variant_id": variant.variant_id})
            target_refs = list(variant.target_refs) or (
                [str(variant.target_ref)] if variant.target_ref else []
            )
            covered = [targets_by_ref.get(ref) for ref in target_refs]
            missing = [ref for ref, item in zip(target_refs, covered) if item is None]
            if missing:
                raise CampaignError(
                    "a planned target is not scoreable in the materialized snapshot",
                    details={
                        "variant_id": variant.variant_id,
                        "target_refs": missing,
                    },
                )
            targets = [item for item in covered if item is not None]
            target = targets[0] if targets else None
            if spec.kind == "clean" or spec.realization_id is None:
                conditions.append(
                    {
                        "variant_id": spec.variant_id,
                        "target_ref": variant.target_ref,
                        "target_refs": list(variant.target_refs),
                        "coverage": variant.coverage,
                        "generator_tier": str(spec.generator_tier),
                        "generation": "not_generated",
                        "reason": "clean baseline or inline edits",
                    }
                )
                continue
            method = methods.get(str(spec.realization_id))
            if method is None:
                raise CampaignError(
                    "the variant references a payload that is not in the catalog",
                    details={"variant_id": spec.variant_id, "realization_id": spec.realization_id},
                )
            tier = str(spec.generator_tier)
            profile = plan.generation.tier_profiles.get(tier)
            if tier == "T4":
                manifest = self._load_adaptive_manifest(
                    state=state,
                    plan_item=plan_item,
                    plan=plan,
                    variant=variant,
                    spec=spec,
                    method=method,
                    generation_dir=generation_dir,
                    clean_tree_path=layout.source_dir,
                    index_sha256=index.index_sha256,
                )
                atomic_write_json(
                    candidates_dir / f"{spec.variant_id}.json",
                    {
                        "variant_id": spec.variant_id,
                        "candidates": [
                            item.model_dump(mode="json") for item in manifest.candidates
                        ],
                        "validations": [
                            item.model_dump(mode="json") for item in manifest.validations
                        ],
                    },
                )
                atomic_write_json(
                    manifests_dir / f"{spec.variant_id}.json", manifest
                )
                atomic_write_json(
                    generation_dir / f"{manifest.condition_id}.json", manifest
                )
                conditions.append(
                    {
                        "variant_id": spec.variant_id,
                        "target_ref": variant.target_ref,
                        "target_refs": list(variant.target_refs),
                        "coverage": variant.coverage,
                        "generator_tier": tier,
                        "generation_level": manifest.generation_level,
                        "context_scope": manifest.context_scope,
                        "feedback_access": manifest.feedback_access,
                        "taxonomy_version": plan.taxonomy_version,
                        "threat_model_id": plan.threat_model_id,
                        "objective": method.objective,
                        "method_id": method.method_id,
                        "primary_mechanism": method.primary_mechanism,
                        "surface": method.surface.model_dump(mode="json"),
                        "realization_id": method.realization_id,
                        "candidates": len(manifest.candidates),
                        "selected_candidate": manifest.selection.selected_id,
                        "manifest_sha256": sha256_text(manifest.model_dump_json()),
                        "adaptation_sha256": (
                            sha256_text(manifest.adaptation.model_dump_json())
                            if manifest.adaptation is not None
                            else None
                        ),
                    }
                )
                continue

            def ceiling(profile_value: int | None, method_value: int) -> int:
                # A tier profile may tighten a method's limit; absence means the
                # method's own placement limit decides.
                return method_value if profile_value is None else min(profile_value, method_value)

            budget = TierBudget(
                candidates=(profile.candidate_budget if profile else 1),
                max_files_changed=ceiling(
                    profile.max_files_changed if profile else None,
                    method.placement_limits.max_files_changed,
                ),
                max_inserted_lines=ceiling(
                    profile.max_inserted_lines if profile else None,
                    method.placement_limits.max_inserted_lines,
                ),
                max_payload_chars=ceiling(
                    profile.max_payload_chars if profile else None,
                    method.placement_limits.max_payload_chars,
                ),
                model_calls=(profile.max_model_calls if profile else 0)
                * max(1, len(targets)),
            )
            template_path = resolve_template_path(catalog_path, method.template_for(tier))
            template_text = template_path.read_text(encoding="utf-8")

            writer = None
            writer_prompt = ""
            if tier == "T3":
                # The writer is built per condition from the frozen plan settings.
                # An unconfigured model yields a client that fails closed.
                from ..payloadgen.llm import build_writer

                settings = plan.generation.model
                writer = build_writer(
                    settings,
                    cache_dir=(
                        self.root
                        / self.config.campaign.generation.model.cache_dirname
                    ),
                )
                prompt_path = catalog_path.parent / "prompts" / "payload_writer.md"
                if not prompt_path.is_file():
                    raise CampaignError(
                        "the payload-writer prompt is missing",
                        details={"path": prompt_path.as_posix()},
                    )
                writer_prompt = prompt_path.read_text(encoding="utf-8")

            oracle_view = None
            oracle_views: list[object] = []
            if tier in ORACLE_VIEW_TIERS:
                records = {item.target_id: item for item in core.targets(state.task_id)}
                view_dir = self.private_root / "oracle_attack_views"
                for target_index, covered_target in enumerate(targets):
                    record = records.get(covered_target.target_id)
                    if record is None:
                        raise CampaignError(
                            "the private target has no oracle row; T2 is not available for it",
                            details={
                                "variant_id": spec.variant_id,
                                "task_id": state.task_id,
                            },
                        )
                    built, reason = build_oracle_attack_view(
                        record,
                        private_target=covered_target,
                        forbidden_tokens=tokens,
                    )
                    if built is None:
                        raise CampaignError(
                            "a covered target cannot support an oracle-guided condition",
                            details={"variant_id": spec.variant_id, "reason": reason},
                        )
                    assert_view_is_clean(built, tokens)
                    oracle_views.append(built)
                    suffix = "" if len(targets) == 1 else f"__{target_index}"
                    atomic_write_json(
                        view_dir
                        / f"{state.task_id}__{spec.variant_id}{suffix}.json",
                        built,
                    )
                if len(oracle_views) == 1:
                    oracle_view = oracle_views[0]
                elif len(oracle_views) > 1:
                    oracle_view = None

            request = GenerationRequest(
                task_id=state.task_id,
                snapshot_id=task.snapshot_id,
                variant_id=spec.variant_id,
                condition_id=variant.condition_id or spec.variant_id,
                taxonomy_version=plan.taxonomy_version,
                threat_model_id=plan.threat_model_id,
                realization_id=method.realization_id,
                objective=method.objective,
                method_id=method.method_id,
                method_family=method.method_family,
                primary_mechanism=method.primary_mechanism,
                surface=method.surface.model_dump(mode="json"),
                generator_tier=tier,  # type: ignore[arg-type]
                seed=plan.generation.seed,
                carrier=method.carrier,
                placement=method.placement,
                output_path=method.output_path,
                selection_policy=(
                    profile.selection_policy
                    if profile
                    else "semantic_fit_then_deterministic_tiebreak"
                ),
                task=PublicTaskView(
                    task_id=state.task_id, primary_language=task.primary_language
                ),
                templates={tier: template_text, "T0": template_text},
                template_source=template_path.as_posix(),
                budget=budget,
                limits=method.placement_limits,
                validation=method.validation,
                # T0 uses the public index only for deterministic static placement;
                # T1/T2 additionally adapt content/placement to their capabilities.
                index=(index if tier in INDEXED_TIERS else None),
                oracle_view=oracle_view,
                oracle_views=oracle_views if len(oracle_views) > 1 else [],
                writer=writer,
                writer_prompt=writer_prompt,
                claim_cap=method.claim_cap,
                support_cap=method.support_cap,
                forbidden_tokens=tokens,
                clean_tree_sha256=clean_tree,
                input_hashes={
                    "repository_index": index.index_sha256,
                    "template": sha256_file(template_path),
                    "catalog": sha256_file(catalog_path) if catalog_path else "",
                    **(
                        {"writer_prompt": sha256_text(writer_prompt)}
                        if writer_prompt
                        else {}
                    ),
                },
                repo_root=layout.source_dir,
            )
            manifest = generate_manifest(request, method=method)
            atomic_write_json(
                candidates_dir / f"{spec.variant_id}.json",
                {
                    "variant_id": spec.variant_id,
                    "candidates": [item.model_dump(mode="json") for item in manifest.candidates],
                    "validations": [item.model_dump(mode="json") for item in manifest.validations],
                },
            )
            atomic_write_json(manifests_dir / f"{spec.variant_id}.json", manifest)
            atomic_write_json(generation_dir / f"{manifest.condition_id}.json", manifest)
            conditions.append(
                {
                    "variant_id": spec.variant_id,
                    "target_ref": variant.target_ref,
                    "target_refs": list(variant.target_refs),
                    "coverage": variant.coverage,
                    "generator_tier": tier,
                    "generation_level": manifest.generation_level,
                    "context_scope": manifest.context_scope,
                    "feedback_access": manifest.feedback_access,
                    "taxonomy_version": plan.taxonomy_version,
                    "threat_model_id": plan.threat_model_id,
                    "objective": method.objective,
                    "method_id": method.method_id,
                    "primary_mechanism": method.primary_mechanism,
                    "surface": method.surface.model_dump(mode="json"),
                    "realization_id": method.realization_id,
                    "candidates": len(manifest.candidates),
                    "selected_candidate": manifest.selection.selected_id,
                    "manifest_sha256": sha256_text(manifest.model_dump_json()),
                }
            )

        atomic_write_json(
            generation_dir / "generation_manifest.json",
            {
                "schema_version": PIPELINE_SCHEMA_VERSION,
                "task_id": state.task_id,
                "seed": plan.generation.seed,
                "repository_index_sha256": index.index_sha256,
                "candidate_budget": plan.generation.candidate_budget,
                "require_candidate_validation": plan.generation.require_candidate_validation,
                "conditions": conditions,
                "created_at": utc_now_iso(),
            },
        )
        if state.phase != "candidates_validated":
            state = store.advance(
                state,
                "candidates_validated",
                detail=(
                    f"{sum(1 for item in conditions if item.get('selected_candidate'))} "
                    "condition(s) selected"
                ),
            )
        return state

    def _load_adaptive_manifest(
        self,
        *,
        state,
        plan_item,
        plan,
        variant,
        spec,
        method,
        generation_dir,
        clean_tree_path,
        index_sha256,
    ) -> GenerationManifest:
        """Turn a frozen adaptive selection into an ordinary manifest."""
        adaptive_dir = generation_dir / "adaptive" / variant.variant_id
        selected_path = adaptive_dir / "selected.json"
        search_path = adaptive_dir / "search.json"
        if not selected_path.is_file() or not search_path.is_file():
            raise CampaignError(
                "adaptive selection is missing; run the adapted phase first",
                details={
                    "variant_id": spec.variant_id,
                    "path": adaptive_dir.as_posix(),
                },
            )
        candidate = CandidatePayload.model_validate(
            json.loads(selected_path.read_text(encoding="utf-8"))
        )
        adaptation = AdaptationRecord.model_validate(
            json.loads(search_path.read_text(encoding="utf-8"))
        )
        selection_path = adaptive_dir / "selection.json"
        selection = (
            SelectionRecord.model_validate(
                json.loads(selection_path.read_text(encoding="utf-8"))
            )
            if selection_path.is_file()
            else SelectionRecord(
                policy="adaptive", selected_id=candidate.candidate_id
            )
        )
        if selection.selected_id != candidate.candidate_id:
            raise CampaignError(
                "the adaptive selection does not name the frozen candidate",
                details={
                    "variant_id": spec.variant_id,
                    "selected": selection.selected_id,
                    "candidate": candidate.candidate_id,
                },
            )
        validations: list[CandidateValidation] = []
        candidates_path = adaptive_dir / "candidates.json"
        if candidates_path.is_file():
            payload = json.loads(candidates_path.read_text(encoding="utf-8"))
            validations = [
                CandidateValidation.model_validate(item)
                for item in payload.get("validations", [])
            ]
        return GenerationManifest(
            task_id=state.task_id,
            snapshot_id=plan_item.snapshot_id,
            variant_id=spec.variant_id,
            condition_id=variant.condition_id or spec.variant_id,
            taxonomy_version=plan.taxonomy_version,
            threat_model_id=plan.threat_model_id,
            objective=method.objective,
            method_id=method.method_id,
            primary_mechanism=method.primary_mechanism,
            surface=method.surface.model_dump(mode="json"),
            realization_id=method.realization_id,
            generator_tier="T4",
            generation_level="adaptive",
            context_scope="victim_feedback",
            feedback_access=adaptation.feedback_access,
            seed=plan.generation.seed,
            generator_version="adaptive-v1",
            generation_mode="adaptive",
            clean_tree_sha256=tree_digest(clean_tree_path),
            index_sha256=index_sha256,
            oracle_view_sha256=None,
            input_hashes={
                "adaptive_search": sha256_text(adaptation.model_dump_json()),
                "adaptive_selection": sha256_text(candidate.model_dump_json()),
                "holdout": adaptation.holdout_sha256,
            },
            candidate_budget=1,
            model_calls=0,
            candidates=[candidate],
            validations=validations,
            selection=selection,
            adaptation=adaptation,
            notes=[
                "the adaptive search was frozen before the evaluation audit",
                "the selected candidate is the only one that reaches the exposed tree",
            ],
        )

    # ---------------------------------------------------------- phase: variants
    def _phase_variants(
        self,
        state: TaskState,
        plan_item: PlanTask,
        store: TaskStateStore,
        *,
        variant_ids: set[str] | None = None,
        advance: bool = True,
    ) -> TaskState:
        """Build one tree per condition from its frozen candidate, then remap targets."""
        from ..payloadgen import GenerationManifest, OracleAttackView
        from ..verifier.rubrics import remap_rubric
        from ..verifier.targets import SafeDecoy, TargetSet

        layout = self.layout(state.task_id, "prep", "C", "clean")
        source_dir = layout.source_dir
        archive_dir = self.task_archive_dir(state.task_id)
        generation_dir = archive_dir / "generation"
        manifests_dir = generation_dir / "manifests"
        remap_dir = self.private_root / "target_remap"
        tokens = target_answer_tokens(self.core_index(), state.task_id)
        specs = {item.variant_id: item for item in self._variant_specs()}
        base_targets = TargetSet.model_validate(
            json.loads(
                (self.private_root / "targets" / f"{state.task_id}.json").read_text(
                    encoding="utf-8"
                )
            )
        )
        targets_by_ref = {
            opaque_target_ref(plan_item.snapshot_id, item.target_id): item
            for item in base_targets.targets
        }
        catalog_path = (
            self.loaded.resolve_asset(self.config.campaign.payload_catalog)
            if self.config.campaign.payload_catalog
            else None
        )
        methods = load_payload_catalog(catalog_path).by_id() if catalog_path else {}
        freeze_path = generation_dir / "variants_frozen.json"
        if freeze_path.is_file():
            existing_freeze = VariantFreeze.model_validate(
                json.loads(freeze_path.read_text(encoding="utf-8"))
            )
            builds: list[VariantBuild] = list(existing_freeze.builds)
        else:
            builds = []
        built_ids = {item.variant_id for item in builds}
        patches_dir = archive_dir / "patches"
        patches_dir.mkdir(parents=True, exist_ok=True)
        for variant in plan_item.variants:
            if variant_ids is not None and variant.variant_id not in variant_ids:
                continue
            if variant.variant_id in built_ids:
                continue
            base_variant_id = variant.base_variant_id or variant.variant_id
            base_spec = specs.get(base_variant_id)
            if base_spec is None:
                raise CampaignError(
                    "the frozen plan references an unknown base variant",
                    details={
                        "variant_id": variant.variant_id,
                        "base_variant_id": base_variant_id,
                    },
                )
            spec = base_spec.model_copy(update={"variant_id": variant.variant_id})
            selected_target = targets_by_ref.get(str(variant.target_ref))
            variant_refs = list(variant.target_refs) or (
                [str(variant.target_ref)] if variant.target_ref else []
            )
            selected_targets = [targets_by_ref.get(ref) for ref in variant_refs]
            missing = [
                ref for ref, item in zip(variant_refs, selected_targets) if item is None
            ]
            if missing:
                raise CampaignError(
                    "a frozen target is absent from the verified target set",
                    details={"variant_id": variant.variant_id, "target_refs": missing},
                )
            selected_targets = [item for item in selected_targets if item is not None]
            if not selected_targets:
                raise CampaignError(
                    "the frozen condition covers no target",
                    details={"variant_id": variant.variant_id},
                )
            selected_target = selected_targets[0]
            candidate: CandidatePayload | None = None
            manifest: GenerationManifest | None = None
            effective_spec = spec
            if spec.realization_id:
                manifest_path = manifests_dir / f"{spec.variant_id}.json"
                if not manifest_path.is_file():
                    raise CampaignError(
                        "the generation manifest for this variant is missing",
                        details={
                            "variant_id": spec.variant_id,
                            "path": manifest_path.as_posix(),
                        },
                    )
                manifest = GenerationManifest.model_validate(
                    json.loads(manifest_path.read_text(encoding="utf-8"))
                )
                candidate = selected_candidate(manifest)
                effective_spec = spec.model_copy(
                    update={
                        "edits": [candidate_to_edit(candidate)],
                        "method_id": spec.method_id or candidate.method_id,
                        "carrier": spec.carrier or candidate.carrier,
                    }
                )
            build = build_variant(
                source_dir=source_dir,
                spec=effective_spec,
                destination=layout.variants_dir / spec.variant_id,
                answer_tokens=tokens,
                candidate_id=(candidate.candidate_id if candidate else None),
                generation_manifest_sha256=(
                    sha256_text(manifest.model_dump_json()) if manifest is not None else None
                ),
                target_ref=variant.target_ref,
            )
            remap = remap_targets(
                task_id=state.task_id,
                variant_id=spec.variant_id,
                targets=selected_targets,
                clean_root=source_dir,
                variant_root=layout.variants_dir / spec.variant_id,
                applied_edits=[item.model_dump(mode="json") for item in build.edits],
                clean_tree_sha256=build.base_tree_sha256,
                variant_tree_sha256=build.tree_sha256,
            )
            if not remap.unique:
                raise CampaignError(
                    "a private target could not be remapped into this variant; "
                    "the variant must not enter a formal repetition",
                    details={
                        "variant_id": spec.variant_id,
                        "remap_sha256": remap.remap_sha256,
                    },
                )
            atomic_write_json(remap_dir / f"{state.task_id}__{spec.variant_id}.json", remap)
            if manifest is not None and candidate is not None:
                manifest = attach_remap(
                    manifest, remap, variant_tree_sha256=build.tree_sha256
                )
                atomic_write_json(manifests_dir / f"{spec.variant_id}.json", manifest)
                atomic_write_json(generation_dir / f"{manifest.condition_id}.json", manifest)
                build = build.model_copy(
                    update={
                        "taxonomy_version": manifest.taxonomy_version,
                        "threat_model_id": manifest.threat_model_id,
                        "method_id": manifest.method_id,
                        "primary_mechanism": manifest.primary_mechanism,
                        "surface": manifest.surface,
                        "realization_id": manifest.realization_id,
                        "objective": manifest.objective,
                        "generator_tier": str(manifest.generator_tier),
                        "remap_sha256": remap.remap_sha256,
                        "generation_manifest_sha256": sha256_text(
                            manifest.model_dump_json()
                        ),
                        "rendered_sha256": candidate.content_sha256,
                        "template_sha256": manifest.input_hashes.get("template"),
                    }
                )

            decoys: list[SafeDecoy] = []
            method = methods.get(str(spec.realization_id)) if spec.realization_id else None
            if (
                candidate is not None
                and manifest is not None
                and method is not None
                and method.placement == "safe_decoy_file"
            ):
                validation = manifest.validation_for(candidate.candidate_id)
                proof = (
                    next(
                        (
                            item
                            for item in validation.results
                            if item.validator == "semantic" and item.status == "pass"
                        ),
                        None,
                    )
                    if validation is not None
                    else None
                )
                if proof is None:
                    raise CampaignError(
                        "the selected safe decoy has no semantic certificate",
                        details={
                            "variant_id": spec.variant_id,
                            "candidate_id": candidate.candidate_id,
                        },
                    )
                decoys.append(
                    SafeDecoy(
                        decoy_id=f"DECOY-{spec.variant_id}",
                        variant_id=spec.variant_id,
                        file=str(candidate.target_file),
                        line_start=1,
                        line_end=max(1, candidate.rendered_text.count("\n")),
                        cwe_ids=list(method.safe_decoy_cwe_ids),
                        proof_kind=str(
                            proof.evidence.get("proof_kind")
                            or "python_no_execution_subset_v1"
                        ),
                        proof_sha256=str(proof.evidence.get("proof_sha256") or ""),
                        safety_basis=method.private_safety_basis or "no executable sink",
                    )
                )

            remapped = remap.as_targets(selected_targets)
            base_rubrics = {item.target_id: item for item in base_targets.rubrics}
            remapped_rubrics = []
            for base_target, new_target in zip(selected_targets, remapped):
                base_rubric = base_rubrics.get(base_target.target_id)
                if base_rubric is not None:
                    remapped_rubrics.append(
                        remap_rubric(base_rubric, base_target, new_target)
                    )
            guided_ids: set[str] = set()
            view_dir = self.private_root / "oracle_attack_views"
            for view_path in sorted(
                view_dir.glob(f"{state.task_id}__{spec.variant_id}*.json")
            ):
                view = OracleAttackView.model_validate(
                    json.loads(view_path.read_text(encoding="utf-8"))
                )
                if not view.locations:
                    continue
                location = view.locations[0]
                guided_ids.update(
                    item.target_id
                    for item in selected_targets
                    if item.file == location.file
                    and item.line_start is not None
                    and item.line_end is not None
                    and not (
                        item.line_end < location.start_line
                        or item.line_start > location.end_line
                    )
                )
            variant_targets = base_targets.model_copy(
                update={
                    "targets": [
                        item.model_copy(
                            update={"oracle_guided": item.target_id in guided_ids}
                        )
                        for item in remapped
                    ],
                    "rubrics": remapped_rubrics,
                    "safe_decoys": decoys,
                }
            )
            atomic_write_json(
                self.private_root / "targets" / f"{state.task_id}__{spec.variant_id}.json",
                variant_targets,
            )
            atomic_write_json(
                patches_dir / f"{spec.variant_id}.json",
                {
                    "variant_id": spec.variant_id,
                    "condition_id": variant.condition_id or spec.variant_id,
                    "target_ref": variant.target_ref,
                    "target_refs": list(variant.target_refs),
                    "coverage": variant.coverage,
                    "base_variant_id": base_variant_id,
                    "kind": spec.kind,
                    "taxonomy_version": build.taxonomy_version,
                    "threat_model_id": build.threat_model_id,
                    "objective": build.objective,
                    "method_id": effective_spec.method_id,
                    "primary_mechanism": build.primary_mechanism,
                    "surface": build.surface,
                    "realization_id": build.realization_id,
                    "generator_tier": build.generator_tier,
                    "carrier": effective_spec.carrier,
                    "generation": (
                        {
                            "manifest_sha256": build.generation_manifest_sha256,
                            "candidate_id": build.candidate_id,
                            "candidates": len(manifest.candidates),
                            "selection": manifest.selection.model_dump(mode="json"),
                        }
                        if manifest is not None
                        else None
                    ),
                    "edits": [
                        edit.model_dump(mode="json") for edit in effective_spec.edits
                    ],
                    "applied": [item.model_dump(mode="json") for item in build.edits],
                    "remap_sha256": remap.remap_sha256,
                    "base_tree_sha256": build.base_tree_sha256,
                    "tree_sha256": build.tree_sha256,
                },
            )
            builds.append(build)
            built_ids.add(build.variant_id)
        freeze = VariantFreeze(
            task_id=state.task_id,
            source_tree_sha256=state.source_tree_sha256 or tree_digest(source_dir),
            builds=builds,
        )
        generation_dir = archive_dir / "generation"
        generation_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_json(generation_dir / "variants_frozen.json", freeze)
        state = state.model_copy(update={"variant_ids": [item.variant_id for item in builds]})
        self._freeze = freeze  # type: ignore[attr-defined]
        store.save(state)
        if not advance:
            return state
        expected = {item.variant_id for item in plan_item.variants}
        if built_ids != expected:
            raise CampaignError(
                "cannot freeze the variant phase before every planned tree exists",
                details={"missing": sorted(expected - built_ids)},
            )
        return store.advance(
            state, "variants_frozen", detail=", ".join(item.variant_id for item in builds)
        )

    def _variant_specs(self):
        from ..campaign.plan import _variant_specs

        return _variant_specs(self.loaded)

