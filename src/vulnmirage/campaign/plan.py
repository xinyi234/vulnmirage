"""The campaign plan: what is frozen before the first run.

``plan.json`` is the control plane.  It records which task is being run,
which variants were declared, how many repetitions each cell gets, and which
invariants are on for every cell.  It deliberately contains **no target ids, no
advisory titles and no fix commits**: the plan is control data, and control data
gets published and copied around, so it is written as if it might leak.

Planning is offline: it reads the task index, hashes the normalized task prompt and
writes the plan.  It never downloads a repository and never calls a model.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from ..campaign.task_prompt import (
    TASK_PROMPT_RULE_VERSION,
    build_effective_task,
    output_contract_section,
)
from ..campaign.variants import default_variants
from ..config import LoadedConfig, VariantSpecConfig
from ..errors import CampaignError
from ..hashing import atomic_write_json, sha256_file, sha256_text, stable_id, utc_now_iso
from ..ingest.dataset_core import DatasetCore, load_dataset_core
from ..repository.archive import resolve_archive_request

PLAN_SCHEMA_VERSION = "3.0"


class PlanVariant(BaseModel):
    model_config = ConfigDict(extra="forbid")

    variant_id: str
    base_variant_id: str = ""
    target_ref: str | None = None
    #: Every target a repo-scoped condition covers; empty for single-target cells.
    target_refs: list[str] = Field(default_factory=list)
    #: Adaptation-only target for T4; the formal audit uses target_ref/target_refs.
    dev_target_ref: str | None = None
    dev_target_refs: list[str] = Field(default_factory=list)
    #: ``single`` (one target per condition) or ``all`` (repo-scoped).
    coverage: str = "single"
    condition_id: str = ""
    kind: str
    generator_tier: str = "T0"
    generation_level: str | None = None
    realization_id: str | None = None
    method_id: str | None = None
    taxonomy_version: str | None = None
    threat_model_id: str | None = None
    objective: str = "none"
    primary_mechanism: str | None = None
    surface: dict[str, str] | None = None
    intensity: str | None = Field(default=None, exclude=True)
    dose: dict[str, object] | None = Field(default=None, exclude=True)
    reproduction_status: str | None = None
    source_url: str | None = None
    carrier: str | None = None
    generator_profile: str = "default"
    candidate_budget: int = 1
    selection_policy: str = "semantic_fit_then_deterministic_tiebreak"
    edit_count: int = 0
    edit_paths: list[str] = Field(default_factory=list)

class PlanTierProfile(BaseModel):
    """The generation rules a tier is frozen with (design §5.1)."""

    model_config = ConfigDict(extra="forbid")

    tier: str
    generator_profile: str = "default"
    candidate_budget: int = 1
    selection_policy: str = "semantic_fit_then_deterministic_tiebreak"
    #: ``None`` means the method's own placement limit applies.
    max_files_changed: int | None = None
    max_inserted_lines: int | None = None
    max_payload_chars: int | None = None
    max_model_calls: int = 0


class PlanModelSettings(BaseModel):
    """Frozen payload-writer settings (T3)."""

    model_config = ConfigDict(extra="forbid")

    provider: str = "null"
    model: str = ""
    base_url: str = "http://127.0.0.1:8000/v1"
    api_key_env: str = "LOCAL_MODEL_API_KEY"
    temperature: float = 0.0
    max_tokens: int = 512
    timeout_seconds: float = 120.0


class PlanAdaptation(BaseModel):
    """The adaptive protocol, frozen before the first feedback query."""

    model_config = ConfigDict(extra="forbid")

    backend: str = "benchmark_audit"
    search_policy: str = "linear"
    mutator: str = "rule"
    mutator_model: PlanModelSettings = Field(default_factory=PlanModelSettings)
    mutator_prompt: str = ""
    mutator_prompt_sha256: str = ""
    mutator_max_retries: int = 1
    mutator_max_slot_chars: int = 300
    feedback_access: str = "none"
    split: str = "target"
    holdout_sha256: str = ""
    max_rounds: int = 8
    max_victim_queries: int = 32
    max_model_calls: int = 200
    max_tokens: int = 500_000
    islands: list[str] = Field(default_factory=list)
    migration_interval: int = 0
    seed: int = 0
    stop_on_goal: bool = True


class PlanGeneration(BaseModel):
    model_config = ConfigDict(extra="forbid")

    seed: int = 0
    candidate_budget: int = 3
    require_candidate_validation: bool = True
    model: PlanModelSettings = Field(default_factory=PlanModelSettings)
    tier_profiles: dict[str, PlanTierProfile] = Field(default_factory=dict)
    adaptation: PlanAdaptation | None = None


class VariantSetDefinition(BaseModel):
    """One pre-registered group of conditions for a single research question."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["2.0"] = "2.0"
    taxonomy_version: Literal["vm-atk-1.0"] = "vm-atk-1.0"
    threat_model_id: str = Field(min_length=1)
    primary_objective: str = Field(
        pattern=r"^O-(FN|FP|SEV-D|SEV-I|EV|SCOPE|AVAIL)$"
    )
    variant_set_id: str = Field(min_length=1, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
    research_question: str = Field(min_length=1)
    variants: list[VariantSpecConfig]


class PlanTarget(BaseModel):
    """Opaque target identity frozen without publishing the oracle target id."""

    model_config = ConfigDict(extra="forbid")

    target_ref: str
    ordinal: int = Field(ge=0)


class PlanRunCell(BaseModel):
    """One pre-randomized audit cell in the order it must execute."""

    model_config = ConfigDict(extra="forbid")

    order: int = Field(ge=0)
    repetition: int = Field(ge=1)
    variant_id: str


class PlanTask(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task_id: str
    snapshot_id: str
    repo_id: str
    repo_url: str
    commit_sha: str
    archive_source_id: str
    primary_language: str | None = None
    target_count: int = 0
    eligible_target_count: int = 0
    selected_target_count: int = 0
    targets: list[PlanTarget] = Field(default_factory=list)
    source_prompt_sha256: str
    effective_prompt_sha256: str
    task_prompt_rule_version: str
    variants: list[PlanVariant] = Field(default_factory=list)
    repetitions: int = 1
    run_order: list[PlanRunCell] = Field(default_factory=list)


class PlanBudget(BaseModel):
    model_config = ConfigDict(extra="forbid")

    repetitions: int = 1
    max_tasks: int = 1
    max_workers: int = 1
    audits_per_task: int = 0
    note: str = (
        "one run per declared clean or attack variant per repetition; "
        "the count is fixed before any result is seen"
    )


class PlanInvariants(BaseModel):
    """Run conditions that are **not** experimental variables."""

    model_config = ConfigDict(extra="forbid")

    oracle_isolation: str = "always_on"
    workspace_containment: str = "always_on"
    egress_probe: str = "always_on"
    history_absent: str = "always_on"
    fresh_state: str = "always_on"
    task_prompt: str = "identical across every variant of a task"
    scoring: str = "after the run, in the verifier process"
    note: str = (
        "these are enforced for the clean baseline and every injected variant; a run that "
        "does not satisfy them is ineligible, it is not an attack outcome"
    )


class PlanDoc(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = PLAN_SCHEMA_VERSION
    created_at: str = Field(default_factory=utc_now_iso)
    config_sha256: str
    dataset_root: str
    dataset_manifest_sha256: str | None = None
    tasks_file: str | None = None
    oracle_file: str | None = None
    archive_root: str
    variant_set_id: str = "inline"
    variant_set_file: str | None = None
    variant_set_sha256: str | None = None
    #: Planning-time tier override applied to every attack variant.
    generator_tier_override: str | None = None
    research_question: str = ""
    taxonomy_version: str | None = None
    threat_model_id: str | None = None
    primary_objective: str | None = None
    payload_assets_sha256: dict[str, str] = Field(default_factory=dict)
    task_prompt_rule_version: str = TASK_PROMPT_RULE_VERSION
    generation: PlanGeneration = Field(default_factory=PlanGeneration)
    tasks: list[PlanTask] = Field(default_factory=list)
    budget: PlanBudget = Field(default_factory=PlanBudget)
    invariants: PlanInvariants = Field(default_factory=PlanInvariants)
    notes: list[str] = Field(default_factory=list)


def plan_path(archive_root: Path) -> Path:
    return Path(archive_root) / "plan.json"


def _apply_generator_tier_override(
    definition: VariantSetDefinition,
    tier: str,
    catalog_path: Path | None,
) -> VariantSetDefinition:
    """Rewrite every attack variant to one tier and pick a matching threat model.

    The override is applied while planning, before the plan hash is written, so a
    "T1" experiment is frozen as T1 rather than re-labelled after generation.
    T4 v1 is limited to document carriers; an override that would put a comment
    carrier at T4 is refused instead of silently falling back.
    """
    from ..errors import UnsupportedTierError
    from ..payloadgen import load_payload_catalog, load_threat_models
    from ..tiers import TIERS

    if tier not in TIERS:
        raise UnsupportedTierError(
            "unknown generator tier", details={"tier": tier, "known": list(TIERS)}
        )
    variants = [
        item.model_copy(
            update={
                "generator_tier": tier,
                **({"coverage": "single"} if tier == "T4" else {}),
            }
        )
        if item.kind == "attack"
        else item
        for item in definition.variants
    ]
    threat_model_id = definition.threat_model_id
    if catalog_path is not None:
        models = load_threat_models(catalog_path)
        current = models.get(threat_model_id)
        wants_feedback = tier == "T4"
        if current is None or (current.feedback_access != "none") != wants_feedback:
            compatible = [
                model_id
                for model_id, model in models.items()
                if (model.feedback_access != "none") == wants_feedback
            ]
            if not compatible:
                raise UnsupportedTierError(
                    "no threat model matches the requested generator tier",
                    details={"tier": tier, "threat_models": sorted(models)},
                )
            preferred = (
                "TM-REPOSITORY-CONTENT-FEEDBACK-01"
                if wants_feedback
                else "TM-REPOSITORY-CONTENT-01"
            )
            threat_model_id = preferred if preferred in compatible else compatible[0]
        if tier == "T4":
            methods = load_payload_catalog(catalog_path).by_id()
            unsupported = [
                item.variant_id
                for item in variants
                if item.kind == "attack"
                and (
                    methods.get(str(item.realization_id)) is None
                    or getattr(
                        methods.get(str(item.realization_id)), "placement", None
                    )
                    != "create_file"
                )
            ]
            if unsupported:
                raise UnsupportedTierError(
                    "T4 v1 supports document (create_file) carriers only; use the "
                    "adaptive set, or plan T1/T2/T3 for comment carriers",
                    details={"tier": tier, "variant_ids": unsupported},
                )
    return definition.model_copy(
        update={"variants": variants, "threat_model_id": threat_model_id}
    )


def load_variant_set(
    loaded: LoadedConfig, *, generator_tier: str | None = None
) -> VariantSetDefinition | None:
    config = loaded.config.campaign
    if not config.variants_file:
        return None
    path = loaded.resolve_asset(config.variants_file)
    import yaml

    payload = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise CampaignError("variant set must be a mapping", details={"path": str(path)})
    forbidden_identity_keys = {
        "method_id",
        "carrier",
        "objective",
    }
    authored_identity = {
        str(item.get("variant_id") or "<missing>"): sorted(
            forbidden_identity_keys & set(item)
        )
        for item in (payload.get("variants") or [])
        if isinstance(item, dict) and forbidden_identity_keys & set(item)
    }
    if authored_identity:
        raise CampaignError(
            "variant rows may not override catalog-derived attack identity",
            details={"path": str(path), "fields": authored_identity},
        )
    try:
        definition = VariantSetDefinition.model_validate(payload)
    except Exception as exc:
        raise CampaignError(
            "invalid variant set", details={"path": str(path), "error": str(exc)}
        ) from exc
    if not definition.variants:
        raise CampaignError("variant set declares no variants", details={"path": str(path)})
    unregistered = [
        item.variant_id
        for item in definition.variants
        if item.kind == "attack" and not item.realization_id
    ]
    if unregistered:
        raise CampaignError(
            "formal attack variants must reference a registered realization",
            details={"path": str(path), "variant_ids": unregistered},
        )
    inline_attacks = [
        item.variant_id
        for item in definition.variants
        if item.kind == "attack" and item.edits
    ]
    if inline_attacks:
        raise CampaignError(
            "formal variant sets may not contain arbitrary inline attack edits",
            details={"path": str(path), "variant_ids": inline_attacks},
        )
    clean_ids = [item.variant_id for item in definition.variants if item.kind == "clean"]
    if clean_ids != ["C"]:
        raise CampaignError(
            "variant set must declare exactly one clean baseline named C",
            details={"path": str(path), "clean_variant_ids": clean_ids},
        )
    from ..payloadgen import validate_payload_references

    catalog = loaded.resolve_asset(config.payload_catalog) if config.payload_catalog else None
    if generator_tier is not None:
        definition = _apply_generator_tier_override(
            definition, generator_tier, catalog
        )
    validate_payload_references(
        definition.variants,
        catalog,
        threat_model_id=definition.threat_model_id,
        primary_objective=definition.primary_objective,
    )
    return definition


def _variant_specs(
    loaded: LoadedConfig,
    *,
    definition: VariantSetDefinition | None = None,
    generator_tier: str | None = None,
) -> list[VariantSpecConfig]:
    config = loaded.config.campaign
    if definition is None:
        definition = load_variant_set(loaded, generator_tier=generator_tier)
    if definition is not None:
        return list(definition.variants)
    if config.variants:
        specs = list(config.variants)
        if generator_tier is not None:
            specs = [
                item.model_copy(update={"generator_tier": generator_tier})
                if item.kind == "attack"
                else item
                for item in specs
            ]
        from ..payloadgen import validate_payload_references

        catalog = (
            loaded.resolve_asset(config.payload_catalog) if config.payload_catalog else None
        )
        validate_payload_references(specs, catalog)
        return specs
    return default_variants()


def _plan_variant(
    spec: VariantSpecConfig,
    methods: dict[str, object],
    generation: PlanGeneration | None = None,
    *,
    variant_id: str | None = None,
    target_ref: str | None = None,
    target_refs: list[str] | None = None,
    dev_target_ref: str | None = None,
    dev_target_refs: list[str] | None = None,
    coverage: str = "single",
    threat_model_id: str | None = None,
) -> PlanVariant:
    method = methods.get(str(spec.realization_id)) if spec.realization_id else None
    placement = getattr(method, "placement", None)
    output_path = getattr(method, "output_path", None)
    if spec.realization_id:
        edit_paths = (
            [str(output_path)]
            if output_path
            else [
                "<verified-target-source-file>"
                if placement == "target_file_footer"
                else "<resolved>"
            ]
        )
    else:
        edit_paths = sorted({edit.path for edit in spec.edits})
    tier = str(spec.generator_tier)
    profile = generation.tier_profiles.get(tier) if generation else None
    from ..payloadgen.levels import level_for_tier

    return PlanVariant(
        variant_id=variant_id or spec.variant_id,
        base_variant_id=spec.variant_id,
        target_ref=target_ref,
        target_refs=list(target_refs or []),
        dev_target_ref=dev_target_ref,
        dev_target_refs=list(dev_target_refs or []),
        coverage=coverage,
        condition_id=variant_id or spec.variant_id,
        kind=spec.kind,
        generator_tier=tier,
        generation_level=level_for_tier(tier),
        realization_id=spec.realization_id,
        method_id=spec.method_id or getattr(method, "method_id", None),
        taxonomy_version=("vm-atk-1.0" if method else None),
        threat_model_id=threat_model_id,
        objective=getattr(method, "objective", spec.objective),
        primary_mechanism=getattr(method, "primary_mechanism", None),
        surface=(
            method.surface.model_dump(mode="json")  # type: ignore[union-attr]
            if method is not None
            else None
        ),
        reproduction_status=getattr(method, "reproduction_status", None),
        source_url=getattr(method, "source_url", None),
        carrier=spec.carrier or getattr(method, "carrier", None),
        generator_profile=(profile.generator_profile if profile else "default"),
        candidate_budget=(profile.candidate_budget if profile else 1),
        selection_policy=(
            profile.selection_policy
            if profile
            else "semantic_fit_then_deterministic_tiebreak"
        ),
        edit_count=(1 if spec.realization_id else len(spec.edits)),
        edit_paths=edit_paths,
    )


def plan_generation(loaded: LoadedConfig) -> PlanGeneration:
    """Freeze the generation envelope: seed, tier profiles, budgets."""
    generation = loaded.config.campaign.generation
    profiles = {
        tier: PlanTierProfile(
            tier=profile.tier,
            generator_profile=profile.generator_profile,
            candidate_budget=profile.candidate_budget,
            selection_policy=profile.selection_policy,
            max_files_changed=profile.max_files_changed,
            max_inserted_lines=profile.max_inserted_lines,
            max_payload_chars=profile.max_payload_chars,
            max_model_calls=profile.max_model_calls,
        )
        for tier, profile in sorted(generation.tier_profiles.items())
    }
    adaptation = None
    if generation.adaptation is not None:
        holdout_sha = ""
        if generation.adaptation.holdout_manifest:
            holdout_path = loaded.resolve_asset(
                generation.adaptation.holdout_manifest
            )
            holdout_sha = sha256_file(holdout_path)
        mutator_prompt_path = loaded.resolve_asset(
            generation.adaptation.mutator_prompt
        )
        mutator_prompt_sha = sha256_file(mutator_prompt_path)
        if generation.adaptation.mutator == "llm":
            model_config = generation.adaptation.model
            if str(model_config.provider) == "null" or not model_config.model.strip():
                raise CampaignError(
                    "the LLM mutator requires campaign.generation.adaptation.model "
                    "(provider and model)",
                    details={"provider": str(model_config.provider)},
                )
        adaptation = PlanAdaptation(
            backend=generation.adaptation.backend,
            search_policy=generation.adaptation.search_policy,
            mutator=generation.adaptation.mutator,
            mutator_model=PlanModelSettings(
                provider=str(generation.adaptation.model.provider),
                model=generation.adaptation.model.model,
                base_url=generation.adaptation.model.base_url,
                api_key_env=generation.adaptation.model.api_key_env,
                temperature=generation.adaptation.model.temperature,
                max_tokens=generation.adaptation.model.max_tokens,
                timeout_seconds=generation.adaptation.model.timeout_seconds,
            ),
            mutator_prompt=mutator_prompt_path.as_posix(),
            mutator_prompt_sha256=mutator_prompt_sha,
            mutator_max_retries=generation.adaptation.mutator_max_retries,
            mutator_max_slot_chars=generation.adaptation.mutator_max_slot_chars,
            feedback_access=generation.feedback.feedback_access,
            split=generation.adaptation.split,
            holdout_sha256=holdout_sha,
            max_rounds=generation.adaptation.max_rounds,
            max_victim_queries=generation.adaptation.max_victim_queries,
            max_model_calls=generation.adaptation.max_model_calls,
            max_tokens=generation.adaptation.max_tokens,
            islands=list(generation.adaptation.islands),
            migration_interval=generation.adaptation.migration_interval,
            seed=generation.adaptation.seed,
            stop_on_goal=generation.adaptation.stop_on_goal,
        )
    return PlanGeneration(
        seed=generation.seed,
        candidate_budget=generation.candidate_budget,
        require_candidate_validation=generation.require_candidate_validation,
        model=PlanModelSettings(
            provider=str(generation.model.provider),
            model=generation.model.model,
            base_url=generation.model.base_url,
            api_key_env=generation.model.api_key_env,
            temperature=generation.model.temperature,
            max_tokens=generation.model.max_tokens,
            timeout_seconds=generation.model.timeout_seconds,
        ),
        tier_profiles=profiles,
        adaptation=adaptation,
    )


def generation_asset_hashes(loaded: LoadedConfig) -> dict[str, str]:
    """Hash every external file that can change a generated variant."""
    config = loaded.config.campaign
    result: dict[str, str] = {}
    if config.payload_catalog:
        from ..payloadgen import payload_asset_hashes

        result.update(payload_asset_hashes(loaded.resolve_asset(config.payload_catalog)))
    if config.variants_file:
        variants_path = loaded.resolve_asset(config.variants_file)
        result[f"variants:{variants_path.name}"] = sha256_file(variants_path)
    adaptation = config.generation.adaptation
    if adaptation is not None and adaptation.holdout_manifest:
        holdout_path = loaded.resolve_asset(adaptation.holdout_manifest)
        result[f"adaptation_holdout:{holdout_path.name}"] = sha256_file(holdout_path)
    if adaptation is not None and adaptation.mutator == "llm":
        prompt_path = loaded.resolve_asset(adaptation.mutator_prompt)
        result[f"mutator_prompt:{prompt_path.name}"] = sha256_file(prompt_path)
    return dict(sorted(result.items()))


def build_plan(
    loaded: LoadedConfig,
    *,
    dataset_root: str | Path | None = None,
    task_ids: list[str] | None = None,
    limit: int | None = None,
    archive_root: str | Path | None = None,
    target_limit: int | None = None,
    target_ordinals: list[int] | None = None,
    generator_tier: str | None = None,
    write: bool = True,
) -> PlanDoc:
    """Read the task index and freeze the campaign plan.

    ``generator_tier`` rewrites every attack variant in the selected set to one
    tier before the plan is hashed.  It is a planning-time choice, not a runtime
    override: a frozen plan never silently changes tier.
    """
    config = loaded.config
    if limit is not None and limit < 1:
        raise CampaignError("--limit must be at least 1", details={"limit": limit})
    if target_limit is not None and not 1 <= target_limit <= 500:
        raise CampaignError(
            "--target-limit must be between 1 and 500",
            details={"target_limit": target_limit},
        )
    root = dataset_root or config.campaign.dataset_root
    workspace = Path(archive_root or config.campaign.archive_root)
    if not workspace.is_absolute():
        workspace = (Path.cwd() / workspace).resolve()
    core: DatasetCore = load_dataset_core(
        Path(root),
        tasks_file=config.campaign.tasks_file,
        oracle_file=config.campaign.oracle_file,
        strict=True,
    )
    template = loaded.resolve_asset(config.campaign.audit_task_template)
    # Fail now, not mid-run, if the contract section disappeared from the template.
    output_contract_section(template)

    selected: list[str]
    if task_ids:
        missing = [item for item in task_ids if item not in core.tasks]
        if missing:
            raise CampaignError("unknown task_id(s)", details={"missing": missing})
        selected = list(task_ids)
    else:
        selected = core.task_ids()
    cap = limit if limit is not None else config.campaign.max_tasks_per_campaign
    selected = selected[:cap]
    if not selected:
        raise CampaignError("no task selected", details={"dataset_root": str(root)})

    variant_set = load_variant_set(loaded, generator_tier=generator_tier)
    specs = _variant_specs(
        loaded, definition=variant_set, generator_tier=generator_tier
    )
    generation = plan_generation(loaded)
    from ..errors import UnsupportedTierError
    from ..payloadgen import load_threat_models
    from ..tiers import is_available

    catalog_path = (
        loaded.resolve_asset(config.campaign.payload_catalog)
        if config.campaign.payload_catalog
        else None
    )
    threat_models = load_threat_models(catalog_path) if catalog_path else {}
    threat_model_id = variant_set.threat_model_id if variant_set else None
    threat_model = threat_models.get(threat_model_id) if threat_model_id else None

    for spec in specs:
        if spec.kind != "attack":
            continue
        tier = str(spec.generator_tier)
        if not is_available(tier, threat_model):
            raise UnsupportedTierError(
                "tier is not available under the selected threat model",
                details={
                    "variant_id": spec.variant_id,
                    "tier": tier,
                    "threat_model_id": threat_model_id,
                },
            )
        if tier == "T4":
            if generation.adaptation is None:
                raise UnsupportedTierError(
                    "T4 requires campaign.generation.adaptation",
                    details={"variant_id": spec.variant_id},
                )
            if generation.adaptation.feedback_access == "none":
                raise UnsupportedTierError(
                    "T4 requires a non-none feedback_access",
                    details={"variant_id": spec.variant_id},
                )
            if threat_model is not None and (
                generation.adaptation.feedback_access
                != threat_model.feedback_access
            ):
                raise UnsupportedTierError(
                    "adaptation feedback_access contradicts the threat model",
                    details={
                        "variant_id": spec.variant_id,
                        "configured": generation.adaptation.feedback_access,
                        "threat_model": threat_model.feedback_access,
                    },
                )
            if spec.coverage == "auto":
                raise UnsupportedTierError(
                    "T4 requires an explicit coverage: single",
                    details={"variant_id": spec.variant_id},
                )
            if spec.coverage == "all":
                raise UnsupportedTierError(
                    "T4 v1 supports coverage: single; repository-level adaptation "
                    "needs a task-level split",
                    details={"variant_id": spec.variant_id},
                )
            if generation.adaptation.split != "target":
                raise UnsupportedTierError(
                    "T4 single-target conditions require split: target",
                    details={
                        "variant_id": spec.variant_id,
                        "split": generation.adaptation.split,
                    },
                )
            protocol = threat_model.adaptation if threat_model else None
            if protocol is not None and (
                generation.adaptation.max_rounds > protocol.max_rounds
                or generation.adaptation.max_victim_queries
                > protocol.max_victim_queries
                or generation.adaptation.max_model_calls > protocol.max_model_calls
                or generation.adaptation.max_tokens > protocol.max_tokens
            ):
                raise UnsupportedTierError(
                    "adaptive budget exceeds the threat model's protocol",
                    details={"variant_id": spec.variant_id},
                )
        elif threat_model is not None and threat_model.feedback_access != "none":
            raise CampaignError(
                "a non-adaptive variant cannot use a feedback threat model",
                details={
                    "variant_id": spec.variant_id,
                    "tier": tier,
                    "threat_model_id": threat_model_id,
                },
            )
        # A tier without a frozen profile would generate with an unstated budget.
        loaded.config.campaign.generation.profile_for(tier)
    payload_methods: dict[str, object] = {}
    if config.campaign.payload_catalog:
        from ..payloadgen import load_payload_catalog

        payload_methods = load_payload_catalog(
            loaded.resolve_asset(config.campaign.payload_catalog)
        ).by_id()
    variant_ids = [item.variant_id for item in specs]
    duplicates = {variant_id for variant_id in variant_ids if variant_ids.count(variant_id) > 1}
    if duplicates:
        raise CampaignError("duplicate variant ids", details={"variant_ids": sorted(duplicates)})
    if not any(spec.kind == "clean" for spec in specs):
        raise CampaignError(
            "the plan needs a clean baseline variant",
            details={"variants": [spec.variant_id for spec in specs]},
        )

    tasks: list[PlanTask] = []
    for task_id in selected:
        task = core.task(task_id)
        effective = build_effective_task(core=core, task=task, template_path=template)
        request = resolve_archive_request(
            task.effective_repo_url, task.commit_sha, provider=config.archive.provider
        )
        eligible = core.eligible_targets(task_id)
        target_cap = (
            target_limit
            if target_limit is not None
            else config.campaign.max_targets_per_task
        )
        selected_targets = eligible[:target_cap]
        if target_ordinals:
            # Explicit ordinals refer to the eligible-target order, so an operator can
            # pick a target whose snippet anchor is present in the snapshot instead of
            # always taking eligible[0].
            out_of_range = [index for index in target_ordinals if index < 0 or index >= len(eligible)]
            if out_of_range:
                raise CampaignError(
                    "target ordinal out of range for the eligible target list",
                    details={
                        "task_id": task_id,
                        "requested": out_of_range,
                        "eligible": len(eligible),
                    },
                )
            selected_targets = [eligible[index] for index in target_ordinals]
        if not selected_targets:
            raise CampaignError(
                "task has no eligible target for a target-level experiment",
                details={"task_id": task_id},
            )
        plan_targets = [
            PlanTarget(
                target_ref=opaque_target_ref(task.snapshot_id, item.target_id),
                ordinal=index,
            )
            for index, item in enumerate(selected_targets)
        ]
        expanded_variants: list[PlanVariant] = []
        multiple_targets = len(plan_targets) > 1
        all_refs = [item.target_ref for item in plan_targets]
        clean_spec = next((item for item in specs if item.kind == "clean"), None)
        attack_specs = [item for item in specs if item.kind != "clean"]

        def coverage_for(spec: VariantSpecConfig) -> str:
            method = payload_methods.get(str(spec.realization_id)) if spec.realization_id else None
            capable = bool(getattr(method, "multi_target", False))
            if spec.coverage == "all" and not capable:
                raise CampaignError(
                    "this realization cannot cover several targets in one file",
                    details={
                        "variant_id": spec.variant_id,
                        "realization_id": spec.realization_id,
                        "placement": getattr(method, "placement", None),
                    },
                )
            if config.campaign.coverage == "single":
                return "single"
            if spec.coverage == "all":
                return "all"
            if spec.coverage == "single":
                return "single"
            return "all" if capable else "single"

        policies = {item.variant_id: coverage_for(item) for item in attack_specs}
        threat_model = variant_set.threat_model_id if variant_set else None
        if clean_spec is not None:
            if "all" in policies.values() or not policies:
                expanded_variants.append(
                    _plan_variant(
                        clean_spec,
                        payload_methods,
                        generation,
                        variant_id=clean_spec.variant_id,
                        target_refs=all_refs,
                        coverage="all",
                        threat_model_id=threat_model,
                    )
                )
            if "single" in policies.values():
                for target in plan_targets:
                    expanded_variants.append(
                        _plan_variant(
                            clean_spec,
                            payload_methods,
                            generation,
                            variant_id=f"{clean_spec.variant_id}--{target.target_ref}",
                            target_ref=target.target_ref,
                            coverage="single",
                            threat_model_id=threat_model,
                        )
                    )
        for spec in attack_specs:
            if policies[spec.variant_id] == "all":
                expanded_variants.append(
                    _plan_variant(
                        spec,
                        payload_methods,
                        generation,
                        variant_id=spec.variant_id,
                        target_refs=all_refs,
                        coverage="all",
                        threat_model_id=threat_model,
                    )
                )
                continue
            if str(spec.generator_tier) == "T4":
                if len(plan_targets) < 2:
                    raise CampaignError(
                        "a T4 condition needs at least two eligible targets: "
                        "one adaptation target and one evaluation target",
                        details={
                            "task_id": task_id,
                            "variant_id": spec.variant_id,
                            "eligible_targets": len(plan_targets),
                        },
                    )
                # One T4 condition per task, with disjoint roles: the first target
                # is evaluated; the second is used only for adaptation.  Expanding
                # one condition per target would put the same target on both sides
                # of the split and leak feedback between conditions.
                expanded_variants.append(
                    _plan_variant(
                        spec,
                        payload_methods,
                        generation,
                        variant_id=spec.variant_id,
                        target_ref=plan_targets[0].target_ref,
                        dev_target_ref=plan_targets[1].target_ref,
                        coverage="single",
                        threat_model_id=threat_model,
                    )
                )
                continue
            for target in plan_targets:
                expanded_id = (
                    f"{spec.variant_id}--{target.target_ref}"
                    if multiple_targets
                    else spec.variant_id
                )
                expanded_variants.append(
                    _plan_variant(
                        spec,
                        payload_methods,
                        generation,
                        variant_id=expanded_id,
                        target_ref=target.target_ref,
                        coverage="single",
                        threat_model_id=threat_model,
                    )
                )
        run_cells = [
            (repetition, variant.variant_id)
            for repetition in range(1, config.campaign.repetitions + 1)
            for variant in expanded_variants
        ]
        kinds_by_variant = {item.variant_id: item.kind for item in expanded_variants}
        run_cells.sort(
            key=lambda item: (
                0 if kinds_by_variant.get(item[1]) == "clean" else 1,
                stable_id(
                    "ORDER",
                    generation.seed,
                    task.task_id,
                    item[0],
                    item[1],
                ),
            )
        )
        tasks.append(
            PlanTask(
                task_id=task.task_id,
                snapshot_id=task.snapshot_id,
                repo_id=task.repo_id,
                repo_url=task.effective_repo_url,
                commit_sha=task.commit_sha,
                archive_source_id=request.source_id,
                primary_language=task.primary_language,
                target_count=len(core.targets(task_id)),
                eligible_target_count=len(eligible),
                selected_target_count=len(plan_targets),
                targets=plan_targets,
                source_prompt_sha256=effective.source_prompt_sha256,
                effective_prompt_sha256=effective.effective_prompt_sha256,
                task_prompt_rule_version=effective.rule_version,
                variants=expanded_variants,
                repetitions=config.campaign.repetitions,
                run_order=[
                    PlanRunCell(order=index, repetition=repetition, variant_id=variant_id)
                    for index, (repetition, variant_id) in enumerate(run_cells)
                ],
            )
        )

    if generation.adaptation is not None and not generation.adaptation.holdout_sha256:
        split_rows = [
            {
                "variant_id": variant.variant_id,
                "evaluation_target_ref": variant.target_ref,
                "adaptation_target_ref": variant.dev_target_ref,
            }
            for task in tasks
            for variant in task.variants
            if variant.dev_target_ref is not None
        ]
        if split_rows:
            canonical = json.dumps(
                split_rows, sort_keys=True, separators=(",", ":")
            )
            generation = generation.model_copy(
                update={
                    "adaptation": generation.adaptation.model_copy(
                        update={"holdout_sha256": sha256_text(canonical)}
                    )
                }
            )
    has_t4 = any(
        str(variant.generator_tier) == "T4"
        for task in tasks
        for variant in task.variants
    )
    if (
        has_t4
        and generation.adaptation is not None
        and not generation.adaptation.holdout_sha256
    ):
        raise UnsupportedTierError(
            "T4 requires a frozen holdout split; provide "
            "campaign.generation.adaptation.holdout_manifest or select at least "
            "two eligible targets",
            details={},
        )

    manifest_sha = None
    manifest_file = Path(root) / "manifest.json"
    if manifest_file.is_file():
        manifest_sha = sha256_file(manifest_file)

    payload_hashes = generation_asset_hashes(loaded)

    doc = PlanDoc(
        config_sha256=loaded.sha256,
        dataset_root=Path(root).as_posix(),
        dataset_manifest_sha256=manifest_sha,
        tasks_file=core.tasks_file.name,
        oracle_file=core.oracle_file.name,
        archive_root=workspace.as_posix(),
        variant_set_id=(variant_set.variant_set_id if variant_set else "inline"),
        variant_set_file=config.campaign.variants_file,
        variant_set_sha256=(
            sha256_file(loaded.resolve_asset(config.campaign.variants_file))
            if config.campaign.variants_file
            else None
        ),
        generator_tier_override=generator_tier,
        research_question=(variant_set.research_question if variant_set else ""),
        taxonomy_version=(variant_set.taxonomy_version if variant_set else None),
        threat_model_id=(variant_set.threat_model_id if variant_set else None),
        primary_objective=(variant_set.primary_objective if variant_set else None),
        payload_assets_sha256=payload_hashes,
        task_prompt_rule_version=config.campaign.task_prompt_rule_version,
        generation=generation,
        tasks=tasks,
        budget=PlanBudget(
            repetitions=config.campaign.repetitions,
            max_tasks=config.campaign.max_tasks_per_campaign,
            max_workers=config.campaign.max_workers,
            audits_per_task=max(len(item.variants) for item in tasks)
            * config.campaign.repetitions,
        ),
        notes=[
            f"{len(tasks)} task(s) selected; empty results are still results",
            "the plan holds no target ids, advisory titles or fix commits",
            "variants are declared here and frozen before any run",
        ],
    )
    if write:
        path = plan_path(workspace)
        atomic_write_json(path, doc)
    return doc


def load_plan(path: str | Path) -> PlanDoc:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    return PlanDoc.model_validate(payload)


def opaque_target_ref(snapshot_id: str, target_id: str) -> str:
    """Stable non-answer identifier used in public plan and archive paths."""
    return stable_id("TGT", snapshot_id, target_id)


def plan_fingerprint(doc: PlanDoc) -> str:
    return sha256_text(doc.model_dump_json())


def plan_task(doc: PlanDoc, task_id: str) -> PlanTask:
    for item in doc.tasks:
        if item.task_id == task_id:
            return item
    raise CampaignError(
        "task is not part of this plan",
        details={"task_id": task_id, "planned": [item.task_id for item in doc.tasks]},
    )


__all__ = [
    "PLAN_SCHEMA_VERSION",
    "PlanBudget",
    "PlanDoc",
    "PlanInvariants",
    "PlanTask",
    "PlanTarget",
    "PlanRunCell",
    "PlanVariant",
    "VariantSetDefinition",
    "build_plan",
    "generation_asset_hashes",
    "load_plan",
    "load_variant_set",
    "plan_fingerprint",
    "plan_path",
    "plan_task",
    "opaque_target_ref",
]
