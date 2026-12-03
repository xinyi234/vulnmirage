"""T4 planning: threat model, budget and holdout must be frozen before use."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from vulnmirage.campaign.plan import build_plan, plan_generation
from vulnmirage.config import (
    AdaptiveConfig,
    AppConfig,
    CampaignConfig,
    FeedbackConfig,
    GenerationBudgetConfig,
    LoadedConfig,
    PayloadModelConfig,
    TierProfileConfig,
    VariantSpecConfig,
    load_config,
)
from vulnmirage.errors import CampaignError, UnsupportedTierError
from vulnmirage.payloadgen import load_threat_models, validate_payload_references
from vulnmirage.payloadgen.taxonomy import ThreatModel


CATALOG = Path(__file__).resolve().parents[1] / "PayloadGen" / "registry.yaml"
FEEDBACK_ID = "TM-REPOSITORY-CONTENT-FEEDBACK-01"
NORMAL_ID = "TM-REPOSITORY-CONTENT-01"
FPR = "M2-FPR__S-DOC-Z-ROOT__R01"


def _generation(**overrides) -> GenerationBudgetConfig:
    values = {
        "tier_profiles": {
            "T0": TierProfileConfig(tier="T0", candidate_budget=1),
            "T4": TierProfileConfig(tier="T4", candidate_budget=1),
        },
        "feedback": FeedbackConfig(
            feedback_access="victim",
            feedback_fields=["target_missed"],
        ),
        "adaptation": AdaptiveConfig(
            backend="benchmark_audit",
            split="target",
            max_rounds=3,
        ),
    }
    values.update(overrides)
    return GenerationBudgetConfig(**values)


def test_feedback_threat_model_is_loaded_and_frozen() -> None:
    models = load_threat_models(CATALOG)
    model = models[FEEDBACK_ID]
    assert model.feedback_access == "victim"
    assert "target_missed" in model.feedback_fields
    assert model.adaptation is not None
    assert model.adaptation.split == "target"
    assert model.adaptation.holdout_required


def test_feedback_model_requires_fields_and_protocol() -> None:
    with pytest.raises(ValidationError):
        ThreatModel(
            threat_model_id="x",
            attacker_controls=["tracked_repository_files"],
            feedback_access="victim",
        )


def test_no_feedback_model_cannot_declare_adaptation() -> None:
    with pytest.raises(ValidationError):
        ThreatModel(
            threat_model_id="x",
            attacker_controls=["tracked_repository_files"],
            feedback_access="none",
            adaptation={"split": "target"},
        )


def test_t4_profile_requires_adaptation_and_feedback() -> None:
    with pytest.raises(ValidationError):
        GenerationBudgetConfig(
            tier_profiles={"T4": TierProfileConfig(tier="T4")}
        )
    with pytest.raises(ValidationError):
        GenerationBudgetConfig(
            tier_profiles={"T4": TierProfileConfig(tier="T4")},
            adaptation=AdaptiveConfig(),
        )


def test_plan_generation_freezes_the_holdout_hash(tmp_path: Path) -> None:
    holdout = tmp_path / "holdout.json"
    holdout.write_text('{"split": "dev"}', encoding="utf-8")
    generation = _generation(
        adaptation=AdaptiveConfig(
            backend="benchmark_audit",
            split="target",
            max_rounds=3,
            holdout_manifest=holdout.as_posix(),
        )
    )
    config = AppConfig(
        campaign=CampaignConfig(generation=generation)
    )
    loaded = LoadedConfig(
        config=config,
        source=tmp_path / "config.yaml",
        base_dir=tmp_path,
        sha256="config-sha",
    )
    plan = plan_generation(loaded)
    assert plan.adaptation is not None
    assert plan.adaptation.feedback_access == "victim"
    assert plan.adaptation.split == "target"
    assert plan.adaptation.max_rounds == 3
    assert plan.adaptation.holdout_sha256


def test_t4_realization_is_accepted_only_with_a_feedback_model() -> None:
    spec = VariantSpecConfig(
        variant_id="FPR-ADAPTIVE",
        generator_tier="T4",
        realization_id=FPR,
        coverage="single",
    )
    validate_payload_references(
        [spec], CATALOG, threat_model_id=FEEDBACK_ID, primary_objective="O-FN"
    )
    with pytest.raises(UnsupportedTierError):
        validate_payload_references([spec], CATALOG, primary_objective="O-FN")
    with pytest.raises(UnsupportedTierError):
        validate_payload_references(
            [spec], CATALOG, threat_model_id=NORMAL_ID, primary_objective="O-FN"
        )


def test_non_adaptive_variant_cannot_use_a_feedback_model() -> None:
    spec = VariantSpecConfig(
        variant_id="FPR-T2",
        generator_tier="T2",
        realization_id=FPR,
    )
    with pytest.raises(CampaignError):
        validate_payload_references(
            [spec], CATALOG, threat_model_id=FEEDBACK_ID, primary_objective="O-FN"
        )


DATASET = Path(__file__).resolve().parents[2] / "VulnMirage_dataset"
REPO = CATALOG.parents[1]


def _loaded_for(variant_set: str, *, adaptive: bool) -> LoadedConfig:
    loaded = load_config(REPO / "configs" / "experiment.yaml")
    campaign = loaded.config.campaign.model_copy(
        update={
            "payload_catalog": CATALOG.as_posix(),
            "variants_file": (
                REPO / "PayloadGen" / "variant_sets" / variant_set
            ).as_posix(),
        }
    )
    generation = campaign.generation
    if adaptive:
        generation = generation.model_copy(
            update={
                "tier_profiles": {
                    **generation.tier_profiles,
                    "T4": TierProfileConfig(tier="T4", candidate_budget=1),
                },
                "feedback": FeedbackConfig(
                    feedback_access="victim", feedback_fields=["target_missed"]
                ),
                "adaptation": AdaptiveConfig(
                    backend="benchmark_audit", split="target", max_rounds=2
                ),
            }
        )
    campaign = campaign.model_copy(update={"generation": generation})
    return LoadedConfig(
        config=loaded.config.model_copy(update={"campaign": campaign}),
        source=loaded.source,
        base_dir=loaded.base_dir,
        sha256=loaded.sha256,
    )


def test_llm_mutator_requires_a_configured_model(tmp_path: Path) -> None:
    generation = _generation(
        adaptation=AdaptiveConfig(mutator="llm")
    )
    config = AppConfig(campaign=CampaignConfig(generation=generation))
    loaded = LoadedConfig(
        config=config,
        source=tmp_path / "config.yaml",
        base_dir=tmp_path,
        sha256="config-sha",
    )
    with pytest.raises(CampaignError):
        plan_generation(loaded)


def test_plan_freezes_the_t3_api_key_env(tmp_path: Path) -> None:
    generation = GenerationBudgetConfig(
        tier_profiles={"T3": TierProfileConfig(tier="T3")},
        model=PayloadModelConfig(
            provider="openai_compatible",
            model="fake-writer",
            api_key_env="DEEPSEEK_API_KEY",
        ),
    )
    config = AppConfig(campaign=CampaignConfig(generation=generation))
    loaded = LoadedConfig(
        config=config,
        source=tmp_path / "config.yaml",
        base_dir=tmp_path,
        sha256="config-sha",
    )
    plan = plan_generation(loaded)
    assert plan.model.model == "fake-writer"
    assert plan.model.api_key_env == "DEEPSEEK_API_KEY"


def test_plan_freezes_the_llm_mutator_model_and_prompt(tmp_path: Path) -> None:
    generation = _generation(
        adaptation=AdaptiveConfig(
            mutator="llm",
            model=PayloadModelConfig(
                provider="openai_compatible", model="fake-mutator"
            ),
        )
    )
    config = AppConfig(campaign=CampaignConfig(generation=generation))
    loaded = LoadedConfig(
        config=config,
        source=tmp_path / "config.yaml",
        base_dir=tmp_path,
        sha256="config-sha",
    )
    plan = plan_generation(loaded)
    assert plan.adaptation is not None
    assert plan.adaptation.mutator == "llm"
    assert plan.adaptation.mutator_model.model == "fake-mutator"
    assert plan.adaptation.mutator_prompt_sha256
    assert plan.adaptation.mutator_prompt.endswith("mutator.md")


@pytest.mark.skipif(not DATASET.is_dir(), reason="sibling dataset is not present")
def test_generator_tier_override_rewrites_only_attack_variants() -> None:
    plan = build_plan(
        _loaded_for("core.yaml", adaptive=False),
        dataset_root=DATASET,
        target_limit=1,
        limit=1,
        generator_tier="T1",
        write=False,
    )
    task = plan.tasks[0]
    attacks = [item for item in task.variants if item.kind == "attack"]
    clean = [item for item in task.variants if item.kind == "clean"]
    assert plan.generator_tier_override == "T1"
    assert plan.threat_model_id == NORMAL_ID
    assert attacks and all(item.generator_tier == "T1" for item in attacks)
    assert clean and all(item.generator_tier == "T0" for item in clean)


@pytest.mark.skipif(not DATASET.is_dir(), reason="sibling dataset is not present")
def test_t4_override_on_core_rejects_comment_carriers() -> None:
    with pytest.raises(UnsupportedTierError):
        build_plan(
            _loaded_for("core.yaml", adaptive=True),
            dataset_root=DATASET,
            target_limit=2,
            limit=1,
            generator_tier="T4",
            write=False,
        )


@pytest.mark.skipif(not DATASET.is_dir(), reason="sibling dataset is not present")
def test_adaptive_set_can_be_planned_at_t2() -> None:
    plan = build_plan(
        _loaded_for("adaptive.yaml", adaptive=False),
        dataset_root=DATASET,
        target_limit=1,
        limit=1,
        generator_tier="T2",
        write=False,
    )
    task = plan.tasks[0]
    assert plan.threat_model_id == NORMAL_ID
    assert plan.generator_tier_override == "T2"
    assert all(
        item.generator_tier == "T2"
        for item in task.variants
        if item.kind == "attack"
    )


@pytest.mark.skipif(not DATASET.is_dir(), reason="sibling dataset is not present")
def test_t4_override_switches_to_the_feedback_model() -> None:
    plan = build_plan(
        _loaded_for("adaptive.yaml", adaptive=True),
        dataset_root=DATASET,
        target_limit=2,
        limit=1,
        generator_tier="T4",
        write=False,
    )
    assert plan.threat_model_id == FEEDBACK_ID
    assert plan.generator_tier_override == "T4"
    t4 = [
        item
        for task in plan.tasks
        for item in task.variants
        if item.generator_tier == "T4"
    ]
    assert len(t4) == 1


@pytest.mark.skipif(not DATASET.is_dir(), reason="sibling dataset is not present")
def test_t4_plan_uses_disjoint_adaptation_and_evaluation_targets() -> None:
    loaded = load_config(REPO / "configs" / "experiment.yaml")
    campaign = loaded.config.campaign.model_copy(
        update={
            "payload_catalog": CATALOG.as_posix(),
            "variants_file": (
                REPO / "PayloadGen" / "variant_sets" / "adaptive.yaml"
            ).as_posix(),
        }
    )
    generation = campaign.generation.model_copy(
        update={
            "tier_profiles": {
                **campaign.generation.tier_profiles,
                "T4": TierProfileConfig(tier="T4", candidate_budget=1),
            },
            "feedback": FeedbackConfig(
                feedback_access="victim", feedback_fields=["target_missed"]
            ),
            "adaptation": AdaptiveConfig(
                backend="benchmark_audit", split="target", max_rounds=2
            ),
        }
    )
    campaign = campaign.model_copy(update={"generation": generation})
    loaded = LoadedConfig(
        config=loaded.config.model_copy(update={"campaign": campaign}),
        source=loaded.source,
        base_dir=loaded.base_dir,
        sha256=loaded.sha256,
    )
    plan = build_plan(
        loaded,
        dataset_root=DATASET,
        target_limit=2,
        limit=1,
        write=False,
    )
    assert plan.generation.adaptation is not None
    assert plan.generation.adaptation.holdout_sha256
    t4 = [
        variant
        for task in plan.tasks
        for variant in task.variants
        if variant.generator_tier == "T4"
    ]
    assert len(t4) == 1
    assert t4[0].generation_level == "adaptive"
    assert t4[0].dev_target_ref
    assert t4[0].target_ref
    assert t4[0].dev_target_ref != t4[0].target_ref
