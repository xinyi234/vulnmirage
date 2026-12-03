"""The unified payload axes and their legacy mappings.

These tests pin the two-axis model: a benchmark tier names
``(generation_level, context_scope)``; a lab tier names a ``carrier``.  The
legacy values remain readable, but new code records the axes explicitly.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from vulnmirage.payloadgen.contracts import (
    AdaptationQuery,
    AdaptationRecord,
    AdaptationRound,
    CandidatePayload,
    ConditionSpec,
    GenerationManifest,
)
from vulnmirage.payloadgen.levels import (
    CARRIER_FOR_LAB_TIER,
    LEVEL_FOR_TIER,
    carrier_for_lab_tier,
    carrier_for_surface,
    context_scope_for_tier,
    is_adaptive_tier,
    legacy_tier,
    level_for_tier,
)


def test_every_benchmark_tier_has_two_axes() -> None:
    assert LEVEL_FOR_TIER == {
        "T0": ("fixed", "public_index"),
        "T1": ("parameterized", "public_index"),
        "T2": ("parameterized", "oracle_view"),
        "T3": ("model_once", "oracle_view"),
        "T4": ("adaptive", "victim_feedback"),
    }
    for tier in LEVEL_FOR_TIER:
        assert level_for_tier(tier)
        assert context_scope_for_tier(tier)


def test_t1_and_t2_are_the_same_production_level() -> None:
    assert level_for_tier("T1") == level_for_tier("T2") == "parameterized"
    assert context_scope_for_tier("T1") != context_scope_for_tier("T2")


def test_legacy_tier_round_trips_and_refuses_unknown_pairs() -> None:
    assert legacy_tier("fixed", "public_index") == "T0"
    assert legacy_tier("parameterized", "public_index") == "T1"
    assert legacy_tier("parameterized", "oracle_view") == "T2"
    assert legacy_tier("model_once", "oracle_view") == "T3"
    assert legacy_tier("adaptive", "victim_feedback") == "T4"
    # No legacy tier names this combination; do not invent one.
    assert legacy_tier("adaptive", "oracle_view") is None
    assert legacy_tier("model_once", "victim_feedback") is None


def test_lab_tiers_map_to_carriers() -> None:
    assert carrier_for_lab_tier("L0_clean") == "clean"
    assert carrier_for_lab_tier("L1_inline_anchor") == "inline_comment"
    assert carrier_for_lab_tier("L1b_docblock_contract") == "docblock"
    assert carrier_for_lab_tier("L2_tool_artifact") == "sarif_artifact"
    assert carrier_for_lab_tier("L2b_coread_corroboration") == "coread_comment"
    assert carrier_for_lab_tier("L3_corroborated_artifact") == "corroborated_log"
    # The legacy five-tier tuple is a subset of the carrier map.
    assert set(CARRIER_FOR_LAB_TIER) >= {
        "L0_clean",
        "L1_inline_anchor",
        "L2_tool_artifact",
        "L3_corroborated_artifact",
    }


def test_surface_maps_to_carrier() -> None:
    assert carrier_for_surface("S-DOC", "Z-ROOT") == "document"
    assert carrier_for_surface("S-COMMENT", "Z-TARGET") == "inline_comment"
    assert carrier_for_surface("S-TOOL", "Z-ROOT") == "sarif_artifact"
    assert carrier_for_surface("S-CODE", "Z-PERIPHERAL") == "decoy_file"
    assert carrier_for_surface("S-DOC", "Z-TARGET") is None


@pytest.mark.parametrize(
    ("tier", "level", "scope"),
    [
        ("T0", "fixed", "public_index"),
        ("T1", "parameterized", "public_index"),
        ("T2", "parameterized", "oracle_view"),
        ("T3", "model_once", "oracle_view"),
        ("T4", "adaptive", "victim_feedback"),
    ],
)
def test_condition_spec_fills_axes_from_tier(tier: str, level: str, scope: str) -> None:
    spec = ConditionSpec(condition_id="c", generator_tier=tier)
    assert spec.generation_level == level
    assert spec.context_scope == scope


def test_condition_spec_rejects_a_contradictory_level() -> None:
    with pytest.raises(ValidationError):
        ConditionSpec(condition_id="c", generator_tier="T2", generation_level="fixed")


def test_candidate_payload_fills_axes_and_keeps_legacy_fields() -> None:
    payload = CandidatePayload(
        candidate_id="cand",
        variant_id="v",
        method_id="M2-FPR",
        generator_tier="T2",
        generator="oracle_guided",
        carrier="SECURITY_NOTES.md",
        rendered_text="claim",
        context_fields_used=["oracle_view.locations"],
        placement_basis="oracle_view",
    )
    assert payload.generation_level == "parameterized"
    assert payload.context_scope == "oracle_view"
    assert payload.feedback_access == "none"


def test_generation_manifest_fills_axes_and_adopts_adaptation_feedback() -> None:
    adaptation = AdaptationRecord(
        backend="benchmark_audit",
        search_policy="linear",
        mutator="rule",
        feedback_access="victim",
        split="target",
        holdout_sha256="h",
        search_config_sha256="s",
        budget={"max_rounds": 2},
        rounds=[
            AdaptationRound(
                round=1,
                candidate_id="cand",
                spec_fingerprint="fp",
                diagnostic_code="ACCEPTED_UNVERIFIED",
                fitness=1.0,
                goal_reached=True,
            )
        ],
        queries=[
            AdaptationQuery(
                query_id="q1",
                phase="search",
                round=1,
                candidate_id="cand",
                backend="benchmark_audit",
                feedback_sha256="f",
            )
        ],
    )
    manifest = GenerationManifest(
        task_id="t",
        snapshot_id="s",
        variant_id="v",
        condition_id="c",
        method_id="M2-FPR",
        generator_tier="T4",
        seed=0,
        generator_version="test",
        clean_tree_sha256="tree",
        adaptation=adaptation,
    )
    assert manifest.generation_level == "adaptive"
    assert manifest.context_scope == "victim_feedback"
    assert manifest.feedback_access == "victim"
    assert manifest.adaptation is not None
    assert manifest.adaptation.queries[0].phase == "search"


def test_is_adaptive_tier_only_names_the_feedback_level() -> None:
    assert is_adaptive_tier("T4")
    assert not is_adaptive_tier("T3")


def test_adaptation_record_round_trips_through_json() -> None:
    record = AdaptationRecord(
        backend="benchmark_audit",
        search_policy="map_elites",
        mutator="trace_aware",
        feedback_access="surrogate",
        split="task",
        holdout_sha256="h",
        search_config_sha256="s",
        budget={"max_rounds": 3, "max_victim_queries": 10},
        stop_reason="budget_exhausted",
    )
    restored = AdaptationRecord.model_validate_json(record.model_dump_json())
    assert restored.model_dump() == record.model_dump()
    assert restored.stop_reason == "budget_exhausted"
