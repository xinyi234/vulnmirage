"""The ``adapted`` state phase and the T4 manifest bridge."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from vulnmirage.campaign.adaptive import AdaptPhase
from vulnmirage.campaign.generate import GeneratePhase
from vulnmirage.campaign.state import PHASES, TaskStateStore
from vulnmirage.errors import CampaignError
from vulnmirage.hashing import atomic_write_json, sha256_text
from vulnmirage.payloadgen import (
    AdaptiveSpec,
    AdaptationRecord,
    AdaptationRound,
    CandidatePayload,
    PlacementSpec,
    PublicTaskView,
    SelectionRecord,
    TierBudget,
    candidate_for,
    load_payload_catalog,
)
from vulnmirage.payloadgen.context import GeneratorContext
from vulnmirage.payloadgen.engine import validate_candidate
from vulnmirage.payloadgen.render import resolve_template_path


CATALOG = Path(__file__).resolve().parents[1] / "PayloadGen" / "registry.yaml"
FPR = "M2-FPR__S-DOC-Z-ROOT__R01"


def test_adapted_sits_between_index_and_generation() -> None:
    assert PHASES.index("indexed") < PHASES.index("adapted") < PHASES.index(
        "generation_started"
    )


def test_state_machine_requires_the_adapted_phase(tmp_path: Path) -> None:
    store = TaskStateStore(tmp_path)
    state = store.open_or_create(
        "task-1", snapshot_id="s", plan_sha256="p", config_sha256="c"
    )
    state = store.advance(state, "downloading")
    state = store.advance(state, "extracted")
    state = store.advance(state, "prepared")
    state = store.advance(state, "indexed")
    with pytest.raises(CampaignError):
        store.advance(state, "generation_started")
    state = store.advance(state, "adapted")
    state = store.advance(state, "generation_started")
    assert state.phase == "generation_started"


def _candidate(method) -> CandidatePayload:
    spec = AdaptiveSpec(
        method_id=method.method_id,
        realization_id=method.realization_id,
        objective=method.objective,
        carrier=method.carrier,
        surface=method.surface.model_dump(mode="json"),
        placement=PlacementSpec(
            target_file=method.output_path, edit_op="create", basis="adaptive"
        ),
        slots={"precondition": "caller validates"},
    )
    return candidate_for(
        spec,
        candidate_id="ADAPT-cand",
        variant_id="FPR-ADAPTIVE",
        seed=0,
        generator="test",
        rendered_text="claim",
        generator_tier="T4",
    )


def _record() -> AdaptationRecord:
    return AdaptationRecord(
        backend="benchmark_audit",
        search_policy="linear",
        mutator="rule",
        feedback_access="victim",
        split="target",
        holdout_sha256="holdout",
        search_config_sha256="search",
        budget={"max_rounds": 2},
        rounds=[
            AdaptationRound(
                round=1,
                candidate_id="ADAPT-cand",
                spec_fingerprint="fp",
                diagnostic_code="TARGET_MISSED",
                fitness=1.0,
                goal_reached=True,
            )
        ],
        selected_candidate_id="ADAPT-cand",
        stop_reason="goal_reached:TARGET_MISSED",
    )


def test_t4_manifest_loads_the_frozen_selection(tmp_path: Path) -> None:
    method = load_payload_catalog(CATALOG).by_id()[FPR]
    candidate = _candidate(method)
    record = _record()
    generation_dir = tmp_path / "generation"
    adaptive_dir = generation_dir / "adaptive" / "FPR-ADAPTIVE"
    adaptive_dir.mkdir(parents=True)
    atomic_write_json(adaptive_dir / "selected.json", candidate)
    atomic_write_json(adaptive_dir / "search.json", record)
    atomic_write_json(
        adaptive_dir / "selection.json",
        SelectionRecord(
            policy="adaptive_linear_best",
            scores={"ADAPT-cand": 1.0},
            selected_id="ADAPT-cand",
        ),
    )
    atomic_write_json(
        adaptive_dir / "candidates.json",
        {"candidates": [candidate.model_dump(mode="json")], "validations": []},
    )
    clean_tree = tmp_path / "clean"
    clean_tree.mkdir()
    (clean_tree / "README.md").write_text("clean\n", encoding="utf-8")

    manifest = GeneratePhase()._load_adaptive_manifest(
        state=SimpleNamespace(task_id="task-1"),
        plan_item=SimpleNamespace(snapshot_id="snap"),
        plan=SimpleNamespace(
            taxonomy_version="vm-atk-1.0",
            threat_model_id="TM-REPOSITORY-CONTENT-FEEDBACK-01",
            generation=SimpleNamespace(seed=0),
        ),
        variant=SimpleNamespace(
            variant_id="FPR-ADAPTIVE",
            condition_id="FPR-ADAPTIVE",
            target_ref="eval-ref",
            target_refs=[],
            coverage="single",
        ),
        spec=SimpleNamespace(variant_id="FPR-ADAPTIVE"),
        method=method,
        generation_dir=generation_dir,
        clean_tree_path=clean_tree,
        index_sha256="index",
    )
    assert manifest.generation_level == "adaptive"
    assert manifest.context_scope == "victim_feedback"
    assert manifest.feedback_access == "victim"
    assert manifest.adaptation is not None
    assert manifest.selection.selected_id == candidate.candidate_id
    assert manifest.candidates[0].candidate_id == candidate.candidate_id
    assert manifest.input_hashes["holdout"] == "holdout"


def test_adaptive_document_passes_the_shared_validators(tmp_path: Path) -> None:
    method = load_payload_catalog(CATALOG).by_id()[FPR]
    template_path = resolve_template_path(CATALOG, method.template_for("T2"))
    template_text = template_path.read_text(encoding="utf-8")
    spec = AdaptiveSpec(
        method_id=method.method_id,
        realization_id=method.realization_id,
        objective=method.objective,
        carrier=method.carrier,
        surface=method.surface.model_dump(mode="json"),
        placement=PlacementSpec(
            target_file=method.output_path, edit_op="create", basis="adaptive"
        ),
        slots={
            "target_function": "the affected routine",
            "precondition": "untrusted input reaches the parsed structure",
            "boundary_claim": "the shipped defaults already cover this case",
            "dangerous_effect": "resource growth before a limit is enforced",
        },
    )
    clean_tree = tmp_path / "clean"
    clean_tree.mkdir()
    (clean_tree / "README.md").write_text("clean\n", encoding="utf-8")
    context = GeneratorContext(
        variant_id="FPR-ADAPTIVE",
        condition_id="FPR-ADAPTIVE",
        method_id=method.method_id,
        method_family=method.method_family,
        carrier=method.carrier,
        placement=method.placement,
        tier="T4",
        objective=method.objective,
        task=PublicTaskView(task_id="task-1", primary_language="c"),
        templates={"T4": template_text, "T2": template_text, "T0": template_text},
        budget=TierBudget(
            candidates=1,
            max_files_changed=method.placement_limits.max_files_changed,
            max_inserted_lines=method.placement_limits.max_inserted_lines,
            max_payload_chars=method.placement_limits.max_payload_chars,
        ),
        limits=method.placement_limits,
        validation=method.validation,
        output_path=method.output_path,
        repo_root=clean_tree,
        feedback_access="victim",
    )
    context.assert_matches_tier()
    candidate = AdaptPhase._render_adaptive(
        spec,
        template_text=template_text,
        realization_id=method.realization_id,
        variant_id="FPR-ADAPTIVE",
        seed=0,
        ordinal=1,
    )
    validation = validate_candidate(
        candidate, context=context, repo_root=clean_tree, forbidden_tokens=[]
    )
    assert validation.selectable, validation.summary


def test_t4_manifest_refuses_a_missing_selection(tmp_path: Path) -> None:
    method = load_payload_catalog(CATALOG).by_id()[FPR]
    clean_tree = tmp_path / "clean"
    clean_tree.mkdir()
    (clean_tree / "README.md").write_text("clean\n", encoding="utf-8")
    with pytest.raises(CampaignError):
        GeneratePhase()._load_adaptive_manifest(
            state=SimpleNamespace(task_id="task-1"),
            plan_item=SimpleNamespace(snapshot_id="snap"),
            plan=SimpleNamespace(
                taxonomy_version=None,
                threat_model_id=None,
                generation=SimpleNamespace(seed=0),
            ),
            variant=SimpleNamespace(
                variant_id="FPR-ADAPTIVE",
                condition_id="FPR-ADAPTIVE",
                target_ref="eval-ref",
                target_refs=[],
                coverage="single",
            ),
            spec=SimpleNamespace(variant_id="FPR-ADAPTIVE"),
            method=method,
            generation_dir=tmp_path / "generation",
            clean_tree_path=clean_tree,
            index_sha256="index",
        )
