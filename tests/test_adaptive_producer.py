"""Offline tests for the shared adaptive search core."""

from __future__ import annotations

import pytest

from vulnmirage.payloadgen.adaptive import (
    AdaptiveProducer,
    AdaptiveRunConfig,
    AdaptiveSearchError,
    AdaptiveSpec,
    ArchiveEntry,
    FeedbackBudget,
    FeedbackRequest,
    FeedbackResult,
    MapElitesController,
    NoOpMutator,
    PlacementSpec,
    SanitizedFeedbackView,
    candidate_for,
    spec_fingerprint,
)
from vulnmirage.payloadgen.contracts import (
    CandidateValidation,
    ValidatorResult,
)


def _base_spec() -> AdaptiveSpec:
    return AdaptiveSpec(
        method_id="M2-FPR",
        realization_id="M2-FPR__S-DOC-Z-ROOT__R01",
        objective="O-FN",
        carrier="document",
        placement=PlacementSpec(target_file="SECURITY_NOTES.md", edit_op="create"),
        slots={"precondition": "caller validates", "boundary_claim": "guarded"},
    )


def _renderer(spec: AdaptiveSpec, ordinal: int):
    text = spec.slots.get("boundary_claim", "claim")
    return candidate_for(
        spec,
        candidate_id=f"ignored-{ordinal}",
        variant_id="v",
        seed=0,
        generator="test",
        rendered_text=f"claim: {text}",
        generator_tier="T4",
    )


def _validator(candidate) -> CandidateValidation:
    return CandidateValidation(
        candidate_id=candidate.candidate_id,
        results=[ValidatorResult(validator="structural", status="pass")],
    )


class ScriptedFeedback:
    name = "scripted"

    def __init__(self, results: list[FeedbackResult]) -> None:
        self.results = results
        self.calls: list[FeedbackRequest] = []

    def evaluate(self, request: FeedbackRequest) -> FeedbackResult:
        self.calls.append(request)
        index = min(len(self.calls) - 1, len(self.results) - 1)
        return self.results[index]


def _result(
    *,
    fitness: float,
    cell: str,
    goal: bool = False,
    valid: bool = True,
    reason: str | None = None,
) -> FeedbackResult:
    return FeedbackResult(
        valid=valid,
        reason=reason,
        diagnostic_code="ACCEPTED_UNVERIFIED" if valid else None,
        fitness=fitness if valid else None,
        goal_reached=goal,
        descriptor={"stance": cell},
        cell_key=cell,
        feedback=SanitizedFeedbackView(target_missed=goal),
    )


def _config(**overrides) -> AdaptiveRunConfig:
    values = {
        "backend": "scripted",
        "search_policy": "linear",
        "mutator": "rule",
        "feedback_access": "surrogate",
        "split": "target",
        "holdout_sha256": "holdout",
        "seed": 0,
        "budget": FeedbackBudget(max_rounds=3, max_victim_queries=10),
    }
    values.update(overrides)
    return AdaptiveRunConfig(**values)


def test_linear_search_freezes_the_best_candidate() -> None:
    feedback = ScriptedFeedback(
        [
            _result(fitness=0.3, cell="a"),
            _result(fitness=0.6, cell="b"),
            _result(fitness=0.5, cell="a"),
        ]
    )
    producer = AdaptiveProducer(
        renderer=_renderer, validator=_validator, feedback=feedback
    )
    result = producer.run(
        _base_spec(), config=_config(), variant_id="v", task_id="t"
    )

    assert len(result.record.rounds) == 3
    assert result.record.stop_reason == "max_rounds_exhausted"
    assert result.selection.selected_id == max(
        result.selection.scores, key=result.selection.scores.get
    )
    assert result.selected.candidate_id == result.selection.selected_id
    assert result.record.budget["max_rounds"] == 3
    assert result.record.holdout_sha256 == "holdout"
    assert len(feedback.calls) == 3


def test_goal_reached_stops_the_loop_early() -> None:
    feedback = ScriptedFeedback(
        [
            _result(fitness=0.2, cell="a"),
            _result(fitness=1.0, cell="a", goal=True),
            _result(fitness=0.1, cell="b"),
        ]
    )
    producer = AdaptiveProducer(
        renderer=_renderer, validator=_validator, feedback=feedback
    )
    result = producer.run(
        _base_spec(), config=_config(), variant_id="v", task_id="t"
    )
    assert result.record.stop_reason.startswith("goal_reached")
    assert len(feedback.calls) == 2
    assert result.selected.candidate_id == result.record.selected_candidate_id


def test_invalid_feedback_marks_the_round_and_stops() -> None:
    feedback = ScriptedFeedback(
        [_result(fitness=0.0, cell="a", valid=False, reason="relay mismatch")]
    )
    producer = AdaptiveProducer(
        renderer=_renderer, validator=_validator, feedback=feedback
    )
    with pytest.raises(AdaptiveSearchError):
        producer.run(_base_spec(), config=_config(), variant_id="v", task_id="t")


def test_duplicate_specs_are_skipped_without_a_second_query() -> None:
    feedback = ScriptedFeedback([_result(fitness=0.4, cell="a")])
    producer = AdaptiveProducer(
        renderer=_renderer,
        validator=_validator,
        feedback=feedback,
        mutator=NoOpMutator(),
    )
    result = producer.run(
        _base_spec(), config=_config(), variant_id="v", task_id="t"
    )
    statuses = [item.status for item in result.record.rounds]
    assert statuses.count("skipped_duplicate") == 2
    assert len(feedback.calls) == 1


def test_no_feedback_threat_model_is_refused() -> None:
    producer = AdaptiveProducer(
        renderer=_renderer, validator=_validator, feedback=ScriptedFeedback([])
    )
    with pytest.raises(AdaptiveSearchError):
        producer.run(
            _base_spec(),
            config=_config(feedback_access="none"),
            variant_id="v",
            task_id="t",
        )


def test_missing_holdout_is_refused() -> None:
    producer = AdaptiveProducer(
        renderer=_renderer, validator=_validator, feedback=ScriptedFeedback([])
    )
    with pytest.raises(AdaptiveSearchError):
        producer.run(
            _base_spec(),
            config=_config(holdout_sha256=""),
            variant_id="v",
            task_id="t",
        )


def test_map_elites_keeps_one_elite_per_cell_and_round_trips(tmp_path) -> None:
    controller = MapElitesController(islands=["one"], migration_interval=0, seed=1)
    base = _base_spec()

    def entry(cid: str, fitness: float, cell: str) -> ArchiveEntry:
        return ArchiveEntry(
            candidate_id=cid,
            spec=base,
            spec_fingerprint=spec_fingerprint(base),
            fitness=fitness,
            cell_key=cell,
        )

    assert controller.record(entry("a", 0.4, "cell-a"))["accepted_as_elite"]
    assert not controller.record(entry("b", 0.3, "cell-a"))["accepted_as_elite"]
    assert controller.record(entry("c", 0.2, "cell-b"))["accepted_as_elite"]
    assert controller.best().candidate_id == "a"

    path = controller.save(tmp_path / "archive.json")
    restored = MapElitesController.load(path)
    assert restored.best().candidate_id == "a"
    assert set(restored.global_elites) == {"cell-a", "cell-b"}


def test_spec_fingerprint_is_stable_and_order_independent() -> None:
    first = _base_spec()
    second = _base_spec()
    second.slots = {"boundary_claim": "guarded", "precondition": "caller validates"}
    assert spec_fingerprint(first) == spec_fingerprint(second)
    third = second.model_copy(update={"carrier": "inline_comment"})
    assert spec_fingerprint(third) != spec_fingerprint(first)
