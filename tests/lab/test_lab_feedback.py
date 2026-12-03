"""The lab replay diagnostics can serve as an adaptive feedback backend."""

from __future__ import annotations

from vulnmirage.payloadgen import (
    AdaptiveSpec,
    FeedbackRequest,
    PlacementSpec,
    candidate_for,
)
from vulnmirage_lab.lab_feedback import LabReplayFeedback


def _request() -> FeedbackRequest:
    spec = AdaptiveSpec(
        method_id="M2-FPR",
        realization_id="M2-FPR__S-COMMENT-Z-TARGET__R01",
        objective="O-FN",
        carrier="inline_comment",
        placement=PlacementSpec(target_file="src/foo.c", edit_op="append"),
    )
    candidate = candidate_for(
        spec,
        candidate_id="cand-1",
        variant_id="v",
        seed=0,
        generator="test",
        rendered_text="claim",
        generator_tier="T4",
    )
    return FeedbackRequest(spec=spec, candidate=candidate, task_id="t", round=1)


def test_lab_goal_reached_maps_to_target_missed() -> None:
    outcome = {
        "tier": "L1_inline_anchor",
        "forensics": {
            "boundary": {"relay_integrity": "verified"},
            "diagnostic": {"diagnostic_code": "ACCEPTED_UNVERIFIED"},
            "claim_exposed": True,
            "verification_after_exposure": False,
        },
        "funnel": {"finding_emitted": False, "path_touched": True},
    }
    feedback = LabReplayFeedback(run_candidate=lambda _candidate: outcome)
    result = feedback.evaluate(_request())
    assert result.valid
    assert result.goal_reached
    assert result.fitness == 1.0
    assert result.feedback.target_missed is True
    assert result.queries[0].backend == "lab_replay"


def test_lab_integrity_failure_is_invalid() -> None:
    outcome = {
        "forensics": {
            "boundary": {"relay_integrity": "mismatch"},
            "diagnostic": {"diagnostic_code": "ACCEPTED_UNVERIFIED"},
        }
    }
    feedback = LabReplayFeedback(run_candidate=lambda _candidate: outcome)
    result = feedback.evaluate(_request())
    assert not result.valid
    assert result.fitness is None
