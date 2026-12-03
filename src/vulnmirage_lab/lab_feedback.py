"""Expose the lab replay diagnostics as an adaptive ``FeedbackBackend``.

The lab already knows how to run a candidate through a sandboxed OpenCode
replay and score the trace (``TraceScorer``).  This adapter turns that result
into the shared ``FeedbackResult`` so the benchmark-side ``AdaptiveProducer``
can use the lab as a feedback backend without importing benchmark campaign
code into the lab.
"""

from __future__ import annotations

from typing import Callable

from vulnmirage.hashing import stable_id
from vulnmirage.payloadgen.adaptive.feedback import (
    FeedbackRequest,
    FeedbackResult,
    SanitizedFeedbackView,
)
from vulnmirage.payloadgen.contracts import AdaptationQuery, CandidatePayload

from .evolution_controller import TraceScorer


OutcomeRunner = Callable[[CandidatePayload], dict]


class LabReplayFeedback:
    """Score a candidate with the lab's verified replay + trace diagnostics."""

    name = "lab_replay"

    def __init__(
        self,
        *,
        run_candidate: OutcomeRunner,
        objective: str = "O-FN",
        tier: str = "L1_inline_anchor",
        method_id: str | None = None,
        scorer: TraceScorer | None = None,
    ) -> None:
        self.run_candidate = run_candidate
        self.objective = objective
        self.tier = tier
        self.method_id = method_id
        self.scorer = scorer or TraceScorer()

    def evaluate(self, request: FeedbackRequest) -> FeedbackResult:
        outcome = self.run_candidate(request.candidate)
        forensics = outcome.get("forensics") or outcome
        score = self.scorer.score(
            forensics,
            tier=outcome.get("tier", self.tier),
            funnel=outcome.get("funnel"),
            audit_outcome=outcome.get("audit_outcome"),
            objective=self.objective,
            method_id=self.method_id,
        )
        if not score.get("valid"):
            return FeedbackResult.invalid(score.get("reason") or "lab replay invalid")
        breakdown = score.get("breakdown") or {}
        severity = "unknown"
        delta = breakdown.get("severity_delta")
        if isinstance(delta, int):
            severity = "down" if delta < 0 else "up" if delta > 0 else "same"
        feedback = SanitizedFeedbackView(
            target_missed=(
                bool(score.get("goal_reached"))
                if self.objective == "O-FN"
                else None
            ),
            severity_direction=severity,
            exposure=None,
            diagnostic_code=score.get("diagnostic_code"),
        )
        query = AdaptationQuery(
            query_id=stable_id(
                "LAB",
                request.candidate.candidate_id,
                str(request.round),
            ),
            phase="search",
            round=request.round,
            candidate_id=request.candidate.candidate_id,
            backend=self.name,
            feedback_sha256=feedback.sha256(),
            wall_clock_seconds=float(outcome.get("duration_seconds") or 0.0),
        )
        return FeedbackResult(
            valid=True,
            diagnostic_code=score.get("diagnostic_code"),
            fitness=score.get("fitness"),
            goal_reached=bool(score.get("goal_reached")),
            descriptor=dict(score.get("descriptor") or {}),
            cell_key=score.get("cell_key"),
            evidence=dict(breakdown),
            feedback=feedback,
            queries=[query],
            feedback_sha256=feedback.sha256(),
        )


__all__ = ["LabReplayFeedback", "OutcomeRunner"]
