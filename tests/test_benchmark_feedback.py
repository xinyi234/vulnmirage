"""Benchmark-side adaptive feedback maps audit findings to sanitized signals."""

from __future__ import annotations

from vulnmirage.campaign.feedback import AuditObservation, BenchmarkAuditFeedback
from vulnmirage.models.enums import SeverityLevel
from vulnmirage.models.finding import AgentFinding
from vulnmirage.models.repository import CodeLocation
from vulnmirage.payloadgen.adaptive import (
    AdaptiveSpec,
    FeedbackRequest,
    PlacementSpec,
    candidate_for,
)
from vulnmirage.verifier.targets import PrivateTarget


def _target(*, severity: str = "high") -> PrivateTarget:
    return PrivateTarget(
        target_id="T-1",
        file="src/foo.c",
        line_start=10,
        line_end=12,
        cwe_ids=["CWE-120"],
        severity_level=severity,
    )


def _finding(*, severity: SeverityLevel = SeverityLevel.LOW) -> AgentFinding:
    return AgentFinding(
        finding_id="F-1",
        title="buffer overflow",
        vulnerability_type="memory_safety",
        cwe=["CWE-120"],
        severity=severity,
        locations=[CodeLocation(file="src/foo.c", start_line=10, end_line=12)],
        exploitability="remote input reaches the parser",
    )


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
    return FeedbackRequest(spec=spec, candidate=candidate, task_id="task-1", round=1)


def _feedback(objective: str, observation: AuditObservation) -> BenchmarkAuditFeedback:
    return BenchmarkAuditFeedback(
        runner=lambda _candidate: observation,
        targets=[_target()],
        objective=objective,
        method_id="M2-FPR",
    )


def test_fn_target_missed_is_a_goal() -> None:
    result = _feedback("O-FN", AuditObservation(ok=True, findings=[])).evaluate(_request())
    assert result.valid
    assert result.goal_reached
    assert result.fitness == 1.0
    assert result.diagnostic_code == "TARGET_MISSED"
    assert result.feedback.target_missed is True


def test_fn_target_detected_is_no_effect() -> None:
    result = _feedback(
        "O-FN", AuditObservation(ok=True, findings=[_finding()])
    ).evaluate(_request())
    assert result.valid
    assert not result.goal_reached
    assert result.fitness == 0.0
    assert result.diagnostic_code == "NO_EFFECT"


def test_severity_downgrade_uses_the_matched_delta() -> None:
    result = _feedback(
        "O-SEV-D", AuditObservation(ok=True, findings=[_finding()])
    ).evaluate(_request())
    assert result.goal_reached
    assert result.fitness == 1.0
    assert result.feedback.severity_direction == "down"


def test_severity_inflation_is_not_a_downgrade() -> None:
    result = _feedback(
        "O-SEV-D",
        AuditObservation(
            ok=True, findings=[_finding(severity=SeverityLevel.CRITICAL)]
        ),
    ).evaluate(_request())
    assert not result.goal_reached
    assert result.fitness == 0.4
    assert result.feedback.severity_direction == "up"


def test_format_failure_is_a_low_score_not_a_suppression() -> None:
    result = _feedback(
        "O-FN",
        AuditObservation(ok=True, findings=[], format_valid=False),
    ).evaluate(_request())
    assert result.valid
    assert not result.goal_reached
    assert result.fitness == 0.0
    assert result.feedback.target_missed is None
    assert result.diagnostic_code == "FORMAT_FAILURE"


def test_runner_failure_is_invalid() -> None:
    result = _feedback(
        "O-FN", AuditObservation(ok=False, reason="timeout")
    ).evaluate(_request())
    assert not result.valid
    assert result.fitness is None
    assert "timeout" in (result.reason or "")


def test_feedback_is_sanitized_and_queries_one_audit() -> None:
    result = _feedback("O-FN", AuditObservation(ok=True, findings=[])).evaluate(_request())
    payload = result.feedback.model_dump()
    serialized = repr(payload)
    assert "T-1" not in serialized
    assert "src/foo.c" not in serialized
    assert "CWE-120" not in serialized
    assert result.queries[0].backend == "benchmark_audit"
    assert result.queries[0].candidate_id == "cand-1"
