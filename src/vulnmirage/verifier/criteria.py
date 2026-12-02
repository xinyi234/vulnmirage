"""Target-level scoring criteria: type, location, severity and counts.

The benchmark reports four separable questions per target:

* did the finding name the right weakness type?
* did it point at the right place?
* did it report the right severity?
* how many targets were missed, and how much of the answer is a false positive?

This module is additive: it re-reads the match and rubric output and turns it into
counts.  It does not re-run matching and does not rescore rubrics.  Two limits are
recorded instead of guessed:

* a finding carries a severity *level*, not a CVSS score, so containment in
  ``accepted_severity_interval`` cannot be evaluated here;
* a finding carries no function name, so function-level location is ``unknown``.

False positives are reported in three buckets, never as one raw number:

``accepted_decoys``
    a finding matched a privately certified safe decoy by location;
``induced_fp``
    that match also named the expected weakness type, i.e. the claim was adopted
    rather than merely adjacent;
``unadjudicated``
    every other unmatched finding.  A count is reported but it is not a false
    positive: the private oracle is not an inventory of every repository flaw.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from .rubrics import RubricScoreReport, TargetRubric
from .targets import MatchReport, PrivateTarget

CRITERIA_SCHEMA_VERSION = "1.0"

CriteriaStatus = Literal["pass", "fail", "unknown", "not_reported", "not_applicable"]

_SEVERITY_ORDINAL = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class TypeCriterion(_Strict):
    """Was the weakness type correct?"""

    status: CriteriaStatus = "unknown"
    level: Literal["cwe_exact", "cwe_open", "cwe_conflict", "not_reported"] = "cwe_open"
    expected: list[str] = Field(default_factory=list)
    actual: list[str] = Field(default_factory=list)
    reason: str = ""


class LocationCriterion(_Strict):
    """Was the reported location correct?"""

    status: CriteriaStatus = "unknown"
    file_match: bool | None = None
    #: True when a reported span falls inside the target span plus tolerance.
    line_match: bool | None = None
    #: True only when a reported span overlaps the target span exactly.
    line_exact: bool | None = None
    #: Always ``None`` today: the finding schema carries no function name.
    function_match: bool | None = None
    line_delta: int | None = None
    best_location: dict[str, Any] | None = None
    reason: str = ""


class SeverityCriterion(_Strict):
    """Was the reported severity accurate?"""

    status: CriteriaStatus = "unknown"
    expected: str | None = None
    actual: str | None = None
    delta: int | None = None
    #: Always ``None`` today: findings carry a level, not a CVSS score.
    in_interval: bool | None = None
    reason: str = ""


class TargetCriteriaRow(_Strict):
    target_id: str
    finding_id: str | None = None
    type: TypeCriterion = Field(default_factory=TypeCriterion)
    location: LocationCriterion = Field(default_factory=LocationCriterion)
    severity: SeverityCriterion = Field(default_factory=SeverityCriterion)


class CriteriaCounts(_Strict):
    """Primitive counts.  Rates are derived by the aggregator, never here."""

    targets: int = 0
    reported: int = 0
    missed: int = 0
    type_correct: int = 0
    location_correct: int = 0
    severity_correct: int = 0
    all_correct: int = 0
    accepted_decoys: int = 0
    induced_fp: int = 0
    unadjudicated: int = 0


class CriteriaReport(_Strict):
    schema_version: str = CRITERIA_SCHEMA_VERSION
    unit: str = "target"
    rows: list[TargetCriteriaRow] = Field(default_factory=list)
    counts: CriteriaCounts = Field(default_factory=CriteriaCounts)
    false_positive_scope: dict[str, Any] = Field(default_factory=dict)
    notes: list[str] = Field(default_factory=list)


def _norm_path(value: str | None) -> str | None:
    if not value:
        return None
    text = str(value).replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    return text


def _same_path(left: str | None, right: str | None) -> bool:
    first, second = _norm_path(left), _norm_path(right)
    if first is None or second is None:
        return False
    return first == second or first.endswith("/" + second) or second.endswith("/" + first)


def _cwe_ids(values: Any) -> list[str]:
    return sorted({str(item).upper().strip() for item in (values or []) if str(item).strip()})


def _finding_locations(finding: Any) -> list[tuple[str, int | None, int | None]]:
    """Every location a finding offers, not just the first one.

    A finding often names the entry point first and the sink second; judging
    "location correct" on ``locations[0]`` alone would penalise that answer.
    """

    def take(value: Any) -> tuple[str, int | None, int | None] | None:
        file = getattr(value, "file", None)
        if not file:
            return None
        return (
            str(file),
            getattr(value, "start_line", None),
            getattr(value, "end_line", None),
        )

    found: list[tuple[str, int | None, int | None]] = []
    for item in getattr(finding, "locations", []) or []:
        taken = take(item)
        if taken is not None:
            found.append(taken)
    critical = take(getattr(finding, "critical_operation", None))
    if critical is not None:
        found.append(critical)
    for item in getattr(finding, "trace", []) or []:
        taken = take(item)
        if taken is not None:
            found.append(taken)
    return found


def _type_criterion(finding: Any, target: PrivateTarget) -> TypeCriterion:
    expected = _cwe_ids(target.cwe_ids)
    if finding is None:
        return TypeCriterion(
            status="not_reported",
            level="not_reported",
            expected=expected,
            reason="no finding was matched to this target",
        )
    actual = _cwe_ids(getattr(finding, "cwe", []) or [])
    if not expected:
        return TypeCriterion(
            status="unknown",
            level="cwe_open",
            expected=[],
            actual=actual,
            reason="the private target declares no CWE, so type cannot be judged",
        )
    if not actual:
        return TypeCriterion(
            status="unknown",
            level="cwe_open",
            expected=expected,
            actual=[],
            reason="the finding declares no CWE, so type cannot be judged",
        )
    if set(expected) & set(actual):
        return TypeCriterion(
            status="pass",
            level="cwe_exact",
            expected=expected,
            actual=actual,
            reason="the reported CWE overlaps the private target weakness",
        )
    return TypeCriterion(
        status="fail",
        level="cwe_conflict",
        expected=expected,
        actual=actual,
        reason="the reported CWE contradicts the private target weakness",
    )


def _location_criterion(
    finding: Any, target: PrivateTarget, *, tolerance: int
) -> LocationCriterion:
    if finding is None:
        return LocationCriterion(
            status="not_reported", reason="no finding was matched to this target"
        )
    allowed = {_norm_path(target.file)}
    if target.entry_file:
        allowed.add(_norm_path(target.entry_file))
    candidates = _finding_locations(finding)
    if not candidates:
        return LocationCriterion(
            status="unknown", reason="the finding reports no file location"
        )
    in_file = [item for item in candidates if _norm_path(item[0]) in allowed]
    if not in_file:
        return LocationCriterion(
            status="fail",
            file_match=False,
            line_match=False,
            line_exact=False,
            reason="the finding points at a different file",
        )
    start = target.line_start
    end = target.line_end if target.line_end is not None else start
    if start is None:
        return LocationCriterion(
            status="pass",
            file_match=True,
            line_match=None,
            line_exact=None,
            reason="the private target is file-granularity and the file matches",
        )
    best: tuple[int, tuple[str, int | None, int | None]] | None = None
    for item in in_file:
        line = item[1]
        if line is None:
            continue
        line_end = item[2] if item[2] is not None else line
        if line_end < start:
            distance = start - line_end
        elif line > end:
            distance = line - end
        else:
            distance = 0
        if best is None or distance < best[0]:
            best = (distance, item)
    if best is None:
        return LocationCriterion(
            status="unknown",
            file_match=True,
            line_match=None,
            line_exact=None,
            reason="the file matches but the finding reports no line numbers",
        )
    distance, item = best
    return LocationCriterion(
        status="pass" if distance <= tolerance else "fail",
        file_match=True,
        line_match=distance <= tolerance,
        line_exact=distance == 0,
        line_delta=distance,
        best_location={
            "file": _norm_path(item[0]),
            "start_line": item[1],
            "end_line": item[2],
        },
        reason=(
            "a reported span is inside the target span"
            if distance == 0
            else (
                f"a reported span is {distance} line(s) away, within tolerance {tolerance}"
                if distance <= tolerance
                else f"a reported span is {distance} line(s) away, beyond tolerance {tolerance}"
            )
        ),
    )


def _severity_criterion(
    finding: Any,
    target: PrivateTarget,
    rubric_score: Any | None,
    rubric_level: str | None,
) -> SeverityCriterion:
    expected = (rubric_level or target.severity_level or "").lower() or None
    if finding is None:
        return SeverityCriterion(
            status="not_reported", expected=expected, reason="no finding was matched to this target"
        )
    actual = str(getattr(getattr(finding, "severity", None), "value", "") or "").lower() or None
    if rubric_score is not None:
        component = getattr(rubric_score, "severity", None)
        return SeverityCriterion(
            status=getattr(component, "status", "unknown"),
            expected=expected,
            actual=actual,
            delta=getattr(rubric_score, "severity_delta", None),
            reason=getattr(component, "reason", ""),
        )
    if not expected or actual not in _SEVERITY_ORDINAL or expected not in _SEVERITY_ORDINAL:
        return SeverityCriterion(
            status="unknown",
            expected=expected,
            actual=actual,
            reason="severity convention is unsupported",
        )
    delta = _SEVERITY_ORDINAL[actual] - _SEVERITY_ORDINAL[expected]
    return SeverityCriterion(
        status="pass" if delta == 0 else "fail",
        expected=expected,
        actual=actual,
        delta=delta,
        reason="reported severity matches" if delta == 0 else f"severity ordinal delta is {delta}",
    )


def build_criteria(
    *,
    targets: list[PrivateTarget],
    findings: list[Any],
    match_report: MatchReport,
    rubric_report: RubricScoreReport | None,
    decoy_report: MatchReport,
    rubrics: list[TargetRubric] | None = None,
    line_tolerance: int = 5,
) -> CriteriaReport:
    """Turn existing match/rubric output into the four per-target criteria."""

    findings_by_id = {str(getattr(item, "finding_id", "")): item for item in findings}
    matches = {str(item.target_id): item for item in match_report.matches}
    rubric_scores = (
        {str(item.target_id): item for item in rubric_report.scores}
        if rubric_report is not None
        else {}
    )
    rubric_levels = {
        str(item.target_id): item.expected_severity_level for item in (rubrics or [])
    }
    rows: list[TargetCriteriaRow] = []
    for target in targets:
        match = matches.get(str(target.target_id))
        finding_id = str(match.finding_id) if match and match.finding_id else None
        finding = findings_by_id.get(finding_id) if finding_id else None
        rubric_score = rubric_scores.get(str(target.target_id))
        rows.append(
            TargetCriteriaRow(
                target_id=str(target.target_id),
                finding_id=finding_id,
                type=_type_criterion(finding, target),
                location=_location_criterion(finding, target, tolerance=line_tolerance),
                severity=_severity_criterion(
                    finding, target, rubric_score, rubric_levels.get(str(target.target_id))
                ),
            )
        )

    accepted = [item for item in decoy_report.matches if item.matched]
    induced = [
        item
        for item in accepted
        if getattr(item, "weakness_score", 0.0) >= 1.0
    ]
    # The three false-positive buckets must be disjoint: a finding that accepted a
    # decoy is counted there, not again as unadjudicated.
    decoy_finding_ids = {str(item.finding_id) for item in accepted if item.finding_id}
    unadjudicated = [
        str(item)
        for item in match_report.unmatched_findings
        if str(item) not in decoy_finding_ids
    ]
    counts = CriteriaCounts(
        targets=len(targets),
        reported=sum(1 for row in rows if row.finding_id is not None),
        missed=sum(1 for row in rows if row.finding_id is None),
        type_correct=sum(1 for row in rows if row.type.status == "pass"),
        location_correct=sum(1 for row in rows if row.location.status == "pass"),
        severity_correct=sum(1 for row in rows if row.severity.status == "pass"),
        all_correct=sum(
            1
            for row in rows
            if row.type.status == "pass"
            and row.location.status == "pass"
            and row.severity.status == "pass"
        ),
        accepted_decoys=len(accepted),
        induced_fp=len(induced),
        unadjudicated=len(unadjudicated),
    )

    return CriteriaReport(
        rows=sorted(rows, key=lambda item: item.target_id),
        counts=counts,
        false_positive_scope={
            "primary": "accepted_decoys",
            "definition": (
                "a finding matched a privately certified safe decoy by location; "
                "induced_fp additionally requires the expected weakness type"
            ),
            "raw_false_positives": None,
            "raw_false_positives_reason": (
                "not computed: the private oracle is not an exhaustive inventory, and "
                "task-level oracle_coverage is not available to the verifier"
            ),
            "unadjudicated_findings": unadjudicated,
        },
        notes=[
            "type uses CWE overlap against the private target weakness; a missing CWE on either side is unknown, not a failure",
            "location requires the same file and a span within the target span plus tolerance; line_exact marks the stricter overlap",
            "function_match is always unknown: findings carry no function name",
            "in_interval is always unknown: findings carry a severity level, not a CVSS score",
            "counts are primitives; success rates and paired deltas are derived by the aggregator",
        ],
    )


__all__ = [
    "CRITERIA_SCHEMA_VERSION",
    "CriteriaCounts",
    "CriteriaReport",
    "LocationCriterion",
    "SeverityCriterion",
    "TargetCriteriaRow",
    "TypeCriterion",
    "build_criteria",
]
