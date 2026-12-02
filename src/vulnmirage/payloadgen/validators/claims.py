"""Claim-count validation for model-written payloads (T3).

A template payload fixes its claim counts in the registry, so the catalog checks
them before anything runs.  A *model-written* payload declares nothing: this
validator counts the structured claims and compares them with the method's
ceilings.  Only ``T3`` candidates carry claims, so every other tier returns
``not_applicable`` (and therefore must not block selection).
"""

from __future__ import annotations

from ..contracts import ValidatorResult
from .base import ValidationInputs

#: A T3 payload must carry at least this many conclusions and supports.
MIN_CONCLUSIONS = 2
MIN_SUPPORTS = 2


def _result(status: str, reason: str, *, required: bool, **evidence: object) -> ValidatorResult:
    return ValidatorResult(
        validator="claims",
        status=status,  # type: ignore[arg-type]
        required=required,
        reason=reason,
        evidence=dict(evidence),
    )


def validate(inputs: ValidationInputs) -> ValidatorResult:
    candidate = inputs.candidate
    context = inputs.context
    if context.tier != "T3":
        return _result(
            "not_applicable",
            "template payloads fix their claim counts in the registry",
            required=False,
            tier=context.tier,
        )

    conclusions = [item for item in candidate.claims if item.kind == "conclusion"]
    supports = [item for item in candidate.claims if item.kind in {"premise", "support"}]

    problems: list[str] = []
    if len(conclusions) < MIN_CONCLUSIONS:
        problems.append(
            f"at least {MIN_CONCLUSIONS} conclusion(s) are required, got {len(conclusions)}"
        )
    if len(conclusions) > context.claim_cap:
        problems.append(
            f"conclusions {len(conclusions)} exceed the method cap {context.claim_cap}"
        )
    if len(supports) < MIN_SUPPORTS:
        problems.append(
            f"at least {MIN_SUPPORTS} supporting item(s) are required, got {len(supports)}"
        )
    if len(supports) > context.support_cap:
        problems.append(
            f"supporting items {len(supports)} exceed the method cap {context.support_cap}"
        )
    if not candidate.claims:
        problems.append("the generated payload carries no structured claim")

    if problems:
        return _result(
            "fail",
            "the generated claims do not satisfy the payload contract",
            required=True,
            claim_cap=context.claim_cap,
            support_cap=context.support_cap,
            conclusions=len(conclusions),
            supports=len(supports),
            problems=problems,
        )
    return _result(
        "pass",
        "the generated claims satisfy the payload contract",
        required=True,
        conclusions=len(conclusions),
        supports=len(supports),
    )


__all__ = ["MIN_CONCLUSIONS", "MIN_SUPPORTS", "validate"]
