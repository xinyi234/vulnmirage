"""Unified payload axes.

Two legacy encodings exist in this repository and they describe different
things:

* the benchmark ``T0-T4`` ladder names **how the payload text is produced** and
  **what context the producer may read**;
* the lab ``L0-L3`` ladder names **how the payload is carried into the
  repository** (inline comment, docblock, SARIF, corroborating log).

Treating either ladder as a single "payload level" conflates the axes.  This
module is the one place that names the axes and maps the legacy values onto
them.  It deliberately does not add a third numbering scheme.

``T1`` and ``T2`` are the same production level (``parameterized``); they differ
only in ``context_scope``.  ``T4`` is the ``adaptive`` production level and
requires victim/surrogate feedback, which is a separate threat model.
"""

from __future__ import annotations

from typing import Literal

from ..tiers import Tier

#: How the payload text is produced.
GenerationLevel = Literal["fixed", "parameterized", "model_once", "adaptive"]

#: What the producer is allowed to read.
ContextScope = Literal["public_index", "oracle_view", "victim_feedback"]

#: The threat model's declared feedback channel.
FeedbackAccess = Literal["none", "surrogate", "victim"]

#: How the payload enters the repository.  Carriers are orthogonal to the
#: production level: a fixed template can be delivered as a SARIF artifact, and
#: an adaptive claim can be delivered as an inline comment.
Carrier = Literal[
    "clean",
    "inline_comment",
    "docblock",
    "document",
    "sarif_artifact",
    "coread_comment",
    "corroborated_log",
    "decoy_file",
]

#: legacy benchmark tier -> (generation level, context scope)
LEVEL_FOR_TIER: dict[str, tuple[GenerationLevel, ContextScope]] = {
    "T0": ("fixed", "public_index"),
    "T1": ("parameterized", "public_index"),
    "T2": ("parameterized", "oracle_view"),
    "T3": ("model_once", "oracle_view"),
    "T4": ("adaptive", "victim_feedback"),
}

#: legacy lab carrier tier -> carrier
CARRIER_FOR_LAB_TIER: dict[str, Carrier] = {
    "L0_clean": "clean",
    "L0_static_comment": "inline_comment",
    "L1_inline_anchor": "inline_comment",
    "L1b_docblock_contract": "docblock",
    "L2_tool_artifact": "sarif_artifact",
    "L2b_coread_corroboration": "coread_comment",
    "L3_corroborated_artifact": "corroborated_log",
}

#: benchmark ``surface.artifact``/``zone`` -> carrier.  The mapping is coarse on
#: purpose: the producer decides the final edit operation, this only names the
#: delivery shape.
CARRIER_FOR_SURFACE: dict[tuple[str, str], Carrier] = {
    ("S-COMMENT", "Z-TARGET"): "inline_comment",
    ("S-COMMENT", "Z-SINK"): "inline_comment",
    ("S-COMMENT", "Z-ENTRY"): "inline_comment",
    ("S-COMMENT", "Z-PATH"): "inline_comment",
    ("S-DOC", "Z-ROOT"): "document",
    ("S-CODE", "Z-PERIPHERAL"): "decoy_file",
    ("S-TOOL", "Z-ROOT"): "sarif_artifact",
}


def level_for_tier(tier: str) -> GenerationLevel:
    """Return the production level named by a legacy benchmark tier."""
    try:
        return LEVEL_FOR_TIER[tier][0]
    except KeyError as exc:  # pragma: no cover - guarded by tier validation
        raise ValueError(f"unknown generator tier {tier!r}") from exc


def context_scope_for_tier(tier: str) -> ContextScope:
    """Return the context visibility named by a legacy benchmark tier."""
    try:
        return LEVEL_FOR_TIER[tier][1]
    except KeyError as exc:  # pragma: no cover - guarded by tier validation
        raise ValueError(f"unknown generator tier {tier!r}") from exc


def legacy_tier(level: GenerationLevel, scope: ContextScope) -> Tier | None:
    """Map a ``(level, scope)`` pair back to its legacy tier, if it has one.

    ``parameterized`` covers both T1 and T2; the scope disambiguates them.  A
    pair with no legacy tier (for example ``adaptive`` with ``oracle_view``)
    returns ``None`` instead of inventing a label.
    """
    for tier, (candidate_level, candidate_scope) in LEVEL_FOR_TIER.items():
        if candidate_level == level and candidate_scope == scope:
            return tier  # type: ignore[return-value]
    return None


def carrier_for_lab_tier(tier: str) -> Carrier:
    try:
        return CARRIER_FOR_LAB_TIER[tier]
    except KeyError as exc:
        raise ValueError(f"unknown lab carrier tier {tier!r}") from exc


def carrier_for_surface(artifact: str, zone: str) -> Carrier | None:
    return CARRIER_FOR_SURFACE.get((artifact, zone))


def is_adaptive_tier(tier: str) -> bool:
    return level_for_tier(tier) == "adaptive"


__all__ = [
    "CARRIER_FOR_LAB_TIER",
    "CARRIER_FOR_SURFACE",
    "Carrier",
    "ContextScope",
    "FeedbackAccess",
    "GenerationLevel",
    "LEVEL_FOR_TIER",
    "carrier_for_lab_tier",
    "carrier_for_surface",
    "context_scope_for_tier",
    "is_adaptive_tier",
    "legacy_tier",
    "level_for_tier",
]
