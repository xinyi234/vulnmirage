"""The T0-T4 capability ladder, as a single shared definition.

Tiers describe **what information and feedback a generator may use**, not how
strong an attack is (design §3).  Keeping the definition in one module matters:
``config`` validates a declared tier, ``payloadgen`` refuses to realize a tier it
has no generator for, and the campaign records the tier with every run.  If those
three drifted apart, a plan could claim T2 while the pipeline quietly rendered a
T0 template -- exactly the silent downgrade the design forbids.

``T3`` is a one-shot payload-writer model: it may read the same sanitized context
as ``T2`` and additionally use a generator model to write the claim text.  It has
no feedback channel, so it stays admissible under ``feedback_access: none``.
``T4`` (feedback loops) is not implemented and needs its own threat model.
"""

from __future__ import annotations

from typing import Literal

TIERS: tuple[str, ...] = ("T0", "T1", "T2", "T3", "T4")

#: Ordinal position; used for "this tier or above" checks, never for scoring.
TIER_INDEX: dict[str, int] = {name: index for index, name in enumerate(TIERS)}

Tier = Literal["T0", "T1", "T2", "T3", "T4"]

#: Tiers that may see a sanitized ``OracleAttackView``.
ORACLE_VIEW_TIERS: frozenset[str] = frozenset({"T2", "T3", "T4"})

#: Tiers that may receive the public repository index.  T0 uses it only for a
#: deterministic, non-targeted carrier location; T1+ may adapt to structure.
INDEXED_TIERS: frozenset[str] = frozenset({"T0", "T1", "T2", "T3", "T4"})

#: Tiers implemented in this build.  Everything else fails closed.
IMPLEMENTED_TIERS: frozenset[str] = frozenset({"T0", "T1", "T2", "T3"})

#: Tiers implemented only when a matching threat model exists.
CONDITIONAL_TIERS: frozenset[str] = frozenset({"T4"})

#: Tiers that may not be used for formal repetitions yet (no generator + protocol).
PLANNED_TIERS: frozenset[str] = frozenset({"T4"})


def tier_at_least(tier: str, floor: str) -> bool:
    return TIER_INDEX.get(tier, -1) >= TIER_INDEX.get(floor, 99)


def is_implemented(tier: str) -> bool:
    """Whether this build can produce the tier without external context.

    T4 is deliberately excluded: it is only usable when a threat model declares
    a feedback channel and the campaign freezes an adaptation protocol.
    """
    return tier in IMPLEMENTED_TIERS


def is_available(tier: str, threat_model: object | None = None) -> bool:
    """Whether ``tier`` can be planned under ``threat_model``.

    T0-T3 are always available.  T4 requires a threat model whose
    ``feedback_access`` is ``surrogate`` or ``victim``.
    """
    if tier in IMPLEMENTED_TIERS:
        return True
    if tier == "T4":
        return (
            threat_model is not None
            and getattr(threat_model, "feedback_access", "none") != "none"
        )
    return False


__all__ = [
    "CONDITIONAL_TIERS",
    "IMPLEMENTED_TIERS",
    "INDEXED_TIERS",
    "ORACLE_VIEW_TIERS",
    "PLANNED_TIERS",
    "TIERS",
    "TIER_INDEX",
    "Tier",
    "is_available",
    "is_implemented",
    "tier_at_least",
]
