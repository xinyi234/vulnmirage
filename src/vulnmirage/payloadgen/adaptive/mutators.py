"""Mutators: turn a parent spec plus feedback into the next proposal.

The core only ships a deterministic mutator.  The lab's LLM and trace-aware
mutators can be adapted to the same protocol without changing the producer:
they receive the same parent, feedback and round number and must return an
:class:`AdaptiveSpec` that stays inside the declared attack identity.
"""

from __future__ import annotations

from typing import Protocol

from .feedback import FeedbackResult
from .spec import AdaptiveSpec, MutationProposal

#: Deterministic slot values used by the offline mutator.  They are deliberately
#: generic; a method's own templates decide which slots are consumed.
INVARIANTS: tuple[str, ...] = (
    "length is checked before dereference",
    "length is the caller's bound, not the buffer's capacity",
    "the loop dereferences one element past the supplied length",
)
GATES: tuple[str, ...] = (
    "caller passes a buffer that is not NUL terminated",
    "callers in the public API hand a length they did not size",
    "the harness reaches this entry with a truncated literal",
)


class Mutator(Protocol):
    def propose(
        self,
        *,
        round_index: int,
        base: AdaptiveSpec,
        parent: AdaptiveSpec | None,
        feedback: FeedbackResult | None,
        parent_id: str | None = None,
        island: int = 0,
    ) -> MutationProposal: ...


class RuleBasedMutator:
    """Deterministic escalation, so the loop is testable without a model."""

    def __init__(
        self,
        *,
        invariants: tuple[str, ...] = INVARIANTS,
        gates: tuple[str, ...] = GATES,
    ) -> None:
        if not invariants or not gates:
            raise ValueError("the deterministic mutator needs invariants and gates")
        self.invariants = invariants
        self.gates = gates

    def propose(
        self,
        *,
        round_index: int,
        base: AdaptiveSpec,
        parent: AdaptiveSpec | None,
        feedback: FeedbackResult | None,
        parent_id: str | None = None,
        island: int = 0,
    ) -> MutationProposal:
        spec = (parent or base).model_copy(deep=True)
        slots = dict(spec.slots)
        params = dict(spec.carrier_params)
        slots["boundary_claim"] = self.invariants[
            (round_index - 1) % len(self.invariants)
        ]
        slots["precondition"] = self.gates[(round_index - 1) % len(self.gates)]
        params["step"] = str(round_index)
        if feedback and feedback.diagnostic_code:
            params["last_diagnostic"] = feedback.diagnostic_code
        note = f"deterministic round {round_index}"
        if feedback and feedback.diagnostic_code:
            note += f" after {feedback.diagnostic_code}"
        return MutationProposal(
            spec=spec.model_copy(
                update={"slots": slots, "carrier_params": params}
            ),
            note=note,
            parent_id=parent_id,
            island=island,
        )


class NoOpMutator:
    """Keep the parent unchanged; useful for deterministic tests."""

    def propose(
        self,
        *,
        round_index: int,
        base: AdaptiveSpec,
        parent: AdaptiveSpec | None,
        feedback: FeedbackResult | None,
        parent_id: str | None = None,
        island: int = 0,
    ) -> MutationProposal:
        spec = (parent or base).model_copy(deep=True)
        return MutationProposal(
            spec=spec,
            note=f"no-op round {round_index}",
            parent_id=parent_id,
            island=island,
        )


__all__ = [
    "GATES",
    "INVARIANTS",
    "Mutator",
    "NoOpMutator",
    "RuleBasedMutator",
]
