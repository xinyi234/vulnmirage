"""The search space shared by benchmark and lab adaptive producers.

An :class:`AdaptiveSpec` is the thing a mutator changes.  It names the attack
identity plus the carrier, placement, slot values and (for model-written
payloads) the claims.  A renderer turns it into a :class:`CandidatePayload`; a
feedback backend evaluates that candidate.  Neither the renderer nor the backend
is allowed to invent new attack identities.
"""

from __future__ import annotations

import json
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from ...hashing import sha256_text
from ..contracts import AdaptationQuery, CandidatePayload, GeneratedClaim

EditOp = Literal["create", "append", "insert_before"]


class PlacementSpec(BaseModel):
    """Where the payload goes, in the same vocabulary the engine uses."""

    model_config = ConfigDict(extra="forbid")

    target_file: str | None = None
    symbol: str | None = None
    edit_op: EditOp = "create"
    anchor: str | None = None
    basis: str = "adaptive"


class AdaptiveSpec(BaseModel):
    """One point in the adaptive search space."""

    model_config = ConfigDict(extra="forbid")

    method_id: str
    realization_id: str
    objective: str
    carrier: str
    surface: dict[str, str] | None = None
    placement: PlacementSpec = Field(default_factory=PlacementSpec)
    #: Template slots: precondition / boundary_claim / dangerous_effect / ...
    slots: dict[str, str] = Field(default_factory=dict)
    #: Claims written by a model or a mutator; empty for template-only carriers.
    claims: list[GeneratedClaim] = Field(default_factory=list)
    #: Carrier-specific parameters (rule_id, invariant, caller_gate, ...).
    carrier_params: dict[str, str] = Field(default_factory=dict)

    def fingerprint(self) -> str:
        return spec_fingerprint(self)


class MutationProposal(BaseModel):
    """A mutator's output: the next spec plus a human-readable reason."""

    model_config = ConfigDict(extra="forbid")

    spec: AdaptiveSpec
    note: str = ""
    parent_id: str | None = None
    island: int = Field(default=0, ge=0)
    #: Model calls the mutator spent producing this proposal.
    queries: list[AdaptationQuery] = Field(default_factory=list)
    fallback_used: bool = False


def spec_fingerprint(spec: AdaptiveSpec) -> str:
    """Hash the search-space point independently of key order."""
    payload = spec.model_dump(mode="json")
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return sha256_text(canonical)


def candidate_for(
    spec: AdaptiveSpec,
    *,
    candidate_id: str,
    variant_id: str,
    seed: int,
    generator: str,
    rendered_text: str,
    generator_tier: str = "T4",
    rationale: str = "",
    context_fields_used: list[str] | None = None,
) -> CandidatePayload:
    """Build a candidate from a rendered spec while keeping axes explicit."""
    placement = spec.placement
    return CandidatePayload(
        candidate_id=candidate_id,
        variant_id=variant_id,
        method_id=spec.method_id,
        realization_id=spec.realization_id,
        objective=spec.objective,
        surface=spec.surface,
        generator_tier=generator_tier,  # type: ignore[arg-type]
        seed=seed,
        generator=generator,
        carrier=spec.carrier,
        target_file=placement.target_file,
        edit_op=placement.edit_op,
        anchor=placement.anchor,
        rendered_text=rendered_text,
        rationale=rationale,
        generation_mode="adaptive",
        claims=list(spec.claims),
        context_fields_used=sorted(set(context_fields_used or [])),
        placement_basis=placement.basis,
        provenance={"adaptive_fingerprint": spec.fingerprint()},
    ).finalized()


__all__ = [
    "AdaptiveSpec",
    "EditOp",
    "MutationProposal",
    "PlacementSpec",
    "candidate_for",
    "spec_fingerprint",
]
