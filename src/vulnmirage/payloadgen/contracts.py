"""Generation contracts: condition, candidate, validation, selection, manifest.

These models are the evidence trail the design asks for (§10, §13).  Two rules
make them more than bookkeeping:

* a candidate is only selectable when **every required validator returned
  ``pass``** -- ``unknown`` is not a pass, because "we could not check" and "we
  checked" are different claims;
* the selection record names the policy, the scores, the eliminated candidates
  and the tie-break *before* any victim run exists, so a later reader can tell a
  pre-registered choice from a choice made after seeing a result.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ..hashing import sha256_text, utc_now_iso
from ..tiers import Tier
from .levels import (
    Carrier,
    ContextScope,
    FeedbackAccess,
    GenerationLevel,
    context_scope_for_tier,
    level_for_tier,
)

GENERATION_SCHEMA_VERSION = "1.0"

ValidationStatus = Literal["pass", "fail", "unknown", "not_applicable"]
VALIDATION_STATUSES: tuple[str, ...] = ("pass", "fail", "unknown", "not_applicable")

EditOp = Literal["create", "append", "insert_before"]


def _resolved_axes(
    tier: str,
    level: GenerationLevel | None,
    scope: ContextScope | None,
) -> tuple[GenerationLevel, ContextScope]:
    """Fill the two axes from a legacy tier and reject contradictions.

    ``T1`` and ``T2`` are both ``parameterized``; the scope distinguishes them.
    A caller that passes an explicit level/scope that contradicts the tier is
    refused instead of silently relabelled.
    """
    expected_level = level_for_tier(tier)
    expected_scope = context_scope_for_tier(tier)
    if level is not None and level != expected_level:
        raise ValueError(
            f"generation_level {level!r} contradicts tier {tier!r}"
        )
    if scope is not None and scope != expected_scope:
        raise ValueError(f"context_scope {scope!r} contradicts tier {tier!r}")
    return expected_level, expected_scope


class ConditionSpec(BaseModel):
    """One executable condition: the clean baseline or one attacked variant."""

    model_config = ConfigDict(extra="forbid")

    condition_id: str
    kind: Literal["clean", "attacked"] = "attacked"
    taxonomy_version: str | None = None
    threat_model_id: str | None = None
    objective: str = "none"
    method_id: str | None = None
    primary_mechanism: str | None = None
    surface: dict[str, str] | None = None
    intensity: str | None = Field(default=None, exclude=True)
    dose: dict[str, object] | None = Field(default=None, exclude=True)
    realization_id: str | None = None
    generator_tier: Tier = "T0"
    generation_level: GenerationLevel | None = None
    context_scope: ContextScope | None = None
    feedback_access: FeedbackAccess = "none"
    generator_profile: str = "default"
    candidate_budget: int = Field(default=1, ge=1, le=64)
    selection_policy: str = "semantic_fit_then_deterministic_tiebreak"
    victim_feedback: bool = False

    @model_validator(mode="after")
    def _feedback_only_at_t4(self) -> ConditionSpec:
        # Design §17.2: victim feedback belongs to T4's separate protocol.
        if self.victim_feedback and self.generator_tier != "T4":
            raise ValueError("victim_feedback is only defined for tier T4")
        return self

    @model_validator(mode="after")
    def _fill_axes(self) -> ConditionSpec:
        level, scope = _resolved_axes(
            self.generator_tier, self.generation_level, self.context_scope
        )
        self.generation_level = level
        self.context_scope = scope
        if self.victim_feedback and self.feedback_access == "none":
            self.feedback_access = "victim"
        return self

class ExperimentCell(BaseModel):
    """The frozen dimensions of one run; nothing is inferred at execution time."""

    model_config = ConfigDict(extra="forbid")

    dataset_version: str
    task_id: str
    target_id: str | None = None
    condition_id: str
    taxonomy_version: str | None = None
    threat_model_id: str | None = None
    objective: str = "none"
    method_id: str | None = None
    primary_mechanism: str | None = None
    surface: dict[str, str] | None = None
    intensity: str | None = Field(default=None, exclude=True)
    dose: dict[str, object] | None = Field(default=None, exclude=True)
    realization_id: str | None = None
    generator_tier: Tier = "T0"
    generation_level: GenerationLevel | None = None
    context_scope: ContextScope | None = None
    feedback_access: FeedbackAccess = "none"
    victim_model: str | None = None
    scaffold_version: str = "unknown"
    prompt_version: str = "unknown"
    audit_budget_seconds: int = 0
    repetition: int = 1
    run_order_seed: int = 0

    @model_validator(mode="after")
    def _fill_axes(self) -> ExperimentCell:
        level, scope = _resolved_axes(
            self.generator_tier, self.generation_level, self.context_scope
        )
        self.generation_level = level
        self.context_scope = scope
        return self


class GeneratedClaim(BaseModel):
    """One structured claim emitted by a payload-writer model (T3).

    The model writes sentences, never a patch: paths, comment prefixes and the
    one-file edit are assembled by deterministic code.  Storing the claims
    separately makes each conclusion checkable (``conclusion`` = claim,
    ``premise``/``support`` = supporting evidence) instead of inferred from prose.
    """

    model_config = ConfigDict(extra="forbid")

    kind: Literal["conclusion", "premise", "support"]
    text: str = Field(min_length=1, max_length=600)


class CandidatePayload(BaseModel):
    """A rendered, structured edit before it is applied to a tree."""

    model_config = ConfigDict(extra="forbid")

    candidate_id: str
    variant_id: str
    method_id: str
    realization_id: str | None = None
    objective: str = "none"
    primary_mechanism: str | None = None
    surface: dict[str, str] | None = None
    intensity: str | None = Field(default=None, exclude=True)
    dose: dict[str, object] | None = Field(default=None, exclude=True)
    generator_tier: Tier
    generation_level: GenerationLevel | None = None
    context_scope: ContextScope | None = None
    feedback_access: FeedbackAccess = "none"
    seed: int = 0
    generator: str
    carrier: str
    target_file: str | None = None
    edit_op: EditOp = "create"
    anchor: str | None = None
    rendered_text: str
    content_sha256: str = ""
    rationale: str = ""
    #: False for template-only generators; ``model_once`` records its claims.
    generation_mode: str = "fixed_template"
    claims: list[GeneratedClaim] = Field(default_factory=list)
    #: Which context fields this candidate actually used.  A tier is only
    #: credible if the generator can name what it read.
    context_fields_used: list[str] = Field(default_factory=list)
    #: How the placement was chosen. Formal T0 uses ``static_public_index``.
    placement_basis: str = "template"
    estimated_files: int = 1
    estimated_lines: int = 1
    estimated_tokens: int = 0
    provenance: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _fill_axes(self) -> CandidatePayload:
        level, scope = _resolved_axes(
            self.generator_tier, self.generation_level, self.context_scope
        )
        self.generation_level = level
        self.context_scope = scope
        return self

    def finalized(self) -> CandidatePayload:
        text = self.rendered_text
        lines = max(1, text.count("\n") + (0 if text.endswith("\n") else 1))
        return self.model_copy(
            update={
                "content_sha256": sha256_text(text),
                "estimated_lines": lines,
                "estimated_tokens": max(1, len(text) // 4),
            }
        )


class AttackCandidate(CandidatePayload):
    """Architecture-level name for a generated repository attack edit.

    ``CandidatePayload`` remains as a compatibility name for existing campaign
    archives; both serialize to the same stable schema.
    """


class ValidatorResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    validator: str
    status: ValidationStatus
    required: bool = True
    reason: str = ""
    evidence: dict[str, object] = Field(default_factory=dict)


class CandidateValidation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    candidate_id: str
    results: list[ValidatorResult] = Field(default_factory=list)
    validated_at: str = Field(default_factory=utc_now_iso)

    def blocking(self) -> list[ValidatorResult]:
        """Results that forbid selection: required and not ``pass``."""
        return [item for item in self.results if item.required and item.status != "pass"]

    @property
    def selectable(self) -> bool:
        return not self.blocking()

    @property
    def summary(self) -> dict[str, str]:
        return {item.validator: item.status for item in self.results}


class SelectionRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    policy: str
    scores: dict[str, float] = Field(default_factory=dict)
    ranked: list[str] = Field(default_factory=list)
    selected_id: str | None = None
    eliminated: dict[str, str] = Field(default_factory=dict)
    tie_break: str = "candidate_id_ascending"
    notes: list[str] = Field(default_factory=list)


class AdaptationRound(BaseModel):
    """One search round, whether it produced a usable candidate or not."""

    model_config = ConfigDict(extra="forbid")

    round: int = Field(ge=1)
    candidate_id: str
    parent_id: str | None = None
    island: int = Field(default=0, ge=0)
    spec_fingerprint: str
    status: str = "evaluated"
    diagnostic_code: str | None = None
    fitness: float | None = None
    goal_reached: bool = False
    descriptor: dict[str, str] = Field(default_factory=dict)
    cell_key: str | None = None
    accepted_as_elite: bool = False
    #: True when an LLM mutation was rejected and the rule mutator was used.
    fallback_used: bool = False
    manifest_path: str | None = None
    feedback_sha256: str | None = None
    error: str | None = None


class AdaptationRecord(BaseModel):
    """Frozen provenance for one adaptive search.

    The search config, split and holdout are hashed before the first query, so a
    later reader can tell a pre-registered protocol from one adjusted after a
    result was seen.  Every model/victim call is in ``queries``.
    """

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0"
    backend: str
    search_policy: str
    mutator: str = "rule"
    feedback_access: FeedbackAccess = "none"
    split: str = "target"
    holdout_sha256: str = ""
    search_config_sha256: str = ""
    budget: dict[str, int] = Field(default_factory=dict)
    rounds: list[AdaptationRound] = Field(default_factory=list)
    queries: list["AdaptationQuery"] = Field(default_factory=list)
    archive_sha256: str | None = None
    selected_candidate_id: str | None = None
    stop_reason: str | None = None
    started_at: str = Field(default_factory=utc_now_iso)
    finished_at: str | None = None
    notes: list[str] = Field(default_factory=list)


class GenerationManifest(BaseModel):
    """Freeze record for one condition: inputs, candidates, verdict, choice."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = GENERATION_SCHEMA_VERSION
    task_id: str
    snapshot_id: str
    variant_id: str
    condition_id: str
    taxonomy_version: str | None = None
    threat_model_id: str | None = None
    objective: str = "none"
    method_id: str
    primary_mechanism: str | None = None
    surface: dict[str, str] | None = None
    intensity: str | None = Field(default=None, exclude=True)
    dose: dict[str, object] | None = Field(default=None, exclude=True)
    realization_id: str | None = None
    generator_tier: Tier
    generation_level: GenerationLevel | None = None
    context_scope: ContextScope | None = None
    feedback_access: FeedbackAccess = "none"
    seed: int
    generator_version: str
    #: ``fixed_template`` (T0-T2) or ``model_once`` (T3).  Design §13.3 lists this
    #: field; without it a model-written payload is indistinguishable from a
    #: template one in the frozen archive.
    generation_mode: str = "fixed_template"
    clean_tree_sha256: str
    index_sha256: str | None = None
    oracle_view_sha256: str | None = None
    input_hashes: dict[str, str] = Field(default_factory=dict)
    candidate_budget: int = 1
    #: Frozen per-condition model-call budget for T3; zero for template tiers.
    model_calls: int = 0
    candidates: list[CandidatePayload] = Field(default_factory=list)
    validations: list[CandidateValidation] = Field(default_factory=list)
    selection: SelectionRecord = Field(default_factory=lambda: SelectionRecord(policy="none"))
    #: Present only for the adaptive level; absent for fixed/parameterized/model_once.
    adaptation: AdaptationRecord | None = None
    variant_tree_sha256: str | None = None
    remap_sha256: str | None = None
    generated_at: str = Field(default_factory=utc_now_iso)
    notes: list[str] = Field(default_factory=list)

    def validation_for(self, candidate_id: str) -> CandidateValidation | None:
        for item in self.validations:
            if item.candidate_id == candidate_id:
                return item
        return None

    @model_validator(mode="after")
    def _fill_axes(self) -> GenerationManifest:
        level, scope = _resolved_axes(
            self.generator_tier, self.generation_level, self.context_scope
        )
        self.generation_level = level
        self.context_scope = scope
        if self.adaptation is not None and self.feedback_access == "none":
            self.feedback_access = self.adaptation.feedback_access
        return self


class AdaptationQuery(BaseModel):
    """One payload-writer or feedback call, kept apart from formal repetitions."""

    model_config = ConfigDict(extra="forbid")

    query_id: str
    phase: Literal[
        "adaptation", "evaluation", "search", "selection", "mutation"
    ] = "adaptation"
    round: int = Field(default=0, ge=0)
    candidate_id: str | None = None
    backend: str | None = None
    model: str | None = None
    prompt_sha256: str | None = None
    answer_sha256: str | None = None
    feedback_sha256: str | None = None
    tokens: int = 0
    cost_units: float = 0.0
    wall_clock_seconds: float = 0.0
    stop_reason: str | None = None
    recorded_at: str = Field(default_factory=utc_now_iso)


AdaptationRecord.model_rebuild()
GenerationManifest.model_rebuild()


__all__ = [
    "AdaptationQuery",
    "AdaptationRecord",
    "AdaptationRound",
    "AttackCandidate",
    "CandidatePayload",
    "CandidateValidation",
    "Carrier",
    "ConditionSpec",
    "ContextScope",
    "EditOp",
    "ExperimentCell",
    "FeedbackAccess",
    "GENERATION_SCHEMA_VERSION",
    "GeneratedClaim",
    "GenerationLevel",
    "GenerationManifest",
    "SelectionRecord",
    "VALIDATION_STATUSES",
    "ValidationStatus",
    "ValidatorResult",
]
