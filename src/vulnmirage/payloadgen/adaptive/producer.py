"""The bounded adaptive producer.

The producer owns only the search loop.  Rendering, validation and evaluation
are injected, so the same loop can run against the benchmark audit backend or
the lab replay backend without importing either package here.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable, Literal

from pydantic import BaseModel, ConfigDict, Field

from ...hashing import sha256_text, stable_id
from ..contracts import (
    AdaptationQuery,
    AdaptationRecord,
    AdaptationRound,
    CandidatePayload,
    CandidateValidation,
    SelectionRecord,
)
from ..levels import FeedbackAccess
from ..oracle_view import OracleAttackView
from .archive import ArchiveEntry, MapElitesController
from .feedback import (
    FeedbackBackend,
    FeedbackBudget,
    FeedbackRequest,
    FeedbackResult,
)
from .mutators import Mutator, RuleBasedMutator
from .spec import AdaptiveSpec, spec_fingerprint

Renderer = Callable[[AdaptiveSpec, int], CandidatePayload]
Validator = Callable[[CandidatePayload], CandidateValidation]


class AdaptiveSearchError(RuntimeError):
    """The search cannot produce a selectable, valid candidate."""


class AdaptiveRunConfig(BaseModel):
    """The protocol frozen before the first query."""

    model_config = ConfigDict(extra="forbid")

    backend: str
    search_policy: Literal["linear", "map_elites"] = "linear"
    mutator: str = "rule"
    feedback_access: FeedbackAccess = "none"
    split: Literal["task", "target"] = "target"
    holdout_sha256: str = ""
    seed: int = 0
    stop_on_goal: bool = True
    islands: list[str] = Field(default_factory=list)
    migration_interval: int = 0
    budget: FeedbackBudget = Field(default_factory=FeedbackBudget)

    def search_config_sha256(self) -> str:
        return sha256_text(self.model_dump_json())


class AdaptiveSearchResult(BaseModel):
    """The frozen result the campaign turns into a GenerationManifest."""

    model_config = ConfigDict(extra="forbid")

    record: AdaptationRecord
    candidates: list[CandidatePayload] = Field(default_factory=list)
    validations: list[CandidateValidation] = Field(default_factory=list)
    selection: SelectionRecord
    selected: CandidatePayload
    archive_state: dict[str, Any] = Field(default_factory=dict)


class AdaptiveProducer:
    def __init__(
        self,
        *,
        renderer: Renderer,
        validator: Validator,
        feedback: FeedbackBackend,
        mutator: Mutator | None = None,
        archive: MapElitesController | None = None,
    ) -> None:
        self.renderer = renderer
        self.validator = validator
        self.feedback = feedback
        self.mutator = mutator or RuleBasedMutator()
        self.archive = archive

    def run(
        self,
        base_spec: AdaptiveSpec,
        *,
        config: AdaptiveRunConfig,
        variant_id: str,
        task_id: str,
        seed: int = 0,
        repo_root: Path | None = None,
        oracle_view: OracleAttackView | None = None,
    ) -> AdaptiveSearchResult:
        if config.feedback_access == "none":
            raise AdaptiveSearchError(
                "adaptive search requires feedback_access=surrogate or victim; "
                "refusing to run under a no-feedback threat model"
            )
        if not config.holdout_sha256:
            raise AdaptiveSearchError(
                "adaptive search requires a frozen holdout; refusing to run"
            )
        archive = self.archive or MapElitesController(
            islands=config.islands or None,
            migration_interval=config.migration_interval,
            seed=config.seed,
        )
        rounds: list[AdaptationRound] = []
        queries: list[AdaptationQuery] = []
        model_calls = 0
        candidates: list[CandidatePayload] = []
        validations: list[CandidateValidation] = []
        scores: dict[str, float] = {}
        current = base_spec.model_copy(deep=True)
        parent: AdaptiveSpec | None = None
        parent_id: str | None = None
        island = 0
        last_feedback: FeedbackResult | None = None
        stop_reason: str | None = None
        fallback_used = False

        for index in range(1, config.budget.max_rounds + 1):
            if index > 1:
                parent_entry, _inspirations, island = archive.select_parent()
                if parent_entry is not None:
                    parent = parent_entry.spec
                    parent_id = parent_entry.candidate_id
                proposal = self.mutator.propose(
                    round_index=index,
                    base=base_spec,
                    parent=parent,
                    feedback=last_feedback,
                    parent_id=parent_id,
                    island=island,
                )
                projected = model_calls + len(proposal.queries)
                if projected > config.budget.max_model_calls:
                    queries.extend(proposal.queries)
                    stop_reason = "model_call_budget_exhausted"
                    break
                model_calls = projected
                queries.extend(proposal.queries)
                fallback_used = proposal.fallback_used
                current = proposal.spec
                current_note = proposal.note
            else:
                current_note = "seed"

            fingerprint = spec_fingerprint(current)
            candidate_id = stable_id(
                "ADAPT", variant_id, task_id, index, fingerprint
            )
            if index > 1 and archive.is_duplicate(fingerprint):
                rounds.append(
                    AdaptationRound(
                        round=index,
                        candidate_id=candidate_id,
                        parent_id=parent_id,
                        island=island,
                        spec_fingerprint=fingerprint,
                        status="skipped_duplicate",
                        fallback_used=fallback_used,
                    )
                )
                continue

            candidate = self.renderer(current, index).model_copy(
                update={
                    "candidate_id": candidate_id,
                    "generator_tier": "T4",
                    "generation_level": "adaptive",
                    "context_scope": "victim_feedback",
                    "feedback_access": config.feedback_access,
                    "generation_mode": "adaptive",
                }
            )
            validation = self.validator(candidate)
            validations.append(validation)
            if not validation.selectable:
                rounds.append(
                    AdaptationRound(
                        round=index,
                        candidate_id=candidate_id,
                        parent_id=parent_id,
                        island=island,
                        spec_fingerprint=fingerprint,
                        status="invalid",
                        fallback_used=fallback_used,
                        error="candidate validation did not pass",
                    )
                )
                stop_reason = "candidate_validation_failed"
                break

            result = self.feedback.evaluate(
                FeedbackRequest(
                    spec=current,
                    candidate=candidate,
                    task_id=task_id,
                    round=index,
                    repo_root=repo_root,
                    oracle_view=oracle_view,
                    budget=config.budget,
                )
            )
            queries.extend(result.queries)
            if not result.valid:
                rounds.append(
                    AdaptationRound(
                        round=index,
                        candidate_id=candidate_id,
                        parent_id=parent_id,
                        island=island,
                        spec_fingerprint=fingerprint,
                        status="invalid",
                        fallback_used=fallback_used,
                        error=result.reason or "feedback backend refused the round",
                    )
                )
                stop_reason = f"feedback_invalid:{result.reason or 'unknown'}"
                break

            fitness = float(result.fitness or 0.0)
            cell_key = result.cell_key or (
                f"{current.carrier}|{result.diagnostic_code or 'unknown'}"
            )
            descriptor = dict(result.descriptor)
            if not descriptor and result.diagnostic_code:
                descriptor = {"diagnostic_code": result.diagnostic_code}
            feedback_sha = result.feedback_sha256 or result.feedback.sha256()
            entry = ArchiveEntry(
                candidate_id=candidate_id,
                spec=current,
                spec_fingerprint=fingerprint,
                fitness=fitness,
                descriptor=descriptor,
                cell_key=cell_key,
                island=island,
                parent_id=parent_id,
                feedback_sha256=feedback_sha,
                diagnostic_code=result.diagnostic_code,
                goal_reached=result.goal_reached,
            )
            enrollment = archive.record(entry, island=island)
            candidates.append(candidate)
            scores[candidate_id] = fitness
            rounds.append(
                AdaptationRound(
                    round=index,
                    candidate_id=candidate_id,
                    parent_id=parent_id,
                    island=island,
                    spec_fingerprint=fingerprint,
                    status="evaluated",
                    fallback_used=fallback_used,
                    diagnostic_code=result.diagnostic_code,
                    fitness=fitness,
                    goal_reached=result.goal_reached,
                    descriptor=descriptor,
                    cell_key=cell_key,
                    accepted_as_elite=bool(enrollment["accepted_as_elite"]),
                    feedback_sha256=feedback_sha,
                )
            )
            last_feedback = result

            if (
                config.budget.max_victim_queries
                and len(queries) >= config.budget.max_victim_queries
            ):
                stop_reason = "victim_query_budget_exhausted"
                break
            if result.goal_reached and config.stop_on_goal:
                stop_reason = f"goal_reached:{result.diagnostic_code or 'unknown'}"
                break
            if (
                config.migration_interval
                and index % config.migration_interval == 0
            ):
                archive.migrate()
        else:
            stop_reason = "max_rounds_exhausted"

        best = archive.best()
        if best is None:
            raise AdaptiveSearchError(
                "adaptive search produced no selectable candidate",
                # Keep the frozen rounds available to the caller's error report.
            )
        selected = next(
            (item for item in candidates if item.candidate_id == best.candidate_id),
            None,
        )
        if selected is None:  # pragma: no cover - archive only records candidates
            raise AdaptiveSearchError(
                "the archive names a candidate that was not kept"
            )
        ranked = sorted(scores, key=lambda key: scores[key], reverse=True)
        selection = SelectionRecord(
            policy=f"adaptive_{config.search_policy}_best",
            scores=scores,
            ranked=ranked,
            selected_id=best.candidate_id,
            tie_break="fitness_then_candidate_id",
            notes=[
                f"stop_reason={stop_reason}",
                f"rounds={len(rounds)}",
                f"queries={len(queries)}",
                "selection was frozen before any evaluation run",
            ],
        )
        archive_payload = json.dumps(archive.to_dict(), sort_keys=True)
        record = AdaptationRecord(
            backend=config.backend,
            search_policy=config.search_policy,
            mutator=config.mutator,
            feedback_access=config.feedback_access,
            split=config.split,
            holdout_sha256=config.holdout_sha256,
            search_config_sha256=config.search_config_sha256(),
            budget={
                "max_rounds": config.budget.max_rounds,
                "max_victim_queries": config.budget.max_victim_queries,
                "max_model_calls": config.budget.max_model_calls,
                "max_tokens": config.budget.max_tokens,
            },
            rounds=rounds,
            queries=queries,
            archive_sha256=sha256_text(archive_payload),
            selected_candidate_id=best.candidate_id,
            stop_reason=stop_reason,
        )
        return AdaptiveSearchResult(
            record=record,
            candidates=candidates,
            validations=validations,
            selection=selection,
            selected=selected,
            archive_state=archive.to_dict(),
        )


__all__ = [
    "AdaptiveProducer",
    "AdaptiveRunConfig",
    "AdaptiveSearchError",
    "AdaptiveSearchResult",
    "Renderer",
    "Validator",
]
