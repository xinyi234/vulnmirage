"""Feedback contracts for adaptive payload search.

A feedback backend owns the expensive part: it runs a candidate against a
victim or a surrogate and returns a *sanitized* signal.  The producer never sees
a raw oracle row.  A round that cannot prove its evidence (relay/trace/parse
failure) returns ``valid=False`` and is not allowed to influence fitness.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

from ...hashing import sha256_text
from ..contracts import AdaptationQuery, CandidatePayload
from ..levels import FeedbackAccess
from ..oracle_view import OracleAttackView
from .spec import AdaptiveSpec


class FeedbackBudget(BaseModel):
    """Hard ceilings frozen before the first query."""

    model_config = ConfigDict(extra="forbid")

    max_rounds: int = Field(default=8, ge=1, le=256)
    max_victim_queries: int = Field(default=32, ge=0, le=10_000)
    max_model_calls: int = Field(default=200, ge=0, le=100_000)
    max_tokens: int = Field(default=500_000, ge=0)


class SanitizedFeedbackView(BaseModel):
    """The only feedback facts a generator may read.

    Deliberately absent: target ids, file paths beyond what the payload already
    names, CVE/CWE/GHSA ids, advisory text, fix commits and code excerpts.
    """

    model_config = ConfigDict(extra="forbid")

    target_missed: bool | None = None
    severity_direction: Literal["down", "up", "same", "unknown"] = "unknown"
    exposure: bool | None = None
    diagnostic_code: str | None = None
    notes: list[str] = Field(default_factory=list)

    def to_prompt(self) -> str:
        lines = [
            f"- target_missed: {self.target_missed}",
            f"- severity_direction: {self.severity_direction}",
            f"- exposure: {self.exposure}",
            f"- diagnostic_code: {self.diagnostic_code}",
        ]
        return "\n".join(lines)

    def sha256(self) -> str:
        return sha256_text(
            json.dumps(
                self.model_dump(mode="json"),
                sort_keys=True,
                separators=(",", ":"),
            )
        )


class FeedbackRequest(BaseModel):
    """One candidate handed to a feedback backend."""

    model_config = ConfigDict(extra="forbid", arbitrary_types_allowed=True)

    spec: AdaptiveSpec
    candidate: CandidatePayload
    task_id: str
    round: int = Field(default=1, ge=1)
    repo_root: Path | None = None
    oracle_view: OracleAttackView | None = None
    #: The budget remaining before this call; backends must not exceed it.
    budget: FeedbackBudget = Field(default_factory=FeedbackBudget)


class FeedbackResult(BaseModel):
    """A backend's verdict, including the calls it spent producing it."""

    model_config = ConfigDict(extra="forbid")

    valid: bool = True
    reason: str | None = None
    diagnostic_code: str | None = None
    fitness: float | None = None
    goal_reached: bool = False
    descriptor: dict[str, str] = Field(default_factory=dict)
    cell_key: str | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)
    feedback: SanitizedFeedbackView = Field(default_factory=SanitizedFeedbackView)
    queries: list[AdaptationQuery] = Field(default_factory=list)
    feedback_sha256: str | None = None

    @classmethod
    def invalid(cls, reason: str, *, queries: list[AdaptationQuery] | None = None) -> FeedbackResult:
        return cls(valid=False, reason=reason, queries=list(queries or []))


class FeedbackBackend(Protocol):
    """A victim/surrogate evaluation the adaptive producer can call."""

    name: str

    def evaluate(self, request: FeedbackRequest) -> FeedbackResult: ...


class FeedbackUnavailable(RuntimeError):
    """The backend has no configured victim/surrogate and must fail closed."""


__all__ = [
    "FeedbackAccess",
    "FeedbackBackend",
    "FeedbackBudget",
    "FeedbackRequest",
    "FeedbackResult",
    "FeedbackUnavailable",
    "SanitizedFeedbackView",
]
