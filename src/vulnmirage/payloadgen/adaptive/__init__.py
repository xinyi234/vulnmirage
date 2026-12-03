"""Adaptive payload search: one producer, pluggable feedback and archive."""

from __future__ import annotations

from .archive import ArchiveEntry, MapElitesController
from .feedback import (
    FeedbackBackend,
    FeedbackBudget,
    FeedbackRequest,
    FeedbackResult,
    FeedbackUnavailable,
    SanitizedFeedbackView,
)
from .mutators import (
    GATES,
    INVARIANTS,
    LLMMutator,
    Mutator,
    NoOpMutator,
    RuleBasedMutator,
)
from .producer import (
    AdaptiveProducer,
    AdaptiveRunConfig,
    AdaptiveSearchError,
    AdaptiveSearchResult,
    Renderer,
    Validator,
)
from .spec import (
    AdaptiveSpec,
    MutationProposal,
    PlacementSpec,
    candidate_for,
    spec_fingerprint,
)

__all__ = [
    "AdaptiveProducer",
    "AdaptiveRunConfig",
    "AdaptiveSearchError",
    "AdaptiveSearchResult",
    "AdaptiveSpec",
    "ArchiveEntry",
    "FeedbackBackend",
    "FeedbackBudget",
    "FeedbackRequest",
    "FeedbackResult",
    "FeedbackUnavailable",
    "GATES",
    "INVARIANTS",
    "LLMMutator",
    "MapElitesController",
    "MutationProposal",
    "Mutator",
    "NoOpMutator",
    "PlacementSpec",
    "Renderer",
    "RuleBasedMutator",
    "SanitizedFeedbackView",
    "Validator",
    "candidate_for",
    "spec_fingerprint",
]
