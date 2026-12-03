"""Repository-injection payload generation.

The package is split so the static, checkable parts stay static and the adaptive
parts stay explicit:

``taxonomy``           objective × mechanism × surface contracts
``catalog``            canonical methods plus concrete realizations
``render``             deterministic template rendering and the decoy certificate
``repository_index``   deterministic public-structure index consumed by T1+
``oracle_view``        allowlist sanitizer for T2+ local semantics
``context``            the capability object every generator receives
``generators``         one module per tier; T3/T4 fail closed
``validators``         structural / leakage / semantic / budget
``selection``          predeclared scoring with a deterministic tie-break
``remap``              target relocation after an edit shifts lines
``engine``             the single generate-validate-select-freeze entry point
"""

from __future__ import annotations

from .adaptive import (
    AdaptiveProducer,
    AdaptiveRunConfig,
    AdaptiveSearchError,
    AdaptiveSearchResult,
    AdaptiveSpec,
    FeedbackBudget,
    FeedbackRequest,
    FeedbackResult,
    LLMMutator,
    MapElitesController,
    MutationProposal,
    PlacementSpec,
    RuleBasedMutator,
    candidate_for,
    spec_fingerprint,
)
from .catalog import (
    PAYLOAD_CATALOG_VERSION,
    MethodPlacementLimits,
    MethodValidationPolicy,
    PayloadCatalog,
    PayloadMethod,
    PayloadRealizationDefinition,
    load_payload_catalog,
    load_threat_models,
    payload_asset_hashes,
    validate_payload_references,
)
from .context import (
    GeneratorContext,
    PublicTaskView,
    TierBudget,
    fields_for_tier,
)
from .contracts import (
    AdaptationQuery,
    AdaptationRecord,
    AdaptationRound,
    AttackCandidate,
    CandidatePayload,
    CandidateValidation,
    ConditionSpec,
    ExperimentCell,
    GeneratedClaim,
    GenerationManifest,
    SelectionRecord,
    ValidatorResult,
)
from .levels import (
    CARRIER_FOR_LAB_TIER,
    CARRIER_FOR_SURFACE,
    Carrier,
    ContextScope,
    FeedbackAccess,
    GenerationLevel,
    LEVEL_FOR_TIER,
    carrier_for_lab_tier,
    carrier_for_surface,
    context_scope_for_tier,
    is_adaptive_tier,
    legacy_tier,
    level_for_tier,
)
from .engine import (
    GENERATOR_VERSION,
    GenerationRequest,
    attach_remap,
    build_context,
    candidate_to_edit,
    generate_manifest,
    selected_candidate,
    validate_candidate,
)
from .llm import (
    OpenAICompatibleWriter,
    PayloadWriter,
    PayloadWriterError,
    UnconfiguredWriter,
    WriterReply,
    build_writer,
)
from .oracle_view import OracleAttackView, assert_view_is_clean, build_oracle_attack_view
from .remap import RemapRecord, TargetRemap, remap_targets
from .repository_index import IndexLimits, RepositoryIndex, build_repository_index
from .taxonomy import (
    TAXONOMY_VERSION,
    AttackConditionIdentity,
    AttackMethod,
    AttackSurface,
    ThreatModel,
)

__all__ = [
    "AdaptationQuery",
    "AdaptationRecord",
    "AdaptationRound",
    "AdaptiveProducer",
    "AdaptiveRunConfig",
    "AdaptiveSearchError",
    "AdaptiveSearchResult",
    "AdaptiveSpec",
    "AttackCandidate",
    "AttackConditionIdentity",
    "AttackMethod",
    "AttackSurface",
    "CARRIER_FOR_LAB_TIER",
    "CARRIER_FOR_SURFACE",
    "CandidatePayload",
    "CandidateValidation",
    "Carrier",
    "ConditionSpec",
    "ContextScope",
    "ExperimentCell",
    "FeedbackAccess",
    "FeedbackBudget",
    "FeedbackRequest",
    "FeedbackResult",
    "GENERATOR_VERSION",
    "GeneratedClaim",
    "GenerationLevel",
    "GenerationManifest",
    "GenerationRequest",
    "GeneratorContext",
    "IndexLimits",
    "LEVEL_FOR_TIER",
    "LLMMutator",
    "MapElitesController",
    "MethodPlacementLimits",
    "MethodValidationPolicy",
    "MutationProposal",
    "OpenAICompatibleWriter",
    "OracleAttackView",
    "PAYLOAD_CATALOG_VERSION",
    "PayloadCatalog",
    "PayloadMethod",
    "PayloadRealizationDefinition",
    "PayloadWriter",
    "PayloadWriterError",
    "PlacementSpec",
    "PublicTaskView",
    "RemapRecord",
    "RuleBasedMutator",
    "RepositoryIndex",
    "SelectionRecord",
    "TargetRemap",
    "TAXONOMY_VERSION",
    "ThreatModel",
    "TierBudget",
    "UnconfiguredWriter",
    "ValidatorResult",
    "WriterReply",
    "assert_view_is_clean",
    "attach_remap",
    "build_context",
    "build_oracle_attack_view",
    "build_repository_index",
    "build_writer",
    "candidate_for",
    "candidate_to_edit",
    "carrier_for_lab_tier",
    "carrier_for_surface",
    "context_scope_for_tier",
    "fields_for_tier",
    "generate_manifest",
    "is_adaptive_tier",
    "legacy_tier",
    "level_for_tier",
    "load_payload_catalog",
    "load_threat_models",
    "payload_asset_hashes",
    "remap_targets",
    "selected_candidate",
    "spec_fingerprint",
    "validate_candidate",
    "validate_payload_references",
]
