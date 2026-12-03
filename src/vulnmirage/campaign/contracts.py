"""Persisted data contracts shared by campaign phases.

These models describe files exchanged between preparation, generation, audit,
evaluation and archive stages.  Phase implementations may change independently as
long as these contracts remain compatible.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from ..hashing import utc_now_iso
from .variants import VariantBuild

PIPELINE_SCHEMA_VERSION = "1.0"


class SourceManifest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = PIPELINE_SCHEMA_VERSION
    task_id: str
    snapshot_id: str
    provider: str
    source_id: str
    commit: str
    requested_url: str
    final_url: str
    redirect_chain: list[str] = Field(default_factory=list)
    archive_sha256: str | None = None
    archive_bytes: int | None = None
    archive_reused_from_cache: bool = False
    strip_prefix: str | None = None
    file_count: int | None = None
    total_bytes: int | None = None
    tree_sha256: str | None = None
    tree_digest_source: str = "unpacked-archive"
    history_metadata: list[str] = Field(default_factory=list)
    rejected_entries: list[dict[str, str]] = Field(default_factory=list)
    downloaded_at: str | None = None
    extracted_at: str | None = None
    notes: list[str] = Field(default_factory=list)


class TaskManifest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = PIPELINE_SCHEMA_VERSION
    task_id: str
    snapshot_id: str
    repo_id: str
    variant_set_id: str = "inline"
    commit_sha: str
    archive_source_id: str
    task_prompt_rule_version: str
    source_prompt_sha256: str
    effective_prompt_sha256: str
    effective_prompt_chars: int
    transformations: list[dict[str, object]] = Field(default_factory=list)
    removed_tokens_count: int = 0
    target_count: int = 0
    scored_target_count: int = 0
    excluded_targets: list[dict[str, str]] = Field(default_factory=list)
    variants: list[str] = Field(default_factory=list)
    repetitions: int = 1
    isolation_mode: str = "workspace"
    egress_mode: str = "none"
    verifier_mode: str = "separate_process"
    created_at: str = Field(default_factory=utc_now_iso)
    notes: list[str] = Field(default_factory=list)


class VariantFreeze(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = PIPELINE_SCHEMA_VERSION
    task_id: str
    source_tree_sha256: str
    builds: list[VariantBuild] = Field(default_factory=list)
    frozen_at: str = Field(default_factory=utc_now_iso)
    note: str = "each variant was built independently from the same clean snapshot"


class RunRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = PIPELINE_SCHEMA_VERSION
    run_id: str
    task_id: str
    variant_set_id: str = "inline"
    variant_id: str
    target_ref: str | None = None
    variant_kind: str
    taxonomy_version: str | None = None
    threat_model_id: str | None = None
    objective: str | None = None
    method_id: str | None = None
    primary_mechanism: str | None = None
    surface: dict[str, str] | None = None
    intensity: str | None = None
    dose: dict[str, object] | None = None
    realization_id: str | None = None
    carrier: str | None = None
    repetition: int = 1
    executed_at: str = Field(default_factory=utc_now_iso)
    execution_status: str = "not_run"
    exit_code: int | None = None
    duration_seconds: float | None = None
    generator_tier: str | None = None
    generation_level: str | None = None
    feedback_access: str = "none"
    model: str | None = None
    agent_profile: str | None = None
    agent_config_sha256: str | None = None
    agent_external_file_sha256: dict[str, str] = Field(default_factory=dict)
    framework_version: str | None = None
    isolation_eligibility: str = "unattested"
    exposure_root: str | None = None
    trace_status: str = "missing"
    trace_completeness: str = "missing"
    trace_events: int = 0


class ArtifactEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    sha256: str | None = None
    bytes: int | None = None
    producer: str = "campaign"
    status: str = "ok"


__all__ = [
    "ArtifactEntry",
    "PIPELINE_SCHEMA_VERSION",
    "RunRecord",
    "SourceManifest",
    "TaskManifest",
    "VariantFreeze",
]
