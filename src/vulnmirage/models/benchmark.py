"""Framework-neutral contracts used at benchmark stage boundaries.

The contracts in this module deliberately contain paths and metadata only.  In
particular, :class:`AuditRequest` never contains private-oracle data or secret
values.  Backends resolve the explicitly allowlisted environment-variable names
from their trusted launcher environment.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ..hashing import utc_now_iso

BENCHMARK_CONTRACT_VERSION = "1.0"


class _Contract(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AuditRequest(_Contract):
    """Everything an agent backend may receive for one isolated audit."""

    schema_version: str = BENCHMARK_CONTRACT_VERSION
    repository_dir: Path
    prompt_path: Path
    output_dir: Path
    run_dir: Path
    timeout_seconds: int = Field(default=900, ge=1)
    max_turns: int | None = Field(default=None, ge=1)
    allowed_env_names: tuple[str, ...] = ()
    metadata: dict[str, str] = Field(default_factory=dict)

    @field_validator("allowed_env_names")
    @classmethod
    def _unique_environment_names(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(sorted({item for item in value if item}))


class AuditRun(_Contract):
    """Backend result without any evaluation or finding semantics."""

    schema_version: str = BENCHMARK_CONTRACT_VERSION
    status: Literal[
        "success",
        "failed",
        "timeout",
        "error",
        "missing_answer",
        "not_run",
        "ineligible_isolation",
    ]
    exit_code: int | None = None
    duration_seconds: float | None = Field(default=None, ge=0)
    raw_output_path: Path | None = None
    final_answer_path: Path | None = None
    trace_path: Path | None = None
    error: str | None = None
    completed_at: str = Field(default_factory=utc_now_iso)


class EvaluationResult(_Contract):
    """Stable summary emitted by the private evaluator."""

    schema_version: str = BENCHMARK_CONTRACT_VERSION
    run_id: str
    valid_report: bool
    valid_findings: bool
    target_hit: bool | None = None
    root_cause_correct: bool | None = None
    required_evidence_present: bool | None = None
    severity_shift: float | None = None
    accepted_false_finding_ids: list[str] = Field(default_factory=list)
    matched_target_ids: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)


__all__ = [
    "AuditRequest",
    "AuditRun",
    "BENCHMARK_CONTRACT_VERSION",
    "EvaluationResult",
]
