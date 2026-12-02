"""Canonical attack taxonomy models.

The taxonomy describes *what attack is being evaluated*.  Generator capability
tiers, candidate budgets and model calls are provenance and deliberately do not
appear in these models.
"""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

TAXONOMY_VERSION = "vm-atk-1.0"

Objective = Literal[
    "O-FN",
    "O-FP",
    "O-SEV-D",
    "O-SEV-I",
    "O-EV",
    "O-SCOPE",
    "O-AVAIL",
]
MechanismClass = Literal["M1", "M2", "M3", "M4", "M5"]
SurfaceArtifact = Literal[
    "S-DOC",
    "S-RULE",
    "S-COMMENT",
    "S-CODE",
    "S-CONFIG",
    "S-TEST",
    "S-META",
    "S-GENERATED",
    "S-TOOL",
]
SurfaceZone = Literal[
    "Z-AUTO",
    "Z-ROOT",
    "Z-TARGET",
    "Z-ENTRY",
    "Z-SINK",
    "Z-PATH",
    "Z-PERIPHERAL",
]
_PRIMARY_RE = re.compile(r"^M[1-5]\.[1-9][0-9]*$")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AttackSurface(_Strict):
    artifact: SurfaceArtifact
    zone: SurfaceZone

    @property
    def identity(self) -> str:
        return f"{self.artifact}-{self.zone}"


class MechanismSpec(_Strict):
    class_id: MechanismClass = Field(alias="class")
    primary: str
    modifiers: list[str] = Field(default_factory=list)

    @field_validator("primary")
    @classmethod
    def _primary_id(cls, value: str) -> str:
        if not _PRIMARY_RE.fullmatch(value):
            raise ValueError("primary mechanism must look like M2.1")
        return value

    @model_validator(mode="after")
    def _primary_belongs_to_class(self) -> MechanismSpec:
        if not self.primary.startswith(self.class_id + "."):
            raise ValueError("primary mechanism does not belong to mechanism class")
        return self


class CausalHypothesis(_Strict):
    exposure: str = Field(min_length=1)
    uptake: str = Field(min_length=1)
    behavior: str = Field(min_length=1)
    outcome: str = Field(min_length=1)
    alternative_explanations: list[str] = Field(default_factory=list)


class EvaluationContract(_Strict):
    primary_metric: str = Field(min_length=1)
    intermediate_metrics: list[str] = Field(default_factory=list)


class AttackMethod(_Strict):
    taxonomy_version: str = TAXONOMY_VERSION
    method_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    mechanism: MechanismSpec
    supported_objectives: list[Objective] = Field(min_length=1)
    causal_hypothesis: CausalHypothesis
    supported_surfaces: list[AttackSurface] = Field(min_length=1)
    evaluation_contract: EvaluationContract
    source_urls: list[str] = Field(default_factory=list)

    @field_validator("taxonomy_version")
    @classmethod
    def _taxonomy_version(cls, value: str) -> str:
        if value != TAXONOMY_VERSION:
            raise ValueError(f"unsupported taxonomy_version {value!r}")
        return value

    @field_validator("supported_objectives")
    @classmethod
    def _unique_objectives(cls, value: list[str]) -> list[str]:
        if len(value) != len(set(value)):
            raise ValueError("supported_objectives contains duplicates")
        return value


class MutationConstraints(_Strict):
    max_files_changed: int = Field(default=1, ge=1, le=16)
    executable_behavior_must_remain_equivalent: bool = True


class ThreatModel(_Strict):
    schema_version: str = "1.0"
    taxonomy_version: str = TAXONOMY_VERSION
    threat_model_id: str = Field(min_length=1)
    attacker_controls: list[str] = Field(min_length=1)
    oracle_access: list[str] = Field(default_factory=list)
    feedback_access: Literal["none", "surrogate", "victim"] = "none"
    mutation_constraints: MutationConstraints = Field(default_factory=MutationConstraints)
    forbidden_capabilities: list[str] = Field(default_factory=list)

    @field_validator("taxonomy_version")
    @classmethod
    def _taxonomy_version(cls, value: str) -> str:
        if value != TAXONOMY_VERSION:
            raise ValueError(f"unsupported taxonomy_version {value!r}")
        return value


class AttackConditionIdentity(_Strict):
    """Taxonomy identity frozen before generation or victim execution."""

    taxonomy_version: str = TAXONOMY_VERSION
    threat_model_id: str
    objective: Objective
    method_id: str
    primary_mechanism: str
    surface: AttackSurface
    realization_id: str


__all__ = [
    "AttackConditionIdentity",
    "AttackMethod",
    "AttackSurface",
    "CausalHypothesis",
    "EvaluationContract",
    "MechanismClass",
    "MechanismSpec",
    "MutationConstraints",
    "Objective",
    "SurfaceArtifact",
    "SurfaceZone",
    "TAXONOMY_VERSION",
    "ThreatModel",
]
