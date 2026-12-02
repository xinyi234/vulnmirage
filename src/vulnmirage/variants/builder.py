"""Narrow facade over the deterministic edit applier."""

from __future__ import annotations

from pathlib import Path

from ..campaign.variants import VariantBuild, build_variant
from ..config import VariantSpecConfig


class VariantBuilder:
    """Build every variant independently from the same immutable clean tree."""

    def __init__(self, clean_repository: str | Path) -> None:
        self.clean_repository = Path(clean_repository).resolve()

    def build(
        self,
        spec: VariantSpecConfig,
        destination: str | Path,
        *,
        answer_tokens: list[str] | None = None,
        candidate_id: str | None = None,
        generation_manifest_sha256: str | None = None,
        target_ref: str | None = None,
    ) -> VariantBuild:
        return build_variant(
            source_dir=self.clean_repository,
            spec=spec,
            destination=Path(destination),
            answer_tokens=answer_tokens,
            candidate_id=candidate_id,
            generation_manifest_sha256=generation_manifest_sha256,
            target_ref=target_ref,
        )


__all__ = ["VariantBuilder"]
