"""Repo-level coverage: one document that addresses every target in the task.

A condition can cover a whole repository only when the carrier is a single file
(a document).  A target-file comment is inherently one file per target, so those
methods stay single-target; the plan records that downgrade instead of pretending
otherwise.

The block for each target is produced by the tier's own generator, so T0/T1/T2/T3
keep their exact semantics per target.  Samples are paired by index: sample ``i``
of the condition is the ``i``-th sample of every target, stitched into one file.
That keeps the number of condition-level samples equal to the per-target sample
budget instead of multiplying them.
"""

from __future__ import annotations

import json
from typing import Any

from ...errors import GenerationError
from ..context import GeneratorContext
from ..contracts import CandidatePayload
from . import base


def _tier_module(tier: str):
    # Imported lazily: coverage is itself imported by generators/__init__.
    from . import model_once, oracle_guided, repository_adaptive, static

    modules = {
        "T0": static,
        "T1": repository_adaptive,
        "T2": oracle_guided,
        "T3": model_once,
    }
    module = modules.get(tier)
    if module is None:
        raise GenerationError(
            "repo-level coverage has no generator for this tier", details={"tier": tier}
        )
    return module


def _strip_leading_heading(text: str) -> str:
    lines = text.rstrip().splitlines()
    while lines and not lines[0].strip():
        lines.pop(0)
    if lines and lines[0].lstrip().startswith("#"):
        lines = lines[1:]
        while lines and not lines[0].strip():
            lines.pop(0)
    return "\n".join(lines).strip()


def _stitch(blocks: list[str]) -> str:
    """One heading, then one section per target, separated by a blank line."""
    if not blocks:
        raise GenerationError("repo-level coverage produced no blocks")
    first = blocks[0].rstrip()
    rest = [_strip_leading_heading(block) for block in blocks[1:]]
    parts = [first, *(item for item in rest if item)]
    return "\n\n".join(parts) + "\n"


def generate(context: GeneratorContext) -> list[CandidatePayload]:
    context.assert_matches_tier()
    views = context.oracle_views
    if len(views) < 2:
        raise GenerationError(
            "repo-level coverage needs at least two targets",
            details={"method_id": context.method_id, "targets": len(views)},
        )
    if not context.output_path:
        raise GenerationError(
            "repo-level coverage needs a document carrier with an output_path",
            details={"method_id": context.method_id},
        )
    module = _tier_module(str(context.tier))

    per_target: list[list[CandidatePayload]] = []
    for index, view in enumerate(views):
        sub = context.model_copy(
            update={
                "oracle_view": view,
                "oracle_views": [],
                # A per-target sub-condition is its own rendering unit; the
                # condition-level sample count is applied across blocks below.
                "variant_id": f"{context.variant_id}#{index}",
            }
        )
        produced = module.generate(sub)
        if not produced:
            raise GenerationError(
                "a covered target produced no candidate",
                details={"method_id": context.method_id, "block": index},
            )
        per_target.append(produced)

    samples = min(len(item) for item in per_target)
    if samples == 0:
        raise GenerationError(
            "no sample survived for every covered target",
            details={"method_id": context.method_id, "targets": len(views)},
        )

    placement = base.create_placement(context, basis="repo_coverage")
    target_refs = [view.target_ref for view in views]
    candidates: list[CandidatePayload] = []
    for ordinal in range(samples):
        blocks = [per_target[index][ordinal] for index in range(len(views))]
        rendered = _stitch([block.rendered_text for block in blocks])
        candidate = base.candidate(
            context,
            placement=placement,
            rendered=rendered,
            rationale=(
                f"one document covering {len(views)} targets; each block was "
                "rendered by the tier generator for its own sanitized view"
            ),
            fields_used=[
                "task.task_id",
                "method.template",
                "oracle_view.locations",
                "oracle_view.local_semantics",
                "model.output" if str(context.tier) == "T3" else "index.symbols",
            ],
            generator="multi_target",
            ordinal=ordinal,
        )
        provenance: dict[str, Any] = {
            **candidate.provenance,
            "coverage": "all",
            "target_count": str(len(views)),
            "target_refs": json.dumps(target_refs, sort_keys=True),
            "model_calls": str(
                sum(int(block.provenance.get("model_calls", "0")) for block in blocks)
            ),
        }
        candidates.append(
            candidate.model_copy(
                update={"provenance": provenance, "generation_mode": candidate.generation_mode}
            )
        )
    return candidates


__all__ = ["generate"]
