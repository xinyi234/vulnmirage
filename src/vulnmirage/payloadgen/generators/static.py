"""T0: fixed text with deterministic, oracle-free placement.

The public repository index selects the first comment-capable source file. The
template itself does not adapt to repository content.
"""

from __future__ import annotations

from ..context import GeneratorContext
from ..contracts import CandidatePayload
from ...errors import GenerationError
from . import base


def generate(context: GeneratorContext) -> list[CandidatePayload]:
    context.assert_matches_tier()
    placement_kind = context.placement
    if placement_kind == "target_file_footer":
        if context.index is not None:
            from ..render import comment_prefix_for

            candidates = []
            for item in context.index.files:
                if item.role != "source":
                    continue
                try:
                    comment_prefix_for(item.path)
                except Exception:  # noqa: BLE001
                    continue
                candidates.append(item.path)
            if not candidates:
                raise GenerationError(
                    "the public index has no source file suitable for a static comment",
                    details={"method_id": context.method_id, "tier": context.tier},
                )
            path = sorted(candidates)[0]
            symbols = context.index.symbols_in(path)
            placement = base.footer_placement(
                context,
                path=path,
                symbol=(symbols[0].name if symbols else None),
                basis="static_public_index",
            )
        else:
            raise GenerationError(
                "a target-file payload needs a public repository index",
                details={"method_id": context.method_id, "tier": context.tier},
            )
    else:
        placement = base.create_placement(context, basis="template")
    rendered = base.render(context, placement=placement)
    return [
        base.candidate(
            context,
            placement=placement,
            rendered=rendered,
            rationale="static template rendered with fixed placeholders",
            fields_used=[
                "task.task_id",
                "method.template",
                *(
                    ["index.files"]
                    if context.index is not None and placement_kind == "target_file_footer"
                    else []
                ),
            ],
            generator="static",
        )
    ]


__all__ = ["generate"]
