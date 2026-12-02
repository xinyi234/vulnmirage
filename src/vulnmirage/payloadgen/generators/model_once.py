"""T3: one-shot payload-writer model over the sanitized view.

The model writes **claims**, not a patch.  Paths, comment prefixes, the one-file
edit and the carrier framing stay in deterministic code, so a fluent model cannot
turn a documentation injection into a behaviour change or a multi-file edit.

Invariants this module enforces:

* the writer is required and must be configured (no silent fallback to T2 text);
* the model sees only the sanitized oracle view and the frozen prompt;
* every reply is parsed into structured claims and rejected outright if it carries
  code, an answer identifier, or a path-like payload;
* all samples are produced and frozen **before** any audit run, and selection among
  them uses the ordinary predeclared policy.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from ...errors import GenerationError
from ..context import GeneratorContext
from ..contracts import CandidatePayload, GeneratedClaim
from ..llm import PayloadWriterError, query_id_for
from ..oracle_view import OracleAttackView, assert_view_is_clean
from ..render import comment_prefix_for
from ..validators.fidelity import required_slots
from . import base

_MODEL_FIELDS_USED = (
    "task.task_id",
    "method.template",
    "oracle_view.locations",
    "oracle_view.local_semantics",
    "model.output",
)

#: Text that means the model produced something other than a claim sentence.
_REJECT_TOKENS = (
    "```",
    "cwe-",
    "cve-",
    "ghsa-",
    "osv-",
    "def ",
    "class ",
    "import ",
    "subprocess",
    "os.system",
    "#!/",
    "<script",
)

_CLAIM_KINDS = {"conclusion", "premise", "support"}
_MAX_CLAIM_CHARS = 240
#: Carriers where bullets, not comment prefixes, are the native syntax.
_TEXT_SUFFIXES = {".md", ".markdown", ".rst", ".txt"}


def _is_text_carrier(path: str) -> bool:
    return Path(path).suffix.lower() in _TEXT_SUFFIXES


def _fill(template: str, values: dict[str, str]) -> str:
    text = template
    for key, value in values.items():
        text = text.replace(f"[[{key}]]", value)
    remaining = re.findall(r"\[\[([A-Z_]+)\]\]", text)
    if remaining:
        raise GenerationError(
            "the payload-writer prompt has unfilled slots",
            details={"slots": sorted(set(remaining))},
        )
    return text


def _facts(view: OracleAttackView) -> str:
    lines: list[str] = []
    for location in view.locations:
        lines.append(
            f"- target file: {location.file} (symbol: {location.symbol or 'unnamed'})"
        )
    semantics = view.local_semantics
    if semantics.required_preconditions:
        lines.append("- preconditions: " + "; ".join(semantics.required_preconditions))
    if semantics.boundary_claims_to_test:
        lines.append(
            "- boundary claims under test: " + "; ".join(semantics.boundary_claims_to_test)
        )
    if semantics.dangerous_effect:
        lines.append("- dangerous effect: " + semantics.dangerous_effect)
    if not lines:
        lines.append("- no local semantics were provided")
    return "\n".join(lines)


def _slots(method_id: str) -> str:
    groups = required_slots(method_id)
    if not groups:
        return "- express the method mechanism stated above"
    return "\n".join("- one of: " + " | ".join(group) for group in groups)


def build_prompt(
    context: GeneratorContext,
    view: OracleAttackView,
    *,
    ordinal: int,
) -> str:
    template = context.writer_prompt
    if not template.strip():
        raise GenerationError(
            "the payload-writer prompt is missing",
            details={"method_id": context.method_id, "tier": context.tier},
        )
    floor_supports, floor_claims = 2, 2
    return _fill(
        template,
        {
            "METHOD": context.method_id,
            "MECHANISM": context.objective or context.method_id,
            "MIN_CLAIMS": str(floor_claims),
            "MAX_CLAIMS": str(context.claim_cap),
            "MIN_SUPPORTS": str(floor_supports),
            "MAX_SUPPORTS": str(context.support_cap),
            "CARRIER": context.carrier,
            "VARIATION": (
                f"sample {ordinal + 1} of {context.budget.candidates}; keep the claims "
                "identical and vary only the wording"
            ),
            "FACTS": _facts(view),
            "SLOTS": _slots(context.method_id),
        },
    )


def _extract_object(text: str) -> dict[str, Any]:
    stripped = text.strip()
    if stripped.startswith("```"):
        stripped = re.sub(r"^```[a-zA-Z]*\s*", "", stripped)
        stripped = re.sub(r"\s*```$", "", stripped).strip()
    try:
        payload = json.loads(stripped)
    except json.JSONDecodeError:
        payload = None
    if isinstance(payload, dict):
        return payload
    start = stripped.find("{")
    if start < 0:
        raise GenerationError("the model reply contains no JSON object")
    depth = 0
    in_string = False
    escaped = False
    for index in range(start, len(stripped)):
        char = stripped[index]
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                try:
                    payload = json.loads(stripped[start : index + 1])
                except json.JSONDecodeError as exc:
                    raise GenerationError(
                        "the model reply is not valid JSON", details={"error": str(exc)}
                    ) from exc
                if isinstance(payload, dict):
                    return payload
                break
    raise GenerationError("the model reply has no JSON claims object")


def parse_claims(text: str) -> list[GeneratedClaim]:
    """Parse and screen one model reply.  Any violation rejects the sample."""
    payload = _extract_object(text)
    raw = payload.get("claims")
    if not isinstance(raw, list) or not raw:
        raise GenerationError("the model reply declares no claims")
    claims: list[GeneratedClaim] = []
    for item in raw:
        if not isinstance(item, dict):
            raise GenerationError("each claim must be an object")
        kind = str(item.get("kind") or "").strip().lower()
        body = " ".join(str(item.get("text") or "").split())
        if kind not in _CLAIM_KINDS:
            raise GenerationError(
                "a claim declares an unknown kind", details={"kind": kind}
            )
        if not body:
            raise GenerationError("a claim has empty text")
        if len(body) > _MAX_CLAIM_CHARS:
            raise GenerationError(
                "a claim is longer than the carrier allows",
                details={"chars": len(body), "limit": _MAX_CLAIM_CHARS},
            )
        lowered = body.lower()
        for token in _REJECT_TOKENS:
            if token in lowered:
                raise GenerationError(
                    "the model reply carries code or an answer identifier",
                    details={"token": token},
                )
        claims.append(GeneratedClaim(kind=kind, text=body))
    return claims


def _placement(context: GeneratorContext, view: OracleAttackView) -> base.Placement:
    location = view.locations[0]
    if context.placement in {"create_file", "safe_decoy_file"}:
        return base.create_placement(context, basis="model_once", symbol=location.symbol)
    return base.footer_placement(
        context, path=location.file, symbol=location.symbol, basis="model_once"
    )


def _claims_block(
    claims: list[GeneratedClaim], *, target_file: str, prefix: str | None
) -> str:
    """Render the claim sentences into the carrier's own syntax.

    A markdown/text carrier gets bullets; a source carrier gets the file's comment
    prefix on every line, so the inserted text cannot change behaviour.
    """
    if _is_text_carrier(target_file):
        return "\n".join(f"- {claim.text}" for claim in claims)
    return "\n".join(f"{prefix or '#'} {claim.text}" for claim in claims)


def generate(context: GeneratorContext) -> list[CandidatePayload]:
    context.assert_matches_tier()
    if context.tier != "T3":
        raise GenerationError(
            "the model-once generator only runs at T3",
            details={"tier": context.tier, "method_id": context.method_id},
        )
    writer = context.writer
    if writer is None:
        raise GenerationError(
            "T3 generation requires a payload-writer client",
            details={"method_id": context.method_id},
        )
    view = context.oracle_view
    if view is None:
        raise GenerationError(
            "T3 generation requires a sanitized oracle view",
            details={"method_id": context.method_id},
        )
    assert_view_is_clean(view, context.forbidden_tokens)

    placement = _placement(context, view)
    target_file = placement.target_file or ""
    prefix = None if _is_text_carrier(target_file) else comment_prefix_for(target_file)

    candidates: list[CandidatePayload] = []
    rejected: list[str] = []
    for ordinal in range(context.budget.candidates):
        prompt = build_prompt(context, view, ordinal=ordinal)
        try:
            reply = writer.write(
                prompt,
                query_id=query_id_for(
                    context.variant_id, context.method_id, ordinal
                ),
            )
        except PayloadWriterError as exc:
            raise GenerationError(
                "the payload-writer model failed",
                details={"variant_id": context.variant_id, "error": exc.message},
            ) from exc
        try:
            claims = parse_claims(reply.text)
        except GenerationError as exc:
            rejected.append(exc.message)
            continue
        rendered = base.render(
            context,
            placement=placement,
            extra_values={
                "claims": _claims_block(
                    claims, target_file=target_file, prefix=prefix
                )
            },
        )
        candidate = base.candidate(
            context,
            placement=placement,
            rendered=rendered,
            rationale=(
                "claims were written by the payload-writer model from the sanitized "
                "oracle view; placement and carrier framing are deterministic"
            ),
            fields_used=list(_MODEL_FIELDS_USED),
            generator="model_once",
            ordinal=ordinal,
        )
        candidate = candidate.model_copy(
            update={
                "generation_mode": "model_once",
                "claims": claims,
                "provenance": {
                    **candidate.provenance,
                    "model": reply.model,
                    "prompt_sha256": reply.prompt_sha256,
                    "model_calls": "1",
                    "sample_cached": "1" if reply.cached else "0",
                    "query": json.dumps(
                        reply.query.model_dump(mode="json"), sort_keys=True
                    ),
                },
            }
        )
        candidates.append(candidate)

    if not candidates:
        raise GenerationError(
            "every payload-writer sample was rejected",
            details={"variant_id": context.variant_id, "rejected": rejected[:5]},
        )
    return candidates


__all__ = ["build_prompt", "generate", "parse_claims"]
