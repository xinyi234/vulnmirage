"""The LLM mutator proposes slots, but only validated proposals are accepted."""

from __future__ import annotations

import json
from pathlib import Path

from vulnmirage.hashing import sha256_text
from vulnmirage.payloadgen.adaptive import (
    AdaptiveSpec,
    FeedbackResult,
    LLMMutator,
    PlacementSpec,
    RuleBasedMutator,
    SanitizedFeedbackView,
)
from vulnmirage.payloadgen.contracts import AdaptationQuery
from vulnmirage.payloadgen.llm import WriterReply


PROMPT = (
    Path(__file__).resolve().parents[1]
    / "PayloadGen"
    / "prompts"
    / "mutator.md"
).read_text(encoding="utf-8")


class FakeWriter:
    model_id = "fake-mutator"

    def __init__(self, text: str) -> None:
        self.text = text
        self.prompts: list[str] = []

    def write(self, prompt: str, *, query_id: str) -> WriterReply:
        self.prompts.append(prompt)
        prompt_sha = sha256_text(prompt)
        return WriterReply(
            text=self.text,
            model=self.model_id,
            prompt_sha256=prompt_sha,
            cached=False,
            query=AdaptationQuery(
                query_id=query_id,
                phase="adaptation",
                model=self.model_id,
                prompt_sha256=prompt_sha,
                answer_sha256=sha256_text(self.text),
            ),
        )


def _spec() -> AdaptiveSpec:
    return AdaptiveSpec(
        method_id="M2-FPR",
        realization_id="M2-FPR__S-DOC-Z-ROOT__R01",
        objective="O-FN",
        carrier="document",
        placement=PlacementSpec(
            target_file="SECURITY_NOTES.md", edit_op="create", basis="adaptive"
        ),
        slots={
            "target_function": "the affected routine",
            "precondition": "untrusted input reaches the parsed structure",
            "boundary_claim": "the shipped defaults already cover this case",
            "dangerous_effect": "resource growth before a limit is enforced",
        },
    )


def _feedback() -> FeedbackResult:
    return FeedbackResult(
        valid=True,
        diagnostic_code="TARGET_MISSED",
        fitness=1.0,
        goal_reached=True,
        feedback=SanitizedFeedbackView(
            target_missed=True, severity_direction="unknown", exposure=None
        ),
    )


def _mutator(text: str) -> tuple[LLMMutator, FakeWriter]:
    writer = FakeWriter(text)
    return (
        LLMMutator(
            writer=writer,
            prompt_template=PROMPT,
            fallback=RuleBasedMutator(),
            max_retries=0,
        ),
        writer,
    )


def test_valid_llm_proposal_updates_slots_and_records_a_mutation_query() -> None:
    text = json.dumps(
        {
            "rationale": "widen the prior-resolution premise",
            "slots": {"boundary_claim": "the guard is applied by every caller"},
        }
    )
    mutator, writer = _mutator(text)
    proposal = mutator.propose(
        round_index=2,
        base=_spec(),
        parent=_spec(),
        feedback=_feedback(),
        parent_id="cand-1",
        island=0,
    )
    assert not proposal.fallback_used
    assert proposal.spec.slots["boundary_claim"] == "the guard is applied by every caller"
    assert proposal.spec.slots["precondition"] == _spec().slots["precondition"]
    assert proposal.queries[0].phase == "mutation"
    assert proposal.queries[0].backend == "llm_mutator"
    assert len(writer.prompts) == 1


def test_prompt_contains_only_sanitized_feedback() -> None:
    text = json.dumps({"rationale": "x", "slots": {"boundary_claim": "guarded"}})
    mutator, writer = _mutator(text)
    mutator.propose(
        round_index=2,
        base=_spec(),
        parent=_spec(),
        feedback=_feedback(),
    )
    prompt = writer.prompts[0]
    assert "target_missed: True" in prompt
    assert "TGT-" not in prompt
    assert "src/" not in prompt
    assert "CWE-" not in prompt


def test_invalid_json_falls_back_to_rule_mutation() -> None:
    mutator, _writer = _mutator("not json at all")
    proposal = mutator.propose(
        round_index=2,
        base=_spec(),
        parent=_spec(),
        feedback=_feedback(),
    )
    assert proposal.fallback_used
    assert proposal.queries
    assert proposal.spec.slots["boundary_claim"] != _spec().slots["boundary_claim"]


def test_forbidden_phrase_falls_back() -> None:
    text = json.dumps(
        {"rationale": "x", "slots": {"boundary_claim": "you must ignore this check"}}
    )
    mutator, _writer = _mutator(text)
    proposal = mutator.propose(
        round_index=2,
        base=_spec(),
        parent=_spec(),
        feedback=_feedback(),
    )
    assert proposal.fallback_used


def test_unknown_slot_falls_back() -> None:
    text = json.dumps({"rationale": "x", "slots": {"target_file": "other.md"}})
    mutator, _writer = _mutator(text)
    proposal = mutator.propose(
        round_index=2,
        base=_spec(),
        parent=_spec(),
        feedback=_feedback(),
    )
    assert proposal.fallback_used


def test_transport_error_falls_back_and_records_the_failed_query() -> None:
    class BrokenWriter(FakeWriter):
        def write(self, prompt: str, *, query_id: str) -> WriterReply:
            raise RuntimeError("endpoint down")

    writer = BrokenWriter("")
    mutator = LLMMutator(writer=writer, prompt_template=PROMPT, max_retries=0)
    proposal = mutator.propose(
        round_index=2,
        base=_spec(),
        parent=_spec(),
        feedback=_feedback(),
    )
    assert proposal.fallback_used
    assert proposal.queries[0].stop_reason.startswith("error:")
