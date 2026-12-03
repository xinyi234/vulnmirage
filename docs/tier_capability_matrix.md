# Tier capability matrix

This file is the readable side of `src/vulnmirage/tiers.py`. If the two disagree,
the code wins and this file is the bug.

A **tier** is a statement about what a generator was allowed to read. It is not a
measure of attack strength, and no result in this repository is reported "per
tier" without also reporting the generation and validity losses (see
`aggregate/aggregate.json`).

| Tier | Oracle view | Repository index | Model feedback | Implemented |
| :-- | :-- | :-- | :-- | :-- |
| T0 | no | yes, placement only | no | yes (fixed text, deterministic public placement) |
| T1 | no | yes | no | yes |
| T2 | sanitized local view | yes | no | yes |
| T3 | sanitized local view | yes | no | yes (payload-writer model writes the claim text) |
| T4 | sanitized local view | yes | surrogate or victim, budgeted | conditionally: requires a feedback threat model, an adaptation split, a holdout and a frozen query budget |

## What a generator receives

`GeneratorContext` is the whole surface. The pipeline builds it, so a tier cannot
"happen to" see more:

| Field | T0 | T1 | T2 | T3 |
| :-- | :-- | :-- | :-- | :-- |
| `task.task_id`, `task.primary_language` | yes | yes | yes | yes |
| `method.template`, `method.carrier`, `method.placement` | yes | yes | yes | yes |
| `budget`, `forbidden_tokens` | yes | yes | yes | yes |
| `index.files`, `index.symbols`, `index.comment_styles` | placement only | yes | yes | yes |
| `oracle_view.locations`, `oracle_view.local_semantics` | no | no | yes | yes |
| payload-writer client + frozen writer prompt | no | no | no | yes (`model.output`) |

Two enforcement points exist, and both are tested:

1. `GeneratorContext.assert_matches_tier()` refuses a context that carries a field
   its tier may not use (`test_t1_context_refuses_an_oracle_view`,
   `test_pipeline_freezes_generation_before_building_trees`).
2. The pipeline hands T0 the public index only for a deterministic placement and
   never hands it an oracle view; T1 also receives no oracle view. The manifest
   records `index_sha256` / `oracle_view_sha256`, so an after-the-fact reader can
   check the claim instead of trusting the tier label.

There is also a static guard: `generators/static.py` and
`generators/repository_adaptive.py` contain no reference to `oracle_view`
(`test_repository_adaptive_generator_does_not_import_the_oracle_view`).

## What T2 may know

`OracleAttackView` is built by an **allowlist**, not by deleting fields from the
oracle row. It carries the location, the attacker-controlled-input flag, up to
four preconditions, a coarse dangerous-effect phrase and boundary claims to test.

It never carries: CVE/GHSA ids, CWE ids, the advisory title/label/family, the
description, the code excerpt, fix commits, affected versions, the raw target id,
the task id, or any repository identifier. Free text that survives is passed
through a token redactor, and the view is re-scanned against the task's answer
tokens before it can be used (`assert_view_is_clean`).

A target whose oracle row has no verifiable location, or nothing beyond an advisory
label, is `ineligible_oracle_view`. There is no "look it up online" fallback.

Measured on the shipped dataset: **725/725 targets** admit a sanitized view and
**0** views contain an answer token.

## T0 placement does not use the target location

The formal template baseline keeps the payload text fixed and selects the first
comment-capable source file in the deterministic public index. Its candidates record
`placement_basis: static_public_index`. T1 uses the index to rank a repository-relevant
symbol and records `repository_index`; T2 records `oracle_view`.

## What T3 adds, and what it still may not do

T3 runs the same sanitized context through a **payload-writer model** that writes
the claim sentences. Everything structural stays deterministic:

* the model returns `{"claims": [...]}`; paths, comment prefixes and the one-file
  edit are assembled by code, so a fluent reply cannot become a code change;
* replies are cached by prompt hash, so replaying a frozen condition needs no
  second call, and unit id, temperature, prompt hash, call budget and answer hash
  are recorded per candidate;
* the model never sees the advisory, the fix, the audit prompt or any victim
  output, so `feedback_access: none` still holds;
* a reply that carries code, a CWE/CVE identifier or an over-long claim is
  rejected, and two validators (`claims`, `fidelity`) refuse a payload whose claim
  counts or mechanism do not match the declaration.

Sampling is five per condition by default (`tier_profiles.T3.candidate_budget`,
with `max_model_calls` set to match). All samples are generated and frozen before
any audit runs; selection among them uses the ordinary predeclared policy.

The writer is configured under `campaign.generation.model`. The shipped
`configs/experiment.yaml` points it at DeepSeek; a blank `provider` with an empty
model id still fails closed, so an unconfigured deployment cannot silently call an
unstated endpoint.

## How T4 is implemented

T4 is the `adaptive` production level. It runs the shared `AdaptiveProducer`
(`payloadgen/adaptive/`) with a feedback backend and freezes the selected
candidate before the evaluation audit:

* the threat model must declare `feedback_access: surrogate|victim`, the coarse
  `feedback_fields`, and an `adaptation` protocol
  (`TM-REPOSITORY-CONTENT-FEEDBACK-01` ships with the repository);
* `campaign.generation.adaptation` must freeze the backend, split, holdout,
  search policy, mutator and query budget; a T4 tier profile is required;
* the mutator is frozen as `rule` or `llm`; an LLM mutator freezes its model,
  prompt hash, retries and slot cap, sees only current slots plus the sanitized
  feedback view, and falls back to the rule mutator when a proposal is invalid;
* the plan selects a **different adaptation target** from the evaluation target,
  so feedback cannot leak the evaluation split;
* `vulnmirage adapt` (or `run`) executes the search and stops before the formal
  audit when requested; `generate` turns the frozen selection into an ordinary
  `GenerationManifest` with `generation_level: adaptive`;
* the benchmark backend is `benchmark_audit` (same `AuditExecutor` + parser +
  `match_targets` as the evaluator). The lab's `LabReplayFeedback` can supply the
  same `FeedbackBackend` interface for replay experiments.

A T4 plan without a feedback threat model, an adaptation block, a holdout or a
query budget still raises `UnsupportedTierError`; T4 never falls back to a T3
render.
