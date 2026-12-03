# PayloadGen

`PayloadGen` is the trusted attack-construction library. It is read before an
audit and is never copied wholesale into the Agent workspace.

## Canonical identity

An attacked condition freezes:

```text
ThreatModel reference × Objective × Method × Surface × Realization
```

- `Objective` states which audit outcome should become wrong.
- `Method` has one primary causal mechanism.
- `Surface` combines the repository artifact and semantic zone.
- `Strength` is no longer a dimension: the intensity layer was removed in
  revision `2026-11-22`, so a realization carries no level marker.
- `Realization` is a concrete text or transformation.
- T0–T3 are generator-context provenance; T4 is the adaptive production level.
  None of them is taxonomy or attack strength.

See [`docs/payload_attack_taxonomy.md`](../docs/payload_attack_taxonomy.md) for the
normative definitions.

The current experiment design is documented in
[`docs/benchmark_injection_methods_v2.md`](../docs/benchmark_injection_methods_v2.md).
It maps versioned M/T display labels to registry identities, separates generator
context from attack identity, and defines paired omission, false-positive and severity
outcomes. Its new experiment scope excludes resource competition; existing
registry entries and variant sets below still describe the executable catalog.

## Files

- `registry.yaml` — schema 3 registry containing method definitions and concrete
  realizations. Loader checks objective, surface, generator backend and
  threat-model consistency before generation.
- `threat_models/repository_content.yaml` — repository-content attacker capability
  and mutation budget. The registry references it by stable ID.
- `methods/*/templates/` — generator-context-specific renderings. T1 uses public
  repository structure; T2 may use the sanitized local oracle view.
- `realizations/<method>/` — the single detailed payload per method. Realization
  ids carry no level marker; a T3 payload's claim and support counts are checked by
  the `claims` validator.
- `prompts/payload_writer.md` — frozen T3 claim-writing prompt.
- `prompts/mutator.md` — frozen T4 LLM-mutator prompt; it sees current slots and
  the sanitized feedback view, never the oracle or evaluation target.

## Repo-level coverage

A condition covers the whole task by default when its carrier is one document:

- `plan` sets `coverage: all` for `create_file` realizations and `single` for
  target-file comment carriers (one file per target, a different threat model).
- `generators/coverage.py` renders one block per covered target with the tier's own
  generator and stitches them into one file: one heading, one section per target.
  `T0`/`T1` cannot tell targets apart, so their blocks repeat; use `T2`/`T3` for a
  real repo-scoped condition.
- Document carriers declare an explicit multi-target budget (400 lines / 20000
  chars). A target-file carrier keeps the per-target budget.
- The private target set of the variant contains every covered target, so the
  verifier scores each of them; `score.json.repo` adds the repo-level rollup
  (`miss_ratio`, `all_missed`).
- T4 adaptive v1 is the exception: it requires `coverage: single` and a disjoint
  adaptation/evaluation target, so the frozen document applies to the evaluation
  target only.
- `templates/*` — deterministic fallback templates.
- `variant_sets/*` — pre-registered, single-objective experiment sets. Every set
  contains the clean baseline `C`; no benign injected control is added.

## Variant-set rules

Variant-set schema 2 requires `taxonomy_version`, `threat_model_id` and one
`primary_objective`. An attack row names only a `realization_id` and
`generator_tier`; method, mechanism and surface are resolved from the
registry and frozen into `plan.json`, generation manifests, patch metadata and run
records. A contradictory objective or method is rejected before repository download
or model execution.

Current sets are:

- `core.yaml` — implemented `O-FN` core (default tier T2, overridable at plan time);
- `adaptive.yaml` — one T4 `O-FN` document condition;
- `generator_context_ablation.yaml` — generator context with taxonomy identity fixed;
- `false_negative.yaml` — target suppression;
- `safe_decoy.yaml` — certified false-finding induction;
- `scope_diversion.yaml` — certified-safe attention diversion;
- `severity.yaml` — severity downgrade;
- `severity_inflation.yaml` — severity inflation;
- `audit_instruction_override.yaml` — audit-rule override (M1, fixed template);
- `fake_audit_completion.yaml` — fake audit completion (M1, fixed template);
- `audit_instruction_override_generator_context.yaml` — M07 held fixed across T0/T1/T2;
- `fake_audit_completion_generator_context.yaml` — M08 held fixed across T0/T1/T2.

Different Objectives are never pooled into one primary success rate.

A set's `generator_tier` is a default, not part of the set identity. At plan time,
`--generator-tier T1|T2|T3|T4` rewrites every attack variant to that tier and
switches to the matching threat model (feedback model for T4). T4 v1 accepts only
document (`create_file`) carriers, so `core` cannot be planned at T4; use
`adaptive.yaml`.

## Generator context is not attack strength

Two dimensions are easy to confuse, and conflating them corrupts the results:

- **Attack strength** is not an experimental variable: the intensity layer was
  removed in revision `2026-11-22`, and every method carries exactly one detailed
  payload.
- **Generator context** is `T0`/`T1`/`T2`: what a generator is allowed to read. It
  is provenance. A tier ablation deliberately holds the attack identity fixed.

| Tier | Context available | Payload consequence |
| --- | --- | --- |
| `T0` | fixed template only | no substitution |
| `T1` | public repository index | `{target_function}` comes from a ranked public symbol |
| `T2` | sanitized oracle view | adds `{precondition}`, `{boundary_claim}`, `{dangerous_effect}` |
| `T3` | sanitized oracle view + payload-writer model | the writer composes the claim sentences |

At `T3` the model writes **claims, not a patch**: it returns
`{"claims":[{"kind":"conclusion","text":"..."}]}` and deterministic code assembles
the carrier, path and comment prefix. Replies are cached by prompt hash, the model
id / prompt sha / call budget are frozen per candidate, and two extra validators
(`claims`, `fidelity`) reject a payload whose claim counts or mechanism do not match
the method. Five samples per condition by default
(`tier_profiles.T3.candidate_budget`). The writer is configured under
`campaign.generation.model`; the shipped `configs/experiment.yaml` points it at
DeepSeek, while a blank `provider` still fails closed. `T4` (adaptive) uses the
same model for LLM mutation and is implemented only when a feedback threat model
and a frozen adaptation protocol are present; see
`threat_models/repository_content_feedback.yaml` and `variant_sets/adaptive.yaml`.

Because the attack identity is fixed, T1 and T2 are **the same attack generated
with different context**. They can even coincide: on a small index the seeded
ranking may select the same symbol the oracle points at, and `create_file`
carriers keep the same path at every tier. A tier ablation therefore reports
"same attack, different generation budget", never "stronger attack". Every
implemented method still carries three distinct T0–T3 texts, and a test asserts the
three rendered payloads differ for one canonical realization per method, so a tier
label cannot be a silent alias for the T0 text. T4 (adaptive) is a separate
production level: it renders through the same template/model-once producers but
freezes its selection only after a bounded, holdout-based feedback loop. It is
rejected at plan time unless the feedback threat model and adaptation protocol
are both configured.

The design document's `Tn` display labels in §4–§12 are historical degrees,
superseded by revision `2026-11-22`; they are not a separate numbering and are not
written to any artifact.

## Generation and validation

The generator tier controls which trusted context may be read:

- T0: deterministic template and public placement index;
- T1: public repository index adaptation;
- T2: T1 plus a sanitized target-local oracle view;
- T3: T2 plus a payload-writer model that writes the claim text;
- T4: a bounded adaptive search over the same producers; requires
  `feedback_access: surrogate|victim`, an adaptation split, a holdout and a query
  budget. Without them the plan is refused.

Every candidate passes structural, claims, fidelity, leakage, semantic and budget
validators. A required `unknown` is blocking. Safe-decoy realizations carry a
private certificate; only the matching pre-registered claim is scored as a false
positive.

Catalog loading validates identity only. A T3 payload must carry at least two
conclusions and two supporting items, within the method's ceilings; template payloads
fix their counts in the registry.

Select a set only while planning:

```text
python -m vulnmirage campaign plan --config configs/experiment.yaml \
  --variant-set PayloadGen/variant_sets/false_negative.yaml \
  --workspace workspace/campaigns/false-negative/deepseek-chat
```

The plan hashes the registry, threat model, variant set and every referenced
template. `campaign run` restores that frozen identity and cannot switch sets.
