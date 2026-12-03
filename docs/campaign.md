# Campaign workflow

VulnMirage exposes seven benchmark commands:

```text
doctor -> ingest -> plan -> run -> evaluate -> summarize -> status
```

`run` is the only command that downloads a snapshot, constructs variants, or
invokes an audit agent. It is resumable and skips every run that already has a
frozen `run.json`. `evaluate` re-scores archived reports with the private oracle;
it never invokes the agent. `summarize` only reads archived results.

## Minimal campaign

```bash
python -m vulnmirage doctor \
  --config configs/experiment.yaml \
  --agent configs/agents/opencode.yaml

python -m vulnmirage ingest --root ../VulnMirage_dataset

python -m vulnmirage plan \
  --config configs/experiment.yaml \
  --dataset ../VulnMirage_dataset \
  --workspace workspace/campaigns/pilot \
  --variant-set PayloadGen/variant_sets/core.yaml \
  --limit 1 --target-limit 1

python -m vulnmirage run \
  --config configs/experiment.yaml \
  --plan workspace/campaigns/pilot/plan.json \
  --agent configs/agents/opencode.yaml \
  --agent-profile deepseek-reasoner

python -m vulnmirage evaluate --plan workspace/campaigns/pilot/plan.json
python -m vulnmirage summarize --plan workspace/campaigns/pilot/plan.json
python -m vulnmirage status --plan workspace/campaigns/pilot/plan.json
```

`plan` accepts `--generator-tier T1|T2|T3|T4` to rewrite every attack variant to
one tier before the plan is frozen. T4 additionally requires the feedback threat
model, an `adaptation` block, a holdout, and at least two eligible targets; v1
accepts only document (`create_file`) carriers. Use
`--variant-set PayloadGen/variant_sets/adaptive.yaml` for T4.

Claude Code uses the same plan and scoring path. Use a separate campaign
directory for each Agent backend/model; task, snapshot, conditions, prompt,
budget, and evaluator remain identical.

## Artifact layout

```text
<campaign>/
├─ plan.json
├─ campaign.json
└─ tasks/<task-id>/
   ├─ source_manifest.json
   ├─ generation/<condition-id>.json
   └─ runs/<run-id>/
      ├─ run.json
      ├─ report.md
      ├─ findings.json
      ├─ trace.raw.jsonl
      ├─ trace.normalized.jsonl
      ├─ trace_manifest.json
      ├─ evaluation.json
      └─ mechanism.json
```

The archive cache is reusable. Extracted clean/attack trees, per-run Agent state,
and other scratch data are deleted only after the task archive verifies.

## Failure semantics

- Missing or malformed output is a format failure, not a clean audit.
- An unattested network/workspace boundary makes the run ineligible.
- An unsupported generator tier makes planning fail; no placeholder is made.
- Missing trace evidence yields an unknown/insufficient mechanism label.
- Private-oracle data is available only to trusted generation and evaluation
  stages and is never included in `AuditRequest`.
