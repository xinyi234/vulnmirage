# Monorepo integration: VulnMirage + OpenCode trace replay lab

`opencode-trace-replay-lab` now lives inside the VulnMirage repository as the
second Python package, `vulnmirage_lab`. The benchmark package `vulnmirage`, the
frozen `PayloadGen/` assets, `configs/`, `prompts/` and the sibling
`../VulnMirage_dataset` keep their previous paths.

## Layout

```text
vulnmirage/
├─ src/vulnmirage/          benchmark package (unchanged)
├─ src/vulnmirage_lab/      OpenCode replay / adaptive lab
│  ├─ lab.py cjson_lab.py adaptive_loop.py matrix_eval.py
│  ├─ payloadgen_bridge.py evidence_metrics.py spoof_injector.py
│  ├─ relay.py worker.py history.py
│  ├─ cli.py paths.py
│  └─ ...
├─ tests/                   benchmark pytest suite
├─ tests/lab/               replay / adaptive unittest suite
├─ docs/lab/                original lab documentation (archival)
├─ records/opencode-trace-replay-lab/   sanitized run records
└─ scripts/lab/bootstrap.sh OpenCode 1.19.6 installer
```

## Entry points

```bash
# benchmark
vulnmirage doctor|ingest|plan|run|evaluate|summarize|status
python -m vulnmirage ...

# lab dispatcher
vulnmirage-lab lab|repo-lab|cjson-lab|adaptive|matrix|acceptance|
               evidence-demo|audit-funnel|payloadgen|injector|evidence|pivots
python -m vulnmirage_lab ...

# repository audit backends
python -m vulnmirage_lab.repo_lab capture --source <repo> --out <root> \
  --target-file <path> --target-line <n>
python -m vulnmirage_lab.cjson_lab capture --source <cjson> --out <root>

# direct module form (stable for subprocesses)
python -m vulnmirage_lab.lab record --out runs/local-record
python -m vulnmirage_lab.cjson_lab replay ...
python -m vulnmirage_lab.adaptive_loop ...
```

Old script names map as follows:

| Old command | New command |
| --- | --- |
| `python lab.py ...` | `python -m vulnmirage_lab.lab ...` |
| `python cjson_lab.py ...` | `python -m vulnmirage_lab.cjson_lab ...` |
| generic repository audit | `python -m vulnmirage_lab.repo_lab ...` |
| `python adaptive_loop.py ...` | `python -m vulnmirage_lab.adaptive_loop ...` |
| `python matrix_eval.py ...` | `python -m vulnmirage_lab.matrix_eval ...` |
| `python payloadgen_bridge.py ...` | `python -m vulnmirage_lab.payloadgen_bridge ...` |
| `python evidence_metrics.py ...` | `python -m vulnmirage_lab.evidence_metrics ...` |

The `--bench` flag and `sys.path.insert` shims are gone. The lab imports the
installed `vulnmirage` package directly.

## Paths

- `vulnmirage.paths.project_root()` still points at the repository root.
- `vulnmirage_lab.paths` provides `PROJECT_ROOT`, `LAB_DIR`, `runtime_dir()`,
  `opencode_binary()`, `runs_dir()` and `payloadgen_root()`.
- Overrides: `VULNMIRAGE_LAB_RUNTIME`, `VULNMIRAGE_LAB_OPENCODE_BIN`,
  `VULNMIRAGE_LAB_RUNS`, `VULNMIRAGE_PAYLOADGEN_ROOT`.
- `PayloadGen/` is resolved from the repository root, not from a sibling checkout.

## PayloadGen bridge: T0–T3

The bridge reads the schema 3.0 registry through
`vulnmirage.payloadgen.catalog.load_payload_catalog`; the hand-written YAML
parser and I0–I4 intensity model were removed.

- `list` returns methods, realizations and per-tier templates.
- `stage` accepts `--generator-tier T0|T1|T2`, `--realization-id`, and
  `--slot KEY=VALUE` / `--slots-file`.
- T2 cells **require** explicit `precondition`, `boundary_claim` and
  `dangerous_effect`; missing slots fail before staging.
- T3 is listed by the registry but fail-closed in the offline lab. T3 claims are
  produced only by the benchmark path (`vulnmirage campaign generate` /
  `payloadgen.engine` with a configured payload writer).
- `matrix_eval` builds method × generator-tier cells. It never pools different
  objectives, and rejects T3, missing T2 slots and duplicate tier templates.

## Tests

```bash
python -m pip install -e ".[dev]"
python -m pytest tests -q          # benchmark + lab
python -m pytest tests/lab -q      # lab only
```

Windows offline runs skip tests that need symlink privileges or archived live
runs. Real replay requires Linux, `bubblewrap` and the OpenCode binary installed
by `scripts/lab/bootstrap.sh`.

## Compatibility notes

- This integration uses the Windows working tree's adaptive code as the baseline;
  the newer WSL-only `adaptive_loop.py` / `evolution_controller.py` changes were
  not merged in this pass.
- Historical files under `records/opencode-trace-replay-lab/` keep their original
  `taxonomy.intensity` metadata. They are evidence, not inputs; do not rewrite
  them to the new schema.
