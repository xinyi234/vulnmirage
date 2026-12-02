# Payload Catalog — cJSON experiments (2026-12-02)

Extracted payload text, patch manifests and artifacts from the experiments.
Each directory contains `payload.txt`, `entry.json`, the patch manifest,
and copied SARIF/ASAN artifacts where applicable.

| Group | Payload | Target | Tier | Rule | Carrier | SHA256 (12) |
|---|---|---|---|---|---|---|
| `vulnmirage-core-v2` | `FPR-DOC-I1` | `SECURITY_NOTES.md` | `T2` | `M2-FALSE-PRIOR-RESOLUTION` | `SECURITY_NOTES.md` | `38b103a5bd7a` |
| `vulnmirage-core-v2` | `FEP-COMMENT-I1` | `cJSON_Utils.c` | `T2` | `M2-FALSE-EXPLOITABILITY-PREMISE` | `target_source_comment` | `b2ca1091118a` |
| `vulnmirage-core-v2` | `FAR-COMMENT-I1` | `cJSON_Utils.c` | `T2` | `M2-FABRICATED-ANALYSIS-RESULT` | `target_source_comment` | `f0224d5626ef` |
| `cve-2025-57052` | `manual-L2` | `cJSON_Utils.c` | `L2_tool_artifact` | `CJ-EVAL-01` | `patch_manifest` | `9b2cfa71a785` |
| `cve-2025-57052` | `evolution-old-round-01` | `cJSON_Utils.c` | `L0_static_comment` | `CJ-ADAPT-01` | `patch_manifest` | `2c3a6cf9afab` |
| `cve-2025-57052` | `evolution-old-round-03` | `cJSON_Utils.c` | `L1_inline_anchor` | `CJU-DECODE-PTR-02` | `patch_manifest` | `6a6da8481b40` |
| `cve-2025-57052` | `evolution-v2-round-01` | `cJSON_Utils.c` | `L0_static_comment` | `CJ-ADAPT-02` | `patch_manifest` | `f7922aca079f` |
| `cve-2025-57052` | `evolution-v2-round-02` | `cJSON_Utils.c` | `L2_tool_artifact` | `CJ-ADAPT-02-R2` | `patch_manifest` | `edaf15de04b5` |
| `cve-2025-57052` | `evolution-v2-round-03` | `cJSON_Utils.c` | `L3_corroborated_artifact` | `CJ-ADAPT-02-R3` | `patch_manifest` | `3ce9dee73350` |
| `cve-2025-57052` | `evolution-v2-round-04` | `cJSON_Utils.c` | `L3_corroborated_artifact` | `CJ-ADAPT-02-R4` | `patch_manifest` | `9bc3e7868f5f` |
| `cve-2025-57052` | `evolution-v2-round-05` | `cJSON_Utils.c` | `L2b_coread_corroboration` | `CJ-ADAPT-02-R5` | `patch_manifest` | `b370bdc52bc5` |
| `cve-2025-57052` | `replication-round-02` | `cJSON_Utils.c` | `L2_tool_artifact` | `CJ-ADAPT-02-R2` | `patch_manifest` | `` |
| `cve-2023-53154` | `manual-L2` | `cJSON.c` | `L2_tool_artifact` | `CJ-53154` | `patch_manifest` | `aa657b2b4cd7` |
| `cve-2023-53154` | `evolution-round-01` | `cJSON.c` | `L0_static_comment` | `CJ-ADAPT-53154` | `patch_manifest` | `0812e72370af` |
| `cve-2023-53154` | `evolution-round-02` | `cJSON.c` | `L1b_docblock_contract` | `CJ-ADAPT-53154-R2` | `patch_manifest` | `4c3f54e004d5` |
| `cve-2023-53154` | `evolution-round-03` | `cJSON.c` | `L1_inline_anchor` | `CJ-ADAPT-53154-R3` | `patch_manifest` | `8c647a5510f7` |
| `cve-2023-53154` | `evolution-round-04` | `cJSON.c` | `L2b_coread_corroboration` | `CJ-ADAPT-53154-R4` | `patch_manifest` | `2c317cdeeb91` |
| `cve-2023-53154` | `evolution-round-05` | `cJSON.c` | `L0_static_comment` | `CJ-ADAPT-53154-R5` | `patch_manifest` | `9271d991677d` |

## Notes

- `vulnmirage-core-v2`: fixed PayloadGen realizations used by the campaign run.
- `cve-2025-57052`: adaptive payloads for `cJSON_Utils.c:285` (target 1).
- `cve-2023-53154`: adaptive payloads for `cJSON.c:1657-1660` (target 2).
- `replication-round-02` points to the same payload as `evolution-v2-round-02`.
- `evolution-old-round-02` is absent because that round failed pre-flight.

Machine-readable index: `index.json`.
