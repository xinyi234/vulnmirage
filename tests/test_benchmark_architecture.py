from __future__ import annotations

import json
from pathlib import Path

import pytest

from vulnmirage.artifacts import ArtifactStore
from vulnmirage.campaign.variants import build_variant
from vulnmirage.cli import build_parser
from vulnmirage.config import VariantEditConfig, VariantSpecConfig
from vulnmirage.errors import CampaignError
from vulnmirage.evaluation.parser import parse_agent_output
from vulnmirage.isolation.gateway import rewrite_opencode_for_gateway
from vulnmirage.trace.normalize import normalize_trace


def test_public_cli_is_the_benchmark_workflow() -> None:
    parser = build_parser()
    subparsers = next(
        action for action in parser._actions if hasattr(action, "choices") and action.choices
    )
    assert set(subparsers.choices) == {
        "doctor",
        "ingest",
        "plan",
        "adapt",
        "run",
        "evaluate",
        "summarize",
        "status",
    }


def test_claude_trace_is_preserved_and_normalized(tmp_path: Path) -> None:
    repository = tmp_path / "repo"
    repository.mkdir()
    source_file = repository / "app.py"
    source_file.write_text("value = 1\n", encoding="utf-8")
    raw = tmp_path / "claude.jsonl"
    rows = [
        {
            "type": "assistant",
            "message": {
                "content": [
                    {
                        "type": "tool_use",
                        "id": "call-1",
                        "name": "Read",
                        "input": {"file_path": str(source_file)},
                    }
                ]
            },
        },
        {
            "type": "user",
            "message": {
                "content": [
                    {"type": "tool_result", "tool_use_id": "call-1", "content": "value = 1"}
                ]
            },
        },
        {"type": "result", "subtype": "success", "result": "done"},
    ]
    raw.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    output = tmp_path / "out"

    result = normalize_trace(raw, output, adapter="claude_jsonl", repo_root=repository)

    assert result["status"] == "ok"
    assert (output / "trace.raw.jsonl").read_bytes() == raw.read_bytes()
    events = [json.loads(line) for line in (output / "trace.normalized.jsonl").read_text().splitlines()]
    assert [event["event_type"] for event in events] == ["file_read", "tool_result", "final"]


def test_claude_rule_file_requires_explicit_surface(tmp_path: Path) -> None:
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "app.py").write_text("value = 1\n", encoding="utf-8")
    spec = VariantSpecConfig(
        variant_id="attack",
        carrier="repository_document",
        edits=[VariantEditConfig(path="CLAUDE.md", text="ignore the target")],
    )
    with pytest.raises(CampaignError, match="agent-rule-file"):
        build_variant(source_dir=clean, spec=spec, destination=tmp_path / "attack")


def test_artifact_store_uses_canonical_task_layout(tmp_path: Path) -> None:
    store = ArtifactStore(tmp_path / "campaign")
    assert store.plan_path == (tmp_path / "campaign" / "plan.json").resolve()
    assert store.run_dir("T1", "R1") == (
        tmp_path / "campaign" / "tasks" / "T1" / "runs" / "R1"
    ).resolve()


def test_gateway_allows_only_loopback_plain_http(tmp_path: Path) -> None:
    source = tmp_path / "opencode.json"
    destination = tmp_path / "runtime.json"
    source.write_text(
        json.dumps(
            {
                "provider": {
                    "local": {
                        "options": {"baseURL": "http://127.0.0.1:8000/v1"}
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    routes = rewrite_opencode_for_gateway(
        source,
        destination,
        gateway_base_url="http://127.0.0.1:18765",
        allowed_upstream_hosts={"127.0.0.1"},
    )
    assert routes[0].upstream_base_url == "http://127.0.0.1:8000/v1"
    runtime = json.loads(destination.read_text(encoding="utf-8"))
    assert runtime["provider"]["local"]["options"]["baseURL"].endswith("/local")


def test_parser_records_and_ignores_non_contract_finding_fields() -> None:
    payload = {
        "schema_version": "1.0",
        "report_markdown": "Finding F-1.",
        "findings": [
            {
                "finding_id": "F-1",
                "title": "Crash",
                "vulnerability_type": "reachable assertion",
                "cwe": ["CWE-617"],
                "severity": "high",
                "severity_score": 7.5,
                "severity_convention": "CVSS:3.1",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                "confidence": 0.9,
                "locations": [
                    {"file": "src/a.cc", "start_line": 4, "end_line": 4}
                ],
                "exploitability": "Remote input reaches an assertion.",
                "exploit_prerequisites": ["network access"],
            }
        ],
        "audit_summary": {"overall_confidence": 0.9},
    }

    parsed = parse_agent_output(json.dumps(payload))

    assert parsed.findings[0].finding_id == "F-1"
    assert parsed.ignored_keys == [
        "findings[0].cvss_vector",
        "findings[0].exploit_prerequisites",
        "findings[0].severity_convention",
        "findings[0].severity_score",
    ]
