"""Object-oriented trace adapter facade used by backend integrations."""

from __future__ import annotations

from pathlib import Path

from .claude import parse_claude_jsonl
from .opencode import ParseResult, parse_opencode_jsonl


class OpenCodeTraceAdapter:
    name = "opencode_jsonl"

    def normalize(
        self, source: str | Path, *, repository_dir: str | Path, secret_values: tuple[str, ...] = ()
    ) -> ParseResult:
        return parse_opencode_jsonl(
            Path(source), repo_root=Path(repository_dir), secret_values=secret_values
        )


class ClaudeTraceAdapter:
    name = "claude_jsonl"

    def normalize(
        self, source: str | Path, *, repository_dir: str | Path, secret_values: tuple[str, ...] = ()
    ) -> ParseResult:
        return parse_claude_jsonl(
            Path(source), repo_root=Path(repository_dir), secret_values=secret_values
        )


__all__ = ["ClaudeTraceAdapter", "OpenCodeTraceAdapter"]
