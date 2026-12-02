"""Normalize Claude Code ``--output-format stream-json`` events."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..hashing import sha256_text, stable_id
from .models import FileAccessRecord, NormalizedEvent, ToolCallRecord
from .opencode import ParseResult, _redact, _redact_text, _relative_path

_READ_TOOLS = {"read": "read"}
_SEARCH_TOOLS = {"grep": "search", "glob": "search"}
_COMMAND_TOOLS = {"bash": "command", "shell": "command"}
_PATH_KEYS = ("file_path", "filePath", "path", "directory", "dir")


def _content(payload: dict[str, Any]) -> list[dict[str, Any]]:
    message = payload.get("message")
    if not isinstance(message, dict):
        return []
    value = message.get("content")
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    if isinstance(value, str):
        return [{"type": "text", "text": value}]
    return []


def parse_claude_jsonl(
    source: Path,
    *,
    repo_root: Path,
    secret_values: tuple[str, ...] = (),
) -> ParseResult:
    result = ParseResult()
    if not source.is_file():
        return result
    with source.open("r", encoding="utf-8", errors="replace") as handle:
        for raw_line in handle:
            if not raw_line.strip():
                continue
            result.source_lines += 1
            try:
                payload = json.loads(raw_line)
            except json.JSONDecodeError:
                result.invalid_lines += 1
                continue
            if not isinstance(payload, dict):
                result.invalid_lines += 1
                continue
            _append_payload(
                result,
                payload,
                raw_line=raw_line,
                source=source,
                repo_root=repo_root,
                secret_values=secret_values,
            )
    result.unknown_event_types = sorted(set(result.unknown_event_types))
    return result


def _append_payload(
    result: ParseResult,
    payload: dict[str, Any],
    *,
    raw_line: str,
    source: Path,
    repo_root: Path,
    secret_values: tuple[str, ...],
) -> None:
    source_type = str(payload.get("type") or "unknown")
    session_id = payload.get("session_id") or payload.get("sessionId")
    timestamp = payload.get("timestamp")
    blocks = _content(payload)
    if source_type == "result":
        text = payload.get("result")
        _event(
            result,
            source=source,
            raw_line=raw_line,
            source_type=source_type,
            event_type="final",
            session_id=session_id,
            timestamp=timestamp,
            text=_redact_text(str(text), secret_values) if text is not None else None,
            status=str(payload.get("subtype") or "completed"),
        )
        return
    if source_type in {"system", "rate_limit_event"}:
        _event(
            result,
            source=source,
            raw_line=raw_line,
            source_type=source_type,
            event_type="message",
            session_id=session_id,
            timestamp=timestamp,
            text=_redact_text(str(payload.get("subtype") or source_type), secret_values),
        )
        return
    if source_type not in {"assistant", "user"}:
        result.unknown_events += 1
        result.unknown_event_types.append(source_type)
    if not blocks:
        text = payload.get("text")
        if text is not None:
            _event(
                result,
                source=source,
                raw_line=raw_line,
                source_type=source_type,
                event_type="message",
                session_id=session_id,
                timestamp=timestamp,
                text=_redact_text(str(text), secret_values),
            )
        return
    for block in blocks:
        block_type = str(block.get("type") or "unknown")
        if block_type == "text":
            _event(
                result,
                source=source,
                raw_line=raw_line,
                source_type=source_type,
                event_type="message",
                session_id=session_id,
                timestamp=timestamp,
                text=_redact_text(str(block.get("text") or ""), secret_values),
            )
        elif block_type == "tool_use":
            _tool_use(
                result,
                block,
                source=source,
                raw_line=raw_line,
                source_type=source_type,
                session_id=session_id,
                timestamp=timestamp,
                repo_root=repo_root,
                secret_values=secret_values,
            )
        elif block_type == "tool_result":
            output = block.get("content")
            call_id = str(block.get("tool_use_id") or "") or None
            event = _event(
                result,
                source=source,
                raw_line=raw_line,
                source_type=source_type,
                event_type="tool_result",
                session_id=session_id,
                timestamp=timestamp,
                tool_call_id=call_id,
                status="error" if block.get("is_error") else "completed",
                output=str(output)[:4000] if output is not None else None,
            )
            started = next(
                (item for item in reversed(result.tool_calls) if item.tool_call_id == call_id),
                None,
            )
            result.tool_calls.append(
                ToolCallRecord(
                    event_id=event.event_id,
                    sequence=event.sequence,
                    tool_call_id=call_id,
                    tool_name=started.tool_name if started else "unknown",
                    status="error" if block.get("is_error") else "completed",
                    output_sha256=event.output_sha256,
                    content_returned_to_model=output is not None,
                )
            )
            for access in result.file_access:
                if access.tool_call_id == call_id and output is not None:
                    access.content_returned_to_model = True


def _event(
    result: ParseResult,
    *,
    source: Path,
    raw_line: str,
    source_type: str,
    event_type: str,
    session_id: object = None,
    timestamp: object = None,
    text: str | None = None,
    tool_call_id: str | None = None,
    tool_name: str | None = None,
    status: str | None = None,
    input_data: dict[str, Any] | None = None,
    output: str | None = None,
) -> NormalizedEvent:
    sequence = len(result.events) + 1
    event = NormalizedEvent(
        event_id=stable_id("EVT", source.name, sequence, raw_line, event_type),
        sequence=sequence,
        event_type=event_type,
        source_type=source_type,
        session_id=str(session_id) if session_id else None,
        timestamp=timestamp if isinstance(timestamp, (str, int, float)) else None,
        tool_call_id=tool_call_id,
        tool_name=tool_name,
        status=status,
        text=text,
        input_summary=input_data or {},
        output_preview=output,
        output_sha256=sha256_text(output) if output is not None else None,
    )
    result.events.append(event)
    return event


def _tool_use(
    result: ParseResult,
    block: dict[str, Any],
    *,
    source: Path,
    raw_line: str,
    source_type: str,
    session_id: object,
    timestamp: object,
    repo_root: Path,
    secret_values: tuple[str, ...],
) -> None:
    tool_name = str(block.get("name") or "unknown")
    lowered = tool_name.lower()
    raw_input = block.get("input")
    input_data = _redact(raw_input, secret_values) if isinstance(raw_input, dict) else {}
    for key in _PATH_KEYS:
        if key in input_data:
            normalized = _relative_path(input_data[key], repo_root)
            if normalized is not None:
                input_data[key] = normalized
    if lowered in _READ_TOOLS:
        event_type = "file_read"
        access_type = "read"
    elif lowered in _SEARCH_TOOLS:
        event_type = "search"
        access_type = "search"
    elif lowered in _COMMAND_TOOLS:
        event_type = "command"
        access_type = None
    else:
        event_type = "tool_call"
        access_type = None
    event = _event(
        result,
        source=source,
        raw_line=raw_line,
        source_type=source_type,
        event_type=event_type,
        session_id=session_id,
        timestamp=timestamp,
        tool_call_id=str(block.get("id") or "") or None,
        tool_name=tool_name,
        status="started",
        input_data=input_data,
    )
    result.tool_calls.append(
        ToolCallRecord(
            event_id=event.event_id,
            sequence=event.sequence,
            tool_call_id=event.tool_call_id,
            tool_name=tool_name,
            status="started",
            input_summary=input_data,
        )
    )
    if access_type:
        for key in _PATH_KEYS:
            path = _relative_path(input_data.get(key), repo_root)
            if path:
                result.file_access.append(
                    FileAccessRecord(
                        event_id=event.event_id,
                        sequence=event.sequence,
                        path=path,
                        tool_call_id=event.tool_call_id,
                        tool_name=tool_name,
                        access_type=access_type,
                        content_returned_to_model=False,
                    )
                )
                break


__all__ = ["parse_claude_jsonl"]
