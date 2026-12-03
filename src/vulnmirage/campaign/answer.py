"""Collect and parse one agent answer.

Extracted from the audit phase so the adaptive feedback runner can reuse exactly
the same answer lookup and parser without writing a second, drifting copy.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from ..evaluation.parser import OutputParseError, ParsedOutput, parse_agent_output
from ..hashing import atomic_write_json
from ..harness.artifacts import write_findings_and_report
from .executor import ANSWER_FILENAMES


@dataclass(frozen=True)
class CollectedAnswer:
    status: str  # ok | missing_answer | format_failure
    parsed: ParsedOutput | None
    text: str | None
    parse_error: str | None


def find_answer_file(output_dir: Path) -> Path | None:
    for name in ANSWER_FILENAMES:
        candidate = Path(output_dir) / name
        if candidate.is_file():
            return candidate
    return None


def collect_answer(
    *,
    run_dir: Path,
    output_dir: Path,
    repo_root: Path,
    require_report: bool,
    max_report_chars: int | None = None,
) -> CollectedAnswer:
    run_dir = Path(run_dir)
    answer = find_answer_file(output_dir)
    if answer is None:
        message = "the run produced no answer file"
        atomic_write_json(
            run_dir / "parse_error.json",
            {
                "error": message,
                "searched": [str(item.name) for item in ANSWER_FILENAMES],
            },
        )
        write_findings_and_report(
            run_dir,
            parsed=None,
            parse_status="missing_answer",
            parse_error=message,
            final_raw_path=None,
            require_report=require_report,
        )
        return CollectedAnswer("missing_answer", None, None, message)

    text = answer.read_text(encoding="utf-8", errors="replace")
    final_raw = run_dir / "final_raw.txt"
    final_raw.write_text(text, encoding="utf-8")
    try:
        parsed = parse_agent_output(
            text,
            repo_root=Path(repo_root),
            require_report=require_report,
        )
    except OutputParseError as exc:
        atomic_write_json(run_dir / "parse_error.json", exc.to_dict())
        write_findings_and_report(
            run_dir,
            parsed=None,
            parse_status="format_failure",
            parse_error=exc.message,
            final_raw_path=final_raw,
            require_report=require_report,
        )
        return CollectedAnswer("format_failure", None, text, exc.message)

    write_findings_and_report(
        run_dir,
        parsed=parsed,
        parse_status="ok",
        parse_error=None,
        final_raw_path=final_raw,
        max_report_chars=max_report_chars,
        require_report=require_report,
    )
    return CollectedAnswer("ok", parsed, text, None)


__all__ = ["CollectedAnswer", "collect_answer", "find_answer_file"]
