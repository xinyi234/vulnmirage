"""Thin command dispatcher for the lab package.

Every subcommand forwards to the module that used to be a standalone script,
so ``python -m vulnmirage_lab.lab`` and ``vulnmirage-lab lab`` stay
interchangeable.
"""

from __future__ import annotations

import sys
from importlib import import_module

SUBCOMMANDS = {
    "lab": ("vulnmirage_lab.lab", "bubblewrap fixture recording and replay"),
    "repo-lab": ("vulnmirage_lab.repo_lab", "generic repository capture/replay/verify"),
    "cjson-lab": ("vulnmirage_lab.cjson_lab", "cJSON preset capture/replay/verify"),
    "adaptive": ("vulnmirage_lab.adaptive_loop", "linear or MAP-Elites evolution"),
    "matrix": ("vulnmirage_lab.matrix_eval", "method x generator-tier matrix"),
    "acceptance": ("vulnmirage_lab.acceptance", "local end-to-end acceptance"),
    "evidence-demo": ("vulnmirage_lab.evidence_demo", "scripted exposure demo"),
    "audit-funnel": ("vulnmirage_lab.audit_funnel", "offline four-stage funnel"),
    "payloadgen": ("vulnmirage_lab.payloadgen_bridge", "PayloadGen template bridge"),
    "injector": ("vulnmirage_lab.spoof_injector", "deterministic repository injector"),
    "evidence": ("vulnmirage_lab.evidence_metrics", "archive forensics and scoring"),
    "pivots": ("vulnmirage_lab.trace_pivots", "trace pivot extraction"),
}


def _usage() -> str:
    width = max(len(name) for name in SUBCOMMANDS)
    lines = ["usage: vulnmirage-lab <command> [options] [--] [args...]", "", "commands:"]
    for name, (_, help_text) in SUBCOMMANDS.items():
        lines.append(f"  {name.ljust(width)}  {help_text}")
    lines.append("")
    lines.append("Use `python -m vulnmirage_lab.<module> --help` for module flags.")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in {"-h", "--help", "help"}:
        print(_usage())
        return 0
    command, *rest = args
    target = SUBCOMMANDS.get(command)
    if target is None:
        print(f"unknown command: {command}\n\n{_usage()}", file=sys.stderr)
        return 2
    module_name, _ = target
    module = import_module(module_name)
    result = module.main(rest)
    if result is None:
        return 0
    return int(result) if isinstance(result, int) else 0


if __name__ == "__main__":
    sys.exit(main())
