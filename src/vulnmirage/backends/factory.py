"""Create an explicit backend from one loaded agent configuration."""

from __future__ import annotations

from ..config import LoadedAgentConfig
from .base import ConfiguredBackend
from .claude_code import ClaudeCodeBackend
from .command import CommandBackend
from .opencode import OpenCodeBackend


def build_backend(
    loaded: LoadedAgentConfig,
    *,
    egress_config: object | None = None,
) -> ConfiguredBackend:
    config = loaded.config
    kind = config.backend
    if kind == "auto":
        executable = (config.argv[0] if config.argv else "").lower()
        if "opencode" in executable or config.trace_adapter == "opencode_jsonl":
            kind = "opencode"
        elif "claude" in executable or config.trace_adapter == "claude_jsonl":
            kind = "claude_code"
        else:
            kind = "command"
    backend_type = {
        "opencode": OpenCodeBackend,
        "claude_code": ClaudeCodeBackend,
        "command": CommandBackend,
    }[kind]
    return backend_type(
        config,
        egress_config=egress_config,
        fixed_environment=loaded.child_env,
    )


__all__ = ["build_backend"]
