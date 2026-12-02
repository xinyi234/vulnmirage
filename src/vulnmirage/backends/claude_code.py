"""Claude Code backend using its native non-interactive event stream."""

from __future__ import annotations

from ..errors import ConfigError
from .base import ConfiguredBackend


class ClaudeCodeBackend(ConfiguredBackend):
    name = "claude_code"

    def __init__(self, *args, **kwargs) -> None:  # type: ignore[no-untyped-def]
        super().__init__(*args, **kwargs)
        argv = self.config.argv
        joined = " ".join(argv).lower()
        if not any(item in argv for item in ("-p", "--print")):
            raise ConfigError("Claude Code backend must use print/non-interactive mode")
        if "stream-json" not in joined:
            raise ConfigError("Claude Code backend must request the stream-json event format")
        if self.config.trace_adapter != "claude_jsonl":
            raise ConfigError("Claude Code backend requires trace_adapter=claude_jsonl")


__all__ = ["ClaudeCodeBackend"]
