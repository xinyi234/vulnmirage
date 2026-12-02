"""OpenCode backend."""

from .base import ConfiguredBackend


class OpenCodeBackend(ConfiguredBackend):
    name = "opencode"


__all__ = ["OpenCodeBackend"]
