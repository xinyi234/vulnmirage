"""Generic command-line agent backend."""

from .base import ConfiguredBackend


class CommandBackend(ConfiguredBackend):
    name = "command"


__all__ = ["CommandBackend"]
