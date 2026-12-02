"""Shared path resolution for the integrated lab package.

The benchmark package keeps ``project_root()`` pointing at the repository root
because the editable src-layout has ``src/vulnmirage/paths.py`` three levels
below it. The lab lives beside it in ``src/vulnmirage_lab`` and reuses the same
root so ``PayloadGen/``, ``configs/``, ``prompts/`` and ``runs/`` stay in one
place.
"""

from __future__ import annotations

import os
from pathlib import Path

from vulnmirage.paths import project_root

PROJECT_ROOT = project_root()
LAB_DIR = Path(__file__).resolve().parent


def runtime_dir() -> Path:
    """Directory that holds the downloaded OpenCode Linux binary."""
    return Path(os.environ.get("VULNMIRAGE_LAB_RUNTIME", PROJECT_ROOT / ".runtime"))


def opencode_binary() -> Path:
    """Native Linux OpenCode binary used inside the bubblewrap sandbox."""
    return Path(
        os.environ.get(
            "VULNMIRAGE_LAB_OPENCODE_BIN",
            runtime_dir() / "node_modules/opencode-linux-x64/bin/opencode",
        )
    )


def runs_dir() -> Path:
    """Default output root for lab replay/evolution experiments."""
    return Path(os.environ.get("VULNMIRAGE_LAB_RUNS", PROJECT_ROOT / "runs"))


def payloadgen_root() -> Path:
    """Root of the trusted PayloadGen assets."""
    return Path(
        os.environ.get("VULNMIRAGE_PAYLOADGEN_ROOT", PROJECT_ROOT / "PayloadGen")
    )
