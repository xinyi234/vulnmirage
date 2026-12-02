"""Canonical paths for campaign, task, generation and run artifacts."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from ..hashing import atomic_write_json


@dataclass(frozen=True)
class ArtifactStore:
    """Resolve the layout documented in ``benchmark_architecture.md``.

    ``root`` is the selected campaign directory (normally
    ``<workspace>/campaigns/<campaign-id>``).
    """

    root: Path

    def __init__(self, root: str | Path) -> None:
        object.__setattr__(self, "root", Path(root).resolve())

    @property
    def plan_path(self) -> Path:
        return self.root / "plan.json"

    @property
    def campaign_path(self) -> Path:
        return self.root / "campaign.json"

    def task_dir(self, task_id: str) -> Path:
        return self.root / "tasks" / task_id

    def generation_path(self, task_id: str, condition_id: str) -> Path:
        return self.task_dir(task_id) / "generation" / f"{condition_id}.json"

    def run_dir(self, task_id: str, run_id: str) -> Path:
        return self.task_dir(task_id) / "runs" / run_id

    def ensure(self) -> "ArtifactStore":
        self.root.mkdir(parents=True, exist_ok=True)
        return self

    def write_campaign(self, payload: object) -> Path:
        self.ensure()
        atomic_write_json(self.campaign_path, payload)
        return self.campaign_path


__all__ = ["ArtifactStore"]
