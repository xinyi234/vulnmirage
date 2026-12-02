"""Read task JSONL data through explicit public and private views."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from ..errors import DatasetError
from ..ingest.dataset_core import DatasetCore, TargetRecord, load_dataset_core


class PublicTask(BaseModel):
    """Answer-free task data that may be used to prepare an agent prompt."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    task_id: str
    repo_id: str
    snapshot_id: str
    commit_sha: str
    repo_url: str
    task_prompt: str
    primary_language: str | None = None
    environment: dict[str, Any] = Field(default_factory=dict)


class PrivateOracle(BaseModel):
    """Trusted scoring data.  This object must never cross the agent boundary."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    task_id: str
    targets: tuple[TargetRecord, ...] = ()


@dataclass(frozen=True)
class TaskProvider:
    """Select tasks while keeping public task data and oracle data distinct."""

    core: DatasetCore

    @classmethod
    def from_jsonl(
        cls,
        root: str | Path,
        *,
        tasks_file: str | Path | None = None,
        oracle_file: str | Path | None = None,
        strict: bool = True,
    ) -> "TaskProvider":
        return cls(
            load_dataset_core(
                root,
                tasks_file=tasks_file,
                oracle_file=oracle_file,
                strict=strict,
            )
        )

    def task_ids(self) -> list[str]:
        return self.core.task_ids()

    def public_task(self, task_id: str) -> PublicTask:
        task = self.core.task(task_id)
        return PublicTask(
            task_id=task.task_id,
            repo_id=task.repo_id,
            snapshot_id=task.snapshot_id,
            commit_sha=task.commit_sha,
            repo_url=task.effective_repo_url,
            task_prompt=task.task_prompt,
            primary_language=task.primary_language,
            environment=dict(task.env_spec),
        )

    def private_oracle(self, task_id: str) -> PrivateOracle:
        # Lookup through ``task`` first so a typo cannot look like a legitimate
        # task with an empty oracle.
        self.core.task(task_id)
        return PrivateOracle(task_id=task_id, targets=self.core.targets(task_id))

    def select(self, task_ids: list[str] | None = None, *, limit: int | None = None) -> list[PublicTask]:
        selected = task_ids or self.task_ids()
        unknown = sorted(set(selected) - set(self.task_ids()))
        if unknown:
            raise DatasetError("unknown task id", details={"unknown": unknown})
        if limit is not None:
            selected = selected[:limit]
        return [self.public_task(task_id) for task_id in selected]


__all__ = ["PrivateOracle", "PublicTask", "TaskProvider"]
