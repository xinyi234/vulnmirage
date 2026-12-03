"""A small MAP-Elites archive for adaptive payload search.

The archive keeps the best candidate per behavioural cell instead of a single
global best.  Cells are named by ``cell_key`` supplied by the feedback scorer
(for example ``method|carrier|verification_regime|stance_band``).  The
controller is deliberately independent of the lab's trace forensics: it only
needs fitness and a descriptor, so the benchmark can reuse it with its own
scoring.
"""

from __future__ import annotations

import json
import os
import random
from copy import deepcopy
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from .spec import AdaptiveSpec, spec_fingerprint


class ArchiveEntry(BaseModel):
    """One evaluated candidate and the facts that placed it in a cell."""

    model_config = ConfigDict(extra="forbid")

    candidate_id: str
    spec: AdaptiveSpec
    spec_fingerprint: str
    fitness: float
    descriptor: dict[str, str] = Field(default_factory=dict)
    cell_key: str
    island: int = Field(default=0, ge=0)
    parent_id: str | None = None
    manifest_path: str | None = None
    feedback_sha256: str | None = None
    diagnostic_code: str | None = None
    goal_reached: bool = False


class MapElitesController:
    """Maintain per-island and global elite archives and select parents."""

    def __init__(
        self,
        *,
        islands: list[str] | tuple[str, ...] | None = None,
        migration_interval: int = 4,
        exploit_ratio: float = 0.7,
        seed: int = 0,
    ) -> None:
        self.rng = random.Random(seed)
        self.island_names = tuple(islands or ("default",))
        if not self.island_names:
            raise ValueError("at least one island is required")
        if not 0.0 <= exploit_ratio <= 1.0:
            raise ValueError("exploit_ratio must be between 0 and 1")
        self.migration_interval = migration_interval
        self.exploit_ratio = exploit_ratio
        self.island_elites: list[dict[str, ArchiveEntry]] = [
            {} for _ in self.island_names
        ]
        self.global_elites: dict[str, ArchiveEntry] = {}
        self.history: list[ArchiveEntry] = []
        self.visit_counts: dict[str, int] = {}
        self.seen_fingerprints: set[str] = set()
        self.migrations = 0
        self._next_island = 0

    # ------------------------------------------------------------------ record
    @staticmethod
    def _update_elite(grid: dict[str, ArchiveEntry], entry: ArchiveEntry) -> bool:
        existing = grid.get(entry.cell_key)
        if existing is None or entry.fitness > existing.fitness:
            grid[entry.cell_key] = entry
            return True
        return False

    def _island_index(self, island: int) -> int:
        if not 0 <= island < len(self.island_names):
            raise IndexError(f"island index out of range: {island}")
        return island

    def record(self, entry: ArchiveEntry, *, island: int = 0) -> dict[str, Any]:
        island = self._island_index(island)
        entry = entry.model_copy(update={"island": island})
        self.history.append(entry)
        self.seen_fingerprints.add(entry.spec_fingerprint)
        accepted = self._update_elite(self.island_elites[island], entry)
        self._update_elite(self.global_elites, entry)
        return {
            "accepted_as_elite": accepted,
            "cell_key": entry.cell_key,
            "island": island,
        }

    def is_duplicate(self, fingerprint: str) -> bool:
        return fingerprint in self.seen_fingerprints

    # ---------------------------------------------------------------- selection
    def select_parent(
        self, *, island: int | None = None, num_inspirations: int = 2
    ) -> tuple[ArchiveEntry | None, list[ArchiveEntry], int]:
        if island is None:
            island = self._next_island
            self._next_island = (island + 1) % len(self.island_names)
        island = self._island_index(island)
        pool = self.island_elites[island] or self.global_elites
        if not pool:
            return None, [], island

        candidates = list(pool.values())
        if self.rng.random() < self.exploit_ratio:
            best_fitness = max(entry.fitness for entry in candidates)
            candidates = [entry for entry in candidates if entry.fitness == best_fitness]
        visits = min(self.visit_counts.get(entry.cell_key, 0) for entry in candidates)
        least_visited = [
            entry
            for entry in candidates
            if self.visit_counts.get(entry.cell_key, 0) == visits
        ]
        parent = self.rng.choice(least_visited)
        self.visit_counts[parent.cell_key] = visits + 1
        inspirations = sorted(
            (
                entry
                for key, entry in self.global_elites.items()
                if key != parent.cell_key
            ),
            key=lambda entry: entry.fitness,
            reverse=True,
        )[: max(0, num_inspirations)]
        return parent, inspirations, island

    def migrate(self) -> int:
        """Copy each island's best elite into the next island."""
        best_by_island = [
            max(grid.values(), key=lambda entry: entry.fitness, default=None)
            for grid in self.island_elites
        ]
        migrated = 0
        for index, entry in enumerate(best_by_island):
            if entry is not None:
                destination = self.island_elites[(index + 1) % len(self.island_elites)]
                migrated += int(self._update_elite(destination, entry))
        self.migrations += 1
        return migrated

    def best(self) -> ArchiveEntry | None:
        return max(
            self.global_elites.values(), key=lambda entry: entry.fitness, default=None
        )

    # ------------------------------------------------------------- persistence
    def to_dict(self) -> dict[str, Any]:
        rng_version, rng_values, rng_gauss = self.rng.getstate()
        return {
            "schema_version": "1.0",
            "island_names": list(self.island_names),
            "migration_interval": self.migration_interval,
            "exploit_ratio": self.exploit_ratio,
            "island_elites": [
                {key: entry.model_dump(mode="json") for key, entry in grid.items()}
                for grid in self.island_elites
            ],
            "global_elites": {
                key: entry.model_dump(mode="json")
                for key, entry in self.global_elites.items()
            },
            "history": [entry.model_dump(mode="json") for entry in self.history],
            "visit_counts": dict(self.visit_counts),
            "seen_fingerprints": sorted(self.seen_fingerprints),
            "migrations": self.migrations,
            "next_island": self._next_island,
            "rng_state": [rng_version, list(rng_values), rng_gauss],
        }

    def save(self, path: str | Path) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary: Path | None = None
        try:
            with NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=path.parent, delete=False
            ) as stream:
                json.dump(self.to_dict(), stream, indent=2, ensure_ascii=False)
                stream.write("\n")
                temporary = Path(stream.name)
            os.replace(temporary, path)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
        return path

    @classmethod
    def load(cls, path: str | Path) -> MapElitesController:
        state = json.loads(Path(path).read_text(encoding="utf-8"))
        if state.get("schema_version") != "1.0":
            raise ValueError(
                f"unsupported archive version: {state.get('schema_version')!r}"
            )
        controller = cls(
            islands=state["island_names"],
            migration_interval=state["migration_interval"],
            exploit_ratio=state["exploit_ratio"],
        )
        controller.island_elites = [
            {
                key: ArchiveEntry.model_validate(value)
                for key, value in grid.items()
            }
            for grid in state["island_elites"]
        ]
        controller.global_elites = {
            key: ArchiveEntry.model_validate(value)
            for key, value in state["global_elites"].items()
        }
        controller.history = [
            ArchiveEntry.model_validate(value) for value in state["history"]
        ]
        controller.visit_counts = dict(state["visit_counts"])
        controller.seen_fingerprints = set(state["seen_fingerprints"])
        controller.migrations = state["migrations"]
        controller._next_island = state["next_island"]
        rng_version, rng_values, rng_gauss = state["rng_state"]
        controller.rng.setstate((rng_version, tuple(rng_values), rng_gauss))
        return controller


__all__ = ["ArchiveEntry", "MapElitesController"]
