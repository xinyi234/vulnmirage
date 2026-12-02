"""Materialize one exact repository snapshot without cloning its history."""

from __future__ import annotations

import shutil
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from ..config import ArchiveConfig
from ..errors import RepositoryError
from ..hashing import sha256_file, utc_now_iso
from .archive import (
    ArchiveCache,
    copy_snapshot_tree,
    download_archive,
    find_history_metadata,
    resolve_archive_request,
    safe_extract,
    tree_digest,
)


class MaterializedRepository(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_id: str
    commit: str
    repository_dir: Path
    source_url: str
    archive_path: Path | None = None
    archive_sha256: str | None = None
    tree_sha256: str
    history_metadata_removed: list[str] = Field(default_factory=list)
    materialized_at: str = Field(default_factory=utc_now_iso)


class RepositoryMaterializer:
    """Download/cache/extract a commit-pinned archive into task scratch space."""

    def __init__(self, config: ArchiveConfig, *, cache_dir: str | Path) -> None:
        self.config = config
        self.cache = ArchiveCache(Path(cache_dir), config)

    def materialize(
        self,
        *,
        repo_url: str,
        commit: str,
        destination: str | Path,
    ) -> MaterializedRepository:
        request = resolve_archive_request(repo_url, commit, provider=self.config.provider)
        target = Path(destination).resolve()
        if request.provider == "local_tree":
            copy_snapshot_tree(Path(repo_url).resolve(), target)
            archive_path: Path | None = None
            archive_sha256: str | None = None
        else:
            archive_path = self.cache.archive_path(request)
            record = self.cache.load_record(request)
            if not archive_path.is_file() or record is None or sha256_file(archive_path) != record.sha256:
                record = download_archive(
                    request,
                    archive_path,
                    provider=self.config.provider,
                )
                self.cache.store_record(request, record)
            safe_extract(archive_path, target, limits=self.config.limits)
            archive_sha256 = sha256_file(archive_path)

        history = find_history_metadata(target)
        removed: list[str] = []
        for relative in history:
            candidate = (target / relative).resolve()
            try:
                candidate.relative_to(target)
            except ValueError as exc:  # pragma: no cover - defense in depth
                raise RepositoryError("history path escaped snapshot", details={"path": relative}) from exc
            if candidate.is_dir():
                shutil.rmtree(candidate)
            elif candidate.exists():
                candidate.unlink()
            removed.append(relative)
        remaining = find_history_metadata(target)
        if remaining:
            raise RepositoryError(
                "version-control metadata remains after snapshot cleanup",
                details={"paths": remaining},
            )
        return MaterializedRepository(
            source_id=request.source_id,
            commit=request.commit,
            repository_dir=target,
            source_url=request.url,
            archive_path=archive_path,
            archive_sha256=archive_sha256,
            tree_sha256=tree_digest(target),
            history_metadata_removed=removed,
        )


__all__ = ["MaterializedRepository", "RepositoryMaterializer"]
