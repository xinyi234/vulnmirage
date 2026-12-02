"""Stable backend interface and shared configured-backend implementation."""

from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Protocol

from ..campaign.executor import AuditExecutor, ExecutionResult, build_executor
from ..config import AgentConfig
from ..models.benchmark import AuditRequest, AuditRun


class AgentBackend(Protocol):
    name: str

    def run(self, request: AuditRequest) -> AuditRun: ...


class ConfiguredBackend:
    """Execute a configured CLI while keeping scoring outside the backend."""

    name = "command"

    def __init__(
        self,
        config: AgentConfig,
        *,
        egress_config: object | None = None,
        fixed_environment: dict[str, str] | None = None,
    ) -> None:
        self.config = config
        self.executor: AuditExecutor = build_executor(config, egress_config=egress_config)
        self.fixed_environment = dict(fixed_environment or {})

    def _environment(self, request: AuditRequest) -> dict[str, str]:
        names = set(request.allowed_env_names) | set(self.config.env_allowlist) | set(
            self.config.requires_env
        )
        env = {name: os.environ[name] for name in names if name in os.environ}
        env.update(self.fixed_environment)
        state = request.run_dir / "agent-state"
        state_roots = {
            "HOME": state / "home",
            "XDG_CONFIG_HOME": state / "xdg-config",
            "XDG_DATA_HOME": state / "xdg-data",
            "XDG_CACHE_HOME": state / "xdg-cache",
            "XDG_STATE_HOME": state / "xdg-state",
        }
        for name, path in state_roots.items():
            path.mkdir(parents=True, exist_ok=True)
            env[name] = path.as_posix()
        return env

    def run(self, request: AuditRequest) -> AuditRun:
        return self.run_with_environment(request, self._environment(request))

    def run_with_environment(
        self, request: AuditRequest, environment: dict[str, str]
    ) -> AuditRun:
        request.output_dir.mkdir(parents=True, exist_ok=True)
        request.run_dir.mkdir(parents=True, exist_ok=True)
        result = self.executor.run(
            repo=request.repository_dir,
            output=request.output_dir,
            task_file=request.prompt_path,
            env=environment,
            run_dir=request.run_dir,
            timeout_seconds=request.timeout_seconds,
        )
        raw = request.run_dir / "trace.raw.jsonl"
        if result.stdout_path:
            source = Path(result.stdout_path)
            if source.is_file() and source.resolve() != raw.resolve():
                shutil.copyfile(source, raw)
        answer = Path(result.answer_path) if result.answer_path else None
        return AuditRun(
            status=result.status,  # type: ignore[arg-type]
            exit_code=result.exit_code,
            duration_seconds=result.duration_seconds,
            raw_output_path=Path(result.stdout_path) if result.stdout_path else None,
            final_answer_path=answer,
            trace_path=raw if raw.is_file() else None,
            error=result.error,
        )

    def probe_egress(self, config: object, *, run_dir: Path):
        probe = getattr(self.executor, "probe_egress", None)
        if callable(probe):
            return probe(config, run_dir=run_dir)
        from ..isolation.network import probe_egress

        return probe_egress(config)


class BackendExecutorBridge:
    """Compatibility bridge for the existing campaign audit phase."""

    mode = "backend"

    def __init__(self, backend: ConfiguredBackend) -> None:
        self.backend = backend

    def probe_egress(self, config: object, *, run_dir: Path):
        return self.backend.probe_egress(config, run_dir=run_dir)

    def run(
        self,
        *,
        repo: Path,
        output: Path,
        task_file: Path,
        env: dict[str, str],
        run_dir: Path,
        timeout_seconds: int,
    ) -> ExecutionResult:
        request = AuditRequest(
            repository_dir=repo,
            prompt_path=task_file,
            output_dir=output,
            run_dir=run_dir,
            timeout_seconds=timeout_seconds,
            allowed_env_names=tuple(sorted(env)),
        )
        result = self.backend.run_with_environment(request, env)
        return ExecutionResult(
            status=result.status,
            exit_code=result.exit_code,
            duration_seconds=result.duration_seconds,
            stdout_path=(result.raw_output_path.as_posix() if result.raw_output_path else None),
            answer_path=(result.final_answer_path.as_posix() if result.final_answer_path else None),
            error=result.error,
        )


__all__ = ["AgentBackend", "BackendExecutorBridge", "ConfiguredBackend"]
