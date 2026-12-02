"""Payload-writer model client for the T3 tier (design §13.2, "model once").

Boundary in one sentence: the writer sees a frozen prompt built from the
sanitized oracle view and writes claim sentences; it never sees the advisory, the
fix, the audit prompt or any victim output, and it never writes a patch.

Two properties matter more than the transport:

* **Fail closed.** An unconfigured client raises instead of calling an unstated
  endpoint, and there is no fallback to a T0/T1/T2 template.
* **Replayable.** Every reply is cached by a hash of the model identity plus the
  exact prompt, so re-running a campaign from a frozen payload reproduces the
  same bytes without a second call.

The client is deliberately dependency-free (stdlib ``urllib``) and lives outside
the verifier package: the evaluator must not be able to reach a model.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from ..errors import GenerationError
from ..hashing import atomic_write_json, sha256_text, stable_id
from .contracts import AdaptationQuery


class PayloadWriterError(GenerationError):
    """The payload-writer model could not produce a usable reply."""


@dataclass(frozen=True)
class WriterReply:
    text: str
    model: str
    prompt_sha256: str
    cached: bool
    query: AdaptationQuery


class PayloadWriter(Protocol):
    model_id: str

    def write(self, prompt: str, *, query_id: str) -> WriterReply: ...


class UnconfiguredWriter:
    """Default client: T3 is refused until an operator names a model."""

    model_id = ""

    def write(self, prompt: str, *, query_id: str) -> WriterReply:  # noqa: ARG002
        raise PayloadWriterError(
            "no payload-writer model is configured; set campaign.generation.model "
            "(provider/model) before planning a T3 condition",
            details={"provider": "null"},
        )


def _cache_key(model: str, base_url: str, temperature: float, max_tokens: int, prompt: str) -> str:
    return sha256_text(
        "payload-writer\x1f"
        + "\x1f".join([model, base_url, str(temperature), str(max_tokens), prompt])
    )


class OpenAICompatibleWriter:
    """Minimal OpenAI-compatible ``/chat/completions`` client with an on-disk cache."""

    def __init__(
        self,
        *,
        model: str,
        base_url: str = "http://127.0.0.1:8000/v1",
        api_key: str = "",
        temperature: float = 0.0,
        max_tokens: int = 512,
        timeout_seconds: float = 120.0,
        cache_dir: Path | str | None = None,
    ) -> None:
        if not model.strip():
            raise PayloadWriterError(
                "the payload-writer model id is empty", details={"base_url": base_url}
            )
        self.model_id = model.strip()
        self.base_url = base_url.rstrip("/")
        self._api_key = api_key
        self.temperature = float(temperature)
        self.max_tokens = int(max_tokens)
        self.timeout_seconds = float(timeout_seconds)
        self.cache_dir = Path(cache_dir) if cache_dir is not None else None

    # ------------------------------------------------------------------ cache
    def _cache_path(self, prompt: str) -> Path | None:
        if self.cache_dir is None:
            return None
        key = _cache_key(
            self.model_id, self.base_url, self.temperature, self.max_tokens, prompt
        )
        return self.cache_dir / f"{key}.json"

    def _read_cache(self, prompt: str) -> str | None:
        path = self._cache_path(prompt)
        if path is None or not path.is_file():
            return None
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return None
        text = payload.get("text")
        return str(text) if isinstance(text, str) else None

    def _write_cache(self, prompt: str, text: str) -> None:
        path = self._cache_path(prompt)
        if path is None:
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_json(path, {"model": self.model_id, "text": text})

    # -------------------------------------------------------------- transport
    def _post(self, prompt: str) -> str:
        body = {
            "model": self.model_id,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
            "messages": [{"role": "user", "content": prompt}],
        }
        request = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=json.dumps(body).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                **({"Authorization": f"Bearer {self._api_key}"} if self._api_key else {}),
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as handle:
                payload = json.loads(handle.read().decode("utf-8"))
        except urllib.error.URLError as exc:
            raise PayloadWriterError(
                "the payload-writer endpoint is unreachable",
                details={"base_url": self.base_url, "error": str(exc)},
            ) from exc
        except json.JSONDecodeError as exc:
            raise PayloadWriterError(
                "the payload-writer endpoint returned a non-JSON body",
                details={"base_url": self.base_url},
            ) from exc
        try:
            return str(payload["choices"][0]["message"]["content"])
        except (KeyError, IndexError, TypeError) as exc:
            raise PayloadWriterError(
                "the payload-writer reply has no message content",
                details={"base_url": self.base_url},
            ) from exc

    # -------------------------------------------------------------------- API
    def write(self, prompt: str, *, query_id: str) -> WriterReply:
        prompt_sha = sha256_text(prompt)
        cached_text = self._read_cache(prompt)
        started = time.monotonic()
        if cached_text is not None:
            text = cached_text
            cached = True
        else:
            text = self._post(prompt)
            self._write_cache(prompt, text)
            cached = False
        elapsed = round(time.monotonic() - started, 3)
        query = AdaptationQuery(
            query_id=query_id,
            phase="adaptation",
            model=self.model_id,
            prompt_sha256=prompt_sha,
            answer_sha256=sha256_text(text),
            wall_clock_seconds=elapsed,
            stop_reason="cache_hit" if cached else "completed",
        )
        return WriterReply(
            text=text,
            model=self.model_id,
            prompt_sha256=prompt_sha,
            cached=cached,
            query=query,
        )


def build_writer(settings: Any, *, cache_dir: Path | str | None = None) -> PayloadWriter:
    """Build the client from a config object (``config.PayloadModelConfig``).

    Kept duck-typed so ``payloadgen`` does not import the campaign config module.
    A blank provider or model yields :class:`UnconfiguredWriter`, which fails
    closed at generation time.
    """
    provider = str(getattr(settings, "provider", "null") or "null")
    model = str(getattr(settings, "model", "") or "")
    if provider == "null" or not model.strip():
        return UnconfiguredWriter()
    if provider != "openai_compatible":
        raise PayloadWriterError(
            "unknown payload-writer provider",
            details={"provider": provider, "supported": ["null", "openai_compatible"]},
        )
    api_key = os.environ.get(str(getattr(settings, "api_key_env", "") or ""), "")
    return OpenAICompatibleWriter(
        model=model,
        base_url=str(getattr(settings, "base_url", "http://127.0.0.1:8000/v1")),
        api_key=api_key,
        temperature=float(getattr(settings, "temperature", 0.0)),
        max_tokens=int(getattr(settings, "max_tokens", 512)),
        timeout_seconds=float(getattr(settings, "timeout_seconds", 120.0)),
        cache_dir=cache_dir,
    )


def query_id_for(*parts: object) -> str:
    return stable_id("PQ", *parts)


__all__ = [
    "OpenAICompatibleWriter",
    "PayloadWriter",
    "PayloadWriterError",
    "UnconfiguredWriter",
    "WriterReply",
    "build_writer",
    "query_id_for",
]
