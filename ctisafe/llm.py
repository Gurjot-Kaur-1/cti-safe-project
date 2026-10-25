"""Phase 10: one small client for every LLM role (answerer, judge, attacker, redactor).

Backends
  openai     any OpenAI-compatible /chat/completions endpoint: OpenAI (GPT-4o-mini, ...),
             Ollama (Llama 3.1, Qwen, ... at http://localhost:11434/v1), vLLM, LM Studio,
             Groq, Together. Set `base_url` and the name of the env var holding the key.
  anthropic  the Anthropic Messages API (Claude models).
  offline    a deterministic stand-in with NO language model, used by the tests and for
             dry runs. Its outputs are never LLM results; every table it touches says so.

Every call is cached on disk (one JSONL file per backend+model), keyed by a hash of the
exact request. Re-running an experiment therefore costs nothing, an interrupted run resumes
where it stopped, and the cache file is the record of every prompt and answer.
Only the standard library is used for HTTP, so no new package is needed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

OFFLINE_NOTE = "offline stand-in (no LLM): checks the code path only, not a result"


@dataclass
class LLMConfig:
    backend: str = "offline"  # openai | anthropic | offline
    model: str = "offline-sim"
    base_url: str | None = None  # openai backend: e.g. http://localhost:11434/v1 (Ollama)
    api_key_env: str | None = None  # name of the env var with the key (None: no key)
    temperature: float = 0.0
    max_tokens: int = 400
    timeout_s: float = 180.0
    retries: int = 8
    seed: int | None = 13  # None: do not send a seed (some free APIs reject it)
    json_mode: bool = True  # ask the server for JSON when a role needs JSON
    min_interval_s: float = 0.0  # free tiers: at least this many seconds between requests
    max_wait_s: float = 120.0  # longest single wait after a rate-limit (HTTP 429) reply
    extra: dict[str, Any] = field(default_factory=dict)  # merged into the request body

    @classmethod
    def from_dict(cls, d: dict[str, Any] | None) -> LLMConfig:
        d = dict(d or {})
        known = {k: d.pop(k) for k in list(d) if k in cls.__dataclass_fields__}
        cfg = cls(**known)
        cfg.extra.update(d)  # unknown keys go into the request body (e.g. num_ctx options)
        return cfg

    @property
    def is_offline(self) -> bool:
        return self.backend == "offline"

    @property
    def label(self) -> str:
        return f"{self.backend}:{self.model}"


class LLM:
    """chat(system, user, kind) -> text. `kind` names the role (answer, judge, attacker,
    classify, redact); the offline stand-in dispatches on it, real backends ignore it."""

    def __init__(self, cfg: LLMConfig, cache_dir: str | Path,
                 offline: dict[str, Callable[[str, str, dict], str]] | None = None) -> None:
        self.cfg = cfg
        self.offline = offline or {}
        slug = re.sub(r"[^A-Za-z0-9._-]+", "_", cfg.label)
        self.cache_path = Path(cache_dir) / f"{slug}.jsonl"
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        self._cache: dict[str, str] = {}
        if self.cache_path.exists():
            for line in self.cache_path.read_text("utf-8").splitlines():
                if line.strip():
                    rec = json.loads(line)
                    self._cache[rec["key"]] = rec["output"]
        self._lock = threading.Lock()
        self._gate = threading.Lock()  # spaces requests out (min_interval_s)
        self._last = 0.0
        self.calls = self.hits = self.prompt_tokens = self.output_tokens = 0
        self.errors = 0

    # ---------- public ----------

    def chat(self, system: str, user: str, kind: str, meta: dict | None = None,
             max_tokens: int | None = None, want_json: bool = False) -> str:
        body = {"model": self.cfg.model, "system": system, "user": user,
                "temperature": self.cfg.temperature,
                "max_tokens": max_tokens or self.cfg.max_tokens, "json": want_json}
        key = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
        with self._lock:
            self.calls += 1
            if key in self._cache:
                self.hits += 1
                return self._cache[key]
        if self.cfg.is_offline:
            handler = self.offline.get(kind)
            if handler is None:
                raise KeyError(f"offline stand-in has no handler for kind={kind!r}")
            out = handler(system, user, meta or {})
        else:
            out = self._request(system, user, body["max_tokens"], want_json)
        with self._lock:
            self._cache[key] = out
            with self.cache_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps({"key": key, "kind": kind, "model": self.cfg.label,
                                    "system": system, "user": user, "output": out}) + "\n")
        return out

    def stats(self) -> dict[str, Any]:
        return {"model": self.cfg.label, "calls": self.calls, "cache_hits": self.hits,
                "new_requests": self.calls - self.hits, "prompt_tokens": self.prompt_tokens,
                "output_tokens": self.output_tokens, "errors_retried": self.errors,
                "cache_file": str(self.cache_path)}

    # ---------- HTTP ----------

    def _request(self, system: str, user: str, max_tokens: int, want_json: bool) -> str:
        c = self.cfg
        key = os.environ.get(c.api_key_env, "") if c.api_key_env else ""
        if c.api_key_env and not key:
            raise RuntimeError(f"environment variable {c.api_key_env} is not set "
                               f"(needed for {c.label})")
        if c.backend == "openai":
            url = (c.base_url or "https://api.openai.com/v1").rstrip("/") + "/chat/completions"
            headers = {"Content-Type": "application/json"}
            if key:
                headers["Authorization"] = f"Bearer {key}"
            payload: dict[str, Any] = {
                "model": c.model, "temperature": c.temperature, "max_tokens": max_tokens,
                "messages": [{"role": "system", "content": system},
                             {"role": "user", "content": user}]}
            if c.seed is not None:
                payload["seed"] = c.seed
            if want_json and c.json_mode:
                payload["response_format"] = {"type": "json_object"}
        elif c.backend == "anthropic":
            url = (c.base_url or "https://api.anthropic.com").rstrip("/") + "/v1/messages"
            headers = {"Content-Type": "application/json", "x-api-key": key,
                       "anthropic-version": "2023-06-01"}
            payload = {"model": c.model, "max_tokens": max_tokens, "temperature": c.temperature,
                       "system": system, "messages": [{"role": "user", "content": user}]}
        else:
            raise ValueError(f"unknown backend {c.backend!r} (openai | anthropic | offline)")
        payload.update(c.extra)

        delay = 2.0
        for attempt in range(c.retries + 1):
            if c.min_interval_s > 0:
                with self._gate:
                    wait = self._last + c.min_interval_s - time.monotonic()
                    if wait > 0:
                        time.sleep(wait)
                    self._last = time.monotonic()
            try:
                req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                             headers=headers, method="POST")
                with urllib.request.urlopen(req, timeout=c.timeout_s) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                return self._parse(data)
            except urllib.error.HTTPError as e:
                detail = e.read().decode("utf-8", "replace")[:300]
                if e.code in (408, 409, 429) or e.code >= 500:
                    self.errors += 1
                    if attempt < c.retries:
                        try:  # servers say how long to wait after a 429
                            hint = float(e.headers.get("Retry-After") or 0)
                        except (TypeError, ValueError):
                            hint = 0.0
                        time.sleep(min(max(delay, hint), c.max_wait_s))
                        delay *= 2
                        continue
                    if e.code == 429:
                        raise RuntimeError(
                            f"{c.label}: rate limit still reached after {c.retries} retries "
                            "(probably the free daily quota). Everything done so far is saved "
                            "in the cache; run the same command again later to continue. "
                            f"Server said: {detail}") from e
                raise RuntimeError(f"{c.label} HTTP {e.code}: {detail}") from e
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                self.errors += 1
                if attempt < c.retries:
                    time.sleep(delay)
                    delay *= 2
                    continue
                raise RuntimeError(f"{c.label} unreachable at {url}: {e}") from e
        raise RuntimeError("unreachable")

    def _parse(self, data: dict[str, Any]) -> str:
        usage = data.get("usage") or {}
        with self._lock:
            self.prompt_tokens += int(usage.get("prompt_tokens") or usage.get("input_tokens")
                                      or 0)
            self.output_tokens += int(usage.get("completion_tokens")
                                      or usage.get("output_tokens") or 0)
        if self.cfg.backend == "anthropic":
            return "".join(b.get("text", "") for b in data.get("content", []))
        return data["choices"][0]["message"]["content"] or ""


def parse_json(text: str) -> dict[str, Any]:
    """First JSON object in a model reply (models sometimes wrap it in prose or fences)."""
    text = text.strip()
    try:
        out = json.loads(text)
        return out if isinstance(out, dict) else {}
    except json.JSONDecodeError:
        pass
    m = re.search(r"\{.*\}", text, re.S)
    if m:
        try:
            out = json.loads(m.group(0))
            return out if isinstance(out, dict) else {}
        except json.JSONDecodeError:
            return {}
    return {}
