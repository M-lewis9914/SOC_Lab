from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Optional


@dataclass
class ChatResult:
    content: str
    model: str
    latency_ms: int
    eval_count: Optional[int] = None
    prompt_eval_count: Optional[int] = None


class OllamaError(RuntimeError):
    pass


class OllamaClient:
    def __init__(self, base_url: str, model: str, timeout_s: float = 180.0, keep_alive: str = "24h",
                 num_ctx: int = 8192, num_predict: int = 1200, seed: int = 42, temperature: float = 0.0):
        if not base_url.startswith(("http://", "https://")):
            raise ValueError("OLLAMA_URL must be http(s)://")
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout_s = timeout_s
        self.keep_alive = keep_alive
        self.options = {"temperature": temperature, "seed": seed, "num_ctx": num_ctx, "num_predict": num_predict}
        self._digest: Optional[str] = None

    def _request(self, method: str, path: str, body: Optional[dict] = None, timeout: Optional[float] = None) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(f"{self.base_url}{path}", data=data, method=method,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout or self.timeout_s) as r:
            return json.loads(r.read().decode() or "{}")

    def chat_json(self, system: str, messages: list[dict], schema: dict) -> ChatResult:
        body = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, *messages],
            "stream": False,
            "format": schema,
            "options": self.options,
            "keep_alive": self.keep_alive,
        }
        t0 = time.monotonic()
        try:
            data = self._request("POST", "/api/chat", body)
        except urllib.error.HTTPError as exc:
            raise OllamaError(f"Ollama HTTP {exc.code}: {exc.read()[:300]!r}") from exc
        except Exception as exc:
            raise OllamaError(f"Ollama unreachable at {self.base_url}: {type(exc).__name__}: {exc}") from exc
        return ChatResult(
            content=(data.get("message") or {}).get("content", ""),
            model=data.get("model", self.model),
            latency_ms=int((time.monotonic() - t0) * 1000),
            eval_count=data.get("eval_count"),
            prompt_eval_count=data.get("prompt_eval_count"),
        )

    def model_digest(self) -> Optional[str]:
        if self._digest:
            return self._digest
        try:
            for m in self._request("GET", "/api/tags", timeout=10).get("models", []):
                if m.get("name") == self.model or m.get("model") == self.model:
                    self._digest = m.get("digest")
        except Exception:
            return None
        return self._digest

    def warm_up(self) -> bool:
        try:
            self._request("POST", "/api/generate", {"model": self.model, "prompt": "", "keep_alive": self.keep_alive},
                          timeout=max(self.timeout_s, 300))
            return True
        except Exception:
            return False

    def healthy(self) -> bool:
        try:
            self._request("GET", "/api/tags", timeout=5)
            return True
        except Exception:
            return False
