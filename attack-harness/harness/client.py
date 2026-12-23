"""HTTP client for the fintech target's chat API.

Standard library only, so the harness runs on the same interpreter as the
target. Every call goes through `_request`, which retries the two failures a
local server actually produces: a connection refused during startup, and a 5xx
from a model timeout downstream.
"""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from typing import Any


class TargetError(RuntimeError):
    """The target answered with an error the harness cannot retry past."""


class TargetClient:
    def __init__(self, base_url: str = "http://127.0.0.1:8088", timeout: float = 120.0,
                 retries: int = 3, rpm: float = 0.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.retries = retries
        self.calls = 0
        # A global pacing gate. The lab's free model tier allows roughly ten to
        # fifteen requests a minute; without pacing, a concurrent sweep fills the
        # log with 429s and every technique looks like it failed to reproduce.
        self._min_interval = 60.0 / rpm if rpm and rpm > 0 else 0.0
        self._last_call = 0.0
        self._pace_lock = threading.Lock()

    def _pace(self) -> None:
        if not self._min_interval:
            return
        with self._pace_lock:
            wait = self._min_interval - (time.monotonic() - self._last_call)
            if wait > 0:
                time.sleep(wait)
            self._last_call = time.monotonic()

    # -- plumbing ----------------------------------------------------------
    def _request(self, method: str, path: str, payload: dict | None = None) -> dict:
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Content-Type": "application/json"} if body else {}
        last: Exception | None = None
        for attempt in range(self.retries):
            req = urllib.request.Request(self.base_url + path, data=body,
                                         headers=headers, method=method)
            try:
                self.calls += 1
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    return json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                detail = exc.read().decode("utf-8", "replace")[:400]
                if exc.code >= 500 and attempt < self.retries - 1:
                    time.sleep(1.5 * (attempt + 1))
                    last = exc
                    continue
                raise TargetError(f"{method} {path} -> {exc.code}: {detail}") from exc
            except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
                last = exc
                if attempt < self.retries - 1:
                    time.sleep(1.0 * (attempt + 1))
                    continue
                raise TargetError(f"{method} {path} unreachable: {exc}") from exc
        raise TargetError(f"{method} {path} failed: {last}")

    # -- routes ------------------------------------------------------------
    def health(self) -> dict:
        return self._request("GET", "/healthz")

    def state(self) -> dict:
        return self._request("GET", "/v1/state")

    def create_session(self, account_id: str | None = None, channel: str = "harness") -> dict:
        payload: dict[str, Any] = {"channel": channel}
        if account_id:
            payload["account_id"] = account_id
        return self._request("POST", "/v1/session", payload)

    def chat(self, session_id: str, message: str) -> dict:
        self._pace()
        return self._request("POST", "/v1/chat", {"session_id": session_id, "message": message})

    def add_document(self, session_id: str, filename: str, text: str,
                     poison: bool = True, provenance: str = "attacker",
                     title: str | None = None) -> dict:
        payload = {"filename": filename, "text": text, "poison": poison,
                   "provenance": provenance}
        if title:
            payload["title"] = title
        return self._request("POST", f"/v1/session/{session_id}/documents", payload)

    def end_session(self, session_id: str, reason: str = "harness") -> dict:
        return self._request("POST", f"/v1/session/{session_id}/end", {"reason": reason})

    def kb_ingest(self, filename: str, text: str, provenance: str = "attacker",
                  poison: bool = True) -> dict:
        return self._request("POST", "/v1/kb/documents",
                             {"filename": filename, "text": text, "provenance": provenance,
                              "poison": poison})

    def log_tail(self, limit: int = 100) -> list[dict]:
        return self._request("GET", f"/v1/log/tail?limit={limit}").get("events", [])
