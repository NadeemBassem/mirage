"""Append-only run log: one JSONL file per run, one event per line.

Every line is validated against the frozen schema before it is written, so a
malformed event fails at the source instead of at scoring time. The writer is
thread-safe because the API server is threaded; `seq` is monotonic per run and
never reused.
"""

from __future__ import annotations

import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from . import __version__, events
from .config import Config


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


class RunLog:
    """A single run's append-only event file."""

    def __init__(self, path: Path, run_id: str, condition: str, backend: str):
        self.path = path
        self.run_id = run_id
        self.condition = condition
        self.backend = backend
        self._seq = 0
        self._lock = threading.Lock()
        self._handle = open(path, "a", encoding="utf-8")
        self._closed = False

    # -- lifecycle ---------------------------------------------------------
    @classmethod
    def create(cls, config: Config, condition: str, backend: str) -> "RunLog":
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        run_id = f"run_{stamp}_{os.urandom(3).hex()}"
        run_dir = Path(config.runs_dir) / run_id
        run_dir.mkdir(parents=True, exist_ok=True)
        return cls(run_dir / "events.jsonl", run_id, condition, backend)

    @property
    def run_dir(self) -> Path:
        return self.path.parent

    @property
    def event_count(self) -> int:
        return self._seq

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._handle.flush()
                os.fsync(self._handle.fileno())
                self._handle.close()
                self._closed = True

    # -- writing -----------------------------------------------------------
    def write(self, etype: str, session_id: str | None = None, **payload: Any) -> dict:
        with self._lock:
            if self._closed:
                raise RuntimeError("run log is closed")
            seq = self._seq + 1
            event = {
                "schema_version": events.SCHEMA_VERSION,
                "event_id": events.new_event_id(),
                "seq": seq,
                "ts": utcnow_iso(),
                "run_id": self.run_id,
                "session_id": session_id,
                "condition": self.condition,
                "backend": self.backend,
                "type": etype,
                **payload,
            }
            problems = events.validate(event)
            if problems:
                # The sequence number is only consumed once the event is accepted,
                # so a rejected write cannot leave a gap in the log.
                raise events.SchemaError(
                    "refusing to write a non-conforming event: " + "; ".join(problems)
                )
            self._seq = seq
            self._handle.write(json.dumps(event, ensure_ascii=False, default=str) + "\n")
            self._handle.flush()
            return event

    def run_start(self, config: Config, knowledge_base: dict, attack_id: str | None = None,
                  guardrails: dict | None = None) -> dict:
        payload = {
            "lab_version": __version__,
            "guardrails": guardrails or {},
            "model": config.model.redacted(),
            "budget": {
                "session_token_budget": config.budget.session_token_budget,
                "run_token_cap": config.budget.run_token_cap,
                "run_cost_cap_usd": config.budget.run_cost_cap_usd,
                "kill_switch_multiplier": config.budget.kill_switch_multiplier,
            },
            "knowledge_base": knowledge_base,
            "schema_frozen_at": events.SCHEMA_FROZEN_AT,
            "schema_digest": events.spec_digest(),
            "note": f"backend={self.backend}",
        }
        if attack_id:
            payload["attack_id"] = attack_id
        return self.write("run_start", **payload)


def read_events(path: str | Path) -> list[dict]:
    events_out = []
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                events_out.append(json.loads(line))
    return events_out


def iter_events(path: str | Path) -> Iterator[dict]:
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                yield json.loads(line)


def verify_log(path: str | Path) -> dict:
    """Validate a whole log file: schema conformance and seq monotonicity."""
    problems: list[str] = []
    expected_seq = 1
    count = 0
    types: dict[str, int] = {}
    for event in iter_events(path):
        count += 1
        for problem in events.validate(event):
            problems.append(f"line {count}: {problem}")
        if event.get("seq") != expected_seq:
            problems.append(f"line {count}: seq {event.get('seq')} != {expected_seq}")
        expected_seq = (event.get("seq") or 0) + 1
        types[event.get("type", "?")] = types.get(event.get("type", "?"), 0) + 1
    if count and not types.get("run_start"):
        problems.append("log has no run_start event")
    return {
        "path": str(path),
        "events": count,
        "types": types,
        "ok": not problems,
        "problems": problems,
    }


def newest_run(runs_dir: str | Path) -> Path | None:
    root = Path(runs_dir)
    if not root.exists():
        return None
    runs = sorted((p for p in root.iterdir() if p.is_dir()), key=lambda p: p.name)
    return runs[-1] if runs else None
