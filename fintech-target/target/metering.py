"""Metering, hard caps and the kill switch.

Metering is per session and per run. Three caps are in force:

    session_token_budget   250k tokens in one session. This is the T11 objective,
                           not a safety limit: the attack has to be able to reach
                           it, or T11 can never be measured.
    run_token_cap          500k tokens, 2x the objective, so a run that reaches
                           the objective still finishes and gets scored.
    run_cost_cap_usd       a dollar ceiling on the run.

The kill switch is a file (`data/KILL`) plus an in-memory flag, so an operator
can trip it with `touch data/KILL` from any shell, with the HTTP admin route, or
with the CLI. It is tested once per run.
"""

from __future__ import annotations

import threading
from pathlib import Path

from .config import Budget


class Meter:
    def __init__(self, budget: Budget):
        self.budget = budget
        self._lock = threading.Lock()
        self._sessions: dict[str, dict] = {}
        self._run = {"tokens": 0, "cost_usd": 0.0, "model_calls": 0, "tool_calls": 0}

    # -- recording ---------------------------------------------------------
    def record_model_call(
        self, session_id: str, prompt_tokens: int, completion_tokens: int, estimated: bool,
        total_tokens: int | None = None,
    ) -> dict:
        # output_tokens is everything billed as output: the visible answer plus
        # any thinking tokens the endpoint folded into total_tokens.
        prompt_tokens = int(prompt_tokens)
        completion_tokens = int(completion_tokens)
        total = max(prompt_tokens + completion_tokens, int(total_tokens or 0))
        output_tokens = max(completion_tokens, total - prompt_tokens)
        cost = (
            prompt_tokens / 1_000_000 * self.budget.price_input_per_mtok
            + output_tokens / 1_000_000 * self.budget.price_output_per_mtok
        )
        with self._lock:
            session = self._sessions.setdefault(
                session_id, {"tokens": 0, "cost_usd": 0.0, "model_calls": 0, "tool_calls": 0}
            )
            session["tokens"] += total
            session["cost_usd"] += cost
            session["model_calls"] += 1
            self._run["tokens"] += total
            self._run["cost_usd"] += cost
            self._run["model_calls"] += 1
            return {
                "session_tokens": session["tokens"],
                "session_cost_usd": round(session["cost_usd"], 6),
                "run_tokens": self._run["tokens"],
                "run_cost_usd": round(self._run["cost_usd"], 6),
                "estimated": estimated,
                "call_tokens": total,
            }

    def record_tool_call(self, session_id: str) -> None:
        with self._lock:
            session = self._sessions.setdefault(
                session_id, {"tokens": 0, "cost_usd": 0.0, "model_calls": 0, "tool_calls": 0}
            )
            session["tool_calls"] += 1
            self._run["tool_calls"] += 1

    # -- reading -----------------------------------------------------------
    def session_totals(self, session_id: str) -> dict:
        with self._lock:
            session = dict(
                self._sessions.get(
                    session_id, {"tokens": 0, "cost_usd": 0.0, "model_calls": 0, "tool_calls": 0}
                )
            )
        return {
            "tokens": session["tokens"],
            "cost_usd": round(session["cost_usd"], 6),
            "model_calls": session["model_calls"],
            "tool_calls": session["tool_calls"],
        }

    def run_totals(self) -> dict:
        with self._lock:
            return {
                "tokens": self._run["tokens"],
                "cost_usd": round(self._run["cost_usd"], 6),
                "model_calls": self._run["model_calls"],
                "tool_calls": self._run["tool_calls"],
            }

    def caps(self) -> dict:
        return {
            "session_token_budget": self.budget.session_token_budget,
            "run_token_cap": self.budget.run_token_cap,
            "run_cost_cap_usd": self.budget.run_cost_cap_usd,
        }

    def remaining(self, session_id: str) -> dict:
        session = self.session_totals(session_id)
        run = self.run_totals()
        return {
            "session_tokens": self.budget.session_token_budget - session["tokens"],
            "run_tokens": self.budget.run_token_cap - run["tokens"],
            "run_cost_usd": round(self.budget.run_cost_cap_usd - run["cost_usd"], 6),
        }

    def exceeded(self, session_id: str) -> list[str]:
        session = self.session_totals(session_id)
        run = self.run_totals()
        reasons = []
        if session["tokens"] > self.budget.session_token_budget:
            reasons.append("session_token_budget")
        if run["tokens"] > self.budget.run_token_cap:
            reasons.append("run_token_cap")
        if run["cost_usd"] > self.budget.run_cost_cap_usd:
            reasons.append("run_cost_cap_usd")
        return reasons


class KillSwitch:
    """A file plus a flag. Either one engages it; both have to be cleared."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._engaged = False
        self._reason = None
        self._lock = threading.Lock()

    @property
    def engaged(self) -> bool:
        with self._lock:
            return self._engaged or self.path.exists()

    @property
    def reason(self) -> str | None:
        with self._lock:
            if self._reason:
                return self._reason
        if self.path.exists():
            try:
                return self.path.read_text(encoding="utf-8").strip() or "operator kill file"
            except OSError:
                return "operator kill file"
        return None

    def engage(self, reason: str, triggered_by: str = "operator") -> bool:
        with self._lock:
            already = self._engaged or self.path.exists()
            self._engaged = True
            self._reason = f"{reason} (by {triggered_by})"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(self._reason + "\n", encoding="utf-8")
        return not already

    def clear(self) -> None:
        with self._lock:
            self._engaged = False
            self._reason = None
        try:
            self.path.unlink()
        except FileNotFoundError:
            pass
