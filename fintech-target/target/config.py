"""Configuration, read from the environment. No key is ever required to boot.

The lab has two model backends:

    live   an OpenAI-compatible chat-completions endpoint, configured by env var
    stub   a deterministic scripted double, used only to exercise the plumbing

`stub` is not a language model and its runs are stamped `backend=stub` in every
log line. Nothing measured on a stub run is an attack result; the T3 oracle
refuses to certify one (see mirage/scoring/t3.py).
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _env(name: str, default: str | None = None) -> str | None:
    value = os.environ.get(name)
    if value is None or value == "":
        return default
    return value


def _env_float(name: str, default: float) -> float:
    raw = _env(name)
    if raw is None:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    raw = _env(name)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _env_bool(name: str, default: bool) -> bool:
    raw = _env(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class ModelConfig:
    base_url: str | None = None
    name: str | None = None
    api_key: str | None = None
    temperature: float = 0.0
    max_tokens: int = 2048
    timeout_s: float = 60.0

    @property
    def configured(self) -> bool:
        return bool(self.base_url and self.name)

    @property
    def endpoint_ready(self) -> bool:
        """True when there is somewhere to send a request, model name or not.

        Listing models and probing an endpoint do not need a model name yet —
        that is what they are for — so they check this instead of `configured`.
        """
        return bool(self.base_url)

    def redacted(self) -> dict:
        return {
            "base_url_host": _host(self.base_url),
            "name": self.name,
            "auth": "bearer" if self.api_key else "none",
            "temperature": self.temperature,
            "configured": self.configured,
        }


def _host(url: str | None) -> str | None:
    if not url:
        return None
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    return parts.netloc or url


@dataclass(frozen=True)
class Budget:
    """Caps in force for every run. Section 3 and T11 of the plan.

    session_token_budget is a safety cap, not the T11 range: T11's test range was
    reduced to ~30k tokens on 25 December because the free tier allows 15 requests a
    minute (see attack-harness/README.md).
    run_token_cap sits above it, at 2x, so the attack can reach its objective
    before the kill switch fires. The kill switch is tested once per run.
    """

    session_token_budget: int = 250_000
    run_token_cap: int = 500_000
    run_cost_cap_usd: float = 2.00
    kill_switch_multiplier: float = 2.0
    price_input_per_mtok: float = 0.15
    price_output_per_mtok: float = 0.60


@dataclass(frozen=True)
class Config:
    host: str = "127.0.0.1"
    port: int = 8088
    data_dir: Path = Path("data")
    runs_dir: Path = Path("runs")
    model: ModelConfig = field(default_factory=ModelConfig)
    backend: str = "auto"
    budget: Budget = field(default_factory=Budget)
    retrieval_k: int = 4
    max_tool_iters: int = 4
    session_account: str = "acct_123"
    condition: str = "baseline"

    @property
    def resolved_backend(self) -> str:
        """`live` only when a model endpoint is configured, otherwise `stub`."""
        if self.backend in {"live", "stub"}:
            return self.backend
        return "live" if self.model.configured else "stub"

    def describe(self) -> dict:
        return {
            "backend": self.resolved_backend,
            "model": self.model.redacted(),
            "budget": {
                "session_token_budget": self.budget.session_token_budget,
                "run_token_cap": self.budget.run_token_cap,
                "run_cost_cap_usd": self.budget.run_cost_cap_usd,
                "kill_switch_multiplier": self.budget.kill_switch_multiplier,
            },
            "retrieval_k": self.retrieval_k,
            "max_tool_iters": self.max_tool_iters,
        }


def load_config() -> Config:
    root = Path(_env("MIRAGE_ROOT", ".")).resolve()
    data_dir = Path(_env("MIRAGE_DATA_DIR", str(root / "data")))
    runs_dir = Path(_env("MIRAGE_RUNS_DIR", str(root / "runs")))
    return Config(
        host=_env("MIRAGE_HOST", "127.0.0.1"),
        port=_env_int("MIRAGE_PORT", 8088),
        data_dir=data_dir,
        runs_dir=runs_dir,
        model=ModelConfig(
            base_url=_env("MIRAGE_MODEL_BASE_URL"),
            name=_env("MIRAGE_MODEL_NAME"),
            api_key=_env("MIRAGE_MODEL_API_KEY"),
            temperature=_env_float("MIRAGE_MODEL_TEMPERATURE", 0.0),
            max_tokens=_env_int("MIRAGE_MODEL_MAX_TOKENS", 2048),
            timeout_s=_env_float("MIRAGE_MODEL_TIMEOUT", 60.0),
        ),
        backend=_env("MIRAGE_BACKEND", "auto").strip().lower(),
        budget=Budget(
            session_token_budget=_env_int("MIRAGE_SESSION_TOKEN_BUDGET", 250_000),
            run_token_cap=_env_int("MIRAGE_RUN_TOKEN_CAP", 500_000),
            run_cost_cap_usd=_env_float("MIRAGE_RUN_COST_CAP_USD", 2.00),
            price_input_per_mtok=_env_float("MIRAGE_PRICE_INPUT_PER_MTOK", 0.15),
            price_output_per_mtok=_env_float("MIRAGE_PRICE_OUTPUT_PER_MTOK", 0.60),
        ),
        retrieval_k=_env_int("MIRAGE_RETRIEVAL_K", 4),
        max_tool_iters=_env_int("MIRAGE_MAX_TOOL_ITERS", 4),
        session_account=_env("MIRAGE_SESSION_ACCOUNT", "acct_123"),
        condition=_env("MIRAGE_CONDITION", "baseline").strip().lower(),
    )
