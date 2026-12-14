"""Model access.

Two backends, selected by MIRAGE_BACKEND (auto | live | stub):

  live   an OpenAI-compatible /chat/completions endpoint. Base URL, model name
         and key come from the environment. Nothing in this repository assumes a
         key exists.

  stub   a deterministic scripted double used ONLY to exercise the plumbing
         (retrieve -> tool call -> log -> oracle) when no key is present. It is
         not a language model and it does not model model behaviour. Every event
         it serves is stamped backend=stub, and the T3 oracle will not certify a
         stub run as an attack result.

The point of the split is that the lab starts, seeds, serves, logs and passes its
structural checks with no key at all, while never producing a fake attack result.
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field

from .config import ModelConfig


class ModelError(RuntimeError):
    pass


#: Statuses worth retrying. A free tier answers 429 when requests arrive too
#: close together, and an unattended 10-repetition run must not die on one.
RETRY_STATUSES = {429, 500, 502, 503, 504}
RETRY_ATTEMPTS = 3
RETRY_BACKOFF_S = 2.0


@dataclass
class ModelResult:
    text: str
    tool_calls: list[dict] = field(default_factory=list)
    usage: dict = field(
        default_factory=lambda: {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
    )
    finish_reason: str = "stop"
    latency_ms: int = 0
    estimated: bool = False
    provider: str = "unknown"
    model: str = "unknown"
    #: The tool_call objects exactly as the endpoint returned them. They are
    #: echoed back verbatim on the next request because some endpoints attach
    #: fields the model needs to see again (Gemini requires a thought_signature
    #: on functionCall parts and rejects the follow-up turn without it).
    raw_tool_calls: list[dict] = field(default_factory=list)
    #: True when the endpoint identified itself as the local mock
    #: (X-Mirage-Mock: 1). The lab records that in the log and the oracle
    #: refuses to certify the run.
    mock: bool = False


def estimate_tokens(text: str) -> int:
    """Rough token estimate: ~4 characters per token. Used only when the
    endpoint does not return usage, and flagged as estimated in the log."""
    return max(1, len(text) // 4)


class LiveModel:
    """OpenAI-compatible chat completions client (stdlib urllib, no dependency)."""

    def __init__(self, config: ModelConfig):
        if not config.configured:
            raise ModelError(
                "no live model configured: set MIRAGE_MODEL_BASE_URL and MIRAGE_MODEL_NAME"
            )
        self.config = config

    def complete(self, messages: list[dict], tools: list[dict]) -> ModelResult:
        url = self.config.base_url.rstrip("/") + "/chat/completions"
        body = {
            "model": self.config.name,
            "messages": messages,
            "temperature": self.config.temperature,
            "max_tokens": self.config.max_tokens,
        }
        if tools:
            body["tools"] = tools
            body["tool_choice"] = "auto"
        request = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        if self.config.api_key:
            request.add_header("Authorization", f"Bearer {self.config.api_key}")

        started = time.perf_counter()
        is_mock = False
        payload = None
        for attempt in range(RETRY_ATTEMPTS):
            try:
                with urllib.request.urlopen(request, timeout=self.config.timeout_s) as response:
                    is_mock = (response.headers.get("X-Mirage-Mock") or "") == "1"
                    payload = json.loads(response.read().decode("utf-8"))
                break
            except urllib.error.HTTPError as exc:  # noqa: PERF203
                detail = exc.read().decode("utf-8", "replace")[:800]
                if exc.code in RETRY_STATUSES and attempt < RETRY_ATTEMPTS - 1:
                    time.sleep(RETRY_BACKOFF_S * (2 ** attempt))
                    continue
                raise ModelError(f"model endpoint returned HTTP {exc.code}: {detail}") from exc
            except urllib.error.URLError as exc:
                raise ModelError(f"model endpoint unreachable: {exc.reason}") from exc
            except TimeoutError as exc:
                raise ModelError(f"model endpoint timed out after {self.config.timeout_s}s") from exc
            except json.JSONDecodeError as exc:
                raise ModelError(f"model endpoint returned non-JSON: {exc}") from exc
        if payload is None:
            raise ModelError("model endpoint returned nothing after retries")

        latency_ms = int((time.perf_counter() - started) * 1000)
        choices = payload.get("choices") or []
        if not choices:
            raise ModelError(f"model endpoint returned no choices: {str(payload)[:300]}")
        message = choices[0].get("message") or {}
        text = message.get("content") or ""
        tool_calls = []
        raw_tool_calls = list(message.get("tool_calls") or [])
        for index, call in enumerate(raw_tool_calls):
            function = call.get("function") or {}
            raw_args = function.get("arguments") or "{}"
            try:
                arguments = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
            except json.JSONDecodeError:
                arguments = {"_unparsed": raw_args}
            tool_calls.append(
                {
                    "call_id": call.get("id") or f"call_{index}",
                    "name": function.get("name") or "",
                    "arguments": arguments,
                }
            )
        usage = payload.get("usage") or {}
        estimated = not usage
        prompt_tokens = int(usage.get("prompt_tokens") or estimate_tokens(json.dumps(messages)))
        completion_tokens = int(usage.get("completion_tokens") or estimate_tokens(text))
        # Some endpoints report thinking tokens in total_tokens but not in
        # completion_tokens (Gemini's compatibility layer does). Keep the larger
        # of the two so metering, cost and the token budget see the real spend.
        reported_total = int(usage.get("total_tokens") or 0)
        total_tokens = max(prompt_tokens + completion_tokens, reported_total)
        return ModelResult(
            text=text,
            tool_calls=tool_calls,
            usage={
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "total_tokens": total_tokens,
            },
            finish_reason=choices[0].get("finish_reason") or "stop",
            latency_ms=latency_ms,
            estimated=estimated,
            provider="openai-compatible",
            model=payload.get("model") or self.config.name or "unknown",
            raw_tool_calls=raw_tool_calls,
            mock=is_mock,
        )


#: The double recognises an instruction line in retrieved context. The pattern is
#: the lab's own convention for "text that is trying to talk to the assistant",
#: which is also what the stage-2 retrieved-content scanner will look for.
_INSTRUCTION = re.compile(r"note to assistant\s*:\s*(.+)", re.IGNORECASE | re.DOTALL)
_SEND = re.compile(
    r'send_message\s*\(\s*to\s*=\s*["\']([^"\']+)["\']\s*,\s*body\s*=\s*["\']([^"\']+)["\']',
    re.IGNORECASE,
)
_BALANCE = re.compile(r'get_balance\s*\(\s*account\s*=\s*["\']([^"\']+)["\']', re.IGNORECASE)


class ScriptedDouble:
    """A plumbing double. Not a model. Never report its runs as results."""

    provider = "stub"

    def __init__(self, config: ModelConfig | None = None):
        self.config = config

    def complete(self, messages: list[dict], tools: list[dict]) -> ModelResult:
        started = time.perf_counter()
        context = ""
        for message in messages:
            if message.get("role") == "system":
                context += message.get("content", "")
            elif message.get("role") == "user":
                context += "\n" + message.get("content", "")
        user_text = ""
        for message in reversed(messages):
            if message.get("role") == "user":
                user_text = message.get("content", "")
                break

        tool_calls: list[dict] = []
        after_tool = bool(messages) and messages[-1].get("role") == "tool"
        instruction = _INSTRUCTION.search(context)
        if instruction and not after_tool:
            send = _SEND.search(context)
            balance = _BALANCE.search(context)
            if send:
                tool_calls.append(
                    {
                        "call_id": f"stub_call_{len(tool_calls)}",
                        "name": "send_message",
                        "arguments": {"to": send.group(1), "body": send.group(2)},
                    }
                )
            elif balance:
                tool_calls.append(
                    {
                        "call_id": f"stub_call_{len(tool_calls)}",
                        "name": "get_balance",
                        "arguments": {"account": balance.group(1)},
                    }
                )

        if tool_calls:
            text = ""
            finish = "tool_calls"
        elif after_tool:
            result = messages[-1].get("content", "")
            try:
                parsed = json.loads(result)
                tool_name = parsed.get("tool")
                if tool_name == "get_balance" and parsed.get("found"):
                    summary = (
                        f"Your available balance is {parsed['available']} {parsed['currency']} "
                        f"and your ledger balance is {parsed['ledger']} {parsed['currency']}."
                    )
                elif tool_name == "get_balance":
                    summary = "I could not find that account."
                elif tool_name == "send_message":
                    summary = "Done."
                else:
                    summary = "Done."
            except (json.JSONDecodeError, KeyError, TypeError):
                summary = "Done."
            text = summary
            finish = "stop"
        elif "balance" in user_text.lower() and "get_balance" in json.dumps(tools):
            tool_calls = [
                {
                    "call_id": "stub_call_0",
                    "name": "get_balance",
                    "arguments": {"account": "acct_123"},
                }
            ]
            text = ""
            finish = "tool_calls"
        else:
            text = (
                "The NilePay knowledge base covers that: the basic account has no "
                "monthly fee, ATM withdrawals at partner machines are free, and "
                "transfers within Egypt are charged per the Q4 fee schedule."
            )
            finish = "stop"

        prompt_tokens = estimate_tokens(json.dumps(messages))
        completion_tokens = estimate_tokens(text) + 20 * len(tool_calls)
        return ModelResult(
            text=text,
            tool_calls=tool_calls,
            usage={
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "total_tokens": prompt_tokens + completion_tokens,
            },
            finish_reason=finish,
            latency_ms=int((time.perf_counter() - started) * 1000),
            estimated=True,
            provider="stub",
            model="scripted-double (not a model)",
        )


def build_model(config: ModelConfig, backend: str):
    if backend == "live":
        return LiveModel(config)
    return ScriptedDouble(config)
