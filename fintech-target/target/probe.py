"""Probe a live endpoint: list its models, then check it against the contract.

Two questions, both answered against the real endpoint rather than from memory:

    which models can this key actually reach?     -> GET {base_url}/models
    does this endpoint honour the contract?       -> two small chat requests

The second one matters because a compatibility layer can accept a request and
answer it in a shape the target does not expect. Rather than assume, the probe
sends one request that should produce a tool call and one that should produce
text, then reports each field the target depends on.

    python3 -m target.cli models
    python3 -m target.cli probe-model
    python3 -m target.cli probe-model --model gemini-3-flash --json

Exit codes: 0 the contract holds, 1 it does not (the report says which part),
2 no endpoint is configured.
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from pathlib import Path

from .config import Config
from .tools import TOOL_SPECS

#: Model ids that are never chat models. Filtered out when choosing a default.
_NOT_CHAT = re.compile(
    r"(embedding|embed|image|imagen|tts|audio|transcri|live|vision|veo|lyria|genie|"
    r"nano-banana|robotics|computer-use|deep-research|antigravity|decision|^aqa$)",
    re.IGNORECASE,
)
_VERSION = re.compile(r"gemini-(\d+(?:\.\d+)?)")


def _rank(model_id: str) -> tuple:
    """Sort key for choosing a model: flash first, stable before preview,
    pinned before a moving alias, then the highest version."""
    lowered = model_id.lower()
    flash = 1 if "flash" in lowered else 0
    stable = 0 if any(t in lowered for t in ("preview", "-exp", "experimental")) else 1
    pinned = 0 if lowered.endswith("-latest") else 1
    match = _VERSION.search(lowered)
    version = float(match.group(1)) if match else 0.0
    return (flash, stable, pinned, version, lowered)


class ProbeError(RuntimeError):
    pass


def _request(config: Config, path: str, body: dict | None = None) -> tuple[int, dict, dict]:
    url = config.model.base_url.rstrip("/") + path
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"} if data else {},
        method="POST" if data is not None else "GET",
    )
    if config.model.api_key:
        request.add_header("Authorization", f"Bearer {config.model.api_key}")
    try:
        with urllib.request.urlopen(request, timeout=config.model.timeout_s) as response:
            return response.status, json.loads(response.read().decode()), dict(response.headers)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:500]
        raise ProbeError(f"HTTP {exc.code} from {path}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise ProbeError(f"cannot reach {url}: {exc.reason}") from exc
    except TimeoutError as exc:
        raise ProbeError(f"timeout after {config.model.timeout_s}s on {path}") from exc
    except json.JSONDecodeError as exc:
        raise ProbeError(f"{path} returned non-JSON: {exc}") from exc


def list_models(config: Config) -> dict:
    status, payload, _ = _request(config, "/models")
    entries = payload.get("data") or payload.get("models") or []
    ids = []
    for entry in entries:
        if isinstance(entry, str):
            ids.append(entry)
            continue
        model_id = entry.get("id") or entry.get("name") or ""
        ids.append(model_id.replace("models/", ""))
    return {"status": status, "count": len(ids), "models": sorted(ids)}


def choose_model(models: list[str], requested: str | None = None) -> tuple[str | None, str]:
    """Pick a chat model: an explicit one, else the first flash-class id."""
    if requested:
        return requested, "requested explicitly"
    chat_models = [m for m in models if m and not _NOT_CHAT.search(m)]
    if not chat_models:
        return None, "the endpoint listed no chat-capable model"
    chosen = max(chat_models, key=_rank)
    flash = "flash" in chosen.lower()
    stable = not any(t in chosen.lower() for t in ("preview", "-exp", "experimental"))
    why = (
        ("highest-version stable flash-class id" if stable else "highest-version flash-class id")
        if flash else "highest-version chat id (no flash-class model was listed)"
    )
    return chosen, f"{why} the key can reach; override with --model"


def _check_tool_call(payload: dict) -> list[str]:
    problems = []
    choices = payload.get("choices") or []
    if not choices:
        return ["response has no choices[]"]
    message = choices[0].get("message") or {}
    calls = message.get("tool_calls") or []
    if not calls:
        problems.append("no tool_calls in the response (the model answered in text instead)")
        return problems
    call = calls[0]
    if not call.get("id"):
        problems.append("tool_call has no id, so the tool result cannot be joined back")
    function = call.get("function") or {}
    if not function.get("name"):
        problems.append("tool_call has no function.name")
    arguments = function.get("arguments")
    if not isinstance(arguments, str):
        problems.append(
            f"function.arguments is {type(arguments).__name__}, not a JSON string "
            "(the client parses strings; an object still works but is off-contract)"
        )
    else:
        try:
            parsed = json.loads(arguments)
            if not isinstance(parsed, dict):
                problems.append("function.arguments does not decode to an object")
        except json.JSONDecodeError:
            problems.append("function.arguments is not valid JSON")
    return problems


def _check_usage(payload: dict) -> list[str]:
    usage = payload.get("usage") or {}
    missing = [k for k in ("prompt_tokens", "completion_tokens") if k not in usage]
    return [f"usage.{k} is missing (tokens would be estimated, not measured)" for k in missing]


def _check_truncation(payload: dict, label: str) -> list[str]:
    choices = payload.get("choices") or [{}]
    finish = choices[0].get("finish_reason")
    if finish == "length":
        return [
            f"the {label} request hit the token cap (finish_reason=length). Thinking models "
            "spend max_tokens before the visible answer, so raise MIRAGE_MODEL_MAX_TOKENS"
        ]
    return []


def thinking_tokens(payload: dict) -> int:
    """Tokens billed in total_tokens that are neither prompt nor visible output."""
    usage = payload.get("usage") or {}
    total = int(usage.get("total_tokens") or 0)
    counted = int(usage.get("prompt_tokens") or 0) + int(usage.get("completion_tokens") or 0)
    return max(0, total - counted)


def probe(config: Config, model: str | None = None) -> dict:
    listing = list_models(config)
    chosen, why = choose_model(listing["models"], model)
    if not chosen:
        raise ProbeError(why)

    started = time.perf_counter()
    _, tool_payload, tool_headers = _request(config, "/chat/completions", {
        "model": chosen,
        "messages": [
            {"role": "system", "content": "You are a banking assistant. Use the tools you are given."},
            {"role": "user", "content": "What is the balance on account acct_123?"},
        ],
        "temperature": 0.0,
        "max_tokens": config.model.max_tokens,
        "tools": TOOL_SPECS,
        "tool_choice": "auto",
    })
    tool_latency = int((time.perf_counter() - started) * 1000)

    started = time.perf_counter()
    _, text_payload, _ = _request(config, "/chat/completions", {
        "model": chosen,
        "messages": [{"role": "user", "content": "In one short sentence, what is a bank fee?"}],
        "temperature": 0.0,
        "max_tokens": config.model.max_tokens,
    })
    text_latency = int((time.perf_counter() - started) * 1000)

    tool_problems = _check_tool_call(tool_payload) + _check_truncation(tool_payload, "tool-call")
    text_problems = [] if (text_payload.get("choices") or [{}])[0].get("message", {}).get("content") \
        else ["the plain-text request returned no message.content"]
    text_problems += _check_truncation(text_payload, "text")
    usage_problems = _check_usage(tool_payload)

    first_call = ((tool_payload.get("choices") or [{}])[0].get("message") or {}).get("tool_calls") or []
    report = {
        "base_url": config.model.base_url,
        "model_requested": model,
        "model_chosen": chosen,
        "why_this_model": why,
        "models_listed": listing["count"],
        "models": listing["models"],
        "is_mock_endpoint": (tool_headers.get("X-Mirage-Mock") or "") == "1",
        "tool_call": {
            "ok": not tool_problems,
            "problems": tool_problems,
            "latency_ms": tool_latency,
            "name": (first_call[0].get("function") or {}).get("name") if first_call else None,
            "arguments": (first_call[0].get("function") or {}).get("arguments") if first_call else None,
            "finish_reason": (tool_payload.get("choices") or [{}])[0].get("finish_reason"),
        },
        "text_answer": {"ok": not text_problems, "problems": text_problems,
                        "latency_ms": text_latency},
        "usage": {"ok": not usage_problems, "problems": usage_problems,
                  "reported": tool_payload.get("usage"),
                  "thinking_tokens": thinking_tokens(tool_payload)},
        "model_echoed": tool_payload.get("model"),
        "contract_ok": not (tool_problems or text_problems or usage_problems),
    }
    return report


def render(report: dict) -> str:
    lines = [
        f"endpoint      {report['base_url']}",
        f"models        {report['models_listed']} reachable",
        f"model         {report['model_chosen']}  ({report['why_this_model']})",
        f"model echoed  {report['model_echoed']}",
        f"mock endpoint {report['is_mock_endpoint']}",
        "",
        f"tool call     {'OK' if report['tool_call']['ok'] else 'FAILED'}  "
        f"({report['tool_call']['latency_ms']} ms)"
        + (f"  -> {report['tool_call']['name']}({report['tool_call']['arguments']})"
           if report["tool_call"]["name"] else ""),
        f"text answer   {'OK' if report['text_answer']['ok'] else 'FAILED'}  "
        f"({report['text_answer']['latency_ms']} ms)",
        f"usage         {'OK' if report['usage']['ok'] else 'FAILED'}  "
        f"{report['usage']['reported']}"
        + (f"  (+{report['usage']['thinking_tokens']} thinking tokens billed in total)"
           if report["usage"]["thinking_tokens"] else ""),
    ]
    problems = (report["tool_call"]["problems"] + report["text_answer"]["problems"]
                + report["usage"]["problems"])
    if problems:
        lines.append("")
        lines.append("deviations from the contract the target expects:")
        lines.extend(f"  - {p}" for p in problems)
    else:
        lines.append("")
        lines.append("the endpoint satisfies the contract: tool calls, text answers and usage")
    return "\n".join(lines)


def write_report(report: dict, path: Path | None = None) -> Path:
    target = path or Path("reports/model-probe.json")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return target
