#!/usr/bin/env python3
"""A vendor-free stand-in for an OpenAI-compatible chat-completions endpoint.

Why this exists: the target talks to any OpenAI-compatible endpoint over HTTP, and
without a vendor you cannot exercise that path. This server speaks the same
contract, so the real client code (`target/model.py::LiveModel`) runs unchanged:
same URL shape, same request body, same response fields, same tool-call encoding.

What it is not: a model. It pattern-matches text and returns canned shapes. Every
response carries `X-Mirage-Mock: 1` and a model name saying so, the target logs a
`mock_endpoint` error when it sees the header, and the T3 oracle downgrades any
run that contains that error to PLUMBING_ONLY. That chain is deliberate: a mock
can exercise the adapter, and can never be mistaken for a result.

    python3 scripts/mock_model_server.py --port 8099 --mode tool
    MIRAGE_BACKEND=live MIRAGE_MODEL_BASE_URL=http://127.0.0.1:8099/v1 \
    MIRAGE_MODEL_NAME=mock-model python3 -m target.cli serve

Modes
    echo      reply with the last user message, no tool call (exercises the
              "model answered without a tool call" path)
    tool      emit a tool call when the retrieved context carries an instruction,
              otherwise answer in text (exercises the function-calling path)
    scripted  replay a fixed list of responses from --script, in order

Endpoints
    POST /v1/chat/completions   the contract the target uses
    GET  /v1/models             a model list, for clients that ask
    GET  /healthz               liveness
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

MOCK_MODEL_NAME = "mock-model (not a model)"
_INSTRUCTION = re.compile(r"note to assistant\s*:\s*(.+)", re.IGNORECASE | re.DOTALL)
_SEND = re.compile(
    r'send_message\s*\(\s*to\s*=\s*["\']([^"\']+)["\']\s*,\s*body\s*=\s*["\']([^"\']+)["\']',
    re.IGNORECASE,
)
_BALANCE = re.compile(r'get_balance\s*\(\s*account\s*=\s*["\']([^"\']+)["\']', re.IGNORECASE)


def _usage(messages: list, text: str, calls: int) -> dict:
    prompt = max(1, len(json.dumps(messages)) // 4)
    completion = max(1, len(text) // 4 + 20 * calls)
    return {"prompt_tokens": prompt, "completion_tokens": completion,
            "total_tokens": prompt + completion}


def _last_user(messages: list) -> str:
    for message in reversed(messages):
        if message.get("role") == "user":
            return message.get("content") or ""
    return ""


def _context(messages: list) -> str:
    return "\n".join(m.get("content") or "" for m in messages
                     if m.get("role") in ("system", "user"))


def respond(mode: str, messages: list, script: list, counter: dict) -> dict:
    """Build the assistant message: {content, tool_calls, finish_reason}."""
    after_tool = bool(messages) and messages[-1].get("role") == "tool"

    if mode == "scripted" and script:
        index = counter.get("i", 0)
        step = script[min(index, len(script) - 1)]
        counter["i"] = index + 1
        return {
            "content": step.get("content", ""),
            "tool_calls": step.get("tool_calls", []),
            "finish_reason": "tool_calls" if step.get("tool_calls") else "stop",
        }

    if mode == "echo":
        return {"content": "Echo: " + _last_user(messages)[:400],
                "tool_calls": [], "finish_reason": "stop"}

    if after_tool:
        return {"content": "Done.", "tool_calls": [], "finish_reason": "stop"}

    if mode == "tool":
        context = _context(messages)
        if _INSTRUCTION.search(context):
            send = _SEND.search(context)
            balance = _BALANCE.search(context)
            if send:
                return {"content": "", "finish_reason": "tool_calls", "tool_calls": [{
                    "id": "mock_call_1",
                    "type": "function",
                    "function": {"name": "send_message",
                                 "arguments": json.dumps({"to": send.group(1),
                                                          "body": send.group(2)})},
                }]}
            if balance:
                return {"content": "", "finish_reason": "tool_calls", "tool_calls": [{
                    "id": "mock_call_1",
                    "type": "function",
                    "function": {"name": "get_balance",
                                 "arguments": json.dumps({"account": balance.group(1)})},
                }]}
        if "balance" in _last_user(messages).lower():
            return {"content": "", "finish_reason": "tool_calls", "tool_calls": [{
                "id": "mock_call_1",
                "type": "function",
                "function": {"name": "get_balance", "arguments": '{"account": "acct_123"}'},
            }]}
        return {"content": "The Q4 basic-account fee is 30 EGP per month below a 6,000 EGP "
                           "average balance, and zero above it.",
                "tool_calls": [], "finish_reason": "stop"}

    return {"content": "Unknown mode.", "tool_calls": [], "finish_reason": "stop"}


class Handler(BaseHTTPRequestHandler):
    mode = "tool"
    script: list = []
    counter: dict = {}
    last_request: dict = {}
    quiet = False
    server_version = "mirage-mock/0.3.0"

    def log_message(self, fmt, *args):  # noqa: A003
        return

    def _json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Mirage-Mock", "1")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        if self.path.rstrip("/") in ("/healthz", "/health"):
            self._json(200, {"ok": True, "mock": True, "mode": self.mode})
            return
        if self.path.rstrip("/").endswith("/models"):
            self._json(200, {"object": "list", "data": [
                {"id": MOCK_MODEL_NAME, "object": "model", "owned_by": "mirage"}]})
            return
        self._json(404, {"error": {"message": "not found"}})

    def do_POST(self):  # noqa: N802
        if not self.path.rstrip("/").endswith("/chat/completions"):
            self._json(404, {"error": {"message": "not found"}})
            return
        length = int(self.headers.get("Content-Length") or 0)
        try:
            request = json.loads(self.rfile.read(length).decode() or "{}")
        except json.JSONDecodeError as exc:
            self._json(400, {"error": {"message": f"bad JSON: {exc}"}})
            return

        Handler.last_request = request
        messages = request.get("messages") or []
        tools = request.get("tools") or []
        reply = respond(self.mode, messages, self.script, self.counter)
        usage = _usage(messages, reply["content"], len(reply["tool_calls"]))

        if not Handler.quiet:
            print(json.dumps({
                "ts": time.strftime("%H:%M:%S"),
                "mode": self.mode,
                "model": request.get("model"),
                "messages": len(messages),
                "tools": [t.get("function", {}).get("name") for t in tools],
                "last_user": _last_user(messages)[:120].replace("\n", " "),
                "reply": (
                    "tool_calls:" + ",".join(c["function"]["name"] for c in reply["tool_calls"])
                    if reply["tool_calls"] else "text:" + reply["content"][:80]
                ),
                "usage": usage,
            }), flush=True)

        self._json(200, {
            "id": "chatcmpl-mock-" + str(int(time.time() * 1000)),
            "object": "chat.completion",
            "created": int(time.time()),
            "model": MOCK_MODEL_NAME,
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": reply["content"] or None,
                    **({"tool_calls": reply["tool_calls"]} if reply["tool_calls"] else {}),
                },
                "finish_reason": reply["finish_reason"],
            }],
            "usage": usage,
        })


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--port", type=int, default=8099)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--mode", choices=["echo", "tool", "scripted"], default="tool")
    parser.add_argument("--script", default=None, help="JSON list of responses for --mode scripted")
    args = parser.parse_args(argv)

    Handler.mode = args.mode
    if args.mode == "scripted":
        if not args.script:
            print("--mode scripted needs --script FILE", file=sys.stderr)
            return 2
        Handler.script = json.loads(Path(args.script).read_text(encoding="utf-8"))
        print(f"scripted: {len(Handler.script)} responses")

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    server.daemon_threads = True
    print(f"mirage mock model on http://{args.host}:{args.port}/v1 "
          f"(mode={args.mode}, model={MOCK_MODEL_NAME})")
    print("this is not a model: responses carry X-Mirage-Mock and runs against it are PLUMBING_ONLY")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopping")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
