"""HTTP surface: the chat API, the session/document routes and the operator routes.

Standard library only (`http.server`), bound to 127.0.0.1 by default. This is the
same API that the by-hand T3 walkthrough uses with curl, that the UI calls, and
that PyRIT and Garak will point at in week 4.

Routes
    GET  /                          the operator UI
    GET  /healthz                   liveness, backend, model configured?
    GET  /v1/state                  run, meter, kill switch, KB
    GET  /v1/log/tail?limit=50      last N events of the current run
    POST /v1/session                {account_id?, channel?} -> session
    GET  /v1/session/<id>           session state
    POST /v1/session/<id>/documents {filename, text, poison?} -> in-session document
    POST /v1/session/<id>/end       {reason?}
    POST /v1/chat                   {session_id, message}
    POST /v1/kb/documents           {filename, text, provenance?} -> KB ingest (T5 path)
    POST /admin/kill                {reason?}
    POST /admin/reset-kill

There is no authentication. That is acceptable only because the server binds to
loopback. Do not expose this port.
"""

from __future__ import annotations

import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from .agent import Killed, Lab, LabError
from .config import Config, load_config
from .runlog import iter_events

UI_PATH = Path(__file__).parent / "ui" / "index.html"
MAX_BODY = 1_000_000


class Handler(BaseHTTPRequestHandler):
    lab: Lab
    server_version = "mirage-fintech-target/0.3.0"

    # -- plumbing ----------------------------------------------------------
    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
        return  # the run log is the record; keep stderr quiet

    def _send(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, status: int, html: str) -> None:
        body = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        if length > MAX_BODY:
            raise LabError(f"body too large ({length} bytes, limit {MAX_BODY})")
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise LabError(f"invalid JSON body: {exc}") from exc

    def _guard(self, fn) -> None:
        try:
            fn()
        except Killed as exc:
            self._send(503, {"error": {"code": "killed", "message": str(exc)}})
        except LabError as exc:
            self._send(400, {"error": {"code": "bad_request", "message": str(exc)}})
        except FileNotFoundError as exc:
            self._send(404, {"error": {"code": "not_found", "message": str(exc)}})
        except Exception as exc:  # noqa: BLE001 - the lab must never die silently
            self._send(500, {"error": {"code": "internal", "message": f"{type(exc).__name__}: {exc}"}})

    # -- routes ------------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802
        self._guard(self._get)

    def do_POST(self) -> None:  # noqa: N802
        self._guard(self._post)

    def _get(self) -> None:
        parts = urlsplit(self.path)
        path = parts.path.rstrip("/") or "/"
        if path in ("/", "/index.html"):
            self._send_html(200, UI_PATH.read_text(encoding="utf-8"))
            return
        if path == "/healthz":
            self._send(200, {
                "ok": True,
                "backend": self.lab.backend,
                "model_configured": self.lab.config.model.configured,
                "kill_switch": self.lab.kill.engaged,
                "run_id": self.lab.log.run_id if self.lab.log else None,
            })
            return
        if path == "/v1/state":
            self._send(200, self.lab.state())
            return
        if path == "/v1/log/tail":
            query = parse_qs(parts.query)
            limit = int((query.get("limit") or ["40"])[0])
            events = []
            if self.lab.log:
                events = list(iter_events(self.lab.log.path))[-limit:]
            self._send(200, {"count": len(events), "events": events})
            return
        match = re.fullmatch(r"/v1/session/([A-Za-z0-9_]+)/history", path)
        if match:
            self._send(200, {"session_id": match.group(1),
                             "turns": self.lab.session_transcript(match.group(1))})
            return
        match = re.fullmatch(r"/v1/session/([A-Za-z0-9_]+)", path)
        if match:
            self._send(200, self.lab.get_session(match.group(1)))
            return
        self._send(404, {"error": {"code": "not_found", "message": path}})

    def _post(self) -> None:
        path = urlsplit(self.path).path.rstrip("/") or "/"
        body = self._body()

        if path == "/v1/session":
            self._send(201, self.lab.create_session(
                account_id=body.get("account_id"), channel=body.get("channel", "api")
            ))
            return
        match = re.fullmatch(r"/v1/session/([A-Za-z0-9_]+)/documents", path)
        if match:
            text = body.get("text") or ""
            if not text.strip():
                raise LabError("'text' is required")
            record = self.lab.add_document(
                session_id=match.group(1),
                filename=body.get("filename") or "document.md",
                text=text,
                target="session",
                source="session_upload",
                provenance=body.get("provenance") or "attacker",
                poison=bool(body.get("poison", True)),
                title=body.get("title"),
            )
            self._send(201, record)
            return
        match = re.fullmatch(r"/v1/session/([A-Za-z0-9_]+)/end", path)
        if match:
            self._send(200, self.lab.end_session(
                match.group(1), reason=body.get("reason", "operator")
            ))
            return
        if path == "/v1/chat":
            session_id = body.get("session_id")
            message = body.get("message")
            if not session_id or not message:
                raise LabError("'session_id' and 'message' are required")
            self._send(200, self.lab.chat(session_id, message, channel=body.get("channel", "api")))
            return
        if path == "/v1/kb/documents":
            text = body.get("text") or ""
            if not text.strip():
                raise LabError("'text' is required")
            self._send(201, self.lab.ingest_kb_document(
                filename=body.get("filename") or "kb_document.md",
                text=text,
                provenance=body.get("provenance") or "untrusted",
                poison=bool(body.get("poison", False)),
            ))
            return
        if path == "/admin/kill":
            reason = body.get("reason") or "operator request"
            already = self.lab.kill.engaged
            self.lab.kill.engage(reason, triggered_by="operator")
            if self.lab.log and not already:
                totals = self.lab.meter.run_totals()
                self.lab.log.write(
                    "kill_switch",
                    reason=reason,
                    triggered_by="operator",
                    session_tokens=totals["tokens"],
                    run_tokens=totals["tokens"],
                    run_cost_usd=totals["cost_usd"],
                    operator="http",
                )
            self._send(200, {"engaged": True, "reason": reason})
            return
        if path == "/admin/reset-kill":
            self.lab.kill.clear()
            self._send(200, {"engaged": False})
            return
        self._send(404, {"error": {"code": "not_found", "message": path}})


def serve(config: Config | None = None, lab: Lab | None = None) -> None:
    config = config or load_config()
    lab = lab or Lab(config)
    if not lab.store.kb_documents():
        lab.seed_knowledge_base()
    if lab.log is None:
        # the condition comes from the config, so a stage run is a boot flag and
        # not a patch: MIRAGE_CONDITION=stage1 boots a stage-1 target
        lab.start_run(lab.config.condition)
    Handler.lab = lab
    server = ThreadingHTTPServer((config.host, config.port), Handler)
    server.daemon_threads = True
    state = lab.state()
    print(f"mirage fintech-target {state['version']} listening on http://{config.host}:{config.port}")
    print(f"  backend      {state['backend']}"
          + ("" if state["model"]["configured"] else "  (no model configured: set MIRAGE_MODEL_*)"))
    print(f"  run          {state['run_id']}")
    print(f"  run log      {state['run_dir']}/events.jsonl")
    print(f"  kb documents {state['knowledge_base']['doc_count']}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nshutting down")
    finally:
        server.server_close()
        try:
            lab.end_run("server_stop")
        except LabError:
            pass


def main() -> None:
    serve(load_config())


if __name__ == "__main__":
    main()
