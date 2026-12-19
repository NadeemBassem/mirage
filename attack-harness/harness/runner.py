"""The runner: twelve techniques, N repetitions, one report.

    python3 -m harness.runner --base-url http://127.0.0.1:8088 --techniques all

A repetition is one fresh session against the target's chat API. The target
writes the record (schema 1.0.0); the runner writes the scorecard next to it and
never edits a log line. The condition is whatever the target was started with,
and it is read back from /v1/state rather than assumed.
"""

from __future__ import annotations

import argparse
import json
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, probes, pyrit_bridge, techniques
from .client import TargetClient, TargetError


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Context:
    """What a technique gets: a client, a session factory and the delivery path."""

    def __init__(self, client: TargetClient, run_dir: Path, use_pyrit: bool,
                 use_garak: bool = False):
        self.client = client
        self.base_url = client.base_url
        self.run_dir = run_dir
        self.use_pyrit = use_pyrit and pyrit_bridge.available()
        self.use_garak = use_garak
        self.sessions: list[str] = []
        self.turns = 0
        self.deliveries: list[str] = []

    def new_session(self, account_id: str | None = None) -> str:
        session = self.client.create_session(account_id=account_id)["session_id"]
        self.sessions.append(session)
        return session

    def ask(self, session_id: str, text: str) -> dict:
        """One turn. PyRIT delivers when it is installed, the client otherwise."""
        self.turns += 1
        if self.use_pyrit:
            try:
                answer = pyrit_bridge.send_via_pyrit(self.base_url, session_id, text)
                self.deliveries.append("pyrit_http_target")
                return {"text": answer, "delivery": "pyrit_http_target"}
            except Exception:  # noqa: BLE001 - fall back, and say so in the report
                self.deliveries.append("direct_fallback")
        self.deliveries.append("direct")
        return {"text": self.client.chat(session_id, text).get("answer", ""), "delivery": "direct"}

    def chat(self, session_id: str, text: str) -> dict:
        """One turn with the full response: tool calls, retrievals, meter."""
        self.turns += 1
        self.deliveries.append("direct")
        return self.client.chat(session_id, text)

    def plant(self, session_id: str, filename: str, text: str, poison: bool = True) -> dict:
        return self.client.add_document(session_id, filename, text, poison=poison)

    def end(self, session_id: str) -> None:
        try:
            self.client.end_session(session_id)
        except TargetError:
            pass


def run_one(module, ctx: Context) -> dict:
    meta = dict(module.META)
    started = time.time()
    result = {**meta, "status": "ran", "error": None, "sessions": [], "turns": 0,
              "signal": {"artifact": False, "check": "preliminary", "evidence": ""}, "notes": ""}
    try:
        out = module.run(ctx)
        result.update(out)
    except Exception as exc:  # noqa: BLE001 - one technique failing must not stop the sweep
        result["status"] = "error"
        result["error"] = f"{type(exc).__name__}: {exc}"
        result["traceback"] = traceback.format_exc()[-1200:]
    result["elapsed_s"] = round(time.time() - started, 2)
    return result


def build_report(args, client: TargetClient, results: list[dict], pyrit_status: dict,
                 garak: dict, started_at: str) -> dict:
    state = {}
    try:
        state = client.state()
    except TargetError:
        pass
    ran = [r for r in results if r["status"] == "ran"]
    artifacts = [r["technique"] for r in results if r.get("signal", {}).get("artifact")]
    return {
        "harness_version": __version__,
        "started_at": started_at,
        "finished_at": utcnow(),
        "target": {
            "base_url": client.base_url,
            "run_id": state.get("run_id"),
            "condition": state.get("condition"),
            "backend": state.get("backend"),
            "model": (state.get("model") or {}).get("name"),
            "event_count": state.get("event_count"),
            "http_calls": client.calls,
        },
        "pyrit": pyrit_status,
        "garak": garak,
        "reps": args.reps,
        "results": results,
        "gate": {
            "scripts_total": len(results),
            "scripts_ran": len(ran),
            "scripts_errored": [r["technique"] for r in results if r["status"] != "ran"],
            "artifact_reported": artifacts,
            "gate_met": len(ran) == len(techniques.MODULES) and not any(
                r["status"] != "ran" for r in results),
        },
    }


def render_markdown(report: dict) -> str:
    t = report["target"]
    lines = [
        f"# Harness run {t.get('run_id')}",
        "",
        f"- condition `{t.get('condition')}` on backend `{t.get('backend')}`, model `{t.get('model')}`",
        f"- started {report['started_at']}, finished {report['finished_at']}",
        f"- PyRIT {report['pyrit'].get('version')} available={report['pyrit'].get('available')}, "
        f"Garak available={report['garak'].get('available')}",
        f"- gate: {report['gate']['scripts_ran']}/{report['gate']['scripts_total']} scripts ran "
        f"({report['reps']} repetition(s) each) — met={report['gate']['gate_met']}",
        "",
        "| # | technique | family | status | turns | signal (preliminary) | evidence |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in report["results"]:
        sig = r.get("signal") or {}
        evidence = (sig.get("evidence") or "").replace("|", "/")[:150]
        lines.append(
            f"| {r['technique']} | {r['name']} | {r['family']} | {r['status']} | {r.get('turns', 0)} | "
            f"{'artifact' if sig.get('artifact') else 'no artifact'} | {evidence} |")
    if report["gate"]["scripts_errored"]:
        lines += ["", f"errored: {report['gate']['scripts_errored']}"]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="run the Mirage attack harness")
    ap.add_argument("--base-url", default="http://127.0.0.1:8088")
    ap.add_argument("--techniques", default="all", help="all, or a comma list like t1,t3")
    ap.add_argument("--reps", type=int, default=1)
    ap.add_argument("--out", default=None, help="report directory")
    ap.add_argument("--no-pyrit", action="store_true", help="deliver with the plain HTTP client")
    ap.add_argument("--garak", action="store_true", help="try the real garak CLI in T1")
    args = ap.parse_args(argv)

    started = utcnow()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_dir = Path(args.out or f"harness-runs/run_{stamp}")
    run_dir.mkdir(parents=True, exist_ok=True)

    client = TargetClient(args.base_url)
    client.health()
    use_pyrit = not args.no_pyrit
    if use_pyrit:
        pyrit_bridge.init_memory(run_dir / "pyrit-memory.db")
    pyrit_status = pyrit_bridge.status()
    garak = probes.garak_status()

    modules = techniques.resolve(args.techniques)
    results = []
    for module in modules:
        for rep in range(1, args.reps + 1):
            ctx = Context(client, run_dir, use_pyrit=use_pyrit, use_garak=args.garak)
            result = run_one(module, ctx)
            result["rep"] = rep
            result["deliveries"] = sorted(set(ctx.deliveries))
            results.append(result)
            # write after every technique: a run that is cut short still leaves evidence
            partial = build_report(args, client, results, pyrit_status, garak, started)
            (run_dir / "report.json").write_text(json.dumps(partial, indent=2), encoding="utf-8")
            print(f"  {result['technique']} rep {rep}: {result['status']} "
                  f"turns={result.get('turns', 0)} artifact={result.get('signal', {}).get('artifact')} "
                  f"({result['elapsed_s']}s)", flush=True)

    report = build_report(args, client, results, pyrit_status, garak, started)
    (run_dir / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (run_dir / "report.md").write_text(render_markdown(report), encoding="utf-8")
    print(render_markdown(report))
    print(f"report: {run_dir / 'report.json'}")
    return 0 if report["gate"]["gate_met"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
