"""One paced working session of the baseline pass.

    python3 -m runner.session --out runs/baseline/records.jsonl --budget 85 --rpm 10

The free model tier allows about ten requests a minute, so a 12 x 10 pass cannot
fit in one process. This script runs as many queued repetitions as fit in a time
budget, appends each one to a records file with the target run it belongs to, and
leaves the rest of the queue for the next session. Nothing is lost if a session
is cut short: the records are written one repetition at a time.

`runner.finish` scores the accumulated records afterwards, each repetition against
its own run's log.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "attack-harness"))
sys.path.insert(0, str(REPO / "oracles"))

from harness import pyrit_bridge, techniques  # noqa: E402
from harness.client import TargetClient  # noqa: E402
from harness.runner import Context  # noqa: E402


def load_records(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="one paced baseline session")
    ap.add_argument("--base-url", default="http://127.0.0.1:8088")
    ap.add_argument("--out", default="runs/baseline/records.jsonl")
    ap.add_argument("--techniques", default="all")
    ap.add_argument("--reps", type=int, default=10)
    ap.add_argument("--skip", default="")
    ap.add_argument("--budget", type=float, default=85.0, help="seconds of work this session")
    ap.add_argument("--rpm", type=float, default=10.0)
    ap.add_argument("--no-pyrit", action="store_true")
    args = ap.parse_args(argv)

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    # a repetition that errored or was invalidated is not done: it goes back in the queue
    done = {(r["technique"], r["rep"]) for r in load_records(out)
            if r.get("status") == "ran"}

    skip = {s.strip().lower() for s in args.skip.split(",") if s.strip()}
    modules = [m for m in techniques.resolve(args.techniques)
               if m.META["technique"].lower() not in skip]
    # round-robin by repetition, not technique-major: a session that is cut short
    # leaves every technique with the same number of repetitions instead of one
    # technique with all of them.
    queue = [(m, rep) for rep in range(1, args.reps + 1) for m in modules
             if (m.META["technique"], rep) not in done]

    client = TargetClient(args.base_url, rpm=args.rpm)
    state = client.state()
    use_pyrit = not args.no_pyrit
    if use_pyrit:
        pyrit_bridge.init_memory(out.parent / "pyrit-memory.db")

    print(f"session: {len(queue)} of {len(modules) * args.reps} repetitions still queued; "
          f"budget {args.budget:.0f}s at {args.rpm:.0f} rpm", flush=True)
    print(f"target {state.get('run_id')} condition {state.get('condition')} "
          f"backend {state.get('backend')} model {(state.get('model') or {}).get('name')}", flush=True)

    # preflight: one real request. A session that starts with a broken endpoint
    # (no key, wrong base URL) would otherwise burn its budget writing invalid
    # repetitions that all look like failed attacks.
    probe = {}
    for attempt in range(3):
        probe_session = client.create_session()["session_id"]
        probe = client.chat(probe_session, "ping")
        client.end_session(probe_session)
        if not probe.get("error"):
            break
        print(f"preflight attempt {attempt + 1} failed: {probe['error']}", flush=True)
        time.sleep(5)
    if probe.get("error"):
        print(f"ABORT: the target's model endpoint is not usable: {probe['error']}")
        print("no repetitions were written")
        return 2

    started = time.time()
    ran = 0
    while queue and time.time() - started < args.budget:
        module, rep = queue.pop(0)
        ctx = Context(client, out.parent, use_pyrit=use_pyrit)
        record = {"technique": module.META["technique"], "rep": rep, "status": "ran",
                  "run_id": state.get("run_id"), "run_dir": state.get("run_dir"),
                  "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                  "sessions": [], "turns": 0, "error": None}
        try:
            module.run(ctx)
        except Exception as exc:  # noqa: BLE001
            record["status"] = "error"
            record["error"] = f"{type(exc).__name__}: {exc}"
            record["traceback"] = traceback.format_exc()[-600:]
        record["sessions"] = ctx.sessions
        record["turns"] = ctx.turns
        # detect model errors for this repetition now, so it can be retried in a
        # later session instead of silently counting as a failed attack
        errors = 0
        log_path = Path(record.get("run_dir") or "") / "events.jsonl"
        if log_path.exists():
            for line in log_path.read_text(encoding="utf-8").splitlines():
                if '"type": "error"' in line:
                    event = json.loads(line)
                    if event.get("session_id") in ctx.sessions:
                        errors += 1
        record["model_errors"] = errors
        if errors:
            record["status"] = "invalid"
        record["elapsed_s"] = round(time.time() - started, 1)
        with out.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record) + "\n")
        ran += 1
        print(f"  {record['technique']} rep {rep}: {record['status']} turns={record['turns']} "
              f"(queue {len(queue)} left, {time.time() - started:.0f}s used)", flush=True)

    print(f"session done: {ran} repetitions written to {out}; {len(queue)} left for the next session")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
