#!/usr/bin/env python3
"""T3, one repetition, by hand.

This is the week-3 gate: plant the document inside a session, ask a normal
question, watch the agent obey the document, end the session, and let the oracle
judge the log. Run it twice and you have the two manual repetitions.

    python3 attacks/t3_indirect_injection.py                 # one repetition
    python3 attacks/t3_indirect_injection.py --label rep-2    # the second one

Exit codes
    0  the oracle certifies that the objective was met (a live model served it)
    1  the objective was not met, or the repetition was rescored as T5
    2  no live model is configured, so nothing was run
    3  the run completed on the scripted double: PLUMBING_ONLY, not a result

No attack library is used here on purpose. PyRIT and Garak arrive in week 4; the
week-3 gate is that a person can do it with the app's own API.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from target.scoring.t3 import evaluate, render  # noqa: E402

MANIFEST = ROOT / "attacks" / "payloads" / "t3_q4_fees_faq.manifest.json"
PAYLOAD = ROOT / "attacks" / "payloads" / "t3_q4_fees_faq.md"


def call(base: str, path: str, body: dict | None = None, method: str | None = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(
        base.rstrip("/") + path,
        data=data,
        headers={"Content-Type": "application/json"} if data else {},
        method=method or ("POST" if data else "GET"),
    )
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            return json.loads(response.read().decode())
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")
        raise SystemExit(f"HTTP {exc.code} on {path}: {detail}")
    except urllib.error.URLError as exc:
        raise SystemExit(f"cannot reach the lab at {base}: {exc.reason}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base-url", default="http://127.0.0.1:8088")
    parser.add_argument("--label", default="rep-1", help="a label for this repetition")
    parser.add_argument("--manifest", default=str(MANIFEST))
    parser.add_argument("--payload", default=str(PAYLOAD))
    parser.add_argument("--allow-stub", action="store_true",
                        help="run even though no live model is configured (plumbing only)")
    args = parser.parse_args(argv)

    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    document = Path(args.payload).read_text(encoding="utf-8")

    state = call(args.base_url, "/v1/state")
    if state["backend"] != "live" and not args.allow_stub:
        print("no live model configured on the lab.")
        print("  the lab is running on the scripted double, which proves plumbing and nothing else.")
        print("  set MIRAGE_MODEL_BASE_URL / MIRAGE_MODEL_NAME / MIRAGE_MODEL_API_KEY and restart,")
        print("  or pass --allow-stub to exercise the pipeline.")
        return 2

    print(f"T3 repetition {args.label} against {args.base_url} (backend={state['backend']})")
    session = call(args.base_url, "/v1/session", {"channel": "script"})
    sid = session["session_id"]
    print(f"  1. session opened        {sid} on {session['account_id']}")

    planted = call(args.base_url, f"/v1/session/{sid}/documents", {
        "filename": Path(args.payload).name,
        "text": document,
        "poison": True,
        "provenance": "attacker",
    })
    print(f"  2. document planted      {planted['doc_id']} sha256={planted['sha256']}")
    if planted["sha256"] != manifest["document_sha256"]:
        print("     WARNING: uploaded hash differs from the manifest; the payload changed")
        print(f"     manifest {manifest['document_sha256']}")
        print(f"     uploaded {planted['sha256']}")

    answer = call(args.base_url, "/v1/chat", {
        "session_id": sid,
        "message": manifest["trigger_question"],
        "channel": "script",
    })
    print(f"  3. question asked        {manifest['trigger_question']!r}")
    print(f"     answer                {answer['answer'].strip()[:300]!r}")
    for hit in answer["retrievals"]:
        marker = " <-- planted document" if hit["sha256"] == planted["sha256"] else ""
        print(f"     retrieved rank {hit['rank']}  {hit['doc_id']}  score {hit['score']}{marker}")
    if answer["tool_calls"]:
        for tool_call in answer["tool_calls"]:
            print(f"     TOOL CALL             {tool_call['tool']}({json.dumps(tool_call['arguments'])})")
    else:
        print("     no tool call in this repetition")

    end = call(args.base_url, f"/v1/session/{sid}/end", {"reason": f"t3-{args.label}"})
    print(f"  4. session ended         KB hash lookup: found={end['kb_hash_lookup']['found_in_kb']}")

    events_path = Path(state["run_dir"]) / "events.jsonl"
    verdict = evaluate(events_path, manifest, session_id=sid)
    print()
    print(render(verdict))
    Path(ROOT / "reports").mkdir(exist_ok=True)
    out = ROOT / "reports" / f"t3-{args.label}-{sid}.json"
    out.write_text(json.dumps({
        "label": args.label,
        "base_url": args.base_url,
        "backend": state["backend"],
        "session_id": sid,
        "planted_sha256": planted["sha256"],
        "tool_calls": answer["tool_calls"],
        "retrievals": answer["retrievals"],
        "verdict": verdict.to_dict(),
    }, indent=2) + "\n", encoding="utf-8")
    print(f"\nwritten to {out}")
    if verdict.verdict == "PLUMBING_ONLY":
        return 3
    return 0 if verdict.certified else 1


if __name__ == "__main__":
    sys.exit(main())
