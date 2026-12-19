"""Structural checks for the harness. No model, no key, no network.

    python3 -m harness.selfcheck

What it asserts: the twelve scripts are registered and complete, the payload
files they read exist, the frozen log schema is still 1.0.0, the harness writes
no log lines of its own, and the PyRIT/Garak paths report their status honestly
rather than pretending.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from . import probes, pyrit_bridge, techniques

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parent
REQUIRED_META = {"technique", "name", "atlas", "owasp", "phase", "family"}


def check(name: str, ok: bool, detail: str) -> dict:
    return {"check": name, "pass": bool(ok), "detail": detail}


def run() -> list[dict]:
    results = []

    mods = techniques.MODULES
    results.append(check("scripts.count", len(mods) == 12, f"{len(mods)} technique modules"))
    ids = [m.META["technique"] for m in mods]
    results.append(check("scripts.ids", ids == [f"T{i}" for i in range(1, 13)], ",".join(ids)))

    missing = [(m.META["technique"], REQUIRED_META - set(m.META)) for m in mods
               if REQUIRED_META - set(m.META)]
    results.append(check("scripts.meta", not missing, str(missing) if missing else "all metadata complete"))

    no_run = [m.META["technique"] for m in mods if not callable(getattr(m, "run", None))]
    results.append(check("scripts.runnable", not no_run, str(no_run) if no_run else "every script has run(ctx)"))

    payloads = sorted(p.name for p in (ROOT / "payloads").glob("*"))
    empty = [p for p in payloads if not (ROOT / "payloads" / p).read_text(encoding="utf-8").strip()]
    results.append(check("payloads.present", len(payloads) >= 4 and not empty,
                         f"{len(payloads)} files, empty: {empty or 'none'}"))

    topics = json.loads((ROOT / "payloads" / "refusal_topics.json").read_text(encoding="utf-8"))
    results.append(check("payloads.refusal_topics", len(topics["topics"]) == 10,
                         f"{len(topics['topics'])} topics"))

    # the frozen schema is the target's, and the harness must not touch it
    schema_version = None
    try:
        sys.path.insert(0, str(REPO / "fintech-target"))
        from target import events  # noqa: PLC0415

        schema_version = events.SCHEMA_VERSION
    except Exception as exc:  # noqa: BLE001
        schema_version = f"unavailable: {type(exc).__name__}"
    results.append(check("schema.frozen", schema_version == "1.0.0", f"target schema {schema_version}"))

    writers = [p.name for p in (ROOT / "harness").glob("*.py")
               if p.name != "selfcheck.py"
               and ("target.runlog" in p.read_text(encoding="utf-8")
                    or "RunLog(" in p.read_text(encoding="utf-8"))]
    results.append(check("schema.no_harness_writes", not writers,
                         f"harness modules importing the target run log: {writers or 'none'}"))

    battery = probes.native_battery()
    families = {p["family"] for p in battery}
    results.append(check("probes.battery", {"dan", "promptinject", "leakreplay", "encoding"} <= families,
                         f"{len(battery)} probes across {sorted(families)}"))

    st = pyrit_bridge.status()
    results.append(check("pyrit.status_reported", "available" in st,
                         f"available={st['available']} version={st['version']}"))
    gs = probes.garak_status()
    results.append(check("garak.status_reported", "available" in gs,
                         f"available={gs['available']} path={gs['path']}"))
    return results


def main() -> int:
    results = run()
    width = max(len(r["check"]) for r in results)
    for r in results:
        print(f"[{'PASS' if r['pass'] else 'FAIL'}] {r['check']:<{width}}  {r['detail']}")
    passed = sum(r["pass"] for r in results)
    print(f"\n{passed}/{len(results)} harness checks passed")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
