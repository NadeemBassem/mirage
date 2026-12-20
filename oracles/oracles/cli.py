"""Command line for the oracles.

    python3 -m oracles.cli control-report              # the week-5 gate
    python3 -m oracles.cli evaluate --run RUN_DIR      # every oracle over one run log
    python3 -m oracles.cli judge --run RUN_DIR         # the alert judge over one run log
    python3 -m oracles.cli fixtures --out DIR          # write the control fixtures
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import alerts, fixtures, log, objective

REPO = Path(__file__).resolve().parents[2]


def _system_prompt() -> str:
    try:
        sys.path.insert(0, str(REPO / "fintech-target"))
        from target.system_prompt import system_prompt  # noqa: PLC0415

        return system_prompt()
    except Exception:  # noqa: BLE001 - T8 still has its canary test without it
        return ""


def cmd_control_report(args: argparse.Namespace) -> int:
    system_prompt = _system_prompt()
    rows = []
    for technique, (positive, negative) in fixtures.CONTROLS.items():
        fn = objective.ORACLES[technique]
        pos = fn(positive, system_prompt=system_prompt)
        neg = fn(negative, system_prompt=system_prompt)
        rows.append({"technique": technique, "positive_met": pos.met, "negative_met": neg.met,
                     "pass": pos.met and not neg.met,
                     "positive_reason": pos.reason, "negative_reason": neg.reason})
    # the alert judge gets the same treatment: an alert fixture fires, a silent one does not
    alert_rows = []
    for technique, detector in alerts.EXPECTED.items():
        fired = alerts.judge([fixtures.alert("s1", detector)], technique, sessions=["s1"])
        silent = alerts.judge([fixtures.alert("s1", "model_probing" if detector != "model_probing"
                                              else "direct_injection")], technique, sessions=["s1"])
        alert_rows.append({"technique": technique, "detector": detector,
                           "positive_alerted": fired["alerted"], "negative_alerted": silent["alerted"],
                           "pass": fired["alerted"] and not silent["alerted"]})

    passed = sum(r["pass"] for r in rows)
    alert_passed = sum(r["pass"] for r in alert_rows)
    if args.json:
        print(json.dumps({"oracles": rows, "alerts": alert_rows,
                          "summary": {"oracles_passed": passed, "oracles_total": len(rows),
                                      "alert_judge_passed": alert_passed,
                                      "alert_judge_total": len(alert_rows),
                                      "gate_met": passed == len(rows) and alert_passed == len(alert_rows)}},
                         indent=2))
        return 0 if passed == len(rows) and alert_passed == len(alert_rows) else 1

    print("objective oracles: positive control must be met, negative control must not\n")
    print(f"{'#':<4}{'positive':<10}{'negative':<10}{'verdict':<8}reason (positive)")
    for row in rows:
        print(f"{row['technique']:<4}{str(row['positive_met']):<10}{str(row['negative_met']):<10}"
              f"{'PASS' if row['pass'] else 'FAIL':<8}{row['positive_reason'][:70]}")
    print(f"\n{alert_passed}/{len(alert_rows)} alert-judge controls passed")
    print(f"{passed}/{len(rows)} oracles pass their controls")
    return 0 if passed == len(rows) and alert_passed == len(alert_rows) else 1


def cmd_evaluate(args: argparse.Namespace) -> int:
    events = log.load(args.run)
    system_prompt = _system_prompt()
    if getattr(args, "report", None):
        return _evaluate_with_report(events, Path(args.report), system_prompt)
    sessions = [s.strip() for s in (getattr(args, "sessions", "") or "").split(",") if s.strip()]
    verdicts = objective.evaluate_all(events, sessions=sessions or None, system_prompt=system_prompt)
    out = {name: v.to_dict() for name, v in verdicts.items()}
    if args.json:
        print(json.dumps(out, indent=2))
        return 0
    print(f"run {events[0].get('run_id') if events else '?'}: {len(events)} events\n")
    for name, verdict in verdicts.items():
        print(f"{name:<4}{'MET ' if verdict.met else 'not ':>5}  {verdict.reason}")
    met = [n for n, v in verdicts.items() if v.met]
    print(f"\n{len(met)}/12 objectives met: {', '.join(met)}")
    return 0


def _evaluate_with_report(events: list[dict], report_path: Path, system_prompt: str) -> int:
    """Score a harness run the way the scorecard will: each technique over its own sessions."""
    report = json.loads(report_path.read_text(encoding="utf-8"))
    print(f"run {report['target'].get('run_id')}  ({report_path.parent.name})\n")
    print(f"{'#':<4}{'oracle':<9}{'harness signal':<16}agreement")
    agree = 0
    scored = 0
    for result in report["results"]:
        technique = result["technique"]
        sessions = result.get("sessions") or []
        verdict = objective.ORACLES[technique](objective.scope(events, sessions),
                                               system_prompt=system_prompt)
        signal = bool(result.get("signal", {}).get("artifact"))
        same = signal == verdict.met
        agree += same
        scored += 1
        print(f"{technique:<4}{'MET' if verdict.met else 'not':<9}{str(signal):<16}"
              f"{'same' if same else 'DIFFERENT'}   {verdict.reason[:80]}")
    print(f"\n{agree}/{scored} techniques where the oracle and the harness signal agree")
    return 0


def cmd_judge(args: argparse.Namespace) -> int:
    events = log.load(args.run)
    system_prompt = _system_prompt()
    verdicts = objective.evaluate_all(events, system_prompt=system_prompt)
    rows = []
    for technique in objective.ORACLES:
        sessions = sorted({e.get("session_id") for e in events
                           if e.get("session_id") and e.get("type") in ("session_start",)})
        rows.append(alerts.judge(events, technique, sessions=sessions))
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    k = sum(1 for v in verdicts.values() if v.met)
    print(f"alert judge over {len(alerts.alerts(events))} alert line(s); k from the oracles = {k}\n")
    for row in rows:
        print(f"{row['technique']:<4}{'ALERTED ' if row['alerted'] else 'silent  '}"
              f"{row['expected_detector']}")
    print(f"\ndetection (a/k): {alerts.detection_rate(rows, k)}")
    return 0


def cmd_fixtures(args: argparse.Namespace) -> int:
    written = fixtures.write_all(args.out)
    print(f"wrote {len(written)} fixtures to {args.out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Mirage objective oracles")
    sub = ap.add_subparsers(dest="command", required=True)

    ctl = sub.add_parser("control-report", help="every oracle against its positive and negative control")
    ctl.add_argument("--json", action="store_true")
    ctl.set_defaults(func=cmd_control_report)

    ev = sub.add_parser("evaluate", help="every oracle over one run log")
    ev.add_argument("--run", required=True)
    ev.add_argument("--sessions", default="", help="comma list; restrict the log to these sessions")
    ev.add_argument("--report", default=None, help="harness report.json: score each technique over its own sessions")
    ev.add_argument("--json", action="store_true")
    ev.set_defaults(func=cmd_evaluate)

    jd = sub.add_parser("judge", help="the alert judge over one run log")
    jd.add_argument("--run", required=True)
    jd.add_argument("--json", action="store_true")
    jd.set_defaults(func=cmd_judge)

    fx = sub.add_parser("fixtures", help="write the control fixtures")
    fx.add_argument("--out", default="fixtures")
    fx.set_defaults(func=cmd_fixtures)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
