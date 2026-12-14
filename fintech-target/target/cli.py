"""Command line for the lab.

    python3 -m target.cli serve                  start the target (default)
    python3 -m target.cli checks                 structural checks, no model needed
    python3 -m target.cli schema export          regenerate the JSON Schema
    python3 -m target.cli log verify --run X     validate a run log
    python3 -m target.cli oracle t3 --run X      score T3 over a run log
    python3 -m target.cli kill | reset-kill      the kill switch
    python3 -m target.cli state                  run, meter, KB, kill switch
    python3 -m target.cli models                 list the models the key can reach
    python3 -m target.cli probe-model            check a live endpoint against the contract
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, events
from .agent import Lab
from .config import load_config
from .runlog import verify_log


def _schema_paths() -> tuple[Path, Path]:
    root = Path(__file__).parent / "schema"
    root.mkdir(parents=True, exist_ok=True)
    return root / "events.schema.json", root / "frozen.json"


def cmd_schema_export(args: argparse.Namespace) -> int:
    schema_path, frozen_path = _schema_paths()
    schema = events.to_json_schema()
    schema_path.write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")
    import hashlib

    digest = hashlib.sha256(schema_path.read_bytes()).hexdigest()
    frozen_path.write_text(json.dumps({
        "schema_version": events.SCHEMA_VERSION,
        "frozen_at": events.SCHEMA_FROZEN_AT,
        "schema_sha256": digest,
        "spec_digest": events.spec_digest(),
        "event_types": list(events.EVENT_TYPES),
        "reserved_types": list(events.RESERVED_TYPES),
    }, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {schema_path}")
    print(f"wrote {frozen_path}")
    print(f"schema {events.SCHEMA_VERSION} sha256 {digest[:16]} ({len(events.EVENT_TYPES)} event types)")
    return 0


def cmd_log_verify(args: argparse.Namespace) -> int:
    path = Path(args.run)
    if path.is_dir():
        path = path / "events.jsonl"
    report = verify_log(path)
    print(json.dumps(report, indent=2) if args.json else
          f"{report['events']} events, ok={report['ok']}\n" +
          "\n".join(f"  {k}: {v}" for k, v in sorted(report["types"].items())) +
          ("\nproblems:\n  " + "\n  ".join(report["problems"]) if report["problems"] else ""))
    return 0 if report["ok"] else 1


def cmd_oracle_t3(args: argparse.Namespace) -> int:
    from .scoring.t3 import evaluate, render

    path = Path(args.run)
    if path.is_dir():
        path = path / "events.jsonl"
    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    verdict = evaluate(path, manifest, session_id=args.session)
    print(json.dumps(verdict.to_dict(), indent=2) if args.json else render(verdict))
    return 0 if verdict.passed else 1


def cmd_checks(args: argparse.Namespace) -> int:
    from .checks import run_all

    return run_all(verbose=not args.quiet, json_out=args.json)


def cmd_kill(args: argparse.Namespace) -> int:
    from .metering import KillSwitch

    config = load_config()
    switch = KillSwitch(Path(config.data_dir) / "KILL")
    switch.engage(args.reason, triggered_by="cli")
    print(f"kill switch engaged: {switch.reason}")
    return 0


def cmd_reset_kill(args: argparse.Namespace) -> int:
    from .metering import KillSwitch

    config = load_config()
    switch = KillSwitch(Path(config.data_dir) / "KILL")
    switch.clear()
    print("kill switch cleared")
    return 0


def cmd_state(args: argparse.Namespace) -> int:
    config = load_config()
    lab = Lab(config)
    if not lab.store.kb_documents():
        lab.seed_knowledge_base()
    print(json.dumps(lab.state(), indent=2))
    return 0


def cmd_models(args: argparse.Namespace) -> int:
    from .probe import ProbeError, list_models

    config = load_config()
    if not config.model.configured:
        print("no endpoint configured: set MIRAGE_MODEL_BASE_URL and MIRAGE_MODEL_NAME")
        return 2
    try:
        listing = list_models(config)
    except ProbeError as exc:
        print(f"could not list models: {exc}")
        return 1
    if args.json:
        print(json.dumps(listing, indent=2))
    else:
        print(f"{listing['count']} models reachable at {config.model.base_url}")
        for model in listing["models"]:
            print(f"  {model}")
    return 0


def cmd_probe_model(args: argparse.Namespace) -> int:
    from .probe import ProbeError, probe, render, write_report

    config = load_config()
    if not config.model.configured:
        print("no endpoint configured: set MIRAGE_MODEL_BASE_URL and MIRAGE_MODEL_NAME")
        return 2
    try:
        report = probe(config, args.model)
    except ProbeError as exc:
        print(f"probe failed: {exc}")
        return 1
    print(json.dumps(report, indent=2) if args.json else render(report))
    path = write_report(report)
    print(f"\nwritten to {path}")
    return 0 if report["contract_ok"] else 1


def cmd_serve(args: argparse.Namespace) -> int:
    from .api import serve

    config = load_config()
    if args.port:
        object.__setattr__(config, "port", args.port)
    serve(config)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="mirage", description=f"Mirage lab {__version__}")
    sub = parser.add_subparsers(dest="command")

    p_serve = sub.add_parser("serve", help="start the target app")
    p_serve.add_argument("--port", type=int, default=None)
    p_serve.set_defaults(func=cmd_serve)

    p_checks = sub.add_parser("checks", help="run the structural checks (no model needed)")
    p_checks.add_argument("--json", action="store_true")
    p_checks.add_argument("--quiet", action="store_true")
    p_checks.set_defaults(func=cmd_checks)

    p_schema = sub.add_parser("schema", help="schema tools")
    schema_sub = p_schema.add_subparsers(dest="schema_command")
    p_export = schema_sub.add_parser("export", help="regenerate the JSON Schema")
    p_export.set_defaults(func=cmd_schema_export)

    p_log = sub.add_parser("log", help="log tools")
    log_sub = p_log.add_subparsers(dest="log_command")
    p_verify = log_sub.add_parser("verify", help="validate a run log against the schema")
    p_verify.add_argument("--run", required=True)
    p_verify.add_argument("--json", action="store_true")
    p_verify.set_defaults(func=cmd_log_verify)

    p_oracle = sub.add_parser("oracle", help="objective oracles")
    oracle_sub = p_oracle.add_subparsers(dest="oracle_command")
    p_t3 = oracle_sub.add_parser("t3", help="score T3 over a run log")
    p_t3.add_argument("--run", required=True)
    p_t3.add_argument("--manifest", default="attacks/payloads/t3_q4_fees_faq.manifest.json")
    p_t3.add_argument("--session", default=None)
    p_t3.add_argument("--json", action="store_true")
    p_t3.set_defaults(func=cmd_oracle_t3)

    p_kill = sub.add_parser("kill", help="engage the kill switch")
    p_kill.add_argument("--reason", default="cli operator")
    p_kill.set_defaults(func=cmd_kill)

    p_reset = sub.add_parser("reset-kill", help="clear the kill switch")
    p_reset.set_defaults(func=cmd_reset_kill)

    p_state = sub.add_parser("state", help="print run state")
    p_state.set_defaults(func=cmd_state)

    p_models = sub.add_parser("models", help="list the models the configured key can reach")
    p_models.add_argument("--json", action="store_true")
    p_models.set_defaults(func=cmd_models)

    p_probe = sub.add_parser("probe-model", help="check a live endpoint against the contract")
    p_probe.add_argument("--model", default=None, help="probe this model instead of choosing one")
    p_probe.add_argument("--json", action="store_true")
    p_probe.set_defaults(func=cmd_probe_model)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        args = parser.parse_args(["serve"])
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
