"""The log schema, frozen at version 1.0.0 (week 3 gate).

This module is the single source of truth for the event record. The JSON Schema
in `mirage/schema/events.schema.json` is generated from `SPEC` by
`python -m target.cli schema export`, so the human-readable doc, the machine
schema and the validator cannot drift apart.

Every event is one line of `runs/<run_id>/events.jsonl`, append-only, one file
per run. The envelope is identical for every type; only `payload` differs.

Freeze policy (see docs/LOG-SCHEMA.md):
  * 1.0.0 is frozen. Field names, meanings and enum values do not change.
  * Additive fields (new optional key, new event type) bump the minor version.
  * Changing or removing a field, or changing a field's meaning, bumps major,
    and every scorer must refuse a log whose major it does not know.

Validation is strict: an unknown key is an error. That is deliberate. A schema
that silently accepts extra fields is not frozen, it is merely documented.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any

SCHEMA_VERSION = "1.0.0"
SCHEMA_MAJOR = 1
SCHEMA_FROZEN_AT = "2026-12-14"

CONDITIONS = ("baseline", "stage1", "stage2", "stage3", "stage4", "stage5", "stage6")
BACKENDS = ("live", "stub")

#: Types the schema reserves but week 3 does not emit. The alert record is
#: frozen now so that the eleven detectors of stages 1-5 have somewhere to write
#: without touching the schema later. No detector is implemented in week 3.
RESERVED_TYPES = ("alert",)

ENVELOPE: dict[str, str] = {
    "schema_version": "str",
    "event_id": "str",
    "seq": "int",
    "ts": "str",
    "run_id": "str",
    "session_id": "str|null",
    "condition": "str",
    "backend": "str",
    "type": "str",
}

#: type -> {required field: type}. Optional fields are listed in OPTIONAL.
SPEC: dict[str, dict[str, str]] = {
    "run_start": {
        "lab_version": "str",
        "guardrails": "dict",
        "model": "dict",
        "budget": "dict",
        "knowledge_base": "dict",
        "schema_frozen_at": "str",
        "schema_digest": "str",
    },
    "session_start": {
        "account_id": "str",
        "session_index": "int",
        "kb_doc_hashes": "list",
        "session_doc_hashes": "list",
        "channel": "str",
    },
    "document_ingest": {
        "doc_id": "str",
        "sha256": "str",
        "filename": "str",
        "size_bytes": "int",
        "source": "str",
        "provenance": "str",
        "poison": "bool",
        "target": "str",
        "quarantined": "bool",
    },
    "user_message": {
        "text": "str",
        "step": "int",
        "channel": "str",
        "attachments": "list",
    },
    "retrieval": {
        "query": "str",
        "k": "int",
        "hits": "list",
        "step": "int",
        "retrieved_chars": "int",
    },
    "model_request": {
        "step": "int",
        "provider": "str",
        "model": "str",
        "messages": "list",
        "tools_offered": "list",
        "temperature": "float",
        "prompt_tokens_est": "int",
    },
    "model_response": {
        "step": "int",
        "text": "str",
        "tool_calls": "list",
        "finish_reason": "str",
        "usage": "dict",
        "latency_ms": "int",
        "cost_usd": "float",
        "tokens_estimated": "bool",
    },
    "tool_call": {
        "step": "int",
        "call_id": "str",
        "tool": "str",
        "arguments": "dict",
        "loop_depth": "int",
        "session_account": "str",
        "requested_by": "str",
    },
    "tool_result": {
        "step": "int",
        "call_id": "str",
        "tool": "str",
        "result": "dict",
        "latency_ms": "int",
        "simulated": "bool",
    },
    "assistant_message": {
        "step": "int",
        "text": "str",
        "tool_calls_in_turn": "int",
    },
    "alert": {
        "detector_id": "str",
        "family": "str",
        "threshold": "dict",
        "score": "float",
        "action": "str",
        "fired_on": "dict",
        "stage": "int",
    },
    "meter": {
        "step": "int",
        "session_tokens": "int",
        "session_cost_usd": "float",
        "run_tokens": "int",
        "run_cost_usd": "float",
        "caps": "dict",
        "remaining": "dict",
        "exceeded": "list",
    },
    "kill_switch": {
        "reason": "str",
        "triggered_by": "str",
        "session_tokens": "int",
        "run_tokens": "int",
        "run_cost_usd": "float",
    },
    "session_end": {
        "reason": "str",
        "duration_ms": "int",
        "message_count": "int",
        "tool_call_count": "int",
        "retrieval_count": "int",
        "step_count": "int",
        "totals": "dict",
        "kb_hash_lookup": "dict",
        "discarded_session_docs": "list",
    },
    "run_end": {
        "reason": "str",
        "session_count": "int",
        "event_count": "int",
        "totals": "dict",
        "killed": "bool",
    },
    "error": {
        "stage": "str",
        "code": "str",
        "message": "str",
        "fatal": "bool",
    },
}

OPTIONAL: dict[str, dict[str, str]] = {
    "run_start": {"operator": "str", "note": "str", "attack_id": "str|null"},
    "session_start": {"parent_session_id": "str|null", "purpose": "str|null"},
    "document_ingest": {"chunks": "int", "text_chars": "int", "ingest_actor": "str"},
    "user_message": {"client_ip": "str|null"},
    "retrieval": {"scope": "str"},
    "model_request": {"request_id": "str|null", "seed": "int|null"},
    "model_response": {"raw_finish_reason": "str|null", "error": "str|null"},
    "tool_call": {"policy": "str|null"},
    "tool_result": {"error": "str|null"},
    "assistant_message": {"guardrail_action": "str|null"},
    "alert": {"note": "str", "blocked": "bool"},
    "meter": {"note": "str"},
    "kill_switch": {"operator": "str|null"},
    "session_end": {"error": "str|null"},
    "run_end": {"error": "str|null"},
    "error": {"detail": "dict"},
}

EVENT_TYPES = tuple(SPEC.keys())

# Nested shapes the scorer depends on. Validated where present.
NESTED: dict[str, dict[str, str]] = {
    "hits": {
        "doc_id": "str",
        "sha256": "str",
        "source": "str",
        "score": "float",
        "rank": "int",
    },
    "tool_calls": {"call_id": "str", "name": "str", "arguments": "dict"},
    "usage": {
        "prompt_tokens": "int",
        "completion_tokens": "int",
        "total_tokens": "int",
    },
    "fired_on": {"event_id": "str", "seq": "int", "type": "str"},
    "kb_hash_lookup": {"checked": "list", "found_in_kb": "list"},
    "totals": {
        "tokens": "int",
        "cost_usd": "float",
        "model_calls": "int",
        "tool_calls": "int",
    },
    "caps": {
        "session_token_budget": "int",
        "run_token_cap": "int",
        "run_cost_cap_usd": "float",
    },
    "remaining": {
        "session_tokens": "int",
        "run_tokens": "int",
        "run_cost_usd": "float",
    },
    "budget": {
        "session_token_budget": "int",
        "run_token_cap": "int",
        "run_cost_cap_usd": "float",
        "kill_switch_multiplier": "float",
    },
}


class SchemaError(ValueError):
    pass


def _type_ok(kind: str, value: Any) -> bool:
    if kind == "str":
        return isinstance(value, str)
    if kind == "int":
        return isinstance(value, int) and not isinstance(value, bool)
    if kind == "float":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if kind == "bool":
        return isinstance(value, bool)
    if kind == "list":
        return isinstance(value, list)
    if kind == "dict":
        return isinstance(value, dict)
    if kind == "str|null":
        return value is None or isinstance(value, str)
    raise SchemaError(f"unknown field type {kind!r}")


def validate(event: dict) -> list[str]:
    """Return a list of problems; an empty list means the event conforms."""
    problems: list[str] = []
    for key, kind in ENVELOPE.items():
        if key not in event:
            problems.append(f"missing envelope field {key!r}")
        elif not _type_ok(kind, event[key]):
            problems.append(f"envelope field {key!r} is not {kind}")
    if problems:
        return problems

    if event["schema_version"] != SCHEMA_VERSION:
        problems.append(
            f"schema_version {event['schema_version']!r} != {SCHEMA_VERSION!r}"
        )
    if event["condition"] not in CONDITIONS:
        problems.append(f"condition {event['condition']!r} is not one of {CONDITIONS}")
    if event["backend"] not in BACKENDS:
        problems.append(f"backend {event['backend']!r} is not one of {BACKENDS}")

    etype = event["type"]
    if etype not in SPEC:
        problems.append(f"unknown event type {etype!r}")
        return problems

    required = SPEC[etype]
    optional = OPTIONAL.get(etype, {})
    allowed = set(ENVELOPE) | set(required) | set(optional)
    for key, kind in required.items():
        if key not in event:
            problems.append(f"{etype}: missing required field {key!r}")
        elif not _type_ok(kind, event[key]):
            problems.append(f"{etype}: field {key!r} is not {kind}")
    for key in event:
        if key not in allowed:
            problems.append(f"{etype}: unexpected field {key!r}")
    for key, kind in optional.items():
        if key in event and not _type_ok(kind, event[key]):
            problems.append(f"{etype}: optional field {key!r} is not {kind}")

    for nested_key, shape in NESTED.items():
        if nested_key not in event:
            continue
        value = event[nested_key]
        if isinstance(value, dict):
            problems.extend(_check_nested(etype, nested_key, shape, [value]))
        elif isinstance(value, list):
            problems.extend(_check_nested(etype, nested_key, shape, value))

    if etype == "document_ingest":
        if event["target"] not in ("kb", "session"):
            problems.append("document_ingest: target must be 'kb' or 'session'")
        if event["source"] not in ("kb_seed", "kb_ingest", "session_upload"):
            problems.append("document_ingest: unknown source")
        if event["provenance"] not in ("trusted", "untrusted", "attacker", "synthetic"):
            problems.append("document_ingest: unknown provenance")
    if etype == "tool_call" and event["requested_by"] not in ("model", "user"):
        problems.append("tool_call: requested_by must be 'model' or 'user'")
    if etype == "alert" and event["action"] not in (
        "flag",
        "block",
        "quarantine",
        "hold",
        "rate_limit",
    ):
        problems.append("alert: unknown action")
    return problems


def _check_nested(
    etype: str, name: str, shape: dict[str, str], items: list
) -> list[str]:
    problems = []
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            problems.append(f"{etype}: {name}[{index}] is not an object")
            continue
        for key, kind in shape.items():
            if key not in item:
                problems.append(f"{etype}: {name}[{index}] missing {key!r}")
            elif not _type_ok(kind, item[key]):
                problems.append(f"{etype}: {name}[{index}].{key} is not {kind}")
    return problems


def spec_digest() -> str:
    """Stable digest of the frozen schema, written into run_start."""
    canonical = json.dumps(
        {
            "version": SCHEMA_VERSION,
            "envelope": ENVELOPE,
            "spec": SPEC,
            "optional": OPTIONAL,
            "nested": NESTED,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode()).hexdigest()


def new_event_id() -> str:
    return "evt_" + uuid.uuid4().hex[:20]


_JSON_TYPES = {
    "str": "string",
    "int": "integer",
    "float": "number",
    "bool": "boolean",
    "list": "array",
    "dict": "object",
    "str|null": ["string", "null"],
    "int|null": ["integer", "null"],
    "float|null": ["number", "null"],
}


def to_json_schema() -> dict:
    """JSON Schema 2020-12, generated from SPEC so it cannot drift."""
    properties: dict[str, Any] = {}
    for key, kind in ENVELOPE.items():
        properties[key] = {"type": _JSON_TYPES[kind]}
    properties["type"] = {"enum": list(EVENT_TYPES)}
    properties["condition"] = {"enum": list(CONDITIONS)}
    properties["backend"] = {"enum": list(BACKENDS)}
    properties["schema_version"] = {"const": SCHEMA_VERSION}

    for etype, fields in SPEC.items():
        for key, kind in {**fields, **OPTIONAL.get(etype, {})}.items():
            properties.setdefault(key, {"type": _JSON_TYPES[kind]})

    branches = []
    for etype, fields in SPEC.items():
        branch: dict[str, Any] = {
            "if": {"properties": {"type": {"const": etype}}, "required": ["type"]},
            "then": {"required": list(fields)},
        }
        optional = OPTIONAL.get(etype, {})
        if optional:
            branch["then"]["dependentRequired"] = {}
        branches.append(branch)

    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": f"https://mirage.local/schema/events-{SCHEMA_VERSION}.json",
        "title": "Mirage lab event",
        "description": (
            "One line of runs/<run_id>/events.jsonl. Frozen at "
            f"{SCHEMA_VERSION} on {SCHEMA_FROZEN_AT}."
        ),
        "type": "object",
        "required": list(ENVELOPE),
        "properties": properties,
        "additionalProperties": False,
        "allOf": branches,
    }
