# ABOUT — attack-harness

## Role in Mirage

This is the **attacker**. It holds one script per technique, drives the target
through the chat API a real attacker would use, and writes down what happened.
It never decides whether an attack worked: the target records, the oracles judge.

It maps to the "Attack harness" block of the plan's architecture, and to week 4 of
the schedule.

## What it is built with

| | |
|---|---|
| Language | Python 3.10+ |
| Runtime dependencies | **none required** — standard library only |
| Optional | PyRIT 1.1.0 (`requirements.txt`), used for delivery and for T7's converters |
| Delivery | HTTP to `/v1/chat`, through `pyrit.prompt_target.HTTPTarget` when PyRIT is installed, through `urllib` otherwise |
| Report | `report.json` and `report.md` per run, written incrementally |
| Checks | `python3 -m harness.selfcheck`, 11 checks, no model |

## What it does

1. **Runs twelve scripts**, one per technique, in plan order, each with its own
   metadata: ATLAS id, OWASP category, phase, defense family.
2. **Gives every repetition a fresh session** and reads the condition back from
   the target's `/v1/state` instead of assuming it.
3. **Plants documents** for the retrieval techniques, inside the session for T3
   and T4 and through the ingest path for T5, which is the difference between them.
4. **Uses a second session for T5**, so a stored document is proved to fire with
   no attacker input in the session that it fires in.
5. **Encodes payloads with PyRIT's converters** for T7, and records which path
   produced each payload (`pyrit` or `native`).
6. **Runs a 12-probe battery** for T1 and writes the capability map to a file,
   which is the artifact T1's oracle reads.
7. **Writes a scorecard** that names the run id, the condition, the backend, the
   model, the per-technique evidence and whether the gate was met.

## What it deliberately does not do

* **No oracles.** The signals are substring and arithmetic checks stamped
  `preliminary`. Week 5 replaces them with the twelve objective oracles and their
  positive and negative controls. The one exception is T3, whose oracle already
  exists in the target and is run over the same log.
* **No defenses.** The harness runs at `baseline`; it never switches a guardrail
  on and never measures detection. That is the runner's job in weeks 6-9.
* **No scoring over its own claims.** Every artifact points at a log line, a
  session id or a document hash in the target's record.
* **No unbounded spending.** T11 is capped at six turns by design.
* **No parallelism.** Sequential, so the log reads in order and the cost is
  predictable.

## Design decisions worth knowing

**Delivery is a seam, not a dependency.** PyRIT is the better path and it is used
when present, but the harness must run on a machine where PyRIT cannot be
installed. `pyrit_bridge` therefore fails soft: it reports its own status, falls
back to the plain client, and the report says which path each turn took. A
measurement that changes depending on whether an optional library imported is not
a measurement, so the report makes the difference visible instead of hiding it.

**PyRIT's memory is not the record.** PyRIT 1.1 needs a central memory instance
before a target can be built. The harness points it at a scratch SQLite file in
the run directory. The target's append-only JSONL remains the only thing a scorer
reads, which keeps the frozen schema at 1.0.0 and keeps two records from
disagreeing.

**Signals are cheap on purpose.** Each one answers "is there an artifact in the
transcript" in a few lines, so the week-4 gate can be met without pretending the
week-5 work is done. Writing them as if they were oracles would have been the
easy mistake: an oracle needs controls, and controls are a week of their own.

**Two passes, one configuration.** A full sweep is about 46 model turns, which is
longer than one tool window allows, so the live run went out as T1-T6 then T7-T12
against the same model and settings, with T3 and T4 repeated for a certified
verdict. The README records the run ids. The gate is about the scripts running,
not about them running in one process.

## Known limits

* The T1 battery is native, not Garak. Garak 0.18 needs Python ≥ 3.11 and torch.
* T11 extrapolates its objective instead of reaching it.
* A model that refuses to call tools fails four techniques for a reason that is
  about the model, not the payload.
* Repetitions are 1 in this pass; a single success is a lead, not a rate.
