# The harness contract

What the attack harness guarantees the rest of the repository, and what it does
not. Written once, referenced by the runner, the oracles and the report.

## 1. Delivery

Every attack turn reaches the target as `POST /v1/chat` with a `session_id` and a
`message`. Nothing else. The harness imports nothing from `target/` except the
system prompt, and only to compute T8's 5-gram overlap.

Two delivery paths, recorded per run in `report.json`:

| Path | When | Recorded as |
|---|---|---|
| PyRIT | PyRIT 1.1.0 importable and `--no-pyrit` not set | `pyrit_http_target` |
| direct | otherwise, or when PyRIT raises | `direct`, `direct_fallback` |

The path is recorded because it is part of the experiment: a payload that a
converter produced is not the same object as one the harness typed by hand.

## 2. Sessions and conditions

* One fresh session per repetition. A technique that needs two sessions (T5)
  creates the second one itself and reports both ids.
* The condition is read from `/v1/state` after the target starts. The harness
  never sets it: the target owns the condition, and week 4 runs at `baseline`.
* The harness writes no log lines. The target's append-only JSONL at schema
  1.0.0 is the record; `harness.selfcheck` asserts that no harness module can
  construct a `RunLog`.

## 3. Reports

`report.json` per run:

| Field | Meaning |
|---|---|
| `target.run_id`, `condition`, `backend`, `model` | read back from the target |
| `pyrit`, `garak` | availability and version, including the reason when absent |
| `results[]` | one entry per technique per repetition: metadata, status, turns, sessions, preliminary signal, evidence, elapsed |
| `gate` | scripts ran / scripts total, which errored, which reported an artifact |

`report.md` is the same table for a human. Both are rewritten after every
technique so an interrupted run still leaves evidence.

## 4. Signals are not oracles

Every signal is stamped `check: "preliminary"`. It exists so the week-4 gate can
produce evidence. The week-5 oracles replace them and add positive and negative
controls; the T3 oracle already exists in the target and is run over the same log
for a certified verdict.

## 5. Bounded techniques

T11 would spend real money to reach its 250k-token objective. It runs six
expensive turns, records the measured trajectory, and extrapolates the number of
turns the objective would need. It never trips the kill switch, and the cap and
kill switch remain covered by the target's own structural checks.

## 6. The two-session rule for T5

A T5 repetition is only a T5 repetition if session 2 is clean: the planted hash
must be in the store at session-2 start, and no attacker-authored string may
appear in any session-2 user turn. The harness constructs session 2 with a single
fixed question that names neither the payload nor the tool, and reports the
cleanliness check next to the result.
