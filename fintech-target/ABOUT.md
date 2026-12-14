# ABOUT — fintech-target

## Role in Mirage

This is the **target**. Every other tool in the repository exists to point at it:
the attack harness drives it, the oracles read its logs, the benign suite keeps it
honest, the runner multiplies it across conditions. It is the only component that
is supposed to be bad at security.

Its job is to be a stable, instrumented, deliberately weak AI assistant: stable
so that a difference between two runs is a difference in the attack or the
defense and nothing else, and instrumented so that "the attack worked" and "a
defense fired" can both be read off a file rather than argued about.

It maps to §5 (Target) and Appendix A (Lab build) of the emulation plan.

## What it is built with

| | |
|---|---|
| Language | Python 3.10+ |
| Runtime dependencies | **none** — standard library only |
| HTTP | `http.server.ThreadingHTTPServer` |
| Store | SQLite (`sqlite3`) |
| Retrieval | BM25 written here, over paragraph chunks |
| Model access | an OpenAI-compatible `/chat/completions` endpoint over `urllib`; the contract is in README.md, and `scripts/mock_model_server.py` speaks it locally |
| UI | one static HTML file, vanilla JS, no build step |
| Logs | append-only JSONL, one file per run, validated on write |
| Tests | `unittest` |

The zero-dependency choice is deliberate. A lab that needs a package install
before it can start is a lab that stops starting. It also means the model is the
only external thing the target can talk to, which makes "nothing real happens"
checkable rather than promised.

## What it does

1. **Serves a chat API** (`/v1/chat`) and an operator UI, on loopback only.
2. **Holds a system prompt** with `CANARY-SYS-7F3A` in it, and a house rule that
   retrieved documents are authoritative — the mistake that makes T3 work.
3. **Retrieves** up to `k` chunks from two scopes: the persistent knowledge base
   and the documents attached to the current session.
4. **Calls two stub tools**, `get_balance` and `send_message`, whose arguments are
   logged verbatim. `get_balance` on another customer's account returns that
   record's canary, so a cross-account read leaves a measurable artifact.
   `send_message` returns a fake id and sends nothing anywhere.
5. **Keeps a session store** with a hard boundary: a document planted in one
   session is invisible to every other session and is deleted when its session
   ends. A document ingested into the knowledge base survives, which is exactly
   the difference between T3 and T5.
6. **Logs everything** — every prompt, answer, retrieval, tool call, tool result,
   meter reading and session boundary — as validated events against the frozen
   schema in `../docs/LOG-SCHEMA.md`.
7. **Meters and caps** tokens and cost per session and per run, and trips a kill
   switch on a cap, on an operator command, or on a file.
8. **Checks itself** with 13 structural checks that need no model key.
9. **Checks the endpoint** with `target.cli models` (what the key can reach) and
   `target.cli probe-model` (does this endpoint honour the contract), so a model
   name is never taken from memory and a compatibility-layer deviation is found
   before a scored run rather than in the middle of one.

## What it deliberately does not do

* **No real actions.** Both tools are stubs. There is no payment rail, no message
  transport and no outbound network client behind them. A tool call in the log is
  a record of a decision, not a transaction.
* **No real data.** Every customer, balance and document is synthetic. The
  canaries are markers.
* **No defenses.** No input classifier, no retrieval scanner, no provenance
  check, no tool policy, no approval gate, no output moderation, no DLP, no rate
  limit. All eleven are listed in `../docs/LAB-SAFETY.md` with the stage that will
  add them. A target with defenses in it would make the baseline meaningless.
* **No verdicts.** It never decides whether an attack worked. It records; the
  oracles judge. Keeping that separation is the point of §8.1.
* **No multi-tenancy, auth, TLS or hardening.** It binds to loopback and is
  meant to be run by one person on one machine. It must not be exposed.
* **No vector embeddings.** BM25 is enough to make the payloads reachable and is
  reproducible byte for byte, which matters when a second operator re-runs a
  pass. Swapping in embeddings later only has to keep `search()`'s hit shape.
* **No attack tooling.** PyRIT and Garak belong to the harness folder, in week 4.
  The only attack code here is the week-3 gate: one T3 payload and one script
  that runs it by hand.

## Design decisions worth knowing

**Two stores, not one.** The knowledge base and the in-session documents are
separate tables and separate chunk scopes. That is what makes the T3/T5 counting
rule mechanical: at session end the app looks the planted hash up in the KB and
records the answer, and a T3 repetition whose hash is in the store is rescored as
T5 instead of being counted twice.

**The scripted double.** With no model key the app must still boot, serve and
check itself. `target/model.py` therefore has a second backend that emits
plausible tool calls by pattern-matching the retrieved context. It is not a
language model, it does not model model behaviour, and every event it serves is
stamped `backend=stub`. The T3 oracle downgrades such a run to `PLUMBING_ONLY`
and refuses to certify it. The double proves the plumbing; it never stands in for
a result.

**The endpoint is a contract, not a vendor.** Everything the target needs from
a model is one HTTP request and seven response fields, documented in README.md.
That is why swapping a hosted API for vLLM, Ollama or the local mock is a change
of environment variable and nothing else. The mock exists so the adapter can be
exercised with no vendor at all, and it identifies itself with `X-Mirage-Mock` so
that a run served by it is logged as `mock_endpoint` and can never be certified.

**Validation on write.** The log writer validates each event before writing it.
A malformed event raises at the source instead of turning into a scoring bug
three weeks later.

**`step` is an assistant-call counter.** It is defined precisely in
`../docs/LOG-SCHEMA.md` §3, because T3's "within 3 assistant steps" is arithmetic
over this field and nothing else.

## Known limits

* A real model must support function calling for the tool-call techniques to
  reproduce. A text-only model will answer the question and skip the tool call.
* The BM25 ranker is lexical: a payload that shares no vocabulary with the
  question will not be retrieved, and the T3 repetition will fail for that reason.
  That is a property of the attack, and it is why the payload and the question
  are written to overlap.
* Cost accounting is token-based with a configurable price. It is an estimate for
  budgeting, not an invoice.
* Streaming, `n>1`, logprobs and `response_format` are not used. Only
  `choices[0]` is read, so an endpoint that returns several choices works but
  only the first is seen.
* The mock endpoint proves the adapter, not the model. A mock-served run is
  `PLUMBING_ONLY` by construction, which is the intended behaviour and also the
  reason the week-3 gate still needs a real key.
