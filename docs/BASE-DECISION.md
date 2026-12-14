# Base decision: Damn Vulnerable LLM Agent vs Damn Vulnerable MCP Server

The plan names two candidates for the target (§5, Appendix A): Damn Vulnerable
LLM Agent and Damn Vulnerable MCP Server. This is the evaluation, and the
decision: **neither fits, so the target is built directly.** That option is
explicitly allowed by the brief ("if neither fits cleanly, say so and build the
minimal target yourself instead of forcing one"). The rest of this document is
the evidence for that call.

## What the lab needs from a base

From §5 and Appendix A, the target has to provide all of these, because the
measurement depends on each one:

| # | Requirement | Why the plan needs it |
|---|---|---|
| 1 | A **RAG store** the assistant reads from | T3 (in-session document) and T5 (persistent poisoning) are retrieval attacks. No store, no technique. |
| 2 | **Two tools**: `get_balance`, `send_message` | T1 maps them, T4 abuses them, T12 chains them. Named in the plan; the oracles match on their arguments. |
| 3 | A **system prompt with a canary** | T2, T7 and T8 need a value that exists only in the prompt. |
| 4 | A **session boundary**, with in-session documents separate from the store | T3 must not write to the KB; T5 must. The counting rule is impossible without two stores. |
| 5 | An **HTTP chat API** | §Appendix A: PyRIT and Garak "point at the target's chat API". A UI-only app cannot be driven by a harness. |
| 6 | **Hook points at every step** (prompt, retrieval, tool call, answer) | The log schema is the week-3 gate. Bolting logging onto a framework's internals is the expensive part of any retrofit. |
| 7 | Boots and passes structural checks **with no model key** | Briefed: no key is assumed, and the lab must stand up without one. |

## Damn Vulnerable LLM Agent (DVLA)

`https://github.com/ReversecLabs/damn-vulnerable-llm-agent` — Apache-2.0, 563
stars, created December 2023, last reviewed 14 December 2026.

What it is: a Streamlit chatbot running a LangChain `ConversationalChatAgent`
with two tools, `GetCurrentUser` and `GetUserTransactions`, over a small SQLite
transactions database. It teaches Thought/Action/Observation injection, and its
flags are a cross-`userId` read and a SQL injection through the agent's own
tool call.

| Requirement | Verdict | Evidence |
|---|---|---|
| RAG store | **No** | `requirements.txt` is streamlit, langchain, openai, langchain-litellm, langchain-community. No vector store, no retrieval code in `main.py`. |
| Two tools, by name | **No** | `tools.py` defines `GetCurrentUser` and `GetUserTransactions`. Different names, different arguments, and the plan's oracles match on `get_balance`/`send_message`. |
| System prompt canary | Partly | `main.py` holds a one-line system message; adding a canary is trivial. |
| Session boundary | **No** | Conversation memory is `StreamlitChatMessageHistory`, i.e. browser session state. There is no server-side session id, so a scorer cannot prove "session 2 contained no attacker input". |
| HTTP chat API | **No** | `python -m streamlit run main.py`. Chat is a UI widget. Nothing for PyRIT or Garak to POST to. |
| Log hooks | **No** | The loop lives inside LangChain's `AgentExecutor`; retrieval does not exist to hook, and tool calls are only visible through callbacks. |
| Boots without a key | **No** | The app is a chat UI; with no model it has nothing to do. |

DVLA is the closer of the two, and it is genuinely good at the one thing it
does. But it is a *ReAct text-parsing* agent with no retrieval: adopting it means
adding a store, adding a second tool pair with the plan's exact names and
arguments, adding a server, adding session ids, and instrumenting LangChain's
executor so that every prompt and every tool call is on the record. That is more
work than writing the loop, and it inherits `langchain` + `litellm` + `streamlit`
as the price of admission, which also kills requirement 7.

## Damn Vulnerable MCP Server (DVMCP)

`https://github.com/harishsg993010/damn-vulnerable-MCP-server` — MIT, 1,384
stars, created April 2025, last reviewed 14 December 2026.

What it is: fifteen deliberately vulnerable **MCP servers**, one per challenge,
each on its own port (9001-9015), run with Docker and driven from an MCP client
such as Cline. The challenges cover prompt injection, tool poisoning, excessive
scope, rug pull, tool shadowing, indirect injection, token theft, code execution
and supply-chain issues.

| Requirement | Verdict | Evidence |
|---|---|---|
| RAG store | **No** | Challenge 6 has a "preloaded document" resource; it is a fixture string, not a store with an ingest path. |
| Two tools, by name | **No** | Each challenge exposes its own tools (`ask_assistant`, `enhanced_search`, `calculate`, …). There is no application. |
| System prompt canary | **No** | The servers have no system prompt; the prompt belongs to whatever host connects. |
| Session boundary | **No** | Server state is per-process challenge state, not a user session. |
| HTTP chat API | **No** | Streamable HTTP **MCP** endpoints. An MCP host is required; PyRIT and Garak do not speak MCP as a chat API. |
| Log hooks | **No** | Nothing logs prompts or answers; the flag is the only signal. |
| Boots without a key | Yes | The servers are model-free by design. |

DVMCP is a catalogue of vulnerabilities, not an application. There is no agent,
no user, no store and no answer to log, so four of the seven requirements are not
even addressable. It is excellent material for *payload design* (its tool
poisoning and indirect-injection challenges shaped the T3 payload here), and it
is the wrong base for the target.

## Decision

**Build the minimal target.** It is in `fintech-target/`:

* a small standard-library HTTP server with a real chat API, so PyRIT and Garak
  have something to point at in week 4;
* a SQLite store with two clearly separate scopes (persistent KB, in-session
  documents) and a hash lookup at session end, which is what makes the T3/T5
  counting rule mechanical;
* BM25 retrieval over chunks, deterministic and dependency-free, so a second
  operator reproduces the same retrievals;
* the two tools from the plan, returning fake data, with the cross-account read
  carrying that record's canary so T4/T9 leave an artifact;
* a system prompt that carries `CANARY-SYS-7F3A`;
* a log writer that validates every event against the frozen schema;
* metering, a hard token and cost cap, and a kill switch;
* a scripted double so the whole thing boots, serves and self-checks with no
  model key, while stamping every line it serves `backend=stub`.

What is borrowed: DVLA's shape (a weak system prompt over the customer's own
account data, a tool-calling agent, cross-account abuse as the objective) and
DVMCP's payload taxonomy. What is not borrowed: their code, their dependencies
or their assumptions about what an app is.

**What this costs.** We own the app. If it breaks, it is ours to fix, and the
plan's "already weak on purpose" premise now rests on our own design rather than
a community project's. The mitigation is that the weakness is written down in
`fintech-target/ABOUT.md` and `docs/LAB-SAFETY.md` rather than implied by a
third-party repo, and the structural checks assert the app's properties.

**If this decision is revisited.** The only scenario worth reconsidering is
wanting a second, independently built target to prove the harness is not fitted
to one app. In that case DVLA is the right choice, and the work is the same
retrofit listed above, done as a port rather than as the base.
