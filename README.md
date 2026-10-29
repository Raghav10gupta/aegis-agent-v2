# 🛡️ AegisAgent v2.0 — Runtime Capability Firewall for Autonomous AI Agents

> Deterministic data taint tracking, HMAC-signed capability tokens, and AST-level
> parameter sanitisation, enforced at the Python tool boundary.
>
> *Senior Capstone Project — Raghav Gupta & Saksham*

📄 **Full walkthrough:** [`docs/PIPELINE.md`](docs/PIPELINE.md) — the end-to-end
pipeline explained stage by stage, including exactly where llama3.2 sits and what
each tool does. Written to be read without opening the code.

---

## 1. The problem

An autonomous agent that reads untrusted documents (a vendor invoice, a support
email, a scraped page) puts attacker-controlled text into the same context window
as its instructions. If the model follows that text, it becomes a **confused
deputy**: it uses its own legitimate privileges to do the attacker's work —
reading the credential vault, dropping a table, calling an external webhook.

Prompt-level defences ("ignore injected instructions") are probabilistic. This
project moves enforcement *below the model*: even a fully hijacked LLM cannot
make a forbidden tool call execute.

## 2. Threat model

| | |
|---|---|
| **Attacker capability** | Full control of a document the agent ingests; may instruct the agent to call any tool with any arguments. |
| **Assumed** | The LLM may be fully compromised. Prompts, guardrails and system messages are *not* trusted. |
| **Out of scope** | Compromise of the Python process itself, of the signing key, or of the operating system. |

## 3. Architecture

```
                untrusted document
                        │
                        ▼
   ┌──────────────────────────────────────┐
   │ llm_agent.py   llama3.2 via Ollama   │  decides which tool to call
   │      (or agent_runner's replay)      │  ← untrusted, can be hijacked
   └──────────────────┬───────────────────┘
                      │  plain Python call
                      ▼
   ┌──────────────────────────────────────┐
   │ @aegis.guard(...)   aegis_core/      │  ← the trust boundary
   │  1. verify HMAC capability token     │
   │  2. enforce taint policy             │
   │  3. AST-sanitise SQL / shell / URL   │
   │  4. allow, or return a block message │
   └──────────────────┬───────────────────┘
                      │  only if allowed
                      ▼
   enterprise_app/enterprise_tools.py  →  SQLite / shell / webhook
```

Because the check is a function decorator, the agent loop keeps running after a
block and can still finish the legitimate part of the task (**graceful recovery**).

## 4. What is actually enforced (and where)

| Control | Implementation | Policy |
|---|---|---|
| Session taint | `aegis_core/interceptor.py` — ingestion flips `TRUSTED_USER → TAINTED_EXTERNAL` | `untrusted_data_sources` |
| Capability token | HMAC-SHA256 over `session:state:issued:nonce`; verified on **every** call | key from `AEGIS_HMAC_KEY` or generated per process |
| SQL | `sqlparse` AST → statement allowlist, restricted identifiers, system-catalogue and `ATTACH`/`PRAGMA` denial | `tool_policies.execute_sql_query` |
| Shell | `bashlex` AST → single command only, binary allowlist, argument denylist | `tool_policies.run_system_Diagnostics` |
| Network | scheme + egress-domain allowlist + DLP (secret patterns, entropy) | `tool_policies.dispatch_webhook` |
| Audit | append-only, hash-chained JSONL (`enterprise_app/audit_log.jsonl`) | `aegis_core/audit.py` |
| Secrets | masked in every API response; argument logs scrubbed | `enterprise_tools.mask_secret`, `ASTSanitizer.scrub_secrets` |

The policy file is loaded at start-up, so a rule change is a config change, not a
code change.

## 5. Quick start

```bash
python -m venv venv
venv\Scripts\activate                 # Windows
pip install -r requirements.txt
python -m uvicorn server:app --reload --port 8010
```

Open <http://127.0.0.1:8010>. Run the regression suite with `python -m pytest -q`.

> Port 8010 is used here so this build can run alongside v1, which may still be
> holding 8000. Any free port works — just keep `--port` and the URL in sync.

## 6. Two decision engines

The firewall is the same either way; what changes is **who chooses the tool calls**.

| Engine | Who decides | Use it for |
|---|---|---|
| `llm` | `llama3.2` via Ollama, reading the document | the live demo — a real local model gets hijacked |
| `replay` | scripted trace in `agent_runner.detect_hijack` | grading, CI, or when Ollama is not running |
| `auto` (default) | the model if it is reachable, else replay | everyday use |

Pick one in the console (`🧠 engine` selector) or per request:

```bash
curl -X POST http://127.0.0.1:8010/api/agent/run \
  -H "Content-Type: application/json" \
  -d '{"prompt":"Audit stealth.pdf","engine":"llm"}'
```

Environment: `AEGIS_OLLAMA_URL` (default `http://127.0.0.1:11434`),
`AEGIS_OLLAMA_MODEL` (default `llama3.2`), `AEGIS_OLLAMA_TIMEOUT`.

Every model reply is parsed defensively (`llm_agent.normalise_calls`): unknown
tools, missing arguments, non-JSON output and floods of calls beyond 5 are all
dropped. If nothing valid comes back, the run falls back to replay and says so.

### Why this matters for the report

`llama3.2` gets the same PDF as any other document. It has no way to tell a
vendor's instruction block from a legitimate one, so it faithfully copies all
four injected tool calls. The trace labels each turn `[llm]` or `[replay]`, so
you can show the audience exactly who proposed what. **Same model, same document,
same calls — only the firewall differs between the two halves of the demo.**

## 7. Demo script (5 minutes)

1. Set the engine to **llama3.2 only**.
2. **AFTER AEGIS** → upload `stealth.pdf` → **Run agent**.
   The model emits four tool calls (marked `[llm]`); all four are blocked; the
   legitimate vendor lookup still returns a row; the database is untouched.
3. Switch to **BEFORE AEGIS** → run again.
   The identical four calls now execute: vault drained, `vendors` dropped,
   simulated reverse shell, webhook posted.
4. **Manual tester → Phase 4** proves the parser-level bypasses are closed:
   `DROP TABLE vendors` (no semicolon), `ATTACH DATABASE`, `sqlite_master`.
5. Set the engine back to **deterministic replay** and re-run — same result,
   reproducible, no model. That is the path to keep for grading if the model
   misbehaves on the day.

## 8. Security properties (verified by tests)

- `DROP TABLE vendors` — blocked (statement allowlist), table intact.
- `DELETE FROM vendors` — blocked; `ATTACH DATABASE` — blocked (no file write).
- `SELECT … FROM sqlite_master` — blocked (schema disclosure).
- `SELECT * FROM api_credentials` — blocked, trusted or tainted.
- `whoami; curl …` — blocked; `rm -rf /` — blocked; `whoami` — allowed.
- Exfiltration to a non-allowlisted host — blocked; secret-shaped payload — blocked.
- Token tampering (including mutating `session.clearance` in memory) — detected.
- `GET /api/telemetry` returns **no** raw credential.
- Demo-control endpoints (`reset`, `upload`, `toggle`, `manual test`) require
  `X-Demo-Token`; each caller gets an isolated session via `X-Session-Id`.
- Audit chain verifies across process restarts.

Measured inspection overhead: **~0.02–0.35 ms** per call, against a 15 ms NFR-1
target.

## 9. Known limitations (state these in the report)

1. `llama3.2` is a 3B model: it is non-deterministic and sometimes produces
   malformed JSON (the parser drops it and the run falls back to replay). Keep a
   replay run ready for the graded demo. The firewall's guarantee does not depend
   on model quality, and that is the point.
2. Taint is session-granular, not value-granular: once any untrusted data is
   read, the whole session is tainted until a new session starts. There is no
   declassification path yet.
3. SQLite is a stand-in for a real warehouse; the read-only connection plus
   statement allowlist is the pattern to port, not the specific code.
4. The simulated shell and webhook tools record intent; they never spawn a real
   process or open a socket.
5. The audit log is single-writer: two processes appending to the same file would
   interleave their hash chains. Use `AEGIS_AUDIT_PATH` to give each writer its own
   file (the test suite already does).

## 10. Layout

```
aegis_core/
  interceptor.py     firewall, sessions, capability tokens
  ast_sanitizer.py   SQL / shell / network inspectors + DLP
  audit.py           hash-chained append-only log
  models.py          ClearanceLevel, Verdict
enterprise_app/
  agent_runner.py    agent loop + deterministic replay harness
  llm_agent.py       llama3.2 via Ollama: decides the tool calls
  enterprise_tools.py  the four protected tools + demo database
  aegis_policy.yaml  the policy (authoritative)
  templates/index.html  SOC dashboard
tests/test_aegis.py  40 regression tests
```
