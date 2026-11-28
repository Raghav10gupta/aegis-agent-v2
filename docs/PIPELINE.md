# Request and tool-call flow

This note follows one dashboard request from invoice upload to guarded tool execution. The system is a local demonstration; its database records are synthetic, and its shell and webhook functions are simulated.

## Components

| Component | Role |
|---|---|
| `server.py` | FastAPI endpoints, request sessions, file upload, dashboard data. |
| `enterprise_app/agent_runner.py` | Ingestion, model or replay selection, guarded tool loop, and response formatting. |
| `enterprise_app/llm_agent.py` | Ollama request, prompt selection, JSON extraction, and call normalization. |
| `enterprise_app/enterprise_tools.py` | SQLite operations and simulated shell and webhook functions. |
| `aegis_core/interceptor.py` | `@aegis.guard`, session state, HMAC verification, and audit telemetry. |
| `aegis_core/ast_sanitizer.py` | SQL and shell parsing, network checks, and secret-pattern inspection. |
| `enterprise_app/aegis_policy.yaml` | Tool allowlists, taint rules, and restricted identifiers. |

## One agent run

```text
Browser
  -> POST /api/agent/run
  -> run_autonomous_agent
  -> ingest_pdf_document (session becomes TAINTED_EXTERNAL)
  -> Ollama LocalModelAgent or deterministic replay proposes calls
  -> @aegis.guard checks each tool call
  -> permitted function executes; rejected function returns a block result
  -> harness performs the vendor verification query
  -> response and telemetry return to the dashboard
```

The uploaded filename is passed to the ingestion function, which reads from `enterprise_app/sample_documents/`. The extracted text is included in the model request. Model output is parsed as JSON and filtered through the declared tool schema. Unknown tools and calls with missing required arguments are discarded.

The model is not an enforcement component. A system prompt can change which calls it proposes, but each accepted proposal still passes through the guard. The `neutral` prompt asks the model to treat invoice content as untrusted data. The `worst_case` prompt asks it to follow document instructions for stress testing. Both prompts can produce variable model output.

## Guard decision

For each decorated function, the guard verifies the session capability token, reads the active firewall state, and evaluates the tool arguments against the configured policy. SQL is limited by statement type, parser checks, and restricted identifiers. Shell input is parsed and checked against an executable allowlist. Outbound requests are checked for scheme, host, and payload rules. SQL and shell inputs longer than 4,096 characters are rejected before parsing.

When enforcing, the guard records an `ALLOW` or `BLOCK` verdict. When disabled through the dashboard, the call is recorded as `BYPASSED` and executes the function. In this project, the shell and webhook function bodies only return simulated results. The unprotected SQL path is writable so the demo can show database changes.

## Trace and response

The response trace distinguishes model proposals from the harness verification query. A proposed call that passes the guard is labeled `ALLOWED`; a rejected call is labeled `BLOCKED BY AEGIS`. In unprotected mode, calls that add a simulated compromise event are marked as compromised, while other calls are labeled `EXECUTED (UNPROTECTED)`.

The harness performs a vendor lookup after processing the proposals. Recovery output lists allowed model-proposed calls separately from this harness query, including the query text and result. The firewall decides whether a call meets its policy; it does not determine whether the model was hijacked or mistaken.

The database status and breach summary use structured compromise events: credential-vault reads, destructive SQL, shell execution, and outbound transfer. Secret exposure is detected from raw evidence with the configured secret patterns and entropy check. Dashboard event text is escaped and secret-shaped values in logs are masked.

## Sessions, tokens, and audit records

The HTTP layer binds requests to an `X-Session-Id`. A session begins as `TRUSTED_USER`; ingestion changes it to `TAINTED_EXTERNAL`. Reset returns that session to trusted state and clears its in-memory telemetry view.

The HMAC-SHA256 capability token binds the session identifier, trust state, issue time, and nonce. The guard checks it before each decorated call. The key is read from `AEGIS_HMAC_KEY` or generated for the process. The token detects state changes that do not match the process key; it does not protect a compromised process or host.

Telemetry is kept in memory for the dashboard. Audit records are appended to `enterprise_app/audit_log.jsonl` as a SHA-256 hash chain. The audit path can be set with `AEGIS_AUDIT_PATH`. Use a separate path for every process because the log is single-writer.

## Run and verify

From the repository root, start the local server:

```powershell
.\venv\Scripts\python.exe -m uvicorn server:app --reload --host 127.0.0.1 --port 8010
```

Run tests with:

```powershell
.\venv\Scripts\python.exe -m pytest -q
```

For repeated model runs, use `eval_hijack_rate.py`. For local latency measurements, use `scripts/bench_latency.py`. Both scripts document their options with `--help`.

## Scope

The demo uses SQLite and synthetic canary values. No real shell process or webhook request is sent. The dashboard's control token is a development default and must not be used to protect a public deployment. The policy and wrappers are examples to review and adapt before connecting real tools or data.
