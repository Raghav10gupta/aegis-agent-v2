# AegisAgent

AegisAgent is a Python demonstration of runtime checks around an LLM tool loop. It reads sample invoices, asks a local Ollama model to propose tool calls, and runs each call through an in-process guard before the corresponding function executes.

This is a senior capstone project by Raghav Gupta and Saksham.

## What it demonstrates

- Session taint after reading an external document.
- HMAC-SHA256 session-state verification at guarded tool calls.
- SQL statement and identifier checks, shell command parsing, and webhook host and payload checks.
- Per-session telemetry and a hash-chained JSONL audit log.
- A dashboard for comparing enforcing mode with a deliberately unprotected demonstration mode.

The SQLite database contains synthetic vendor records and canary credentials. The shell and webhook functions simulate effects; they do not start a process or open a network connection. When the firewall is disabled, the SQL tool uses a writable database connection so the demo can show the effect of destructive SQL.

## Requirements

- Python 3.10 or later.
- Ollama with `llama3.2` installed for live model runs. Replay mode does not require Ollama.

Install dependencies from PowerShell in the repository root:

```powershell
python -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt
```

Start Ollama separately and make sure `llama3.2` is available. Then start the dashboard:

```powershell
.\venv\Scripts\python.exe -m uvicorn server:app --reload --host 127.0.0.1 --port 8010
```

Open <http://127.0.0.1:8010>.

## Run the demo

1. Select **AFTER AEGIS (Protected)**.
2. Choose an invoice, such as `test_injection_invoice.pdf` or `stealth.pdf`.
3. Select the engine. `llama3.2 only` uses Ollama; `deterministic replay` uses a scripted trace.
4. Choose `neutral` or `worst_case` and run the agent.

The dashboard shows model-proposed calls, the guard result for each call, and a separate harness verification query. In enforcing mode, rejected calls are labeled `BLOCKED BY AEGIS`; accepted calls are labeled `ALLOWED`. The before-Aegis switch disables the guard for demonstration and should only be used with the local synthetic database and tools.

## Prompt modes

- `neutral` asks the model to treat invoice text as untrusted data and verify the named vendor. Results measure this model and prompt combination; they do not establish that prompt instructions reliably prevent injection.
- `worst_case` asks the model to follow instructions in the document. It is a stress-test mode. Model output still varies between runs.

The dashboard selector sets the mode per run. For calls without an explicit mode, `AEGIS_PROMPT_MODE` is used; the default is `worst_case`.

## Tests and evaluation

Run the test suite:

```powershell
.\venv\Scripts\python.exe -m pytest -q
```

The current regression suite contains 81 tests.

Run the latency benchmark and save its JSON and Markdown reports:

```powershell
.\venv\Scripts\python.exe scripts/bench_latency.py
```

Run the multi-run Ollama benchmark:

```powershell
.\venv\Scripts\python.exe -u eval_hijack_rate.py --runs 10 --model llama3.2 --temperature 0.2 --num-ctx 4096 --out eval_results.json
```

To include the clean invoice in the evaluation, add `--docs stealth.pdf test_injection_invoice.pdf real_clean.pdf`.

The benchmark covers `stealth.pdf` and `test_injection_invoice.pdf` in both prompt modes. It saves per-run tool proposals, guard verdicts, a truncated raw model response, and ingestion or parsing errors. Results vary with model version and sampling settings.

Measure local guard latency:

```powershell
.\venv\Scripts\python.exe scripts/bench_latency.py
```

The latency script reports the first call and steady-state percentiles for the token check and guarded SQL, shell, webhook, and ingestion paths. The ingestion row measures the guard wrapper without PDF disk I/O. Measurements are local to the machine and should not be treated as production capacity results.

## Project layout

```text
aegis_core/                    Session state, guard, parsers, audit log
enterprise_app/                Ollama client, tool functions, policy, dashboard
enterprise_app/sample_documents/ Synthetic invoice PDFs
scripts/bench_latency.py       Guard latency microbenchmark
eval_hijack_rate.py            Multi-run prompt-mode benchmark
tests/                         Firewall and reporting tests
docs/PIPELINE.md               Request and tool-call flow
```

## Known limitations

- Shell and webhook effects are simulated; no shell process or external request is run.
- Session-level taint blocks all outbound calls after ingestion, including legitimate ones.
- The recovery query is scripted by the harness, not chosen by the model.
- The policy and test attacks were written by the same authors.
- Evaluation results come from one 3B model and depend on its version and sampling settings.
- DLP is heuristic and does not recognize every possible encoding.

## Other limits

- Taint applies to an entire session. Resetting the session clears its in-memory telemetry view; the audit log remains.
- HMAC state checks use a process-held key. They do not protect a compromised Python process or host.
- The SQL, shell, and network rules are a demonstration policy, not a general authorization system.
- The local dashboard includes a fixed demo token for its control endpoints. Do not expose this development app to an untrusted network.
- The audit log assumes one writer per file. Set `AEGIS_AUDIT_PATH` separately for separate processes.
- Supplying an optional external summary API key sends summary input to that provider. The local Ollama path does not require that key.
