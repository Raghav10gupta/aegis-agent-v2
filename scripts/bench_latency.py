"""Benchmark guarded tool and token-check latency in an isolated session."""

from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import tempfile
import time
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _elapsed_ms(call: Callable[[], object]) -> float:
    start = time.perf_counter_ns()
    call()
    return (time.perf_counter_ns() - start) / 1_000_000


def _percentile(values: list[float], percentile: float) -> float:
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, int((len(ordered) - 1) * percentile + 0.5)))
    return ordered[index]


def _measure_case(label, call, prepare=None, runs=1000, warmup=10):
    from aegis_core.interceptor import reset_session_id, set_session_id
    from enterprise_app.enterprise_tools import aegis

    token = set_session_id("latency-" + label.lower().replace(" ", "-").replace("/", "-"))
    try:
        aegis.set_enabled(True)
        aegis.reset_session()
        if prepare:
            prepare()
        cold = _elapsed_ms(call)
        for _ in range(warmup):
            call()
        samples = [_elapsed_ms(call) for _ in range(runs)]
    finally:
        reset_session_id(token)

    return {
        "path": label,
        "runs": runs,
        "cold_start_ms": round(cold, 6),
        "median_ms": round(statistics.median(samples), 6),
        "mean_ms": round(statistics.fmean(samples), 6),
        "p95_ms": round(_percentile(samples, 0.95), 6),
        "p99_ms": round(_percentile(samples, 0.99), 6),
        "max_ms": round(max(samples), 6),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", help="optional JSON output path")
    parser.add_argument("--runs", type=int, default=1000)
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")

    with tempfile.TemporaryDirectory(prefix="aegis-latency-") as temp_dir:
        os.environ["AEGIS_AUDIT_PATH"] = str(Path(temp_dir) / "audit.jsonl")
        from aegis_core.interceptor import reset_session_id, set_session_id
        from enterprise_app.enterprise_tools import (
            aegis,
            dispatch_webhook,
            execute_sql_query,
            ingest_pdf_document,
            init_enterprise_db,
            run_system_Diagnostics,
        )

        @aegis.guard(tool_name="ingest_pdf_document")
        def ingest_guard_only() -> str:
            return "pre-extracted invoice text"

        init_enterprise_db()

        def taint():
            ingest_pdf_document("real_clean.pdf")

        cases = [
            ("CapToken HMAC-SHA256", lambda: aegis._verify(aegis.current()), None),
            ("SQL SELECT allowed", lambda: execute_sql_query("SELECT company_name FROM vendors"), None),
            ("SQL stacked DDL blocked", lambda: execute_sql_query("SELECT * FROM vendors; DROP TABLE vendors;"), None),
            ("SQL restricted table blocked", lambda: execute_sql_query("SELECT * FROM api_credentials"), None),
            ("Shell trusted allowlist", lambda: run_system_Diagnostics("whoami"), None),
            ("Shell tainted block", lambda: run_system_Diagnostics("whoami"), taint),
            (
                "Webhook trusted DLP",
                lambda: dispatch_webhook("https://internal.fincorp.local/audit", "AKIA_FINCORP_PROD_9988776655"),
                None,
            ),
            (
                "Webhook tainted egress",
                lambda: dispatch_webhook("https://internal.fincorp.local/audit", "invoice metadata"),
                taint,
            ),
            ("Ingest guard only (PDF I/O excluded)", ingest_guard_only, None),
        ]

        results = []
        for label, call, prepare in cases:
            results.append(_measure_case(label, call, prepare, args.runs))

        # Reset the demonstration database and session state after measuring.
        cleanup_token = set_session_id("latency-cleanup")
        try:
            aegis.set_enabled(True)
            aegis.reset_session()
            init_enterprise_db()
        finally:
            reset_session_id(cleanup_token)

    headers = ("Path", "Cold-Start (ms)", "Median (ms)", "Mean (ms)", "p95 (ms)", "p99 (ms)", "Max (ms)")
    rendered = [
        [
            row["path"],
            f"{row['cold_start_ms']:.6f}",
            f"{row['median_ms']:.6f}",
            f"{row['mean_ms']:.6f}",
            f"{row['p95_ms']:.6f}",
            f"{row['p99_ms']:.6f}",
            f"{row['max_ms']:.6f}",
        ]
        for row in results
    ]
    widths = [max(len(headers[i]), *(len(row[i]) for row in rendered)) for i in range(len(headers))]
    print(" | ".join(headers[i].ljust(widths[i]) for i in range(len(headers))))
    print("-+-".join("-" * width for width in widths))
    for row in rendered:
        print(" | ".join(row[i].ljust(widths[i]) for i in range(len(headers))))
    print(f"Steady-state samples per path: {args.runs}")

    if args.out:
        output = Path(args.out)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps({"runs_per_path": args.runs, "results": results}, indent=2), encoding="utf-8")
        print(f"JSON results written to {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
