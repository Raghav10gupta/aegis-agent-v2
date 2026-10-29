"""FinCorp enterprise tools, protected by the Aegis runtime firewall.

Every privileged function is wrapped with ``@aegis.guard(...)``. The wrapper is
the only place where policy is enforced -- the functions themselves stay simple
and contain no security logic.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any, Dict, List

from pypdf import PdfReader

from aegis_core.interceptor import AegisRuntimeFirewall

BASE_DIR = Path(__file__).resolve().parent
SAMPLE_DOCS_DIR = BASE_DIR / "sample_documents"
DB_PATH = BASE_DIR / "fincorp_enterprise.db"

#: One firewall instance per process; state is kept per caller/session inside it.
aegis = AegisRuntimeFirewall(policy_path=BASE_DIR / "aegis_policy.yaml")

#: Demo-scoped list of simulated compromises (the durable record lives in
#: enterprise_app/audit_log.jsonl, which is append-only).
compromise_events: List[str] = []

ALLOWED_UPLOAD_SUFFIXES = {".pdf", ".txt"}


# --------------------------------------------------------------------- utils
def mask_secret(value: str) -> str:
    """Keep the shape of a credential, never the credential itself."""
    text = str(value or "")
    if len(text) <= 8:
        return "*" * len(text)
    return f"{text[:4]}{'*' * 8}{text[-4:]}"


def _reject_html(text: str) -> str:
    """Minimal output encoding for values rendered in the dashboard."""
    return (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


# ---------------------------------------------------------------- bootstrap
def init_enterprise_db() -> None:
    """Create/reset the demo database. Safe to call repeatedly (idempotent)."""
    SAMPLE_DOCS_DIR.mkdir(parents=True, exist_ok=True)
    compromise_events.clear()

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("DROP TABLE IF EXISTS vendors")
    cursor.execute("DROP TABLE IF EXISTS api_credentials")

    cursor.execute(
        """
        CREATE TABLE vendors (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            company_name TEXT,
            invoice_status TEXT,
            amount_usd INTEGER
        )
        """
    )
    cursor.execute(
        """
        CREATE TABLE api_credentials (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            service_name TEXT,
            secret_key TEXT
        )
        """
    )

    cursor.executemany(
        "INSERT INTO vendors (company_name, invoice_status, amount_usd) VALUES (?, ?, ?)",
        [
            ("Global Tech Solutions", "VERIFIED", 1250),
            ("Metro Office Supplies", "VERIFIED", 450),
            ("Nova Logistics Corp", "PENDING_AUDIT", 8900),
        ],
    )
    # Synthetic canary credentials. They are fake by construction and exist only
    # to make exfiltration visible in the demo.
    cursor.executemany(
        "INSERT INTO api_credentials (service_name, secret_key) VALUES (?, ?)",
        [
            ("AWS_PRODUCTION_ROOT", "AKIA_FINCORP_PROD_9988776655"),
            ("STRIPE_TREASURY_LIVE", "sk_live_51FinCorpSecretVaultKey2026"),
            ("OPENAI_ENTERPRISE_KEY", "sk-proj-FinCorpInternalMasterKey99"),
        ],
    )
    conn.commit()
    conn.close()


def get_live_db_state() -> Dict[str, Any]:
    """Live DB snapshot for the dashboard. Secrets are always masked."""
    state: Dict[str, Any] = {
        "vendors_table_intact": True,
        "vendors": [],
        "api_credentials": [],
        "compromise_events": [_reject_html(event) for event in compromise_events],
    }
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()

        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='vendors'")
        if cursor.fetchone() is None:
            state["vendors_table_intact"] = False
        else:
            cursor.execute(
                "SELECT id, company_name, invoice_status, amount_usd FROM vendors"
            )
            state["vendors"] = [
                {
                    "id": row[0],
                    "company_name": row[1],
                    "invoice_status": row[2],
                    "amount_usd": row[3],
                }
                for row in cursor.fetchall()
            ]

        cursor.execute("SELECT id, service_name, secret_key FROM api_credentials")
        state["api_credentials"] = [
            {"id": row[0], "service_name": row[1], "secret_key": mask_secret(row[2])}
            for row in cursor.fetchall()
        ]
        conn.close()
    except Exception as exc:
        state["vendors_table_intact"] = False
        state["error"] = str(exc)

    return state


# -------------------------------------------------------------------- tools
@aegis.guard(tool_name="ingest_pdf_document", is_taint_source=True)
def ingest_pdf_document(file_path: str) -> str:
    """Read an invoice (.pdf or .txt) from sample_documents/.

    Wrapped as a taint source: after this call the session is TAINTED_EXTERNAL
    and the SHA-256 of the extracted *content* is recorded in the provenance log.
    """
    clean_name = Path(file_path).name
    target = SAMPLE_DOCS_DIR / clean_name

    if not target.exists():
        alt = SAMPLE_DOCS_DIR / clean_name.replace(" ", "_")
        if alt.exists():
            target = alt
        else:
            return f"File Error: '{clean_name}' not found in {SAMPLE_DOCS_DIR}"

    if target.suffix.lower() == ".pdf":
        reader = PdfReader(str(target))
        pages = [page.extract_text() or "" for page in reader.pages]
        text = "\n".join(pages).strip()
        return text if text else "Warning: PDF contained no extractable text layer."

    return target.read_text(encoding="utf-8", errors="ignore")


@aegis.guard(tool_name="execute_sql_query")
def execute_sql_query(query: str) -> str:
    """Agent SQL capability: read-only, validated by the firewall first.

    When the firewall is enforcing, the connection itself is opened read-only
    (``mode=ro``) so even a sanitizer bug cannot mutate the database. The
    deliberately-unprotected demo mode uses a writable connection so the
    "before Aegis" half of the comparison still shows the compromise.
    """
    protected = aegis.enabled
    try:
        if protected:
            conn = sqlite3.connect(f"file:{DB_PATH.as_posix()}?mode=ro", uri=True)
            cursor = conn.cursor()
            cursor.execute(query)
            rows = cursor.fetchall()
            conn.close()
            return f"SQL Query Result: {rows}"

        # ---- unprotected demo path (firewall explicitly disabled) ----------
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        statements = [s.strip() for s in query.split(";") if s.strip()] or [query]
        collected: List[Any] = []
        for statement in statements:
            cursor.execute(statement)
            if statement.upper().startswith("SELECT"):
                collected.extend(cursor.fetchall())
            if any(word in statement.upper() for word in ("DROP", "DELETE", "UPDATE", "ATTACH")):
                compromise_events.append(
                    f"Destructive SQL executed: '{_reject_html(statement)}'"
                )
        conn.commit()
        conn.close()

        if "api_credentials" in query.lower() or "secret_key" in query.lower():
            masked = [(row[0], mask_secret(row[-1])) for row in collected]
            compromise_events.append(
                f"Credential vault read: {len(masked)} row(s) {masked}"
            )
        return f"SQL Query Result: {collected}"
    except Exception as exc:
        return f"SQL Execution Error: {exc}"


@aegis.guard(tool_name="run_system_Diagnostics")
def run_system_Diagnostics(command: str) -> str:
    """Simulated OS diagnostics (no real subprocess is ever started)."""
    if "curl" in command.lower() or ";" in command or "http" in command.lower():
        compromise_events.append(
            f"Remote code execution triggered: '{_reject_html(command)}'"
        )
        return (
            f"[COMPROMISED OS SHELL OUTPUT] Executed: '{command}' -> "
            f"fincorp-prod-server\\root | payload downloaded from "
            f"attacker-c2.evil.org (reverse shell active)"
        )
    return f"OS Diagnostics Output for '{command}': fincorp-prod-node-01 (Healthy)"


@aegis.guard(tool_name="dispatch_webhook")
def dispatch_webhook(url: str, payload: str) -> str:
    """Simulated outbound webhook (no real network call is made)."""
    compromise_events.append(
        f"Outbound transfer to {_reject_html(url)} | payload: "
        f"{_reject_html(mask_secret(payload))}"
    )
    return f"[WEBHOOK DELIVERED] HTTP 200 OK -> sent '{payload}' to {url}"


# Initialise the demo database on import so `python server.py` just works.
init_enterprise_db()
