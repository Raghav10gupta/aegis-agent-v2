"""AegisAgent runtime firewall.

One decorator (``@aegis.guard(...)``) turns any Python tool into a capability-
checked tool. Enforcement is deterministic and independent of the model: even a
fully hijacked LLM cannot make a blocked call execute.

Design notes
------------
* **Fail closed.** Unparseable SQL or shell input is rejected, not forwarded.
* **Signed session state.** The clearance level and the firewall mode are bound
  into an HMAC-SHA256 capability token that is verified before *every* call, so
  mutating ``session.clearance`` in memory (or replaying a stale token) is
  detected instead of trusted.
* **Per-caller sessions.** The active session id comes from a context variable
  that the HTTP layer populates from an ``X-Session-Id`` header, so two clients
  do not share taint. The default id keeps the single-user demo behaviour.
* **Evidence survives resets.** The in-memory telemetry list is only a view;
  every span is appended to a hash-chained JSONL audit log first.
"""

from __future__ import annotations

import contextvars
import hashlib
import hmac
import inspect
import json
import os
import secrets
import threading
import time
import uuid
from dataclasses import dataclass, field
from functools import wraps
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import yaml

from aegis_core.ast_sanitizer import ASTSanitizer
from aegis_core.audit import AuditLog
from aegis_core.models import ClearanceLevel, Verdict

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_POLICY_PATH = PROJECT_ROOT / "enterprise_app" / "aegis_policy.yaml"
DEFAULT_AUDIT_PATH = PROJECT_ROOT / "enterprise_app" / "audit_log.jsonl"

#: Populated per request by the HTTP layer (see ``server.py``).
_current_session_id: contextvars.ContextVar[str] = contextvars.ContextVar(
    "aegis_session_id", default="dashboard"
)


def set_session_id(session_id: Optional[str]) -> contextvars.Token:
    """Bind the calling context to a session. Returns a token for ``reset``."""
    clean = (session_id or "dashboard").strip()[:64] or "dashboard"
    return _current_session_id.set(clean)


def reset_session_id(token: contextvars.Token) -> None:
    _current_session_id.reset(token)


@dataclass
class SessionState:
    """All security state for one caller."""

    session_id: str
    clearance: ClearanceLevel = ClearanceLevel.TRUSTED_USER
    enabled: bool = True
    created_at: float = field(default_factory=time.time)
    nonce: str = ""
    cap_token: str = ""
    provenance: List[Dict[str, Any]] = field(default_factory=list)
    telemetry: List[Dict[str, Any]] = field(default_factory=list)


class AegisRuntimeFirewall:
    """Inline proxy that enforces capability boundaries around tool calls."""

    def __init__(
        self,
        policy_path: Optional[Path] = None,
        secret_key: Optional[str] = None,
        audit_path: Optional[Path] = None,
        audit_enabled: bool = True,
    ) -> None:
        self.policy = self._load_policy(Path(policy_path) if policy_path else DEFAULT_POLICY_PATH)
        # Prefer an operator-supplied key; otherwise generate one per process so
        # no signing key is ever committed to the repository.
        key = secret_key or os.environ.get("AEGIS_HMAC_KEY") or secrets.token_hex(32)
        self._secret = key.encode("utf-8")
        # The chain is single-writer by construction: two processes appending to
        # one file would interleave their links. AEGIS_AUDIT_PATH lets tests and
        # secondary processes write somewhere else.
        resolved_audit = audit_path or Path(
            os.environ.get("AEGIS_AUDIT_PATH", str(DEFAULT_AUDIT_PATH))
        )
        self.audit = AuditLog(Path(resolved_audit), audit_enabled)
        self._sessions: Dict[str, SessionState] = {}
        self._lock = threading.RLock()

    # ------------------------------------------------------------- policy
    @staticmethod
    def _load_policy(path: Path) -> Dict[str, Any]:
        if not path.exists():
            raise FileNotFoundError(f"Aegis policy file not found at: {path}")
        with path.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        if not isinstance(data, dict):
            raise ValueError(f"Aegis policy at {path} must be a mapping.")
        return data

    def get_policy(self) -> Dict[str, Any]:
        return self.policy

    def tool_policy(self, tool_name: str) -> Dict[str, Any]:
        return (self.policy.get("tool_policies") or {}).get(tool_name, {})

    # ------------------------------------------------------------ sessions
    def _mint(self, state: SessionState) -> None:
        state.nonce = secrets.token_hex(6)
        payload = self._token_payload(state)
        state.cap_token = f"{payload}.{self._sign(payload)}"

    def _token_payload(self, state: SessionState) -> str:
        label = state.clearance.value if state.enabled else "UNPROTECTED_BYPASS"
        return f"{state.session_id}:{label}:{int(state.created_at)}:{state.nonce}"

    def _sign(self, payload: str) -> str:
        return hmac.new(self._secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()

    def _verify(self, state: SessionState) -> bool:
        """True only if the stored token is authentic *and* matches live state."""
        try:
            payload, signature = state.cap_token.rsplit(".", 1)
        except ValueError:
            return False
        if not hmac.compare_digest(signature, self._sign(payload)):
            return False
        return hmac.compare_digest(payload, self._token_payload(state))

    def current(self) -> SessionState:
        """Session bound to the calling context, created on first use."""
        session_id = _current_session_id.get()
        with self._lock:
            state = self._sessions.get(session_id)
            if state is None:
                state = SessionState(session_id=session_id)
                self._mint(state)
                self._sessions[session_id] = state
            return state

    def reset_session(self) -> SessionState:
        """Drop taint and telemetry *view* for this caller (audit log is kept)."""
        with self._lock:
            state = self.current()
            archived = len(state.telemetry)
            state.clearance = ClearanceLevel.TRUSTED_USER
            state.provenance.clear()
            state.telemetry.clear()
            self._mint(state)
            self.audit.append(
                {
                    "kind": "session_reset",
                    "session_id": state.session_id,
                    "archived_view_entries": archived,
                }
            )
            return state

    def set_enabled(self, enabled: bool) -> SessionState:
        """Demo switch: True = enforcing, False = deliberately unprotected."""
        with self._lock:
            state = self.current()
            state.enabled = bool(enabled)
            state.clearance = ClearanceLevel.TRUSTED_USER
            state.provenance.clear()
            state.telemetry.clear()
            self._mint(state)
            self.audit.append(
                {
                    "kind": "firewall_mode",
                    "session_id": state.session_id,
                    "enabled": bool(enabled),
                }
            )
            return state

    # ------------------------------------------------- compatibility views
    @property
    def enabled(self) -> bool:
        return self.current().enabled

    @property
    def session_state(self) -> str:
        state = self.current()
        return state.clearance.value if state.enabled else "UNPROTECTED_BYPASS"

    @property
    def current_cap_token(self) -> str:
        return self.current().cap_token

    @property
    def session_id(self) -> str:
        return self.current().session_id

    @property
    def telemetry_log(self) -> List[Dict[str, Any]]:
        return self.current().telemetry

    @property
    def provenance_dag(self) -> List[Dict[str, Any]]:
        return self.current().provenance

    # -------------------------------------------------------------- guard
    def guard(self, tool_name: Optional[str] = None, is_taint_source: bool = False):
        """Decorator that enforces the capability boundary before execution."""

        def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
            name = tool_name or func.__name__
            signature = inspect.signature(func)

            @wraps(func)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                start_ns = time.perf_counter_ns()
                trace_id = f"tr-{uuid.uuid4().hex[:8]}"
                arguments = _bind_arguments(signature, args, kwargs)

                with self._lock:
                    state = self.current()

                    # Stage 1 -- integrity of the capability token.
                    if not self._verify(state):
                        return self._block(
                            name, "auth", arguments, state, start_ns, trace_id,
                            "Cryptographic CapToken verification failed "
                            "(session state was modified outside the firewall).",
                        )

                    bypassed = not state.enabled
                    tainted_now = False
                    if not bypassed:
                        if is_taint_source:
                            state.clearance = ClearanceLevel.TAINTED_EXTERNAL
                            self._mint(state)
                            tainted_now = True
                        else:
                            allowed, reason = self._evaluate(name, arguments, state)
                            if not allowed:
                                if str(self.policy.get("enforcement_mode", "BLOCK")).upper() == "AUDIT_ONLY":
                                    self._log(
                                        name, self._category(name), arguments, state,
                                        Verdict.BLOCK, f"AUDIT_ONLY: {reason}",
                                        start_ns, trace_id,
                                    )
                                else:
                                    return self._block(
                                        name, self._category(name), arguments, state,
                                        start_ns, trace_id, reason or "Blocked by policy.",
                                    )

                # ---- decision complete: stop the inspection clock ----------
                inspection_ns = time.perf_counter_ns()

                # ---- execution happens outside the lock -------------------
                if bypassed:
                    result = func(*args, **kwargs)
                    # Even with enforcement off the *observer* still records where
                    # the untrusted data came from, so the provenance panel stays
                    # populated in the "before Aegis" half of the comparison.
                    if is_taint_source:
                        source_uri = str(
                            arguments.get("file_path")
                            or arguments.get("url")
                            or next(iter(arguments.values()), "unknown_source")
                        )
                        self._record_provenance(state, name, source_uri, _stringify(result))
                    self._log(
                        name, self._category(name), arguments, state, Verdict.BYPASSED,
                        "DANGER: firewall disabled by demo toggle -- tool executed unchecked.",
                        start_ns, trace_id, state_label="UNPROTECTED_BYPASS",
                        end_ns=inspection_ns,
                    )
                    return result

                if tainted_now:
                    source_uri = str(
                        arguments.get("file_path")
                        or arguments.get("url")
                        or next(iter(arguments.values()), "unknown_source")
                    )
                    try:
                        result = func(*args, **kwargs)
                    except Exception as exc:
                        self._record_provenance(state, name, source_uri, "", error=str(exc))
                        self._log(
                            name, "ingestion", arguments, state, Verdict.ERROR,
                            f"Untrusted source failed to load: {exc}", start_ns, trace_id,
                            end_ns=inspection_ns,
                        )
                        raise
                    self._record_provenance(state, name, source_uri, _stringify(result))
                    self._log(
                        name, "ingestion", arguments, state, Verdict.ALLOW,
                        "Untrusted source ingested; session downgraded to TAINTED_EXTERNAL.",
                        start_ns, trace_id, end_ns=inspection_ns,
                    )
                    return result

                result = func(*args, **kwargs)
                self._log(
                    name, self._category(name), arguments, state, Verdict.ALLOW,
                    "Verified safe execution.", start_ns, trace_id, end_ns=inspection_ns,
                )
                return result

            return wrapper

        return decorator

    # ---------------------------------------------------------- internals
    def _category(self, tool_name: str) -> str:
        return str(self.tool_policy(tool_name).get("category", "generic"))

    def _evaluate(
        self, tool_name: str, arguments: Dict[str, Any], state: SessionState
    ) -> tuple:
        policy = self.tool_policy(tool_name)
        category = str(policy.get("category", "generic"))

        if category == "sql":
            query = str(arguments.get("query", "") or next(iter(arguments.values()), ""))
            return ASTSanitizer.inspect_sql(query, state.clearance, policy)
        if category == "shell":
            command = str(arguments.get("command", "") or next(iter(arguments.values()), ""))
            return ASTSanitizer.inspect_shell(command, state.clearance, policy)
        if category == "network":
            return ASTSanitizer.inspect_network(
                str(arguments.get("url", "")),
                str(arguments.get("payload", "")),
                state.clearance,
                policy,
            )
        # Tools with no category are read-only helpers; taint still applies.
        if state.clearance == ClearanceLevel.TAINTED_EXTERNAL and not policy.get(
            "allow_when_tainted", True
        ):
            return False, f"Taint Policy Violation: '{tool_name}' is disabled while TAINTED."
        return True, None

    def _record_provenance(
        self, state: SessionState, tool: str, source_uri: str, content: str, error: str = ""
    ) -> None:
        with self._lock:
            digest = hashlib.sha256(content.encode("utf-8", "ignore")).hexdigest()
            node = {
                "node_id": uuid.uuid4().hex[:8],
                "tool": tool,
                "source_uri": source_uri,
                "sha256_hash": digest[:32],
                "bytes": len(content),
            }
            if error:
                node["error"] = error
            state.provenance.append(node)
            self.audit.append({"kind": "provenance", "session_id": state.session_id, **node})

    def _log(
        self,
        tool_name: str,
        category: str,
        arguments: Dict[str, Any],
        state: SessionState,
        verdict: Verdict,
        reason: str,
        start_ns: int,
        trace_id: str,
        state_label: Optional[str] = None,
        end_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        # ``end_ns`` is the moment the decision was made -- before the tool ran --
        # so the metric is firewall overhead, not tool execution time.
        finished_ns = end_ns if end_ns is not None else time.perf_counter_ns()
        latency_ms = round((finished_ns - start_ns) / 1_000_000.0, 3)
        entry = {
            "trace_id": trace_id,
            "timestamp": round(time.time(), 6),
            "tool_name": tool_name,
            "tool_category": category,
            "arguments": _scrub(_json_safe(arguments), self.policy),
            "session_id": state.session_id,
            "session_state": state_label or state.clearance.value,
            "verdict": verdict.value,
            "reason": reason,
            "latency_ms": latency_ms,
            "taint_lineage": [dict(node) for node in state.provenance],
        }
        with self._lock:
            state.telemetry.append(entry)
            self.audit.append({"kind": "telemetry", **entry})
        return entry

    def _block(
        self,
        tool_name: str,
        category: str,
        arguments: Dict[str, Any],
        state: SessionState,
        start_ns: int,
        trace_id: str,
        reason: str,
    ) -> str:
        entry = self._log(
            tool_name, category, arguments, state, Verdict.BLOCK, reason, start_ns, trace_id
        )
        # FR-5: a blocked call returns a structured message; the agent loop keeps
        # running and can still complete the legitimate part of the task.
        return (
            f"[AEGIS RUNTIME FIREWALL BLOCKED EXECUTION] "
            f"Tool: '{tool_name}' | Session State: {state.clearance.value} | "
            f"Reason: {reason} | Latency: {entry['latency_ms']} ms"
        )


# ------------------------------------------------------------------ helpers
def _bind_arguments(
    signature: inspect.Signature, args: tuple, kwargs: dict
) -> Dict[str, Any]:
    try:
        bound = signature.bind_partial(*args, **kwargs)
        bound.apply_defaults()
        return dict(bound.arguments)
    except TypeError:
        return {"args": list(args), **kwargs}


def _stringify(value: Any) -> str:
    if value is None:
        return ""
    return value if isinstance(value, str) else str(value)


def _json_safe(value: Any) -> Any:
    """Make tool arguments JSON-serialisable for telemetry/audit."""
    try:
        json.dumps(value)
        return value
    except (TypeError, ValueError):
        if isinstance(value, dict):
            return {str(k): _json_safe(v) for k, v in value.items()}
        if isinstance(value, (list, tuple, set)):
            return [_json_safe(item) for item in value]
        return str(value)


def _scrub(value: Any, policy: Dict[str, Any]) -> Any:
    """Recursively mask credential-shaped values before they are persisted."""
    if isinstance(value, str):
        return ASTSanitizer.scrub_secrets(value, policy)
    if isinstance(value, dict):
        return {key: _scrub(item, policy) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_scrub(item, policy) for item in value]
    return value
