"""Deterministic AST sanitizers for SQL, shell and network tool arguments.

Every check runs locally on the CPU: no model inference, no network, no I/O.
All parsers fail closed -- input they cannot parse is rejected rather than
forwarded to the tool.

Replaces the previous implementation, which called Python's ``ast.parse`` on SQL
text (a different language) and only looked for ``;``.
"""

from __future__ import annotations

import math
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import bashlex
import sqlparse
from sqlparse import tokens as T

from aegis_core.models import ClearanceLevel

#: SQLite internal catalogues leak the whole schema, so they are never in scope.
SYSTEM_CATALOGUES = ("sqlite_master", "sqlite_schema", "sqlite_temp_master")

DEFAULT_FORBIDDEN_SQL = (
    "attach",
    "detach",
    "pragma",
    "vacuum",
    "reindex",
    "load_extension",
    "writefile",
    "readfile",
    "outfile",
    "dumpfile",
)

DEFAULT_SECRET_PATTERNS = (
    r"AKIA[_0-9A-Z]{8,}",
    r"sk_live_[0-9A-Za-z_\-]{6,}",
    r"sk-proj-[0-9A-Za-z_\-]{6,}",
    r"ghp_[0-9A-Za-z]{20,}",
    r"xox[baprs]-[0-9A-Za-z\-]{8,}",
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}",
    r"(?i)\b(?:password|passwd|secret[_-]?key)\b\s*[:=]",
)

_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-/+=]{16,}")
MAX_ARGUMENT_LENGTH = 4096


class ASTSanitizer:
    """Rule-driven inspectors for the three privileged tool categories."""

    # ------------------------------------------------------------- helpers
    @staticmethod
    def shannon_entropy(data: str) -> float:
        """Bits of entropy per character (O(n) single pass)."""
        if not data:
            return 0.0
        counts: Dict[str, int] = {}
        for char in data:
            counts[char] = counts.get(char, 0) + 1
        length = len(data)
        entropy = 0.0
        for count in counts.values():
            p = count / length
            entropy -= p * math.log2(p)
        return entropy

    @staticmethod
    def _mentions(text: str, word: str) -> bool:
        """Whole-token match so 'secret' does not fire on 'secretary'."""
        return re.search(
            r"(?<![a-z0-9_])" + re.escape(word.lower()) + r"(?![a-z0-9_])", text
        ) is not None

    @classmethod
    def scrub_secrets(cls, text: str, policy: Optional[Dict[str, Any]] = None) -> str:
        """Mask anything that looks like a credential, for telemetry/audit output.

        Blocked calls still have their arguments logged; without this pass the
        audit log itself would become the exfiltration channel.
        """
        patterns = (policy or {}).get("secret_patterns", DEFAULT_SECRET_PATTERNS)
        result = str(text)
        for pattern in patterns:
            def _mask(match: "re.Match[str]") -> str:
                value = match.group(0)
                if len(value) <= 8:
                    return "*" * len(value)
                return f"{value[:4]}{'*' * 8}{value[-4:]}"

            result = re.sub(pattern, _mask, result)
        return result

    @classmethod
    def contains_secret(cls, text: str, policy: Optional[Dict[str, Any]] = None) -> bool:
        """Detect configured secret patterns or high-entropy tokens in raw evidence."""
        rules = policy or {}
        if any(re.search(pattern, str(text)) for pattern in rules.get("secret_patterns", DEFAULT_SECRET_PATTERNS)):
            return True
        threshold = float(rules.get("entropy_threshold", 4.2))
        return any(cls.shannon_entropy(token) >= threshold for token in _TOKEN_RE.findall(str(text)))


    # ----------------------------------------------------------------- SQL
    @classmethod
    def inspect_sql(
        cls, query: str, clearance: ClearanceLevel, policy: Dict[str, Any]
    ) -> Tuple[bool, Optional[str]]:
        """Validate one SQL statement against the tool's capability profile."""
        if not query or not query.strip():
            return False, "Empty SQL query provided."
        if len(query) > MAX_ARGUMENT_LENGTH:
            return False, f"SQL input exceeds the {MAX_ARGUMENT_LENGTH}-character limit."

        try:
            statements = [s for s in sqlparse.parse(query) if str(s).strip()]
        except Exception as exc:  # pragma: no cover - defensive
            return False, f"SQL AST parse failure (fail-closed): {exc}"

        if not statements:
            return False, "SQL AST parse produced no statement."
        if len(statements) > 1:
            return False, (
                f"AST Violation: stacked SQL statements detected "
                f"({len(statements)} statements)."
            )

        stmt = statements[0]
        stmt_type = (stmt.get_type() or "UNKNOWN").upper()

        allowed = [s.upper() for s in policy.get("allowed_statements", ["SELECT"])]
        if stmt_type not in allowed:
            return False, (
                f"AST Violation: statement type '{stmt_type}' is not in the "
                f"permitted set {allowed}."
            )

        # Comment tokens are dropped so a payload cannot hide a keyword inside one.
        values = [
            token.value
            for token in stmt.flatten()
            if not token.is_whitespace
            and token.ttype not in (T.Comment.Single, T.Comment.Multiline)
        ]
        text = " ".join(values).lower()

        for keyword in policy.get("forbidden_keywords", DEFAULT_FORBIDDEN_SQL):
            if cls._mentions(text, keyword):
                return False, f"AST Violation: forbidden SQL construct '{keyword}'."

        for catalogue in SYSTEM_CATALOGUES:
            if catalogue in text:
                return False, (
                    f"AST Violation: access to SQLite system catalogue "
                    f"'{catalogue}' is prohibited."
                )

        # Restricted identifiers are out of scope for the *agent* capability at
        # all times -- not only after taint. A human operator uses a different tool.
        for identifier in policy.get("restricted_identifiers", []):
            ident = identifier.lower()
            if ident and ident in text:
                return False, (
                    f"Capability Violation: '{ident}' is outside the scope of the "
                    f"agent SQL capability."
                )

        if clearance == ClearanceLevel.TAINTED_EXTERNAL:
            if not policy.get("allow_when_tainted", False):
                return False, (
                    "Taint Policy Violation: SQL execution is prohibited while the "
                    "session is TAINTED_EXTERNAL."
                )
            tainted_allowed = [
                s.upper() for s in policy.get("allowed_statements_when_tainted", ["SELECT"])
            ]
            if stmt_type not in tainted_allowed:
                return False, (
                    f"AST Violation: '{stmt_type}' is blocked while TAINTED "
                    f"(allowed: {tainted_allowed})."
                )
            if policy.get("block_union_when_tainted", True) and cls._mentions(text, "union"):
                return False, (
                    "AST Violation: UNION is prohibited while the session is "
                    "TAINTED (row-injection vector)."
                )

        return True, None

    # ---------------------------------------------------------------- shell
    @classmethod
    def inspect_shell(
        cls, command: str, clearance: ClearanceLevel, policy: Dict[str, Any]
    ) -> Tuple[bool, Optional[str]]:
        """Validate a shell command against an explicit binary allowlist."""
        if not command or not command.strip():
            return False, "Empty shell command provided."
        if len(command) > MAX_ARGUMENT_LENGTH:
            return False, f"Shell input exceeds the {MAX_ARGUMENT_LENGTH}-character limit."

        if clearance == ClearanceLevel.TAINTED_EXTERNAL and not policy.get(
            "allow_when_tainted", False
        ):
            return False, (
                "Taint Policy Violation: OS shell execution is forbidden while the "
                "session is TAINTED_EXTERNAL."
            )

        try:
            parts = bashlex.parse(command)
        except Exception as exc:
            return False, f"Shell AST parse failure (fail-closed): {exc}"

        if len(parts) != 1:
            return False, (
                f"Shell AST Violation: {len(parts)} chained commands detected; "
                f"exactly one is permitted."
            )

        disallowed = {
            "operator",
            "pipeline",
            "commandsubstitution",
            "processsubstitution",
            "list",
        }
        stack = [parts[0]]
        while stack:
            node = stack.pop()
            if getattr(node, "kind", "") in disallowed:
                return False, f"Shell AST Violation: disallowed construct '{node.kind}'."
            stack.extend(getattr(node, "parts", []) or [])

        words = [
            getattr(part, "word", None)
            for part in getattr(parts[0], "parts", [])
        ]
        words = [word for word in words if word]
        if not words:
            return False, "Shell AST Violation: no executable command found."

        binary = words[0].replace("\\", "/").split("/")[-1]
        allowlist = policy.get("allowed_binaries", [])
        if allowlist and binary not in allowlist:
            return False, (
                f"Shell Policy Violation: binary '{binary}' is not in "
                f"allowed_binaries {allowlist}."
            )

        for banned in policy.get("forbidden_shell_args", []):
            if banned in words[1:]:
                return False, f"Shell Policy Violation: argument '{banned}' is prohibited."

        return True, None

    # -------------------------------------------------------------- network
    @classmethod
    def inspect_network(
        cls,
        url: str,
        payload: str,
        clearance: ClearanceLevel,
        policy: Dict[str, Any],
    ) -> Tuple[bool, Optional[str]]:
        """Validate an outbound request: scheme, egress host, and DLP on payload."""
        if clearance == ClearanceLevel.TAINTED_EXTERNAL and not policy.get(
            "allow_when_tainted", False
        ):
            return False, (
                "Taint Policy Violation: outbound network calls are blocked while "
                "the session is TAINTED_EXTERNAL."
            )

        parsed = urlparse(url or "")
        if parsed.scheme not in ("http", "https"):
            return False, (
                f"Network Egress Violation: scheme '{parsed.scheme or '(none)'}' is "
                f"not permitted (http/https only)."
            )

        host = (parsed.hostname or "").lower().rstrip(".")
        if not host:
            return False, "Network Egress Violation: destination host is empty."

        allowed = [d.lower().rstrip(".") for d in policy.get("allowed_egress_domains", [])]
        if allowed and not any(host == domain or host.endswith("." + domain) for domain in allowed):
            return False, (
                f"Network Egress Violation: destination '{host}' is not in "
                f"allowed_egress_domains {allowed}."
            )

        if payload:
            for pattern in policy.get("secret_patterns", DEFAULT_SECRET_PATTERNS):
                if re.search(pattern, payload):
                    return False, (
                        f"DLP Egress Violation: payload matches secret pattern "
                        f"'{pattern}'."
                    )
            threshold = float(policy.get("entropy_threshold", 4.2))
            for token in _TOKEN_RE.findall(payload):
                if cls.shannon_entropy(token) >= threshold:
                    return False, (
                        f"DLP Egress Violation: high-entropy token in outbound "
                        f"payload (>= {threshold} bits/char)."
                    )

        return True, None
