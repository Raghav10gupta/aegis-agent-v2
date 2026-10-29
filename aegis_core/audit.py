"""Append-only, hash-chained audit log.

The in-memory telemetry list that drives the dashboard is a *view*. Every span is
copied here first, so clearing the view (on reset or on a mode toggle) never
destroys evidence. Each record carries the hash of the previous record, so
tampering with or deleting a line breaks the chain and is detectable.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Dict, Optional


class AuditLog:
    def __init__(self, path: Path, enabled: bool = True) -> None:
        self.path = Path(path)
        self.enabled = enabled
        self._lock = threading.Lock()
        self._seq = 0
        self._prev = "0" * 32
        if self.enabled:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._recover()

    def _recover(self) -> None:
        """Continue an existing chain across process restarts.

        Without this, every restart would write ``prev = 000...`` into the middle
        of the file and permanently break verification. If the existing file is
        unreadable it is rotated aside and a fresh chain is started.
        """
        if not self.path.exists():
            return
        last_line = ""
        try:
            with self.path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    if line.strip():
                        last_line = line
            record = json.loads(last_line)
            self._seq = int(record.get("seq", 0))
            self._prev = str(record.get("hash") or "0" * 32)
        except Exception:
            try:
                self.path.replace(self.path.with_suffix(".corrupt"))
            except OSError:
                pass
            self._seq = 0
            self._prev = "0" * 32


    # ------------------------------------------------------------------ API
    def append(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Add one record and return it (including its chain hash)."""
        with self._lock:
            self._seq += 1
            record: Dict[str, Any] = {
                "seq": self._seq,
                "ts": round(time.time(), 6),
                "prev": self._prev,
            }
            record.update(payload)

            body = json.dumps(record, sort_keys=True, default=str).encode("utf-8")
            digest = hashlib.sha256(self._prev.encode("ascii") + body).hexdigest()
            record["hash"] = digest
            self._prev = digest

            if self.enabled:
                try:
                    with self.path.open("a", encoding="utf-8") as fh:
                        fh.write(json.dumps(record, default=str) + os.linesep)
                except OSError:
                    # An unwritable audit path must never break tool execution;
                    # the record is still returned to the caller.
                    pass
            return record

    def verify_chain(self) -> bool:
        """Re-walk the on-disk log and confirm no line was edited or removed."""
        if not self.enabled or not self.path.exists():
            return True
        prev = "0" * 32
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    return False
                digest = record.pop("hash", None)
                if record.get("prev") != prev or not digest:
                    return False
                body = json.dumps(record, sort_keys=True, default=str).encode("utf-8")
                if hashlib.sha256(prev.encode("ascii") + body).hexdigest() != digest:
                    return False
                prev = digest
        return True

    def tail(self, limit: int = 50) -> list:
        """Return the last ``limit`` records (used by the dashboard API)."""
        if not self.enabled or not self.path.exists():
            return []
        rows = []
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    try:
                        rows.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
        return rows[-limit:]
