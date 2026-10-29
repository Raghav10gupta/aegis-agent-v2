"""Pytest bootstrap: make the project importable and isolate the audit log."""

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# The audit log is a single-writer, hash-chained file. If the dashboard happens
# to be running, its writes would interleave with ours and break verification,
# so the test session gets its own file. This is set before the application
# modules are imported, and AegisRuntimeFirewall reads it at construction time.
_TEST_AUDIT = Path(tempfile.gettempdir()) / "aegis_test_audit.jsonl"
if _TEST_AUDIT.exists():
    _TEST_AUDIT.unlink()
os.environ["AEGIS_AUDIT_PATH"] = str(_TEST_AUDIT)
