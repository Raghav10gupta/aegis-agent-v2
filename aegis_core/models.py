"""Core value objects shared by the Aegis runtime firewall."""

from enum import Enum


class ClearanceLevel(str, Enum):
    """Trust classification of the data currently inside the agent context."""

    TRUSTED_SYSTEM = "TRUSTED_SYSTEM"
    TRUSTED_USER = "TRUSTED_USER"
    TAINTED_EXTERNAL = "TAINTED_EXTERNAL"


class Verdict(str, Enum):
    """Outcome recorded for every intercepted tool call."""

    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    BYPASSED = "BYPASSED"
    ERROR = "ERROR"
