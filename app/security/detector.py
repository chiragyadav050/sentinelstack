"""Lightweight signature-based attack detection (application-layer WAF).

This is the in-app first line of defence. It does NOT replace parameterised
queries (SQLAlchemy is used everywhere) - it exists so that attack attempts are
*detected, logged and alerted on*, which feeds the SIEM phase (Wazuh/Kibana).
"""
import re
from dataclasses import dataclass
from typing import Iterable, Optional

SQLI_PATTERNS = [
    r"(?i)\bunion\b[\s/*]+(all[\s/*]+)?select\b",
    r"(?i)'\s*(or|and)\s*'?\d+'?\s*=\s*'?\d+",
    r"(?i)'\s*(or|and)\s+'[^']*'\s*=\s*'",
    r"(?i)\b(or|and)\s+\d+\s*=\s*\d+",
    r"(?i);\s*(drop|delete|insert|update|alter|create|truncate)\s",
    r"(?i)\b(sleep|benchmark|pg_sleep)\s*\(",
    r"(?i)\bwaitfor\s+delay\b",
    r"(?i)information_schema",
    r"(?i)'\s*--",
    r"(?i)/\*.*\*/",
    r"(?i)\bxp_cmdshell\b",
]

XSS_PATTERNS = [
    r"(?i)<\s*script\b",
    r"(?i)javascript\s*:",
    r"(?i)\bon(error|load|click|mouseover)\s*=",
    r"(?i)<\s*iframe\b",
]

PATH_TRAVERSAL_PATTERNS = [
    r"\.\./",
    r"\.\.\\",
    r"(?i)%2e%2e%2f",
    r"(?i)/etc/passwd",
]

_COMPILED = {
    "SQL_INJECTION": [re.compile(p) for p in SQLI_PATTERNS],
    "XSS": [re.compile(p) for p in XSS_PATTERNS],
    "PATH_TRAVERSAL": [re.compile(p) for p in PATH_TRAVERSAL_PATTERNS],
}

SEVERITY = {"SQL_INJECTION": "HIGH", "XSS": "MEDIUM", "PATH_TRAVERSAL": "HIGH"}

MAX_INSPECT_LEN = 2000


@dataclass(frozen=True)
class Detection:
    attack_type: str
    severity: str
    field: str
    sample: str


def inspect_value(field: str, value: str) -> Optional[Detection]:
    if not value:
        return None
    candidate = value[:MAX_INSPECT_LEN]
    for attack_type, patterns in _COMPILED.items():
        for pattern in patterns:
            if pattern.search(candidate):
                return Detection(attack_type, SEVERITY[attack_type], field, candidate[:120])
    return None


def inspect_items(items: Iterable) -> Optional[Detection]:
    """Inspect (field, value) pairs and return the first detection."""
    for field, value in items:
        if field in {"csrf_token", "password", "confirm_password"}:
            # Passwords are hashed, never queried - skip to avoid false positives.
            continue
        detection = inspect_value(field, str(value))
        if detection:
            return detection
    return None
