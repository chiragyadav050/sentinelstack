"""Account lockout after repeated failed logins (brute-force protection)."""
from datetime import datetime, timedelta

from flask import current_app

from ..models import SecurityEvent


def recent_failures(username: str, ip: str) -> int:
    window = datetime.utcnow() - timedelta(minutes=current_app.config["LOCKOUT_MINUTES"])
    return (
        SecurityEvent.query.filter(
            SecurityEvent.event_type == "LOGIN_FAILURE",
            SecurityEvent.timestamp >= window,
            (SecurityEvent.username == username) | (SecurityEvent.source_ip == ip),
        ).count()
    )


def is_locked(username: str, ip: str) -> bool:
    return recent_failures(username, ip) >= current_app.config["MAX_FAILED_LOGINS"]
