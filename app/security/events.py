"""Records security events to the database, a JSON log file and Prometheus."""
import json
import logging
import os
from datetime import datetime, timezone

from flask import current_app, request

from ..extensions import db
from ..metrics import SECURITY_EVENTS
from ..models import SecurityEvent
from .alerts import notify

_logger = logging.getLogger("sentinelstack.security")


def _security_logger():
    """JSON-lines logger: one event per line so Fluent Bit can ship it to Elasticsearch."""
    path = current_app.config["SECURITY_LOG_PATH"]
    if not any(getattr(h, "baseFilename", None) == os.path.abspath(path) for h in _logger.handlers):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        handler = logging.FileHandler(path, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(message)s"))
        _logger.addHandler(handler)
        _logger.setLevel(logging.INFO)
        _logger.propagate = False
    return _logger


def client_ip() -> str:
    # Behind Nginx / an ingress the real IP is in X-Forwarded-For (first hop).
    forwarded = request.headers.get("X-Forwarded-For", "")
    return forwarded.split(",")[0].strip() if forwarded else (request.remote_addr or "unknown")


def record_event(event_type, severity, detail, username=None, blocked=False):
    event = SecurityEvent(
        event_type=event_type,
        severity=severity,
        source_ip=client_ip(),
        username=username,
        path=request.path[:255],
        detail=detail[:500],
        blocked=blocked,
    )
    db.session.add(event)
    db.session.commit()

    SECURITY_EVENTS.labels(event_type=event_type, severity=severity).inc()
    _security_logger().info(
        json.dumps(
            {
                "@timestamp": datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z"),
                "app": "sentinelstack",
                "env": current_app.config["APP_ENV"],
                "event_type": event_type,
                "severity": severity,
                "source_ip": event.source_ip,
                "username": username,
                "path": event.path,
                "method": request.method,
                "user_agent": request.headers.get("User-Agent", "")[:200],
                "blocked": blocked,
                "detail": event.detail,
            }
        )
    )
    notify(event)
    return event
