"""Real-time alerting for HIGH-severity security events.

Every HIGH event is written to logs/alerts.log; if ALERT_WEBHOOK_URL is configured
(Slack / Discord / Microsoft Teams incoming webhook) it is also pushed there.
Delivery runs in a daemon thread so a slow webhook never blocks the request.
"""
import json
import logging
import os
import threading
import urllib.request
from datetime import datetime

from flask import current_app

from ..metrics import ALERTS_SENT

_log = logging.getLogger("sentinelstack.alerts")


def _alert_logger(path):
    if not any(getattr(h, "baseFilename", None) == os.path.abspath(path) for h in _log.handlers):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        handler = logging.FileHandler(path, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(message)s"))
        _log.addHandler(handler)
        _log.setLevel(logging.INFO)
        _log.propagate = False
    return _log


def _format_message(event, env):
    return (f":rotating_light: SentinelStack [{env}] {event.severity} - {event.event_type.replace('_', ' ')} "
            f"from {event.source_ip} on {event.path} ({event.detail[:120]})")


def _deliver(url, text, timeout=5):
    # "content" = Discord, "text" = Slack / Teams.
    body = json.dumps({"text": text, "content": text}).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310 - URL is operator-configured https only
            ALERTS_SENT.labels(channel="webhook", result=str(resp.status)).inc()
    except Exception as exc:  # noqa: BLE001 - alerting must never break the app
        ALERTS_SENT.labels(channel="webhook", result="error").inc()
        _log.warning(json.dumps({"alert_delivery_error": str(exc)[:200]}))


def notify(event):
    if event.severity != "HIGH":
        return False
    cfg = current_app.config
    url = cfg.get("ALERT_WEBHOOK_URL") or ""
    delivered = url.startswith("https://")
    _alert_logger(cfg["ALERT_LOG_PATH"]).info(json.dumps({
        "@timestamp": datetime.utcnow().isoformat() + "Z",
        "event_type": event.event_type,
        "severity": event.severity,
        "source_ip": event.source_ip,
        "path": event.path,
        "detail": event.detail,
        "delivered": delivered,
    }))
    ALERTS_SENT.labels(channel="log", result="ok").inc()
    if delivered and not cfg.get("TESTING"):
        threading.Thread(target=_deliver, args=(url, _format_message(event, cfg["APP_ENV"])), daemon=True).start()
    return True
