"""Real-time alerting for HIGH-severity security events.

Every HIGH event is written to logs/alerts.log. Two optional push channels:
  * ALERT_WEBHOOK_URL  - Slack / Discord / Microsoft Teams incoming webhook
  * SNS_TOPIC_ARN      - Amazon SNS topic (email / SMS / SQS / Lambda subscribers);
                         SNS_ENDPOINT_URL points it at LocalStack for the local demo.
Delivery runs in daemon threads so a slow or failing channel never blocks the request,
and every attempt is counted in the sentinelstack_alerts_total Prometheus counter.
"""
import functools
import json
import logging
import os
import re
import threading
import urllib.request
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Mapping, Optional, Tuple

from flask import current_app

from ..metrics import ALERTS_SENT

_log = logging.getLogger("sentinelstack.alerts")

SNS_SUBJECT_MAX = 99            # SNS requires the subject to be < 100 ASCII characters
SNS_FIELD_MAX = 300             # keep attacker-controlled fields (path, detail) short
SNS_TIMEOUT_SECONDS = 5
_SNS_ARN_RE = re.compile(r"^arn:aws[a-z-]*:sns:[a-z0-9-]+:\d{12}:[A-Za-z0-9_-]{1,256}$")
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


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


# ---------------------------------------------------------------- Amazon SNS
def _clean(value: object, limit: int = SNS_FIELD_MAX) -> str:
    """Strip control characters (no forged lines in e-mails/logs) and cap the length."""
    return _CONTROL_CHARS.sub(" ", str(value if value is not None else ""))[:limit]


def _utc_iso(moment: Optional[datetime]) -> str:
    """ISO-8601 UTC timestamp with milliseconds and a Z suffix (naive datetimes are treated as UTC).

    Always the same shape (e.g. 2026-12-07T10:00:00.000Z) so Fluent Bit's time parser never rejects it.
    """
    moment = moment or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def response_status(event: Any) -> str:
    return "BLOCKED" if getattr(event, "blocked", False) else "DETECTED"


def build_sns_message(event: Any, env: str, detected_at: str) -> Tuple[str, str, Dict[str, dict]]:
    """Return (subject, message, message_attributes) for one security event."""
    status = response_status(event)
    subject = f"SentinelStack {env} {event.severity} alert: {event.event_type} {status} from {event.source_ip}"
    subject = "".join(ch for ch in subject if 32 <= ord(ch) < 127)[:SNS_SUBJECT_MAX]
    lines = [
        "SentinelStack security alert",
        "",
        f"Environment       : {_clean(env)}",
        f"Event type        : {_clean(event.event_type)}",
        f"Severity          : {_clean(event.severity)}",
        f"Response status   : {status}",
        f"Source IP         : {_clean(event.source_ip)}",
        f"Request path      : {_clean(event.path)}",
        f"Detection time    : {detected_at}",
        f"Detail            : {_clean(event.detail)}",
        "",
        "Mitigation: " + ("the SentinelStack WAF rejected the request (HTTP 403)." if status == "BLOCKED"
                          else "the event was logged; review the Security Center and the source IP."),
    ]
    attributes = {
        "severity": {"DataType": "String", "StringValue": _clean(event.severity, 32)},
        "event_type": {"DataType": "String", "StringValue": _clean(event.event_type, 64)},
        "env": {"DataType": "String", "StringValue": _clean(env, 32)},
    }
    return subject, "\n".join(lines), attributes


@functools.lru_cache(maxsize=4)
def _sns_client(region: str, endpoint_url: str) -> Any:
    # Imported lazily so the app (and its tests) run without boto3 when SNS is not configured.
    import boto3
    from botocore.config import Config as BotoConfig

    # A private Session per client: boto3's default session is not thread-safe.
    return boto3.session.Session().client(
        "sns",
        region_name=region,
        endpoint_url=endpoint_url or None,
        config=BotoConfig(connect_timeout=SNS_TIMEOUT_SECONDS, read_timeout=SNS_TIMEOUT_SECONDS,
                          retries={"max_attempts": 2, "mode": "standard"}),
    )


def _publish_sns(topic_arn: str, subject: str, message: str, attributes: Dict[str, dict],
                 region: str, endpoint_url: str = "") -> bool:
    """Thread target: publish one alert. Never raises - failures are counted and logged."""
    try:
        client = _sns_client(region, endpoint_url)
        client.publish(TopicArn=topic_arn, Subject=subject, Message=message, MessageAttributes=attributes)
        ALERTS_SENT.labels(channel="sns", result="ok").inc()
        return True
    except Exception as exc:  # noqa: BLE001 - alerting must never break the app
        ALERTS_SENT.labels(channel="sns", result="error").inc()
        _log.warning(json.dumps({"alert_delivery_error": str(exc)[:200], "channel": "sns"}))
        return False


def sns_enabled(cfg: Mapping[str, Any]) -> bool:
    return bool(_SNS_ARN_RE.match(cfg.get("SNS_TOPIC_ARN") or ""))


def _send_async(target: Callable[..., Any], *args: Any) -> None:
    threading.Thread(target=target, args=args, daemon=True).start()


# ---------------------------------------------------------------- entry point
def notify(event):
    if event.severity != "HIGH":
        return False
    cfg = current_app.config
    env = cfg["APP_ENV"]
    url = cfg.get("ALERT_WEBHOOK_URL") or ""
    delivered = url.startswith("https://")
    use_sns = sns_enabled(cfg)
    detected_at = _utc_iso(getattr(event, "timestamp", None))
    _alert_logger(cfg["ALERT_LOG_PATH"]).info(json.dumps({
        "@timestamp": detected_at,
        "event_type": event.event_type,
        "severity": event.severity,
        "source_ip": event.source_ip,
        "path": event.path,
        "detail": event.detail,
        "status": response_status(event),
        "delivered": delivered,
        "sns": use_sns,
    }))
    ALERTS_SENT.labels(channel="log", result="ok").inc()
    if cfg.get("TESTING"):
        return True
    if delivered:
        _send_async(_deliver, url, _format_message(event, env))
    if use_sns:
        # Build the message here, inside the request context: the ORM object must not cross threads.
        subject, message, attributes = build_sns_message(event, env, detected_at)
        _send_async(_publish_sns, cfg["SNS_TOPIC_ARN"], subject, message, attributes,
                    cfg.get("AWS_REGION") or "ap-south-1", cfg.get("SNS_ENDPOINT_URL") or "")
    return True
