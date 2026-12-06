"""Amazon SNS alert channel - no network: boto3 is replaced with a fake client via monkeypatch."""
import sys
from datetime import datetime
from types import SimpleNamespace

import pytest
from prometheus_client import REGISTRY

from app.security import alerts

TOPIC_ARN = "arn:aws:sns:ap-south-1:000000000000:sentinelstack-security-alerts"
SQLI_URL = "/employees?q=' OR 1=1 --"          # HIGH (SQL_INJECTION), blocked by the WAF
XSS_URL = "/employees?q=<script>alert(1)</script>"  # MEDIUM (XSS), blocked but not alerted


class FakeSNS:
    def __init__(self, error=None):
        self.calls = []
        self.error = error

    def publish(self, **kwargs):
        if self.error:
            raise self.error
        self.calls.append(kwargs)
        return {"MessageId": "fake-message-id"}


def sent(result):
    return REGISTRY.get_sample_value("sentinelstack_alerts_total", {"channel": "sns", "result": result}) or 0.0


def make_event(**overrides):
    fields = {
        "event_type": "SQL_INJECTION",
        "severity": "HIGH",
        "source_ip": "203.0.113.7",
        "path": "/employees",
        "detail": "field=q payload=' OR 1=1 --",
        "blocked": True,
        "timestamp": datetime(2026, 12, 7, 10, 0, 0),
    }
    return SimpleNamespace(**{**fields, **overrides})


@pytest.fixture()
def fake_sns(monkeypatch):
    """Route SNS publishing to a fake client and run the 'background' thread inline."""
    fake = FakeSNS()
    factory_calls = []

    def factory(region, endpoint_url):
        factory_calls.append((region, endpoint_url))
        return fake

    monkeypatch.setattr(alerts, "_sns_client", factory)
    monkeypatch.setattr(alerts, "_send_async", lambda target, *args: target(*args))
    fake.factory_calls = factory_calls
    return fake


@pytest.fixture()
def sns_app(app, monkeypatch):
    """App configured like production: SNS on and TESTING off so the network path is taken."""
    monkeypatch.setitem(app.config, "SNS_TOPIC_ARN", TOPIC_ARN)
    monkeypatch.setitem(app.config, "SNS_ENDPOINT_URL", "http://localstack:4566")
    monkeypatch.setitem(app.config, "AWS_REGION", "ap-south-1")
    monkeypatch.setitem(app.config, "TESTING", False)
    return app


# ---------------------------------------------------------------- message format
def test_sns_message_contains_all_required_fields():
    subject, message, attributes = alerts.build_sns_message(make_event(), "PROD", "2026-12-07T10:00:00Z")

    assert len(subject) < 100
    assert "SQL_INJECTION" in subject and "BLOCKED" in subject and "PROD" in subject
    for expected in (
        "Event type        : SQL_INJECTION",
        "Severity          : HIGH",
        "Source IP         : 203.0.113.7",
        "Request path      : /employees",
        "Detection time    : 2026-12-07T10:00:00Z",
        "Response status   : BLOCKED",
        "Environment       : PROD",
    ):
        assert expected in message
    assert attributes["severity"] == {"DataType": "String", "StringValue": "HIGH"}
    assert attributes["event_type"]["StringValue"] == "SQL_INJECTION"


def test_unblocked_event_is_reported_as_detected():
    subject, message, _ = alerts.build_sns_message(make_event(blocked=False), "DEV", "2026-12-07T10:00:00Z")
    assert "DETECTED" in subject
    assert "Response status   : DETECTED" in message


def test_attacker_controlled_fields_cannot_forge_lines_or_break_the_subject():
    event = make_event(source_ip="10.0.0.1\r\nX" * 20, path="/x\nSeverity          : LOW")
    subject, message, _ = alerts.build_sns_message(event, "DEV", "2026-12-07T10:00:00Z")
    assert len(subject) < 100
    assert all(32 <= ord(ch) < 127 for ch in subject)
    assert "\nSeverity          : LOW" not in message


def test_detection_time_is_utc_iso():
    assert alerts._utc_iso(datetime(2026, 12, 7, 10, 0, 0)) == "2026-12-07T10:00:00.000Z"


def test_only_well_formed_topic_arns_enable_sns():
    assert alerts.sns_enabled({"SNS_TOPIC_ARN": TOPIC_ARN})
    assert not alerts.sns_enabled({"SNS_TOPIC_ARN": ""})
    assert not alerts.sns_enabled({"SNS_TOPIC_ARN": "https://evil.example.com"})


# ---------------------------------------------------------------- dispatch rules
def test_high_event_is_published_to_sns(sns_app, fake_sns):
    resp = sns_app.test_client().get(SQLI_URL)

    assert resp.status_code == 403
    assert fake_sns.factory_calls == [("ap-south-1", "http://localstack:4566")]
    assert len(fake_sns.calls) == 1
    call = fake_sns.calls[0]
    assert call["TopicArn"] == TOPIC_ARN
    assert "SQL_INJECTION" in call["Subject"]
    assert "Response status   : BLOCKED" in call["Message"]
    assert "Request path      : /employees" in call["Message"]


def test_non_high_event_is_not_published(sns_app, fake_sns):
    resp = sns_app.test_client().get(XSS_URL)

    assert resp.status_code == 403  # still blocked by the WAF...
    assert fake_sns.calls == []     # ...but MEDIUM events do not page anyone


def test_no_publish_when_topic_arn_is_unset(sns_app, fake_sns, monkeypatch):
    monkeypatch.setitem(sns_app.config, "SNS_TOPIC_ARN", "")

    assert sns_app.test_client().get(SQLI_URL).status_code == 403
    assert fake_sns.calls == []
    assert fake_sns.factory_calls == []


def test_no_network_call_under_testing(sns_app, fake_sns, monkeypatch):
    monkeypatch.setitem(sns_app.config, "TESTING", True)

    assert sns_app.test_client().get(SQLI_URL).status_code == 403
    assert fake_sns.calls == []


# ---------------------------------------------------------------- failure handling
def test_publish_exception_is_swallowed_and_counted(sns_app, fake_sns):
    fake_sns.error = RuntimeError("SNS is down")
    errors_before = sent("error")

    resp = sns_app.test_client().get(SQLI_URL)

    assert resp.status_code == 403  # the request is unaffected, not a 500
    assert sent("error") == errors_before + 1


def test_successful_publish_is_counted(fake_sns):
    ok_before = sent("ok")
    assert alerts._publish_sns(TOPIC_ARN, "s", "m", {}, "ap-south-1") is True
    assert sent("ok") == ok_before + 1


def test_missing_boto3_is_counted_as_error(monkeypatch):
    alerts._sns_client.cache_clear()
    monkeypatch.setitem(sys.modules, "boto3", None)  # makes `import boto3` raise ImportError
    errors_before = sent("error")

    assert alerts._publish_sns(TOPIC_ARN, "s", "m", {}, "ap-south-1") is False
    assert sent("error") == errors_before + 1
    alerts._sns_client.cache_clear()
