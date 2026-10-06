import json

import pytest

from app.models import SecurityEvent
from app.security.detector import inspect_value

from .conftest import login


@pytest.mark.parametrize(
    "payload,expected",
    [
        ("' OR 1=1 --", "SQL_INJECTION"),
        ("1 UNION SELECT password FROM users", "SQL_INJECTION"),
        ("1; DROP TABLE users ", "SQL_INJECTION"),
        ("1 AND SLEEP(5)", "SQL_INJECTION"),
        ("<script>alert(1)</script>", "XSS"),
        ('<img src=x onerror="alert(1)">', "XSS"),
        ("../../etc/passwd", "PATH_TRAVERSAL"),
    ],
)
def test_detector_flags_attacks(payload, expected):
    assert inspect_value("q", payload).attack_type == expected


@pytest.mark.parametrize("benign", ["Aarav Sharma", "Engineering", "O'Brien", "union station", "select committee"])
def test_detector_allows_benign_input(benign):
    assert inspect_value("q", benign) is None


def test_sqli_request_is_blocked_and_logged(client, app):
    login(client)
    resp = client.get("/employees?q=' OR 1=1 --")
    assert resp.status_code == 403
    with app.app_context():
        event = SecurityEvent.query.filter_by(event_type="SQL_INJECTION").one()
        assert event.blocked is True
        assert event.severity == "HIGH"


def test_bruteforce_lockout(client, app):
    for _ in range(5):
        login(client, password="wrong-password")
    resp = login(client)  # correct password, but account is locked
    assert resp.status_code == 429
    with app.app_context():
        assert SecurityEvent.query.filter_by(event_type="LOGIN_FAILURE").count() == 5
        assert SecurityEvent.query.filter_by(event_type="ACCOUNT_LOCKOUT").count() == 1


def test_security_headers_present(client):
    resp = client.get("/login")
    assert "default-src 'self'" in resp.headers["Content-Security-Policy"]
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"


def test_security_center_requires_admin(client):
    login(client, username="alice")
    assert client.get("/security").status_code == 403


def test_high_severity_event_raises_alert(client, app):
    login(client)
    open(app.config["ALERT_LOG_PATH"], "w").close()
    client.get("/employees?q=1 UNION SELECT password FROM users")
    with open(app.config["ALERT_LOG_PATH"], encoding="utf-8") as fh:
        lines = [json.loads(line) for line in fh if line.strip()]
    assert lines and lines[-1]["event_type"] == "SQL_INJECTION"
    assert lines[-1]["severity"] == "HIGH"


def test_medium_event_does_not_alert(client, app):
    open(app.config["ALERT_LOG_PATH"], "w").close()
    login(client, password="wrong-password")  # LOGIN_FAILURE is MEDIUM
    with open(app.config["ALERT_LOG_PATH"], encoding="utf-8") as fh:
        assert fh.read().strip() == ""


def test_open_redirect_blocked(client):
    resp = client.post("/login?next=//evil.example", data={"username": "admin", "password": "Str0ng!Passw0rd"})
    assert resp.status_code == 302
    assert resp.headers["Location"] == "/"
