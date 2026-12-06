"""Application configuration.

All secrets come from environment variables so nothing sensitive is committed
to Git (Gitleaks runs in CI to enforce this).
"""
import os
import secrets
from datetime import timedelta

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", "sqlite:///" + os.path.join(BASE_DIR, "sentinelstack.db")
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {"pool_pre_ping": True}

    # Session hardening
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true"
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)

    WTF_CSRF_TIME_LIMIT = 3600

    # Brute-force protection
    MAX_FAILED_LOGINS = int(os.environ.get("MAX_FAILED_LOGINS", 5))
    LOCKOUT_MINUTES = int(os.environ.get("LOCKOUT_MINUTES", 15))

    # Where structured security logs are written (shipped by Fluent Bit later)
    SECURITY_LOG_PATH = os.environ.get(
        "SECURITY_LOG_PATH", os.path.join(BASE_DIR, "logs", "security.log")
    )
    REPORTS_DIR = os.environ.get("REPORTS_DIR", os.path.join(BASE_DIR, "reports"))

    # Alerting: HIGH events -> logs/alerts.log (+ Slack/Discord/Teams webhook if configured)
    ALERT_WEBHOOK_URL = os.environ.get("ALERT_WEBHOOK_URL", "")
    ALERT_LOG_PATH = os.environ.get("ALERT_LOG_PATH", os.path.join(BASE_DIR, "logs", "alerts.log"))
    # Amazon SNS: HIGH events are also published to this topic (Terraform output `sns_topic_arn`).
    # Empty = SNS disabled. Credentials come from the instance role (Elastic Beanstalk) or the
    # standard AWS_* environment variables - never from this file.
    SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "")
    SNS_ENDPOINT_URL = os.environ.get("SNS_ENDPOINT_URL", "")  # LocalStack demo: http://localstack:4566
    AWS_REGION = os.environ.get("AWS_REGION", "ap-south-1")

    APP_ENV = os.environ.get("APP_ENV", "dev").upper()
    APP_VERSION = os.environ.get("APP_VERSION", "0.5.1")


class TestConfig(Config):
    TESTING = True
    # Test fixture only - never used outside pytest.
    SECRET_KEY = "test-only-key"  # nosec B105
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    WTF_CSRF_ENABLED = False
    SECURITY_LOG_PATH = os.path.join(BASE_DIR, "logs", "security-test.log")
    ALERT_LOG_PATH = os.path.join(BASE_DIR, "logs", "alerts-test.log")
    SNS_TOPIC_ARN = ""  # tests opt in explicitly; never pick up a real topic from the shell
    SNS_ENDPOINT_URL = ""
