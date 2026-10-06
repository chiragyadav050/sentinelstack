"""Seed demo data: an admin user, sample employees and 12h of historical security events.

Usage:  SEED_ADMIN_PASSWORD='...' python scripts/seed.py
If SEED_ADMIN_PASSWORD is not set, a random password is generated and printed once.
All IPs are from RFC 5737 documentation ranges - no real hosts.
"""
import os
import random
import secrets
import sys
from datetime import datetime, timedelta

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app import create_app  # noqa: E402
from app.extensions import db  # noqa: E402
from app.models import Employee, SecurityEvent, User  # noqa: E402

EMPLOYEES = [
    ("Aarav Sharma", "Engineering", "Backend Engineer", "Active"),
    ("Diya Mehta", "Security", "Security Analyst", "Active"),
    ("Rohan Verma", "DevOps", "Site Reliability Engineer", "Active"),
    ("Ishita Rao", "Engineering", "Frontend Engineer", "Active"),
    ("Kabir Singh", "Finance", "Financial Analyst", "On Leave"),
    ("Ananya Iyer", "HR", "HR Business Partner", "Active"),
    ("Vivaan Gupta", "Sales", "Account Executive", "Active"),
    ("Meera Nair", "Support", "Support Lead", "Active"),
    ("Arjun Kapoor", "DevOps", "Cloud Engineer", "Active"),
    ("Saanvi Joshi", "Security", "SOC Engineer", "Active"),
    ("Reyansh Malhotra", "Engineering", "QA Automation Engineer", "Inactive"),
    ("Tara Bhatia", "Engineering", "Data Engineer", "Active"),
    ("Neel Chopra", "Sales", "Sales Manager", "Active"),
    ("Pooja Desai", "Finance", "Controller", "Active"),
]

ATTACK_IPS = ["203.0.113.45", "198.51.100.23", "203.0.113.77", "192.0.2.150", "198.51.100.9"]
PAYLOADS = {
    "SQL_INJECTION": ["q=' OR 1=1 --", "q=1 UNION SELECT username,password_hash FROM users", "id=1; DROP TABLE users ", "q=' AND SLEEP(5)--"],
    "XSS": ["q=<script>alert(document.cookie)</script>", "name=<img src=x onerror=alert(1)>"],
    "PATH_TRAVERSAL": ["file=../../../../etc/passwd"],
}


def seed_events():
    now = datetime.utcnow()
    rng = random.Random(42)
    events = []
    for hour in range(12):
        base = now - timedelta(hours=11 - hour)
        # Attack wave peaks mid-window to make the timeline realistic.
        n_attacks = rng.randint(0, 3) + (5 if hour in (6, 7) else 0)
        n_logins = rng.randint(1, 4) + (6 if hour == 8 else 0)
        for _ in range(n_attacks):
            kind = rng.choices(list(PAYLOADS), weights=[6, 3, 1])[0]
            events.append(SecurityEvent(
                event_type=kind, severity="HIGH" if kind != "XSS" else "MEDIUM",
                source_ip=rng.choice(ATTACK_IPS), path=rng.choice(["/employees", "/login", "/api/v1/employees"]),
                detail="payload=" + rng.choice(PAYLOADS[kind]), blocked=True,
                timestamp=base - timedelta(minutes=rng.randint(0, 59)),
            ))
        for _ in range(n_logins):
            events.append(SecurityEvent(
                event_type="LOGIN_FAILURE", severity="MEDIUM", source_ip=rng.choice(ATTACK_IPS),
                username=rng.choice(["administrator", "root", "test", "diya.mehta"]), path="/login",
                detail="Invalid credentials", timestamp=base - timedelta(minutes=rng.randint(0, 59)),
            ))
    events.append(SecurityEvent(event_type="ACCOUNT_LOCKOUT", severity="HIGH", source_ip="203.0.113.45", username="administrator",
                                path="/login", detail="Login attempted while locked out", blocked=True,
                                timestamp=now - timedelta(hours=3, minutes=12)))
    return events


def main():
    app = create_app()
    with app.app_context():
        db.drop_all()
        db.create_all()

        password = os.environ.get("SEED_ADMIN_PASSWORD") or secrets.token_urlsafe(12)
        admin = User(username="admin", email="admin@sentinel.example.com", role="admin")
        admin.set_password(password)
        analyst = User(username="analyst", email="analyst@sentinel.example.com", role="user")
        analyst.set_password(secrets.token_urlsafe(12))
        db.session.add_all([admin, analyst])

        now = datetime.utcnow()
        for i, (name, dept, role, status) in enumerate(EMPLOYEES):
            email = name.lower().replace(" ", ".") + "@sentinel.example.com"
            db.session.add(Employee(name=name, email=email, department=dept, role=role, status=status,
                                    created_at=now - timedelta(days=len(EMPLOYEES) - i)))
        db.session.add_all(seed_events())
        db.session.commit()

        print(f"Seeded {len(EMPLOYEES)} employees and {SecurityEvent.query.count()} security events.")
        if not os.environ.get("SEED_ADMIN_PASSWORD"):
            print(f"Admin login -> username: admin  password: {password}")


if __name__ == "__main__":
    main()
