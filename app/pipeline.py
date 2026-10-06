"""Reads the DevSecOps pipeline summary produced by scripts/summarize_reports.py.

The CI pipeline (and `scripts/run_security_scans.sh` locally) writes raw tool
reports into reports/; the summarizer condenses them to reports/summary.json,
which the Pipeline page renders.
"""
import json
import os

from flask import current_app

DEFAULT_STAGES = [
    {"key": "gitleaks", "name": "Secret Scan", "tool": "Gitleaks", "status": "pending"},
    {"key": "bandit", "name": "SAST", "tool": "Bandit / SonarQube", "status": "pending"},
    {"key": "pip_audit", "name": "Dependency Scan (SCA)", "tool": "pip-audit / OWASP DC", "status": "pending"},
    {"key": "tests", "name": "Unit Tests", "tool": "pytest", "status": "pending"},
    {"key": "docker", "name": "Docker Build", "tool": "Docker", "status": "pending"},
    {"key": "trivy", "name": "Container Scan", "tool": "Trivy", "status": "pending"},
    {"key": "sbom", "name": "SBOM", "tool": "Syft", "status": "pending"},
    {"key": "zap", "name": "DAST", "tool": "OWASP ZAP", "status": "pending"},
    {"key": "sqlmap", "name": "SQLi Attack Test", "tool": "SQLMap", "status": "pending"},
]

ENVIRONMENTS = [
    {"name": "DEV", "target": "Docker Compose (local)", "status": "deployed"},
    {"name": "QA", "target": "AWS EC2 · Terraform (validated)", "status": "IaC ready"},
    {"name": "PRE-PROD", "target": "Amazon EKS (Terraform)", "status": "planned"},
    {"name": "PROD", "target": "Amazon EKS (Terraform)", "status": "planned"},
]


def load_pipeline_summary():
    path = os.path.join(current_app.config["REPORTS_DIR"], "summary.json")
    summary = {"stages": DEFAULT_STAGES, "environments": ENVIRONMENTS, "generated_at": None, "totals": {}}
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        by_key = {s["key"]: s for s in data.get("stages", [])}
        summary["stages"] = [{**stage, **by_key.get(stage["key"], {})} for stage in DEFAULT_STAGES]
        summary["generated_at"] = data.get("generated_at")
        summary["totals"] = data.get("totals", {})
    return summary
