"""Reads the DevSecOps pipeline reports rendered by the Pipeline page.

The CI pipeline (and `scripts/run_security_scans.sh` locally) writes raw tool
reports into reports/; the summarizer condenses them to reports/summary.json.
On top of that:
  reports/promotion.json  release decision per environment (scripts/gate_check.py)
  reports/overhead.json   E7 security-overhead measurement (scripts/measure_pipeline_overhead.py)
Each file is optional: the page degrades gracefully when one is missing or unreadable.
"""
import json
import os
from datetime import datetime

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
    {"key": "dev", "name": "DEV", "target": "Docker Compose (local)", "status": "running"},
    {"key": "qa", "name": "QA", "target": "AWS EC2 · Terraform", "status": "IaC validated"},
    {"key": "preprod", "name": "PRE-PROD", "target": "AWS Elastic Beanstalk + CloudFront · Terraform", "status": "IaC validated"},
    {"key": "prod", "name": "PROD", "target": "Amazon EKS · Terraform + Kustomize", "status": "IaC validated"},
]

DECISIONS = ("allow", "warn", "block")
GATE_STATUSES = ("pass", "warn", "block", "accepted")
OVERHEAD_STATS = (
    "total_runner_min", "baseline_runner_min", "security_runner_min", "security_share_pct",
    "wall_clock_min", "execution_span_min", "baseline_critical_path_min", "wall_clock_overhead_pct",
)


def _read_report(name):
    """Parsed JSON object from reports/<name>, or None if absent or unreadable."""
    path = os.path.join(current_app.config["REPORTS_DIR"], name)
    if not os.path.exists(path):
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        current_app.logger.warning("Ignoring unreadable report %s: %s", name, exc)
        return None
    return data if isinstance(data, dict) else None


def _when(value):
    """ISO-8601 timestamp as '06 Dec 2026, 20:22 UTC'; other text is passed through."""
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).strftime("%d %b %Y, %H:%M UTC")
    except ValueError:
        return _text(value)


def _number(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _text(value):
    return str(value) if value is not None else ""


def _gate_cell(result):
    status = result.get("status") if result.get("status") in GATE_STATUSES else "unknown"
    return {"status": status, "reason": _text(result.get("reason")), "max": _number(result.get("max")),
            "action": _text(result.get("action")), "missing": bool(result.get("missing"))}


def _environment(env):
    return {
        "key": _text(env.get("key")),
        "label": _text(env.get("label") or env.get("key")).upper(),
        "decision": env["decision"],
        "reasons": [_text(r) for r in env.get("reasons") or []],
        "warnings": [_text(w) for w in env.get("warnings") or []],
        "blocked_upstream": _text(env.get("blocked_upstream")),
        "gates": [g for g in env.get("gates") or [] if isinstance(g, dict)],
    }


def load_promotion():
    """Promotion matrix (gates x environments) from reports/promotion.json, or None."""
    data = _read_report("promotion.json")
    if not data:
        return None
    envs = [_environment(e) for e in data.get("environments") or []
            if isinstance(e, dict) and e.get("decision") in DECISIONS]
    if not envs:
        return None
    rows = []
    for index, gate in enumerate(envs[0]["gates"]):
        cells = [_gate_cell(env["gates"][index]) if index < len(env["gates"]) else _gate_cell({}) for env in envs]
        rows.append({"label": _text(gate.get("label") or gate.get("gate")), "value": _number(gate.get("value")),
                     "cells": cells})
    totals = data.get("totals") if isinstance(data.get("totals"), dict) else {}
    return {
        "policy_version": _text(data.get("policy_version")),
        "policy_file": _text(data.get("policy_file")) or "policy/security-gates.yml",
        "generated_at": _when(data.get("generated_at")),
        "summary_generated_at": _text(data.get("summary_generated_at")),
        "environments": envs,
        "rows": rows,
        "totals": {d: _number(totals.get(d)) or 0 for d in DECISIONS},
    }


def load_overhead():
    """E7 overhead statistics from reports/overhead.json, or None."""
    data = _read_report("overhead.json")
    summary = data.get("summary") if data else None
    if not isinstance(summary, dict):
        return None
    stats = {}
    for key in OVERHEAD_STATS:
        stat = summary.get(key) if isinstance(summary.get(key), dict) else {}
        stats[key] = {"mean": _number(stat.get("mean")), "median": _number(stat.get("median"))}
    # Every figure the card prints must be present; the wall-clock overhead tile is optional.
    required = [stats[key][field] for key in OVERHEAD_STATS if key != "wall_clock_overhead_pct"
                for field in ("mean", "median")]
    if any(value is None for value in required):
        return None
    return {**_overhead_meta(data), "stats": stats, "jobs": _overhead_jobs(data.get("per_job"))}


def _overhead_jobs(per_job):
    """Per-job mean durations with bar widths (baseline / security part, % of the slowest job)."""
    jobs = [j for j in per_job or [] if isinstance(j, dict) and _number(j.get("mean_s")) is not None]
    longest = max((j["mean_s"] for j in jobs), default=0) or 1
    result = []
    for j in jobs:
        security = min(_number(j.get("mean_security_s")) or 0, j["mean_s"])
        result.append({
            "name": _text(j.get("name")), "category": _text(j.get("category")), "mean_s": j["mean_s"],
            "base_pct": round((j["mean_s"] - security) / longest * 100), "sec_pct": round(security / longest * 100),
        })
    return result


def _overhead_meta(data):
    window = data.get("window") if isinstance(data.get("window"), dict) else {}
    return {"runs": _number(data.get("runs_analysed")), "workflow": _text(data.get("workflow")),
            "generated_at": _when(data.get("generated_at")), "window_from": _text(window.get("from")),
            "window_to": _text(window.get("to"))}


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
    promotion = load_promotion()
    decisions = {env["key"]: env["decision"] for env in promotion["environments"]} if promotion else {}
    summary["environments"] = [{**env, "gate": decisions.get(env["key"])} for env in ENVIRONMENTS]
    summary["promotion"] = promotion
    summary["overhead"] = load_overhead()
    return summary
