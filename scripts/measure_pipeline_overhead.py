#!/usr/bin/env python3
"""Experiment E7: CI/CD execution-time overhead of the security gates, from real GitHub Actions runs.

Usage:
    python scripts/measure_pipeline_overhead.py [--runs 10] [--workflow devsecops.yml]
                                                [--repo OWNER/NAME] [--branch BRANCH]
                                                [--out reports/overhead.json]

Needs an authenticated GitHub CLI (`gh auth status`). Fetches the last N successful runs
of the DevSecOps workflow and their jobs/steps, then splits runner time into:

    baseline  what a plain CI/CD pipeline would run anyway: checkout, unit tests, docker build
    security  what the security layer adds: Gitleaks, Bandit/SAST, pip-audit/SCA, Trivy,
              SBOM, ZAP/SQLMap DAST, Dependency-Check and the policy gate
    deploy    promote-* jobs (present in both pipelines, excluded from the comparison)

The "Docker build, Trivy & SBOM" job mixes both, so it is split step by step: the image
build (plus job set-up/checkout) is baseline; Trivy, Syft and the image hand-off to DAST
(docker save + artifact upload) are security.

Wall-clock overhead compares the measured execution span (first job start -> last
non-deploy job end) with an estimated baseline-only critical path (longest baseline-only
job + baseline steps of the mixed job). That estimate ignores queue gaps between jobs, so
the wall-clock overhead percentage is a slight over-estimate.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import statistics
import subprocess  # nosec B404 - runs the local `gh` CLI with a fixed argument list, no shell
import sys
from datetime import datetime, timezone

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DEFAULT_OUT = os.path.join(ROOT, "reports", "overhead.json")
SCHEMA = "sentinelstack.overhead/v1"

BASELINE, SECURITY, DEPLOY, MIXED = "baseline", "security", "deploy", "mixed"

# First match wins; matched against the lower-cased job name.
JOB_RULES = (
    (r"\bpromote\b", DEPLOY),
    (r"promotion gates|policy", SECURITY),
    (r"docker build.*(trivy|sbom)", MIXED),
    (r"gitleaks|secret", SECURITY),
    (r"\bsast\b|bandit|sonar", SECURITY),
    (r"pip-audit|dependency|\bsca\b|owasp", SECURITY),
    (r"\bdast\b|\bzap\b|sqlmap", SECURITY),
    (r"trivy|sbom|syft", SECURITY),
    (r"test|pytest|build|lint", BASELINE),
)
# Inside a mixed job, these steps are security work; everything else is baseline.
SECURITY_STEP_PATTERN = r"trivy|sbom|syft|grype|docker save|upload-artifact"

SUMMARY_KEYS = (
    ("total_runner_min", "Total runner-minutes per run"),
    ("baseline_runner_min", "Baseline runner-minutes"),
    ("security_runner_min", "Security runner-minutes"),
    ("security_share_pct", "Security share of runner time (%)"),
    ("wall_clock_min", "Wall-clock run duration (min)"),
    ("execution_span_min", "Execution span, first job start to last scan job end (min)"),
    ("baseline_critical_path_min", "Baseline-only critical path, estimated (min)"),
    ("wall_clock_overhead_pct", "Wall-clock overhead vs baseline-only path (%)"),
)


class GhError(RuntimeError):
    """The GitHub CLI is missing or a `gh api` call failed."""


# --------------------------------------------------------------------------- pure helpers
def classify_job(name: str) -> str:
    lowered = name.lower()
    for pattern, category in JOB_RULES:
        if re.search(pattern, lowered):
            return category
    return BASELINE  # conservative: unknown work is never counted as security overhead


def _ts(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _seconds(start: str | None, end: str | None) -> float:
    begin, finish = _ts(start), _ts(end)
    if begin is None or finish is None:
        return 0.0
    return max((finish - begin).total_seconds(), 0.0)


def split_job(job: dict) -> dict:
    """Duration of one job split into baseline / security / deploy seconds."""
    duration = _seconds(job.get("started_at"), job.get("completed_at"))
    category = classify_job(job.get("name", ""))
    result = {"name": job.get("name", ""), "category": category, "duration_s": duration,
              BASELINE: 0.0, SECURITY: 0.0, DEPLOY: 0.0}
    if category != MIXED:
        return {**result, category: duration}
    security = sum(
        _seconds(step.get("started_at"), step.get("completed_at"))
        for step in job.get("steps") or []
        if re.search(SECURITY_STEP_PATTERN, step.get("name", "").lower())
    )
    security = min(security, duration)
    return {**result, SECURITY: security, BASELINE: duration - security}


def run_metrics(run: dict, jobs: list) -> dict | None:
    """Per-run E7 metrics, or None when the run has no timed jobs."""
    timed = [job for job in jobs if job.get("started_at") and job.get("completed_at")]
    if not timed:
        return None
    parts = [split_job(job) for job in timed]
    scan_jobs = [job for job, part in zip(timed, parts) if part["category"] != DEPLOY]
    total = sum(p["duration_s"] for p in parts)
    baseline = sum(p[BASELINE] for p in parts)
    security = sum(p[SECURITY] for p in parts)
    last_end = max(_ts(job["completed_at"]) for job in timed)
    run_start = _ts(run.get("run_started_at") or run.get("created_at"))
    span = 0.0
    if scan_jobs:
        span = (max(_ts(j["completed_at"]) for j in scan_jobs) - min(_ts(j["started_at"]) for j in scan_jobs)).total_seconds()
    critical_path = max([p["duration_s"] for p in parts if p["category"] == BASELINE] or [0.0]) + sum(
        p[BASELINE] for p in parts if p["category"] == MIXED
    )
    return {
        "id": run.get("id"),
        "branch": run.get("head_branch"),
        "event": run.get("event"),
        "started_at": run.get("run_started_at"),
        "total_runner_min": total / 60,
        "baseline_runner_min": baseline / 60,
        "security_runner_min": security / 60,
        "deploy_runner_min": sum(p[DEPLOY] for p in parts) / 60,
        "security_share_pct": 100 * security / total if total else 0.0,
        "wall_clock_min": (last_end - run_start).total_seconds() / 60 if run_start else span / 60,
        "execution_span_min": span / 60,
        "baseline_critical_path_min": critical_path / 60,
        "wall_clock_overhead_pct": 100 * (span - critical_path) / critical_path if critical_path else None,
        "jobs": [{"name": p["name"], "category": p["category"], "duration_s": p["duration_s"],
                  "security_s": p[SECURITY], "baseline_s": p[BASELINE]} for p in parts],
    }


def _rounded(run: dict) -> dict:
    """A run's metrics for the JSON report: floats rounded, per-job detail dropped."""
    return {key: round(value, 2) if isinstance(value, float) else value
            for key, value in run.items() if key != "jobs"}


def _stat(values: list) -> dict:
    present = [v for v in values if v is not None]
    if not present:
        return {"mean": None, "median": None}
    return {"mean": round(statistics.mean(present), 2), "median": round(statistics.median(present), 2)}


def aggregate(runs: list) -> dict:
    summary = {key: _stat([run[key] for run in runs]) for key, _label in SUMMARY_KEYS}
    per_job = {}
    for run in runs:
        for job in run["jobs"]:
            entry = per_job.setdefault(job["name"], {"category": job["category"], "durations": [], "security": []})
            entry["durations"].append(job["duration_s"])
            entry["security"].append(job["security_s"])
    jobs = [
        {"name": name, "category": entry["category"], "runs": len(entry["durations"]),
         "mean_s": round(statistics.mean(entry["durations"]), 1),
         "median_s": round(statistics.median(entry["durations"]), 1),
         "mean_security_s": round(statistics.mean(entry["security"]), 1)}
        for name, entry in per_job.items()
    ]
    return {"summary": summary, "per_job": sorted(jobs, key=lambda job: job["name"])}


def _fmt(value) -> str:
    return "n/a" if value is None else f"{value:.2f}"


def render_markdown(report: dict) -> str:
    lines = [
        f"### E7 - security overhead over {report['runs_analysed']} successful runs of {report['workflow']}",
        "",
        "| Metric | Mean | Median |",
        "|---|---:|---:|",
    ]
    for key, label in SUMMARY_KEYS:
        stat = report["summary"][key]
        lines.append(f"| {label} | {_fmt(stat['mean'])} | {_fmt(stat['median'])} |")
    lines += ["", "| Job | Category | Mean (s) | Median (s) |", "|---|---|---:|---:|"]
    for job in report["per_job"]:
        lines.append(f"| {job['name']} | {job['category']} | {job['mean_s']:.1f} | {job['median_s']:.1f} |")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- GitHub access
def gh_api(path: str) -> dict:
    gh = shutil.which("gh")
    if gh is None:
        raise GhError("GitHub CLI `gh` not found - install it and run `gh auth login`")
    try:
        completed = subprocess.run(  # nosec B603 - fixed argv to the gh CLI, no shell involved
            [gh, "api", "-H", "Accept: application/vnd.github+json", path],
            cwd=ROOT, capture_output=True, text=True, timeout=60, check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise GhError(f"gh api {path} timed out") from exc
    if completed.returncode != 0:
        raise GhError(f"gh api {path} failed: {completed.stderr.strip() or completed.stdout.strip()}")
    return json.loads(completed.stdout)


def fetch_runs(repo: str, workflow: str, count: int, branch: str | None) -> list:
    query = f"status=success&per_page={min(max(count, 1), 100)}" + (f"&branch={branch}" if branch else "")
    data = gh_api(f"repos/{repo}/actions/workflows/{workflow}/runs?{query}")
    return data.get("workflow_runs", [])[:count]


def fetch_jobs(repo: str, run_id: int) -> list:
    return gh_api(f"repos/{repo}/actions/runs/{run_id}/jobs?per_page=100").get("jobs", [])


def measure(repo: str, workflow: str, count: int, branch: str | None) -> dict:
    runs = []
    for run in fetch_runs(repo, workflow, count, branch):
        metrics = run_metrics(run, fetch_jobs(repo, run["id"]))
        if metrics:
            runs.append(metrics)
    if not runs:
        raise GhError(f"no successful runs with timed jobs found for {workflow}")
    return {
        "schema": SCHEMA,
        "experiment": "E7 - baseline vs security-enabled CI/CD execution time",
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "workflow": workflow,
        "runs_requested": count,
        "runs_analysed": len(runs),
        "window": {"from": min(r["started_at"] for r in runs), "to": max(r["started_at"] for r in runs)},
        "method": {
            "source": "GitHub Actions REST API (gh api): successful workflow runs, their jobs and step timings",
            "baseline": "checkout, unit tests, docker build (and job set-up) - work a plain CI/CD pipeline runs anyway",
            "security": "Gitleaks, Bandit/SAST, pip-audit/SCA, Trivy, Syft SBOM, image hand-off to DAST, ZAP + SQLMap, "
                        "Dependency-Check, promotion policy gate",
            "mixed_job_split": "steps matching '" + SECURITY_STEP_PATTERN + "' count as security, the rest as baseline",
            "wall_clock_overhead": "(execution span - estimated baseline-only critical path) / baseline critical path; "
                                   "queue gaps between jobs are not in the baseline estimate, so this slightly over-states overhead",
        },
        **aggregate(runs),
        "runs": [_rounded(run) for run in runs],
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="E7: measure the CI/CD time overhead of the security gates.")
    parser.add_argument("--runs", type=int, default=10, help="successful runs to analyse (default 10)")
    parser.add_argument("--workflow", default="devsecops.yml", help="workflow file name or id")
    parser.add_argument("--repo", default="{owner}/{repo}", help="OWNER/NAME (default: this checkout's GitHub remote)")
    parser.add_argument("--branch", help="only runs of this branch")
    parser.add_argument("--out", default=DEFAULT_OUT, help="where to write the JSON report")
    args = parser.parse_args(argv)
    try:
        report = measure(args.repo, args.workflow, args.runs, args.branch)
    except GhError as exc:
        print(f"measure_pipeline_overhead: {exc}", file=sys.stderr)
        return 1
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
        fh.write("\n")
    sys.stdout.write(render_markdown(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
