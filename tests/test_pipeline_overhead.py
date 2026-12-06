"""E7 overhead measurement (scripts/measure_pipeline_overhead.py) on synthetic GitHub API data."""
import importlib.util
import json
import os

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_spec = importlib.util.spec_from_file_location(
    "script_measure_pipeline_overhead", os.path.join(ROOT, "scripts", "measure_pipeline_overhead.py"))
overhead = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(overhead)


def ts(seconds):
    return f"2026-10-06T20:{seconds // 60:02d}:{seconds % 60:02d}Z"


def job(name, start, end, steps=()):
    return {"name": name, "started_at": ts(start), "completed_at": ts(end),
            "steps": [{"name": n, "started_at": ts(s), "completed_at": ts(e)} for n, s, e in steps]}


RUN = {"id": 1, "head_branch": "main", "event": "push", "run_started_at": ts(0)}
JOBS = [
    job("1 · Secret detection (Gitleaks)", 5, 15),
    job("2 · SAST (Bandit + SonarQube)", 5, 35),
    job("4 · Unit & security tests", 5, 35),
    job("5 · Docker build, Trivy & SBOM", 40, 100, steps=[
        ("Set up job", 40, 42), ("Build image", 42, 60), ("Trivy - report all severities", 60, 80),
        ("SBOM (Syft, CycloneDX)", 80, 90), ("Run docker save $IMAGE | gzip", 90, 95),
        ("Run actions/upload-artifact@v4", 95, 100)]),
    job("6 · DAST (OWASP ZAP) + SQLMap", 105, 225),
    job("Promote → DEV", 230, 240),
    {"name": "queued job", "started_at": None, "completed_at": None},
]


@pytest.mark.parametrize("name,category", [
    ("1 · Secret detection (Gitleaks)", "security"),
    ("2 · SAST (Bandit + SonarQube)", "security"),
    ("3 · Dependency scan (pip-audit)", "security"),
    ("3b · OWASP Dependency-Check (runs when NVD_API_KEY is set)", "security"),
    ("4 · Unit & security tests", "baseline"),
    ("5 · Docker build, Trivy & SBOM", "mixed"),
    ("6 · DAST (OWASP ZAP) + SQLMap", "security"),
    ("7 · Promotion gates (policy-as-code)", "security"),
    ("Promote → PROD", "deploy"),
    ("something new", "baseline"),
])
def test_classify_job(name, category):
    assert overhead.classify_job(name) == category


def test_mixed_job_is_split_per_step():
    part = overhead.split_job(JOBS[3])
    assert part["duration_s"] == 60
    assert part["security"] == 40 and part["baseline"] == 20  # trivy 20 + sbom 10 + save 5 + upload 5


def test_run_metrics():
    m = overhead.run_metrics(RUN, JOBS)
    assert m["total_runner_min"] == pytest.approx((10 + 30 + 30 + 60 + 120 + 10) / 60)
    assert m["security_runner_min"] == pytest.approx((10 + 30 + 40 + 120) / 60)
    assert m["baseline_runner_min"] == pytest.approx((30 + 20) / 60)
    assert m["deploy_runner_min"] == pytest.approx(10 / 60)
    assert m["wall_clock_min"] == pytest.approx(240 / 60)
    assert m["execution_span_min"] == pytest.approx(220 / 60)       # 5s .. 225s, deploy excluded
    assert m["baseline_critical_path_min"] == pytest.approx(50 / 60)  # tests 30 + build 20
    assert m["wall_clock_overhead_pct"] == pytest.approx(100 * (220 - 50) / 50)
    assert m["security_share_pct"] == pytest.approx(100 * 200 / 260)


def test_run_without_timed_jobs_is_skipped():
    assert overhead.run_metrics(RUN, [{"name": "x", "started_at": None, "completed_at": None}]) is None


def test_measure_aggregates_runs_and_main_writes_report(tmp_path, monkeypatch, capsys):
    second = [job("4 · Unit & security tests", 0, 60), job("6 · DAST (OWASP ZAP) + SQLMap", 0, 180)]

    def fake_gh_api(path):
        if "/workflows/" in path:
            assert "status=success" in path and "branch=main" in path
            return {"workflow_runs": [RUN, {**RUN, "id": 2}, {**RUN, "id": 3}]}
        return {"jobs": {"1": JOBS, "2": second, "3": []}[path.split("/runs/")[1].split("/")[0]]}

    monkeypatch.setattr(overhead, "gh_api", fake_gh_api)
    out = tmp_path / "overhead.json"
    assert overhead.main(["--runs", "3", "--branch", "main", "--repo", "o/r", "--out", str(out)]) == 0
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["runs_requested"] == 3 and report["runs_analysed"] == 2
    assert report["summary"]["security_share_pct"]["median"] == pytest.approx((100 * 200 / 260 + 75) / 2, abs=0.01)
    assert {j["name"] for j in report["per_job"]} >= {"4 · Unit & security tests", "Promote → DEV"}
    assert "jobs" not in report["runs"][0]
    assert "| Security share of runner time (%) |" in capsys.readouterr().out


def test_main_reports_gh_failures(tmp_path, monkeypatch, capsys):
    def failing(path):
        raise overhead.GhError("gh api boom failed: HTTP 404")

    monkeypatch.setattr(overhead, "gh_api", failing)
    assert overhead.main(["--out", str(tmp_path / "o.json")]) == 1
    assert "HTTP 404" in capsys.readouterr().err
    assert not (tmp_path / "o.json").exists()


def test_no_successful_runs_is_an_error(monkeypatch):
    monkeypatch.setattr(overhead, "gh_api", lambda path: {"workflow_runs": []})
    with pytest.raises(overhead.GhError, match="no successful runs"):
        overhead.measure("o/r", "devsecops.yml", 5, None)


def test_gh_api_requires_the_cli(monkeypatch):
    monkeypatch.setattr(overhead.shutil, "which", lambda name: None)
    with pytest.raises(overhead.GhError, match="not found"):
        overhead.gh_api("repos/o/r")
