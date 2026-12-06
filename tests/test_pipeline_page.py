"""Pipeline page: promotion-gate matrix and E7 overhead card, with and without report files."""
import json
from datetime import date

import pytest
import yaml

from app import gates

from .conftest import login
from .test_gates import DEMO_SUMMARY, POLICY_PATH

OVERHEAD = {
    "workflow": "devsecops.yml",
    "runs_analysed": 8,
    "generated_at": "2026-12-07T00:00:00+00:00",
    "window": {"from": "2026-10-06T19:02:53Z", "to": "2026-10-06T20:28:03Z"},
    "summary": {
        "total_runner_min": {"mean": 5.81, "median": 5.74},
        "baseline_runner_min": {"mean": 0.99, "median": 0.97},
        "security_runner_min": {"mean": 4.82, "median": 4.78},
        "security_share_pct": {"mean": 82.92, "median": 83.3},
        "wall_clock_min": {"mean": 5.04, "median": 5.0},
        "execution_span_min": {"mean": 4.99, "median": 4.96},
        "baseline_critical_path_min": {"mean": 0.99, "median": 0.97},
        "wall_clock_overhead_pct": {"mean": 407.8, "median": 401.81},
    },
    "per_job": [
        {"name": "4 · Unit & security tests", "category": "baseline", "mean_s": 32.0, "mean_security_s": 0.0},
        {"name": "5 · Docker build, Trivy & SBOM", "category": "mixed", "mean_s": 83.5, "mean_security_s": 55.9},
        {"name": "6 · DAST (OWASP ZAP) + SQLMap", "category": "security", "mean_s": 166.9, "mean_security_s": 166.9},
    ],
}


@pytest.fixture()
def reports(app, tmp_path):
    app.config["REPORTS_DIR"] = str(tmp_path)
    return tmp_path


def write(reports, name, data):
    (reports / name).write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")


def promotion_report(summary=DEMO_SUMMARY, **policy_overrides):
    with open(POLICY_PATH, encoding="utf-8") as fh:
        policy = {**yaml.safe_load(fh), "risk_acceptances": [], **policy_overrides}
    return {**gates.evaluate(policy, summary, today=date(2026, 12, 7)), "policy_file": "policy/security-gates.yml"}


def page(client):
    login(client)
    response = client.get("/pipeline")
    assert response.status_code == 200
    return response.get_data(as_text=True)


def test_pipeline_page_without_any_reports(client, reports):
    html = page(client)
    assert "No promotion decision yet" in html
    assert "No overhead measurement yet" in html
    assert "Docker Compose (local)" in html and "Amazon EKS · Terraform + Kustomize" in html
    assert "AWS Elastic Beanstalk + CloudFront · Terraform" in html and "AWS EC2 · Terraform" in html


def test_pipeline_page_shows_promotion_matrix_and_e7(client, reports):
    write(reports, "summary.json", DEMO_SUMMARY)
    write(reports, "promotion.json", promotion_report())
    write(reports, "overhead.json", OVERHEAD)
    html = page(client)
    assert html.count('class="gate-env d-allow"') == 3 and html.count('class="gate-env d-block"') == 1
    assert "Image HIGH CVEs (Trivy): 44 found, limit 0; no valid risk acceptance on file" in html
    assert 'gate-block">' in html and '<span class="env-gate">gate · block</span>' in html
    assert "policy/security-gates.yml · v1.0.0" in html
    assert "82.9%" in html and "+408%" in html and "8 successful runs" in html
    assert 'data-width="100"' in html  # slowest job (DAST) is the full-width bar


def test_pipeline_page_shows_warnings_for_accepted_risk(client, reports):
    acceptance = {"id": "RA-1", "gate": "trivy_high", "justification": "No fix upstream",
                  "approved_by": "Security lead", "expires": "2027-01-31"}
    write(reports, "promotion.json", promotion_report(risk_acceptances=[acceptance]))
    html = page(client)
    assert 'class="gate-env d-warn"' in html
    assert "accepted under RA-1" in html
    assert 'class="gchip g-accepted"' in html


@pytest.mark.parametrize("promotion,overhead", [
    ("{not json", "[1, 2"),
    ([], {"summary": "nope"}),
    ({"environments": [{"decision": "maybe"}]}, {"summary": {"security_share_pct": {"mean": 50}}}),
])
def test_pipeline_page_ignores_malformed_reports(client, reports, promotion, overhead):
    write(reports, "promotion.json", promotion)
    write(reports, "overhead.json", overhead)
    html = page(client)
    assert "No promotion decision yet" in html and "No overhead measurement yet" in html


def test_pipeline_page_escapes_report_text(client, reports):
    report = promotion_report()
    report["environments"][3]["reasons"] = ['<script>alert("x")</script>']
    report["environments"][3]["gates"][0]["status"] = '"><img src=x onerror=alert(1)>'
    write(reports, "promotion.json", report)
    html = page(client)
    assert '<script>alert("x")</script>' not in html
    assert "&lt;script&gt;" in html
    assert "onerror=alert(1)>" not in html  # unknown statuses are normalised, never rendered as markup
    assert 'class="gchip g-unknown"' in html


def test_dashboard_still_renders_with_promotion_data(client, reports):
    write(reports, "promotion.json", promotion_report())
    login(client)
    assert client.get("/").status_code == 200
