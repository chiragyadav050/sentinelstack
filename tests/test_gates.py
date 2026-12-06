"""Release-gate engine (app/gates.py), its CLI (scripts/gate_check.py) and the real policy file."""
import copy
import importlib.util
import json
import os
from datetime import date

import pytest
import yaml

from app import gates

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
POLICY_PATH = os.path.join(ROOT, "policy", "security-gates.yml")
TODAY = date(2026, 12, 7)

# reports/summary.json as committed for the demo (old format: no structured `counts`).
DEMO_SUMMARY = {
    "generated_at": "07 Oct 2026, 00:13",
    "totals": {"passed": 8, "warning": 1},
    "stages": [
        {"key": "gitleaks", "status": "passed", "findings": 0, "detail": "No secrets in source"},
        {"key": "bandit", "status": "passed", "findings": 0, "detail": "High 0 · Medium 0 · Low 0"},
        {"key": "pip_audit", "status": "passed", "findings": 0, "detail": "23 packages clean"},
        {"key": "tests", "status": "passed", "findings": 0, "detail": "27/27 tests passed"},
        {"key": "docker", "status": "passed", "findings": 0, "detail": "Multi-stage, non-root image"},
        {"key": "trivy", "status": "warning", "findings": 169, "detail": "Crit 0 · High 44 · Med 63 · Low 62"},
        {"key": "sbom", "status": "passed", "findings": 120, "detail": "120 components (CycloneDX)"},
        {"key": "zap", "status": "passed", "findings": 0, "detail": "High 0 · Medium 0 · Low 0 · Info 6"},
        {"key": "sqlmap", "status": "passed", "findings": 0,
         "detail": "No injectable parameters · WAF blocked payloads (HTTP 403)"},
    ],
}


def _load_script(name):
    spec = importlib.util.spec_from_file_location(f"script_{name}", os.path.join(ROOT, "scripts", f"{name}.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gate_check = _load_script("gate_check")


@pytest.fixture()
def real_policy():
    with open(POLICY_PATH, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


@pytest.fixture()
def policy(real_policy):
    """The real rules without any risk acceptances, so adding one (e.g. in a demo) keeps tests green."""
    return {**real_policy, "risk_acceptances": []}


@pytest.fixture()
def policy_file(tmp_path, policy):
    path = tmp_path / "security-gates.yml"
    path.write_text(yaml.safe_dump(policy), encoding="utf-8")
    return str(path)


def summary_with(**overrides):
    """DEMO_SUMMARY with some stages replaced (value None removes the stage)."""
    stages = [s for s in DEMO_SUMMARY["stages"] if s["key"] not in overrides]
    stages += [{"key": key, **stage} for key, stage in overrides.items() if stage is not None]
    return {**DEMO_SUMMARY, "stages": stages}


def by_env(report):
    return {env["key"]: env for env in report["environments"]}


def gate_result(env, gate):
    return next(g for g in env["gates"] if g["gate"] == gate)


def acceptance(**fields):
    base = {"id": "RA-2026-001", "gate": "trivy_high", "justification": "Base-image CVEs without upstream fix",
            "approved_by": "Security lead", "expires": "2026-12-31"}
    return {**base, **fields}


# --------------------------------------------------------------------------- metrics
def test_extract_metrics_parses_legacy_detail_strings():
    metrics = gates.extract_metrics(DEMO_SUMMARY)
    assert metrics["trivy_high"] == {"value": 44, "source": "trivy.detail"}
    assert metrics["trivy_critical"]["value"] == 0
    assert metrics["sast_high"]["value"] == 0 and metrics["sast_medium"]["value"] == 0
    assert metrics["zap_high"]["value"] == 0 and metrics["zap_medium"]["value"] == 0
    assert metrics["secrets"] == {"value": 0, "source": "gitleaks.findings"}
    assert metrics["test_failures"]["value"] == 0
    assert metrics["sqlmap_injectable"]["value"] == 0


def test_extract_metrics_prefers_structured_counts():
    summary = summary_with(trivy={"status": "failed", "findings": 9, "detail": "Crit 0 · High 44",
                                  "counts": {"critical": 2, "high": 7, "medium": 0, "low": 0}})
    metrics = gates.extract_metrics(summary)
    assert metrics["trivy_critical"] == {"value": 2, "source": "trivy.counts.critical"}
    assert metrics["trivy_high"]["value"] == 7


@pytest.mark.parametrize("bad", [True, -1, "many", None, 1.5])
def test_extract_metrics_rejects_non_count_values(bad):
    summary = summary_with(gitleaks={"status": "failed", "findings": bad})
    assert gates.extract_metrics(summary)["secrets"] == {"value": None, "source": None}


def test_extract_metrics_handles_missing_stages_and_garbage():
    assert all(m["value"] is None for m in gates.extract_metrics({"stages": []}).values())
    assert all(m["value"] is None for m in gates.extract_metrics(None).values())
    assert gates.extract_metrics(summary_with(zap={"status": "passed", "detail": "unparseable"}))["zap_high"]["value"] is None
    assert gates.extract_metrics({"stages": [{"key": "tests", "findings": "3"}, "junk"]})["test_failures"]["value"] == 3


# --------------------------------------------------------------------------- real policy
def test_real_policy_is_valid(real_policy):
    assert gates.policy_problems(real_policy) == []


def test_demo_summary_allows_lower_environments_and_blocks_prod(policy):
    report = gates.evaluate(policy, DEMO_SUMMARY, today=TODAY)
    envs = by_env(report)
    assert [envs[k]["decision"] for k in ("dev", "qa", "preprod", "prod")] == ["allow", "allow", "allow", "block"]
    assert envs["prod"]["exit_code"] == 1
    assert envs["prod"]["reasons"] == ["Image HIGH CVEs (Trivy): 44 found, limit 0; no valid risk acceptance on file"]
    assert report["totals"] == {"allow": 3, "warn": 0, "block": 1}
    assert report["promotion_order"] == ["dev", "qa", "preprod", "prod"]
    assert envs["prod"]["promotable"] is False and envs["preprod"]["promotable"] is True


def test_prod_is_the_strictest_environment(policy):
    envs = policy["environments"]
    for gate in gates.GATES:
        prod = envs["prod"]["rules"][gate]
        assert prod["action"] == "block"
        assert prod.get("max", 0) == min(env["rules"][gate].get("max", 0) for env in envs.values())
    assert envs["prod"]["fail_closed"] is True


def test_dev_is_lenient_and_qa_blocks_core_gates(policy):
    dev, qa = policy["environments"]["dev"]["rules"], policy["environments"]["qa"]["rules"]
    assert [g for g, r in dev.items() if r["action"] == "block"] == ["secrets"]
    assert {"secrets", "test_failures", "sca_vulns", "sast_high"} <= {g for g, r in qa.items() if r["action"] == "block"}
    preprod = policy["environments"]["preprod"]["rules"]
    assert all(preprod[g]["action"] == "block" for g in ("trivy_critical", "zap_high", "sqlmap_injectable"))


def test_looser_later_environment_is_rejected(policy):
    loose = copy.deepcopy(policy)
    loose["environments"]["prod"]["rules"]["zap_high"]["action"] = "warn"
    loose["environments"]["prod"]["rules"]["sca_vulns"]["max"] = 5
    loose["environments"]["prod"]["fail_closed"] = False
    problems = gates.policy_problems(loose)
    assert any("prod.zap_high is less strict than preprod.zap_high" in p for p in problems)
    assert any("prod.sca_vulns" in p and "max 5" in p for p in problems)
    assert any("prod: must be fail_closed" in p for p in problems)


def test_risk_acceptance_cannot_loosen_a_hard_block(policy):
    loose = copy.deepcopy(policy)
    loose["environments"]["prod"]["rules"]["secrets"]["risk_acceptable"] = True
    assert any("allows a risk acceptance" in p for p in gates.policy_problems(loose))


@pytest.mark.parametrize("mutate,expected", [
    (lambda p: p["environments"]["qa"]["rules"].pop("secrets"), "qa: no rule for gate 'secrets'"),
    (lambda p: p["environments"]["qa"]["rules"].update(bogus={"action": "block"}), "unknown gate 'bogus'"),
    (lambda p: p["environments"]["dev"]["rules"]["secrets"].update(action="deny"), "dev.secrets: action must be"),
    (lambda p: p["environments"]["dev"]["rules"]["secrets"].update(max=-1), "max must be a non-negative integer"),
    (lambda p: p["environments"]["dev"]["rules"]["secrets"].update(max="0"), "max must be a non-negative integer"),
    (lambda p: p["environments"]["dev"]["rules"]["secrets"].update(risk_acceptable="yes"), "risk_acceptable must be"),
    (lambda p: p["environments"]["dev"].update(fail_closed="no"), "fail_closed must be true or false"),
    (lambda p: p["environments"]["dev"].update(rules=[]), "rules must be a mapping"),
    (lambda p: p["environments"].update(dev="x"), "dev: environment must be a mapping"),
    (lambda p: p["environments"]["dev"]["rules"].update(secrets="block"), "dev.secrets: rule must be a mapping"),
    (lambda p: p.update(promotion_order=["dev", "qa", "prod"]), "'promotion_order' must list every environment"),
    (lambda p: p.update(version=""), "missing policy 'version'"),
    (lambda p: p.update(risk_acceptances=[{"gate": "nope"}]), "unknown gate 'nope'"),
    (lambda p: p.update(risk_acceptances=["text"]), "risk_acceptances[0] must be a mapping"),
    (lambda p: p.update(risk_acceptances={"a": 1}), "risk_acceptances must be a list"),
    (lambda p: p.update(environments={}), "'environments' must be a non-empty mapping"),
])
def test_malformed_policy_is_reported(policy, mutate, expected):
    broken = copy.deepcopy(policy)
    mutate(broken)
    assert any(expected in problem for problem in gates.policy_problems(broken))


def test_non_mapping_policy_is_rejected():
    assert gates.policy_problems(["not", "a", "policy"]) == ["policy must be a mapping"]


def test_promotion_order_falls_back_to_mapping_order(policy):
    unordered = {k: v for k, v in policy.items() if k != "promotion_order"}
    assert gates.promotion_order(unordered) == ["dev", "qa", "preprod", "prod"]


# --------------------------------------------------------------------------- decisions
def test_clean_summary_allows_every_environment(policy):
    clean = summary_with(trivy={"status": "passed", "counts": {"critical": 0, "high": 0}})
    report = gates.evaluate(policy, clean, today=TODAY)
    assert {env["decision"] for env in report["environments"]} == {"allow"}
    assert all(env["exit_code"] == 0 and env["reasons"] == [] for env in report["environments"])


def test_warn_rule_allows_with_warnings(policy):
    summary = summary_with(bandit={"status": "warning", "counts": {"high": 0, "medium": 2, "low": 1}})
    envs = by_env(gates.evaluate(policy, summary, today=TODAY))
    assert envs["qa"]["decision"] == "warn" and envs["qa"]["exit_code"] == 2
    assert envs["qa"]["warnings"] == ["SAST medium (Bandit): 2 found, limit 0 (warning only)"]
    assert envs["prod"]["decision"] == "block"
    assert "SAST medium (Bandit): 2 found, limit 0" in envs["prod"]["reasons"]


def test_block_rule_blocks_and_propagates_up_the_chain(policy):
    summary = summary_with(tests={"status": "failed", "findings": 3, "detail": "24/27 tests passed"})
    envs = by_env(gates.evaluate(policy, summary, today=TODAY))
    assert envs["dev"]["decision"] == "warn"
    assert envs["qa"]["decision"] == "block" and envs["qa"]["blocked_upstream"] is None
    assert envs["preprod"]["blocked_upstream"] == "qa" and envs["prod"]["blocked_upstream"] == "qa"
    assert envs["preprod"]["promotable"] is False


def test_leaked_secret_blocks_even_dev(policy):
    summary = summary_with(gitleaks={"status": "failed", "findings": 1})
    assert {env["decision"] for env in gates.evaluate(policy, summary, today=TODAY)["environments"]} == {"block"}


def test_vulnerability_budget_tightens_towards_prod(policy):
    summary = summary_with(trivy={"status": "warning", "counts": {"critical": 0, "high": 150}})
    envs = by_env(gates.evaluate(policy, summary, today=TODAY))
    assert [envs[k]["decision"] for k in ("dev", "qa", "preprod", "prod")] == ["allow", "warn", "warn", "block"]


# --------------------------------------------------------------------------- risk acceptance
def test_valid_risk_acceptance_downgrades_prod_block_to_warning(policy):
    accepted = {**policy, "risk_acceptances": [acceptance()]}
    prod = by_env(gates.evaluate(accepted, DEMO_SUMMARY, today=TODAY))["prod"]
    result = gate_result(prod, "trivy_high")
    assert prod["decision"] == "warn" and prod["exit_code"] == 2
    assert result["status"] == "accepted" and result["risk_acceptance"] == "RA-2026-001"
    assert "accepted under RA-2026-001 (approved by Security lead, expires 2026-12-31)" in result["reason"]


def test_risk_acceptance_expiring_today_is_still_valid(policy):
    accepted = {**policy, "risk_acceptances": [acceptance(expires=date(2026, 12, 7))]}
    assert by_env(gates.evaluate(accepted, DEMO_SUMMARY, today=TODAY))["prod"]["decision"] == "warn"


def test_expired_risk_acceptance_keeps_prod_blocked(policy):
    expired = {**policy, "risk_acceptances": [acceptance(expires="2026-12-06")]}
    prod = by_env(gates.evaluate(expired, DEMO_SUMMARY, today=TODAY))["prod"]
    assert prod["decision"] == "block"
    assert prod["reasons"] == ["Image HIGH CVEs (Trivy): 44 found, limit 0; risk acceptance RA-2026-001 expired on 2026-12-06"]


def test_valid_acceptance_wins_over_an_expired_one(policy):
    entries = [acceptance(id="RA-OLD", expires="2026-01-31"), acceptance(id="RA-NEW", expires="2027-01-31")]
    prod = by_env(gates.evaluate({**policy, "risk_acceptances": entries}, DEMO_SUMMARY, today=TODAY))["prod"]
    assert gate_result(prod, "trivy_high")["risk_acceptance"] == "RA-NEW"


@pytest.mark.parametrize("entry,why", [
    (acceptance(approved_by=""), "is incomplete (missing approved_by)"),
    (acceptance(justification="  "), "is incomplete (missing justification)"),
    (acceptance(expires="next year"), "has an unreadable expiry date"),
    (acceptance(expires=None), "is incomplete (missing expires)"),
])
def test_undocumented_risk_acceptance_is_ignored(policy, entry, why):
    prod = by_env(gates.evaluate({**policy, "risk_acceptances": [entry]}, DEMO_SUMMARY, today=TODAY))["prod"]
    assert prod["decision"] == "block"
    assert why in prod["reasons"][0]


def test_risk_acceptance_is_ignored_for_gates_that_are_not_acceptable(policy):
    leaked = summary_with(gitleaks={"status": "failed", "findings": 1})
    entry = acceptance(id="RA-SECRET", gate="secrets")
    prod = by_env(gates.evaluate({**policy, "risk_acceptances": [entry]}, leaked, today=TODAY))["prod"]
    assert prod["decision"] == "block"
    assert "RA-SECRET ignored, this gate cannot be risk-accepted" in gate_result(prod, "secrets")["reason"]


def test_acceptance_status_handles_datetimes_and_non_mappings():
    from datetime import datetime
    assert gates.acceptance_status(acceptance(expires=datetime(2027, 1, 1, 12)), TODAY)[0] == "valid"
    assert gates.acceptance_status("not a mapping", TODAY) == ("invalid", "entry is not a mapping")
    assert gates.acceptance_status(acceptance(expires=20271231), TODAY)[0] == "invalid"


# --------------------------------------------------------------------------- missing data
def test_missing_data_fails_closed_on_blocking_rules(policy):
    no_dast = summary_with(zap=None, sqlmap=None)
    envs = by_env(gates.evaluate(policy, no_dast, today=TODAY))
    assert envs["dev"]["decision"] == "warn"            # fail-open: warn only
    assert envs["qa"]["decision"] == "warn"             # DAST rules are warn-only in QA
    assert envs["preprod"]["decision"] == "block"       # fail-closed: blocking DAST rules
    zap = gate_result(envs["preprod"], "zap_high")
    assert zap["missing"] is True and zap["value"] is None
    assert zap["reason"] == "DAST high alerts (ZAP): no data in the pipeline summary (fail-closed, blocks release)"


def test_empty_summary_blocks_every_fail_closed_environment(policy):
    envs = by_env(gates.evaluate(policy, {"stages": []}, today=TODAY))
    assert envs["dev"]["decision"] == "warn"
    assert all(envs[k]["decision"] == "block" for k in ("qa", "preprod", "prod"))


# --------------------------------------------------------------------------- CLI
def write_json(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")
    return str(path)


def run_cli(tmp_path, *args, summary=DEMO_SUMMARY, policy_path=None):
    summary_file = write_json(tmp_path / "summary.json", summary)
    out = tmp_path / "out" / "promotion.json"
    base = ["--summary", summary_file, "--out", str(out), "--today", "2026-12-07"]
    if policy_path and "--policy" not in args:
        base += ["--policy", policy_path]
    return gate_check.main([*base, *args]), out


def test_cli_defaults_to_the_repository_policy(tmp_path):
    code, out = run_cli(tmp_path)
    report = json.loads(out.read_text(encoding="utf-8"))
    assert code == 0
    assert report["policy_file"] == "policy/security-gates.yml" and report["policy_version"] == "1.0.0"
    assert [env["key"] for env in report["environments"]] == ["dev", "qa", "preprod", "prod"]


def test_cli_all_writes_every_environment_and_exits_zero(tmp_path, capsys, policy_file):
    code, out = run_cli(tmp_path, policy_path=policy_file)
    report = json.loads(out.read_text(encoding="utf-8"))
    printed = capsys.readouterr().out
    assert code == 0
    assert [env["decision"] for env in report["environments"]] == ["allow", "allow", "allow", "block"]
    assert report["policy_version"] == "1.0.0"
    assert report["schema"] == gates.SCHEMA and report["evaluated_on"] == "2026-12-07" and report["generated_at"]
    assert "RELEASE DECISION" in printed and "BLOCK" in printed
    assert "PROD      BLOCK  Image HIGH CVEs (Trivy): 44 found, limit 0" in printed


@pytest.mark.parametrize("env,expected", [("dev", 0), ("qa", 0), ("preprod", 0), ("prod", 1)])
def test_cli_exit_code_per_environment(tmp_path, env, expected, policy_file):
    code, out = run_cli(tmp_path, "--env", env, policy_path=policy_file)
    assert code == expected
    assert len(json.loads(out.read_text(encoding="utf-8"))["environments"]) == 4


def test_cli_exits_two_for_allow_with_warnings(tmp_path, capsys, policy_file):
    summary = summary_with(trivy={"status": "warning", "counts": {"critical": 0, "high": 150}})
    code, _ = run_cli(tmp_path, "--env", "qa", summary=summary, policy_path=policy_file)
    assert code == 2
    assert "warning only" in capsys.readouterr().out


def test_cli_github_outputs_summary_and_annotations(tmp_path, capsys, policy_file):
    gh_output, step_summary = tmp_path / "gh_output", tmp_path / "step_summary.md"
    code, _ = run_cli(tmp_path, "--format", "markdown", "--github-output", str(gh_output),
                      "--step-summary", str(step_summary), "--annotate", policy_path=policy_file)
    printed = capsys.readouterr().out
    assert code == 0
    assert gh_output.read_text(encoding="utf-8") == "dev=allow\nqa=allow\npreprod=allow\nprod=block\n"
    assert "| PROD | **BLOCK** |" in step_summary.read_text(encoding="utf-8")
    assert "| Image HIGH CVEs (Trivy) | 44 | pass | pass | pass | BLOCK |" in printed
    assert "::warning title=Promotion to PROD blocked by policy::Image HIGH CVEs (Trivy): 44 found" in printed


def test_cli_marks_missing_data_in_the_table(tmp_path, capsys, policy_file):
    run_cli(tmp_path, summary=summary_with(zap=None), policy_path=policy_file)
    assert "* no data for this gate in the summary" in capsys.readouterr().out


def test_cli_reports_unreachable_environments(tmp_path, capsys, policy_file):
    run_cli(tmp_path, summary=summary_with(tests={"status": "failed", "findings": 2}), policy_path=policy_file)
    assert "not reached in the promotion chain: qa is blocked" in capsys.readouterr().out


@pytest.mark.parametrize("args", [
    ["--policy", "/nonexistent/policy.yml"],
    ["--env", "staging"],
    ["--today", "tomorrow"],
])
def test_cli_input_errors_exit_three(tmp_path, args):
    try:
        code, _ = run_cli(tmp_path, *args)
    except SystemExit as exc:  # argparse errors exit 3 (not argparse's default 2, which means "warn")
        code = exc.code
    assert code == 3


def test_cli_rejects_missing_or_invalid_summary(tmp_path, capsys):
    assert gate_check.main(["--summary", str(tmp_path / "missing.json"), "--out", str(tmp_path / "o.json")]) == 3
    bad = tmp_path / "bad.json"
    bad.write_text("{oops", encoding="utf-8")
    assert gate_check.main(["--summary", str(bad), "--out", str(tmp_path / "o.json")]) == 3
    bad.write_text("[]", encoding="utf-8")
    assert gate_check.main(["--summary", str(bad), "--out", str(tmp_path / "o.json")]) == 3
    assert "must be a JSON object" in capsys.readouterr().err


def test_cli_rejects_invalid_or_loose_policy(tmp_path, policy, capsys):
    loose = copy.deepcopy(policy)
    loose["environments"]["prod"]["rules"]["trivy_critical"]["action"] = "warn"
    policy_file = tmp_path / "loose.yml"
    policy_file.write_text(yaml.safe_dump(loose), encoding="utf-8")
    code, _ = run_cli(tmp_path, "--policy", str(policy_file))
    assert code == 3
    assert "prod.trivy_critical is less strict than preprod.trivy_critical" in capsys.readouterr().err
    policy_file.write_text("environments: [unclosed", encoding="utf-8")
    assert run_cli(tmp_path, "--policy", str(policy_file))[0] == 3


def test_cli_rejects_environment_missing_from_policy(tmp_path, policy, capsys):
    trimmed = copy.deepcopy(policy)
    trimmed["environments"].pop("preprod")
    trimmed["promotion_order"] = ["dev", "qa", "prod"]
    policy_file = tmp_path / "three.yml"
    policy_file.write_text(yaml.safe_dump(trimmed), encoding="utf-8")
    assert run_cli(tmp_path, "--env", "preprod", "--policy", str(policy_file))[0] == 3
    assert "'preprod' is not defined" in capsys.readouterr().err


# --------------------------------------------------------------------------- summarizer counts
def test_summarizer_emits_structured_counts_the_engine_reads(tmp_path, monkeypatch, capsys):
    summarize = _load_script("summarize_reports")
    monkeypatch.setattr(summarize, "REPORTS", str(tmp_path))
    write_json(tmp_path / "gitleaks.json", [])
    write_json(tmp_path / "bandit.json", {"results": [{"issue_severity": "MEDIUM"}, {"issue_severity": "LOW"}]})
    write_json(tmp_path / "pip-audit.json", {"dependencies": [{"name": "flask", "vulns": [{"id": "CVE-1"}]}]})
    write_json(tmp_path / "trivy.json", {"Results": [{"Vulnerabilities": [{"Severity": "HIGH"}, {"Severity": "CRITICAL"}]}]})
    write_json(tmp_path / "zap.json", {"site": [{"alerts": [{"riskcode": "2"}, {"riskcode": "0"}]}]})
    write_json(tmp_path / "sbom.cdx.json", {"components": [{}, {}]})
    write_json(tmp_path / "docker.json", {"status": "passed"})
    (tmp_path / "junit.xml").write_text('<testsuite tests="5" failures="1" errors="0"/>', encoding="utf-8")
    (tmp_path / "sqlmap.log").write_text("all tested parameters do not appear to be injectable 403", encoding="utf-8")
    summarize.main()
    summary = json.loads((tmp_path / "summary.json").read_text(encoding="utf-8"))
    stages = {s["key"]: s for s in summary["stages"]}
    assert stages["trivy"]["counts"] == {"critical": 1, "high": 1, "medium": 0, "low": 0}
    assert stages["trivy"]["detail"] == "Crit 1 · High 1 · Med 0 · Low 0"  # legacy field kept
    assert stages["tests"]["counts"] == {"total": 5, "failed": 1}
    assert stages["sqlmap"]["counts"] == {"injectable": 0}
    metrics = gates.extract_metrics(summary)
    assert metrics["sast_medium"] == {"value": 1, "source": "bandit.counts.medium"}
    assert metrics["sca_vulns"]["value"] == 1 and metrics["zap_medium"]["value"] == 1
    assert metrics["test_failures"]["value"] == 1 and metrics["secrets"]["value"] == 0
    (tmp_path / "sqlmap.log").write_text("sqlmap identified the following injection point", encoding="utf-8")
    assert summarize.sqlmap()["counts"] == {"injectable": 1}
