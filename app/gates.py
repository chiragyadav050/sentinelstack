"""Release-gate engine (policy-as-code) for SentinelStack.

Evaluates the pipeline's security results (reports/summary.json) against the
per-environment release policy (policy/security-gates.yml) and decides, for each
environment on the DEV -> QA -> PRE-PROD -> PROD ladder, whether a build may be
promoted:

    allow  every gate passed
    warn   allowed, but at least one warn-only rule fired or a risk acceptance was used
    block  at least one blocking rule fired (or blocking data was missing, fail-closed)

Pure and stdlib-only on purpose: scripts/gate_check.py parses the YAML policy and
hands it over as a plain dict, so the app container never needs PyYAML and only
reads the generated reports/promotion.json.
"""
from __future__ import annotations

import re
from datetime import date, datetime, timezone

SCHEMA = "sentinelstack.promotion/v1"

ALLOW, WARN, BLOCK = "allow", "warn", "block"
PASS, ACCEPTED = "pass", "accepted"
DECISIONS = (ALLOW, WARN, BLOCK)
ACTIONS = (WARN, BLOCK)
EXIT_CODES = {ALLOW: 0, BLOCK: 1, WARN: 2}
ACCEPTANCE_FIELDS = ("id", "gate", "justification", "approved_by", "expires")

_ACTION_RANK = {WARN: 1, BLOCK: 2}

# gate -> (label, summary stage key, structured count key, regex over the stage "detail" string).
# Gates without a regex fall back to the stage's "findings" count, which for those stages
# is exactly the gate metric (secrets found, CVEs found, failed tests, injection points).
_GATE_SOURCES = {
    "secrets": ("Hard-coded secrets (Gitleaks)", "gitleaks", "secrets", None),
    "sast_high": ("SAST high (Bandit)", "bandit", "high", r"\bHigh\s+(\d+)"),
    "sast_medium": ("SAST medium (Bandit)", "bandit", "medium", r"\bMed(?:ium)?\s+(\d+)"),
    "sca_vulns": ("Vulnerable dependencies (pip-audit)", "pip_audit", "vulns", None),
    "test_failures": ("Failing tests (pytest)", "tests", "failed", None),
    "trivy_critical": ("Image CRITICAL CVEs (Trivy)", "trivy", "critical", r"\bCrit(?:ical)?\s+(\d+)"),
    "trivy_high": ("Image HIGH CVEs (Trivy)", "trivy", "high", r"\bHigh\s+(\d+)"),
    "zap_high": ("DAST high alerts (ZAP)", "zap", "high", r"\bHigh\s+(\d+)"),
    "zap_medium": ("DAST medium alerts (ZAP)", "zap", "medium", r"\bMed(?:ium)?\s+(\d+)"),
    "sqlmap_injectable": ("SQL injection points (SQLMap)", "sqlmap", "injectable", None),
}
GATES = tuple(_GATE_SOURCES)
GATE_LABELS = {gate: source[0] for gate, source in _GATE_SOURCES.items()}


# --------------------------------------------------------------------------- metrics
def _count(value) -> int | None:
    """A non-negative integer count, or None if the value is not one."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _metric(stage_key: str, count_key: str, pattern: str | None, stage) -> dict:
    missing = {"value": None, "source": None}
    if not isinstance(stage, dict):
        return missing
    counts = stage.get("counts")
    if isinstance(counts, dict) and _count(counts.get(count_key)) is not None:
        return {"value": _count(counts[count_key]), "source": f"{stage_key}.counts.{count_key}"}
    if pattern:
        match = re.search(pattern, str(stage.get("detail") or ""))
        return {"value": int(match.group(1)), "source": f"{stage_key}.detail"} if match else missing
    findings = _count(stage.get("findings"))
    return {"value": findings, "source": f"{stage_key}.findings"} if findings is not None else missing


def extract_metrics(summary) -> dict:
    """Map every gate to {"value": int|None, "source": str|None} from a pipeline summary.

    Prefers the structured `counts` emitted by scripts/summarize_reports.py and falls back
    to the older `findings` / `detail` fields ("Crit 0 · High 44 · ..."), so summaries
    produced before `counts` existed still evaluate correctly.
    """
    stages = {}
    if isinstance(summary, dict):
        for stage in summary.get("stages") or []:
            if isinstance(stage, dict) and isinstance(stage.get("key"), str):
                stages[stage["key"]] = stage
    return {
        gate: _metric(stage_key, count_key, pattern, stages.get(stage_key))
        for gate, (_label, stage_key, count_key, pattern) in _GATE_SOURCES.items()
    }


# --------------------------------------------------------------------------- policy checks
def promotion_order(policy: dict) -> list:
    """Environment keys from least to most strict (explicit order, else mapping order)."""
    order = policy.get("promotion_order")
    if isinstance(order, list) and order:
        return list(order)
    envs = policy.get("environments")
    return list(envs) if isinstance(envs, dict) else []


def _rule_problems(env_key: str, gate: str, rule) -> list:
    where = f"{env_key}.{gate}"
    if not isinstance(rule, dict):
        return [f"{where}: rule must be a mapping"]
    problems = []
    if rule.get("action") not in ACTIONS:
        problems.append(f"{where}: action must be one of {', '.join(ACTIONS)}")
    limit = rule.get("max", 0)
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
        problems.append(f"{where}: max must be a non-negative integer")
    if not isinstance(rule.get("risk_acceptable", False), bool):
        problems.append(f"{where}: risk_acceptable must be true or false")
    return problems


def _env_problems(env_key: str, env) -> list:
    if not isinstance(env, dict):
        return [f"{env_key}: environment must be a mapping"]
    problems = []
    if not isinstance(env.get("fail_closed", False), bool):
        problems.append(f"{env_key}: fail_closed must be true or false")
    rules = env.get("rules")
    if not isinstance(rules, dict):
        return problems + [f"{env_key}: rules must be a mapping of gate -> rule"]
    problems += [f"{env_key}: no rule for gate '{gate}'" for gate in GATES if gate not in rules]
    problems += [f"{env_key}: unknown gate '{gate}'" for gate in rules if gate not in GATES]
    for gate in GATES:
        if gate in rules:
            problems += _rule_problems(env_key, gate, rules[gate])
    return problems


def _acceptance_problems(acceptances) -> list:
    if acceptances is None:
        return []
    if not isinstance(acceptances, list):
        return ["risk_acceptances must be a list"]
    problems = []
    for index, entry in enumerate(acceptances):
        if not isinstance(entry, dict):
            problems.append(f"risk_acceptances[{index}] must be a mapping")
        elif entry.get("gate") not in GATES:
            problems.append(f"risk_acceptances[{index}]: unknown gate '{entry.get('gate')}'")
    return problems


def _is_looser(lower: dict, higher: dict) -> str | None:
    """Why rule `higher` (later environment) is less strict than `lower`, or None."""
    if _ACTION_RANK[higher["action"]] < _ACTION_RANK[lower["action"]]:
        return f"action {higher['action']} is weaker than {lower['action']}"
    if higher.get("max", 0) > lower.get("max", 0):
        return f"max {higher.get('max', 0)} is higher than {lower.get('max', 0)}"
    lower_acceptable = lower["action"] == BLOCK and lower.get("risk_acceptable", False)
    if higher.get("risk_acceptable", False) and lower["action"] == BLOCK and not lower_acceptable:
        return "it allows a risk acceptance the earlier environment does not"
    return None


def strictness_problems(policy: dict) -> list:
    """Each environment must be at least as strict as the one before it, so PROD is strictest."""
    envs = policy["environments"]
    order = promotion_order(policy)
    problems = []
    for lower_key, higher_key in zip(order, order[1:]):
        lower, higher = envs[lower_key], envs[higher_key]
        if lower.get("fail_closed", False) and not higher.get("fail_closed", False):
            problems.append(f"{higher_key}: must be fail_closed because {lower_key} is")
        for gate in GATES:
            why = _is_looser(lower["rules"][gate], higher["rules"][gate])
            if why:
                problems.append(f"{higher_key}.{gate} is less strict than {lower_key}.{gate}: {why}")
    return problems


def policy_problems(policy) -> list:
    """Every structural or ordering problem in a parsed policy; an empty list means valid."""
    if not isinstance(policy, dict):
        return ["policy must be a mapping"]
    problems = []
    if not str(policy.get("version") or "").strip():
        problems.append("missing policy 'version'")
    envs = policy.get("environments")
    if not isinstance(envs, dict) or not envs:
        return problems + ["'environments' must be a non-empty mapping"]
    order = promotion_order(policy)
    if sorted(map(str, order)) != sorted(map(str, envs)) or len(set(order)) != len(order):
        problems.append("'promotion_order' must list every environment exactly once")
    for env_key, env in envs.items():
        problems += _env_problems(env_key, env)
    problems += _acceptance_problems(policy.get("risk_acceptances"))
    return problems or strictness_problems(policy)


# --------------------------------------------------------------------------- risk acceptance
def _as_date(value) -> date | None:
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if isinstance(value, str):
        try:
            return date.fromisoformat(value.strip())
        except ValueError:
            return None
    return None


def acceptance_status(entry, today: date) -> tuple:
    """Classify one risk-acceptance entry as ("valid" | "expired" | "invalid", explanation)."""
    if not isinstance(entry, dict):
        return "invalid", "entry is not a mapping"
    ref = str(entry.get("id") or "").strip() or "(no id)"
    missing = [field for field in ACCEPTANCE_FIELDS if not str(entry.get(field) or "").strip()]
    if missing:
        return "invalid", f"risk acceptance {ref} is incomplete (missing {', '.join(missing)})"
    expires = _as_date(entry["expires"])
    if expires is None:
        return "invalid", f"risk acceptance {ref} has an unreadable expiry date"
    if expires < today:
        return "expired", f"risk acceptance {ref} expired on {expires.isoformat()}"
    return "valid", f"accepted under {ref} (approved by {entry['approved_by']}, expires {expires.isoformat()})"


def find_acceptance(gate: str, acceptances, today: date) -> dict | None:
    """Best risk acceptance for a gate: a valid one wins, then expired, then invalid."""
    candidates = [entry for entry in (acceptances or []) if isinstance(entry, dict) and entry.get("gate") == gate]
    if not candidates:
        return None
    rank = {"valid": 0, "expired": 1, "invalid": 2}
    graded = sorted(
        ((*acceptance_status(entry, today), entry) for entry in candidates),
        key=lambda item: (rank[item[0]], str(item[2].get("id") or "")),
    )
    status, detail, entry = graded[0]
    return {"status": status, "detail": detail, "id": str(entry.get("id") or "").strip() or None}


# --------------------------------------------------------------------------- evaluation
def evaluate_gate(gate: str, rule: dict, value, *, fail_closed: bool, acceptances, today: date) -> dict:
    """Result of one policy rule against one measured value (None = no data)."""
    label = GATE_LABELS[gate]
    limit = rule.get("max", 0)
    action = rule["action"]
    base = {"gate": gate, "label": label, "value": value, "max": limit, "action": action,
            "missing": value is None, "risk_acceptance": None}
    if value is None:
        status = action if fail_closed else WARN
        effect = "fail-closed, blocks release" if status == BLOCK else "warning"
        return {**base, "status": status, "reason": f"{label}: no data in the pipeline summary ({effect})"}
    finding = f"{label}: {value} found, limit {limit}"
    if value <= limit:
        return {**base, "status": PASS, "reason": f"{label}: {value} (limit {limit})"}
    if action == WARN:
        return {**base, "status": WARN, "reason": f"{finding} (warning only)"}
    acceptance = find_acceptance(gate, acceptances, today)
    if not rule.get("risk_acceptable", False):
        ignored = f"; {acceptance['id'] or 'risk acceptance'} ignored, this gate cannot be risk-accepted" if acceptance else ""
        return {**base, "status": BLOCK, "reason": f"{finding}{ignored}"}
    if acceptance and acceptance["status"] == "valid":
        return {**base, "status": ACCEPTED, "risk_acceptance": acceptance["id"],
                "reason": f"{finding}, {acceptance['detail']}"}
    why = acceptance["detail"] if acceptance else "no valid risk acceptance on file"
    return {**base, "status": BLOCK, "reason": f"{finding}; {why}"}


def decide(gate_results) -> str:
    statuses = {result["status"] for result in gate_results}
    if BLOCK in statuses:
        return BLOCK
    if statuses & {WARN, ACCEPTED}:
        return WARN
    return ALLOW


def evaluate_environment(env_key: str, env: dict, metrics: dict, acceptances, today: date) -> dict:
    fail_closed = bool(env.get("fail_closed", False))
    results = [
        evaluate_gate(gate, env["rules"][gate], metrics[gate]["value"],
                      fail_closed=fail_closed, acceptances=acceptances, today=today)
        for gate in GATES
    ]
    decision = decide(results)
    return {
        "key": env_key,
        "label": str(env.get("label") or env_key.upper()),
        "description": str(env.get("description") or ""),
        "decision": decision,
        "exit_code": EXIT_CODES[decision],
        "fail_closed": fail_closed,
        "reasons": [r["reason"] for r in results if r["status"] == BLOCK],
        "warnings": [r["reason"] for r in results if r["status"] in (WARN, ACCEPTED)],
        "gates": results,
    }


def evaluate(policy: dict, summary, *, today: date | None = None, now: datetime | None = None) -> dict:
    """Evaluate every environment of a (validated) policy against a pipeline summary."""
    now = now or datetime.now(timezone.utc)
    today = today or now.date()
    metrics = extract_metrics(summary)
    acceptances = policy.get("risk_acceptances") or []
    environments = []
    first_block = None
    for env_key in promotion_order(policy):
        result = evaluate_environment(env_key, policy["environments"][env_key], metrics, acceptances, today)
        environments.append({**result, "blocked_upstream": first_block,
                             "promotable": first_block is None and result["decision"] != BLOCK})
        if first_block is None and result["decision"] == BLOCK:
            first_block = env_key
    return {
        "schema": SCHEMA,
        "policy_version": str(policy.get("version")),
        "generated_at": now.replace(microsecond=0).isoformat(),
        "evaluated_on": today.isoformat(),
        "summary_generated_at": summary.get("generated_at") if isinstance(summary, dict) else None,
        "metrics": metrics,
        "promotion_order": [env["key"] for env in environments],
        "totals": {decision: sum(1 for env in environments if env["decision"] == decision) for decision in DECISIONS},
        "environments": environments,
    }
