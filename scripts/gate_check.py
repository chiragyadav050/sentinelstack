#!/usr/bin/env python3
"""Release gate: evaluate policy/security-gates.yml against reports/summary.json.

Usage:
    python scripts/gate_check.py [--env dev|qa|preprod|prod|all] [--summary PATH]
                                 [--policy PATH] [--out reports/promotion.json]

Prints a decision table and always writes the decision for EVERY environment to --out.

Exit codes
    single environment:  0 = allow, 1 = block, 2 = allow with warnings
    --env all (default): 0 (report mode; read the decisions from the output file)
    any mode:            3 = unreadable input, invalid policy or bad arguments

Needs PyYAML (requirements-dev.txt). The evaluation itself lives in app/gates.py,
which is loaded by file path so this script does not import the Flask app.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys
from datetime import date

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DEFAULT_SUMMARY = os.path.join(ROOT, "reports", "summary.json")
DEFAULT_POLICY = os.path.join(ROOT, "policy", "security-gates.yml")
DEFAULT_OUT = os.path.join(ROOT, "reports", "promotion.json")
ENV_CHOICES = ("dev", "qa", "preprod", "prod", "all")
EXIT_ERROR = 3


def _load_gates_module():
    """Import app/gates.py by path: it is stdlib-only, the app package is not."""
    spec = importlib.util.spec_from_file_location("sentinelstack_gates", os.path.join(ROOT, "app", "gates.py"))
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


gates = _load_gates_module()


class InputError(Exception):
    """A missing or unreadable input file, or an invalid policy."""


class _Parser(argparse.ArgumentParser):
    def error(self, message):  # argparse would exit 2, which means "warn" here
        self.print_usage(sys.stderr)
        self.exit(EXIT_ERROR, f"{self.prog}: error: {message}\n")


def _display_path(path: str) -> str:
    absolute = os.path.abspath(path)
    return os.path.relpath(absolute, ROOT) if absolute.startswith(ROOT + os.sep) else absolute


def load_policy(path: str) -> dict:
    try:
        import yaml  # PyYAML: dev/CI dependency only, never needed inside the app image
    except ImportError as exc:
        raise InputError("PyYAML is required: pip install -r requirements-dev.txt") from exc
    try:
        with open(path, encoding="utf-8") as fh:
            policy = yaml.safe_load(fh)
    except OSError as exc:
        raise InputError(f"cannot read policy {path}: {exc.strerror}") from exc
    except yaml.YAMLError as exc:
        raise InputError(f"policy {path} is not valid YAML: {exc}") from exc
    problems = gates.policy_problems(policy)
    if problems:
        raise InputError("invalid policy " + path + ":\n  - " + "\n  - ".join(problems))
    return policy


def load_summary(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            summary = json.load(fh)
    except OSError as exc:
        raise InputError(f"cannot read summary {path}: {exc.strerror} (run scripts/summarize_reports.py)") from exc
    except ValueError as exc:
        raise InputError(f"summary {path} is not valid JSON: {exc}") from exc
    if not isinstance(summary, dict):
        raise InputError(f"summary {path} must be a JSON object")
    return summary


# --------------------------------------------------------------------------- rendering
def _cell(gate_result: dict) -> str:
    status = gate_result["status"]
    text = status.upper() if status == gates.BLOCK else status
    return text + ("*" if gate_result["missing"] else "")


def _value(value) -> str:
    return "n/a" if value is None else str(value)


def render_text(report: dict, envs: list) -> str:
    labels = [env["label"] for env in envs]
    gate_width = max(len(label) for label in gates.GATE_LABELS.values())
    widths = [max(len(label), 8) for label in labels]

    def row(first: str, value: str, cells: list) -> str:
        line = f"{first:<{gate_width}}  {value:>5}  " + "  ".join(f"{c:<{w}}" for c, w in zip(cells, widths))
        return line.rstrip()

    lines = [
        f"SentinelStack release gates - policy v{report['policy_version']} ({report['policy_file']})",
        f"Summary: {report['summary_file']} (generated {report['summary_generated_at'] or 'unknown'})"
        f" - evaluated {report['evaluated_on']}",
        "",
        row("GATE", "VALUE", labels),
        row("-" * gate_width, "-----", ["-" * w for w in widths]),
    ]
    for index, gate in enumerate(gates.GATES):
        value = report["metrics"][gate]["value"]
        lines.append(row(gates.GATE_LABELS[gate], _value(value), [_cell(env["gates"][index]) for env in envs]))
    lines.append(row("-" * gate_width, "-----", ["-" * w for w in widths]))
    lines.append(row("RELEASE DECISION", "", [env["decision"].upper() for env in envs]))
    lines.append("")
    for env in envs:
        notes = env["reasons"] or env["warnings"] or ["all gates passed"]
        lines.append(f"{env['label']:<9} {env['decision'].upper():<6} {notes[0]}")
        lines.extend(f"{'':<16} {note}" for note in notes[1:])
        if env["blocked_upstream"]:
            lines.append(f"{'':<16} (not reached in the promotion chain: {env['blocked_upstream']} is blocked)")
    if any(env["gates"][i]["missing"] for env in envs for i in range(len(gates.GATES))):
        lines.append("* no data for this gate in the summary")
    return "\n".join(lines) + "\n"


def render_markdown(report: dict, envs: list) -> str:
    def decision(env: dict) -> str:
        return f"**{env['decision'].upper()}**"

    header = "| Gate | Value | " + " | ".join(env["label"] for env in envs) + " |"
    lines = [
        "## Release promotion gates",
        "",
        f"Policy `{report['policy_file']}` v{report['policy_version']} · summary generated "
        f"{report['summary_generated_at'] or 'unknown'} · evaluated {report['evaluated_on']}",
        "",
        "| Environment | Decision | Blocking reasons / warnings |",
        "|---|---|---|",
    ]
    for env in envs:
        notes = env["reasons"] or env["warnings"] or ["all gates passed"]
        lines.append(f"| {env['label']} | {decision(env)} | " + "<br>".join(n.replace("|", "/") for n in notes) + " |")
    lines += ["", header, "|---|---:|" + "---|" * len(envs)]
    for index, gate in enumerate(gates.GATES):
        cells = " | ".join(_cell(env["gates"][index]) for env in envs)
        lines.append(f"| {gates.GATE_LABELS[gate]} | {_value(report['metrics'][gate]['value'])} | {cells} |")
    totals = report["totals"]
    lines += ["", f"Promotions allowed: {totals['allow']} · warned: {totals['warn']} · blocked: {totals['block']}", ""]
    return "\n".join(lines)


def annotations(envs: list) -> list:
    """GitHub Actions workflow commands that surface blocked environments on the run page."""
    lines = []
    for env in envs:
        if env["decision"] == gates.BLOCK:
            reason = "; ".join(env["reasons"]).replace("\n", " ")
            lines.append(f"::warning title=Promotion to {env['label']} blocked by policy::{reason}")
    return lines


# --------------------------------------------------------------------------- main
def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(description="Evaluate the SentinelStack release policy (policy-as-code gate).")
    parser.add_argument("--env", choices=ENV_CHOICES, default="all", help="environment to gate (default: all)")
    parser.add_argument("--summary", default=DEFAULT_SUMMARY, help="pipeline summary JSON")
    parser.add_argument("--policy", default=DEFAULT_POLICY, help="release policy YAML")
    parser.add_argument("--out", default=DEFAULT_OUT, help="where to write the promotion decision JSON")
    parser.add_argument("--today", type=date.fromisoformat, help="evaluation date YYYY-MM-DD (risk-acceptance expiry)")
    parser.add_argument("--format", choices=("text", "markdown"), default="text", help="stdout table format")
    parser.add_argument("--step-summary", metavar="PATH", help="also append the markdown table to PATH")
    parser.add_argument("--github-output", metavar="PATH", help="append <env>=<decision> lines to PATH")
    parser.add_argument("--annotate", action="store_true", help="print GitHub ::warning annotations for blocks")
    return parser


def _append(path: str, text: str) -> None:
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(text)


def run(args) -> int:
    policy = load_policy(args.policy)
    summary = load_summary(args.summary)
    if args.env != "all" and args.env not in policy["environments"]:
        raise InputError(f"environment '{args.env}' is not defined in {args.policy}")
    report = {
        **gates.evaluate(policy, summary, today=args.today),
        "policy_file": _display_path(args.policy),
        "summary_file": _display_path(args.summary),
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
        fh.write("\n")

    envs = [env for env in report["environments"] if args.env in ("all", env["key"])]
    render = render_markdown if args.format == "markdown" else render_text
    sys.stdout.write(render(report, envs))
    if args.step_summary:
        _append(args.step_summary, render_markdown(report, envs))
    if args.github_output:
        _append(args.github_output, "".join(f"{env['key']}={env['decision']}\n" for env in report["environments"]))
    if args.annotate:
        sys.stdout.write("".join(line + "\n" for line in annotations(envs)))
    return 0 if args.env == "all" else envs[0]["exit_code"]


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return run(args)
    except InputError as exc:
        print(f"gate_check: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
