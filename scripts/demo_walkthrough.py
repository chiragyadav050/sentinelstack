#!/usr/bin/env python3
"""SentinelStack - automated demo walkthrough (rehearsal / autopilot for the presentation).

Opens a visible Google Chrome window and walks through the demo in the order of
docs/DEMO_RUNBOOK.md. Every screen gets a caption with what to say, the attack steps
run automatically, and a clean screenshot of each screen is saved as a backup slide.

    ./scripts/deploy_on_mac.sh siem                     # the stack must be running
    .venv/bin/pip install playwright                    # once (uses your installed Chrome)
    .venv/bin/python scripts/demo_walkthrough.py        # auto-advance every 9 s
    .venv/bin/python scripts/demo_walkthrough.py --manual          # press Enter for each step
    .venv/bin/python scripts/demo_walkthrough.py --skip-attacks    # only show, attack nothing

Only touches this machine's own SentinelStack containers (localhost). Logins are read
from .env and never printed.
"""
from __future__ import annotations

import argparse
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Optional

from playwright.sync_api import Page, sync_playwright

ROOT = Path(__file__).resolve().parent.parent
GRAFANA = "http://127.0.0.1:3000"
PROMETHEUS = "http://127.0.0.1:9090"
KIBANA_DASHBOARD = ("http://127.0.0.1:5601/app/dashboards#/view/ss-siem-dashboard"
                    "?_g=(time:(from:now-24h,to:now),refreshInterval:(pause:!f,value:10000))")
GITHUB_ACTIONS = "https://github.com/chiragyadav050/sentinelstack/actions/workflows/devsecops.yml"
SQLI_PAYLOAD = "' OR 1=1 --"
CAPTION_ID = "ss-demo-caption"
WINDOW = {"width": 1440, "height": 900}

CAPTION_JS = """([id, heading, say]) => {
  let el = document.getElementById(id);
  if (!el) { el = document.createElement('div'); el.id = id; document.body.appendChild(el); }
  el.style.cssText = 'position:fixed;left:24px;right:24px;bottom:24px;z-index:2147483647;' +
    'background:rgba(15,23,42,.95);color:#f8fafc;font:15px/1.5 -apple-system,system-ui,sans-serif;' +
    'padding:14px 20px;border-radius:12px;border-left:6px solid #22c55e;' +
    'box-shadow:0 10px 30px rgba(0,0,0,.35);pointer-events:none;';
  el.replaceChildren();
  const h = document.createElement('div');
  h.style.cssText = 'font-weight:700;font-size:16px;margin-bottom:4px;color:#86efac';
  h.textContent = heading;
  const p = document.createElement('div');
  p.textContent = 'Say: ' + say;
  el.append(h, p);
}"""
TITLE_SLIDE = """<!DOCTYPE html><html><head><title>SentinelStack</title></head>
<body style="margin:0;height:100vh;display:grid;place-items:center;background:#0b1120;color:#e2e8f0;
font-family:-apple-system,system-ui,sans-serif"><main style="text-align:center;max-width:900px;padding:24px">
<p style="letter-spacing:.3em;color:#86efac;font-size:14px;margin:0 0 16px">MAJOR PROJECT · LIVE DEMO</p>
<h1 style="font-size:64px;margin:0 0 12px">SentinelStack</h1>
<p style="font-size:22px;color:#94a3b8;margin:0 0 40px">An open-source-first, cloud-native DevSecOps platform for
continuous security, monitoring and threat detection</p>
<p style="font-size:17px;color:#cbd5e1;line-height:1.9;margin:0">Code &rarr; 9 security gates &rarr; policy-as-code
promotion &rarr; WAF &rarr; Prometheus/Grafana &rarr; Fluent Bit/Elasticsearch/Kibana &rarr; Wazuh SIEM + Falco
&rarr; AWS (SNS, Elastic Beanstalk, CloudFront) + Puppet</p></main></body></html>"""
CAPTION_TOGGLE_JS = "([id, show]) => { const el = document.getElementById(id); if (el) el.style.display = show ? '' : 'none'; }"


def read_env(path: Path) -> Dict[str, str]:
    """KEY=VALUE pairs from .env (comments and blank lines ignored)."""
    if not path.is_file():
        sys.exit("No .env found - start the stack first: ./scripts/deploy_on_mac.sh siem")
    pairs = (line.split("=", 1) for line in path.read_text().splitlines() if "=" in line and not line.startswith("#"))
    return {key.strip(): value.strip() for key, value in pairs}


@dataclass(frozen=True)
class Demo:
    page: Page
    app: str
    env: Dict[str, str]
    shots: Path
    pace: float
    manual: bool
    attacks: bool


@dataclass(frozen=True)
class Step:
    title: str
    say: str
    action: Callable[[Demo], None]


# ------------------------------------------------------------------ helpers
def caption(demo: Demo, heading: str, say: str) -> None:
    try:
        demo.page.evaluate(CAPTION_JS, [CAPTION_ID, heading, say])
    except Exception as exc:  # noqa: BLE001 - a caption must never stop the demo
        print(f"   (caption skipped: {exc.__class__.__name__})")


def screenshot(demo: Demo, name: str) -> None:
    """Save a clean backup slide (caption hidden)."""
    demo.page.evaluate(CAPTION_TOGGLE_JS, [CAPTION_ID, False])
    demo.page.screenshot(path=str(demo.shots / f"{name}.png"))
    demo.page.evaluate(CAPTION_TOGGLE_JS, [CAPTION_ID, True])


def pause(demo: Demo) -> None:
    if demo.manual:
        input("   press Enter for the next step ")
    else:
        time.sleep(demo.pace)


def run(cmd: List[str], quiet: bool = False) -> None:
    print("   $ " + " ".join(cmd))
    result = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    if not quiet:
        for line in (result.stdout or "").splitlines()[-12:]:
            print("     " + line)
    if result.returncode != 0:
        print(f"     (exit code {result.returncode}: {(result.stderr or '').strip()[-200:]})")


def scroll_to_text(demo: Demo, text: str) -> None:
    target = demo.page.get_by_text(text, exact=False).first
    if target.count():
        target.scroll_into_view_if_needed()
        demo.page.mouse.wheel(0, -120)


# ------------------------------------------------------------------ steps
def github_actions(demo: Demo) -> None:
    url = GITHUB_ACTIONS
    try:
        url = subprocess.run(
            ["gh", "run", "list", "--workflow", "devsecops.yml", "--status", "success", "-L", "1",
             "--json", "url", "--jq", ".[0].url"],
            cwd=ROOT, capture_output=True, text=True, timeout=20).stdout.strip() or url
    except (OSError, subprocess.SubprocessError):
        pass
    demo.page.set_content(TITLE_SLIDE)
    print(f"   opening {url} in your normal browser (it is logged in to GitHub)")
    subprocess.run(["open", url], check=False)


def app_login(demo: Demo) -> None:
    demo.page.goto(f"{demo.app}/login")
    if "/login" in demo.page.url:
        demo.page.fill('input[name="username"]', "admin")
        demo.page.fill('input[name="password"]', demo.env.get("SEED_ADMIN_PASSWORD", ""))
        demo.page.press('input[name="password"]', "Enter")
        demo.page.wait_for_load_state("networkidle")
    demo.page.goto(f"{demo.app}/")


def pipeline_gates(demo: Demo) -> None:
    demo.page.goto(f"{demo.app}/pipeline")
    scroll_to_text(demo, "Promotion gates")


def pipeline_e7(demo: Demo) -> None:
    scroll_to_text(demo, "Security overhead")


def waf_block(demo: Demo) -> None:
    demo.page.goto(f"{demo.app}/employees")
    demo.page.fill('input[name="q"]', SQLI_PAYLOAD)
    demo.page.press('input[name="q"]', "Enter")
    demo.page.wait_for_load_state("networkidle")


def attack_simulator(demo: Demo) -> None:
    if not demo.attacks:
        print("   --skip-attacks: not attacking")
        return
    caption(demo, "Attacker at work", "simulate_attacks.py is firing SQLi, XSS, path traversal and brute force ...")
    for _ in range(2):  # twice within 2 minutes -> Wazuh "automated SQL-injection scan" correlation
        run([sys.executable, "scripts/simulate_attacks.py", "--base", demo.app.replace("localhost", "127.0.0.1")])


def security_center(demo: Demo) -> None:
    demo.page.goto(f"{demo.app}/security")


def grafana(demo: Demo) -> None:
    demo.page.goto(f"{GRAFANA}/login")
    if "/login" in demo.page.url:
        demo.page.fill('input[name="user"]', "admin")
        demo.page.fill('input[name="password"]', demo.env.get("GF_SECURITY_ADMIN_PASSWORD", ""))
        demo.page.press('input[name="password"]', "Enter")
        demo.page.wait_for_url(lambda url: "/login" not in url, timeout=15000)
    demo.page.goto(f"{GRAFANA}/d/sentinelstack-overview?orgId=1&from=now-1h&to=now&refresh=10s")
    demo.page.wait_for_timeout(4000)  # let the panels draw


def prometheus_alerts(demo: Demo) -> None:
    for _ in range(6):  # the rule is evaluated every 15 s; wait for it to fire (max ~60 s)
        demo.page.goto(f"{PROMETHEUS}/alerts?state=firing")
        if "AttackSpike" in demo.page.content():
            break
        demo.page.wait_for_timeout(10000)
    scroll_to_text(demo, "AttackSpike")


def falco_and_kibana(demo: Demo) -> None:
    if demo.attacks:
        caption(demo, "Intruder in the container", "someone opens a shell inside the app container and reads /etc/shadow ...")
        run(["docker", "compose", "exec", "-T", "app", "sh", "-c", "id"])
        run(["docker", "compose", "exec", "-T", "-u", "root", "app", "cat", "/etc/shadow"], quiet=True)
        time.sleep(12)  # Falco -> Wazuh -> Fluent Bit -> Elasticsearch
    demo.page.goto(KIBANA_DASHBOARD)
    demo.page.wait_for_timeout(9000)  # Kibana renders the saved searches


def finish(demo: Demo) -> None:
    demo.page.goto(f"{demo.app}/pipeline")


STEPS = [
    Step("GitHub Actions - 9 security gates",
         "Every push runs Gitleaks, Bandit, pip-audit, tests, Docker build, Trivy, SBOM, ZAP and SQLMap. "
         "A failed gate fails the build. (FR-01 to FR-04, AC1 to AC3)", github_actions),
    Step("Log in to SentinelStack",
         "This is the protected application: Flask + MySQL behind Nginx, with an in-app WAF.", app_login),
    Step("Promotion gates (policy-as-code)",
         "Scan results feed policy/security-gates.yml. DEV and QA are allowed, PRE-PROD warns, PROD is BLOCKED "
         "by HIGH CVEs in the base image - production tolerates zero without a risk acceptance. (FR-05, AC4, E4)", pipeline_gates),
    Step("E7 - cost of security",
         "We measured it from real CI runs: the security jobs take about 83 % of runner time. (E7, AC6)", pipeline_e7),
    Step("WAF blocks SQL injection",
         "I search for ' OR 1=1 -- and the in-app WAF answers 403 and records the attack. (E6)", waf_block),
    Step("Attack simulation",
         "simulate_attacks.py plays the attacker: SQLi, XSS, path traversal, brute force - all blocked, "
         "Nginx rate-limits the login.", attack_simulator),
    Step("Security Center",
         "Every attack with time, severity, source IP and payload.", security_center),
    Step("Grafana - live monitoring",
         "Prometheus scrapes the app every 15 s; this dashboard is provisioned as code. Watch the attack spike.",
         grafana),
    Step("Prometheus alert rules",
         "AttackSpike fires automatically: more than 5 injection attempts in 5 minutes.", prometheus_alerts),
    Step("Kibana SIEM - Wazuh + Falco",
         "Fluent Bit ships every log to Elasticsearch. Falco caught the shell and the /etc/shadow read; Wazuh "
         "correlated the attacks - automated SQL-injection scan, sustained attack - mapped to MITRE ATT&CK.",
         falco_and_kibana),
    Step("Cloud layer (terminal)",
         "On AWS, HIGH alerts go to Amazon SNS (demo: ./scripts/sns_demo.sh on LocalStack); Puppet configures "
         "every environment (./scripts/puppet_demo.sh qa); EB + CloudFront are Terraform, validated, not deployed.",
         finish),
]


# ------------------------------------------------------------------ main
def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--manual", action="store_true", help="press Enter to advance each step")
    parser.add_argument("--pace", type=float, default=9.0, help="seconds per step in auto mode (default 9)")
    parser.add_argument("--skip-attacks", action="store_true", help="do not run the attack steps")
    parser.add_argument("--shots", default=str(ROOT.parent / "sentinelstack-demo-screenshots"),
                        help="folder for the backup screenshots")
    parser.add_argument("--hold", type=float, default=120.0,
                        help="seconds to keep the browser open at the end in auto mode (default 120)")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    env = read_env(ROOT / ".env")
    shots = Path(args.shots)
    shots.mkdir(parents=True, exist_ok=True)
    app = f"http://localhost:{env.get('HTTP_PORT', '8080')}"
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="chrome", headless=False, slow_mo=150,
                                     args=[f"--window-size={WINDOW['width']},{WINDOW['height']}", "--window-position=0,0"])
        page = browser.new_context(viewport=None).new_page()
        demo = Demo(page=page, app=app, env=env, shots=shots, pace=args.pace,
                    manual=args.manual, attacks=not args.skip_attacks)
        for number, step in enumerate(STEPS, start=1):
            heading = f"{number}/{len(STEPS)} · {step.title}"
            print(f"\n{heading}")
            step.action(demo)
            page.bring_to_front()
            caption(demo, heading, step.say)
            screenshot(demo, f"{number:02d}-{step.title.split(' - ')[0].split(' (')[0].lower().replace(' ', '-')}")
            pause(demo)
        print(f"\nDone. Backup screenshots: {shots}")
        if args.manual:
            input("Press Enter to close the browser ")
        else:
            time.sleep(args.hold)
        browser.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
