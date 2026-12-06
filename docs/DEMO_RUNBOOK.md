# SentinelStack: Demo Runbook (presentation day)

A step-by-step script for the live demo: what to start, what to click, what to say, and what to do when
something misbehaves. Everything runs locally on one Mac. Nothing in this demo touches AWS or any system
we do not own.

---

## 0. The night before (10 minutes)

| Check | Command / action | Why |
|---|---|---|
| Free disk ≥ 8 GB | `df -h /` | Docker Desktop freezes when the Mac's disk is full (it happened once). |
| Docker Desktop memory ≥ 4 GB | Docker Desktop → Settings → Resources | The full SIEM stack uses about 3 GB. |
| Whole stack builds and starts | `./scripts/deploy_on_mac.sh siem` | Downloads all images now, not on the venue Wi-Fi. |
| Cloud demos are cached | `./scripts/cloud_demo.sh` | Builds the Puppet image and checks LocalStack. |
| Logins written down | `grep -E 'SEED_ADMIN_PASSWORD\|GF_SECURITY_ADMIN_PASSWORD' .env` | App admin and Grafana admin passwords. |

Then stop it with `./scripts/deploy_on_mac.sh stop` (data is kept).

## 1. Thirty minutes before

```bash
cd ~/Desktop/ev/sentinelstack            # or wherever the repo is
./scripts/deploy_on_mac.sh siem          # ~1-2 min when images are cached; prints every URL
./scripts/deploy_on_mac.sh reset         # optional: fresh demo data + clears login lockouts
```

Close heavy apps (Chrome tabs, IDEs). Open these tabs in this order:

1. **App**: the URL the script prints (e.g. http://localhost:8081). Log in as `admin` **now**.
2. **Grafana**: http://127.0.0.1:3000, then *Dashboards → SentinelStack → Security & Application Overview*.
3. **Prometheus alerts**: http://127.0.0.1:9090/alerts
4. **Kibana SIEM dashboard**: http://127.0.0.1:5601/app/dashboards#/view/ss-siem-dashboard
5. **GitHub Actions**: the latest *DevSecOps Pipeline* run (shows the 9 gates + promotion jobs).
6. A terminal in the repo folder, font size large.

### Rehearsal / autopilot (optional)

`scripts/demo_walkthrough.py` drives a visible Chrome window through the whole flow in §3: it logs in, attacks,
waits for the alerts and shows a caption with what to say on every screen. It also saves a clean screenshot of
every screen to `../sentinelstack-demo-screenshots/`: these are your backup slides if the live demo fails.

```bash
.venv/bin/pip install playwright                          # once; uses your installed Google Chrome
.venv/bin/python scripts/demo_walkthrough.py --manual     # press Enter in the terminal for each step
.venv/bin/python scripts/demo_walkthrough.py              # hands-free, 9 s per step (--pace 15 for slower)
```

---

## 2. The story in one sentence

> "Security is usually checked at the end; SentinelStack checks it at **every** stage: before the code is
> merged, while the image is built, while the app runs, and in one central SIEM, and it uses those results
> to decide automatically how far a release may be promoted."

## 3. Live demo flow (about 12 minutes)

| # | Show | Do | Say (SRS mapping) |
|---|---|---|---|
| 1 | **GitHub Actions run** | Open the latest run and expand the job list | "Every push runs 9 security gates: Gitleaks, Bandit, pip-audit, tests, Docker build, Trivy, SBOM, ZAP and SQLMap. A failed gate fails the build." (FR Security Scanning, AC2-AC3) |
| 2 | **App → CI/CD Pipeline page** | Scroll to *Promotion gates* | "The results feed a policy-as-code file. DEV, QA and PRE-PROD are allowed. **PROD is blocked**: Trivy found 44 HIGH CVEs in the Debian base image, and production tolerates zero unless a signed, expiring risk acceptance exists." (AC7, E8, *production uses the strictest policy*). The latest GitHub run shows 54 (new CVEs are published every day, which is why the gate is re-evaluated on every run): PRE-PROD is still promoted but with a **WARN** (limit 50), PROD stays **BLOCKED**. |
| 3 | Same page, **E7 card** | Point at the numbers | "We measured the cost: the security jobs take about 83 % of CI runner time, roughly 5 min instead of 1 min per run. DAST is the most expensive part." (AC10, E7) |
| 4 | **App → Employees** | Search `' OR 1=1 --` | "The in-app WAF blocks SQL injection with HTTP 403 and records it." (E6) |
| 5 | **Terminal** | `python3 scripts/simulate_attacks.py --base http://127.0.0.1:8081` (**run it twice**) | "This simulates an attacker: SQLi, XSS, path traversal and brute force. All are blocked, and Nginx rate-limits the login." |
| 6 | **App → Security Center** | Refresh | "Every attack: time, severity, source IP, payload." |
| 7 | **Grafana** | Point at *Attacks blocked*, *Security events per minute*, *403* line | "Prometheus scrapes the app every 15 s; this dashboard is provisioned as code." (14.1) |
| 8 | **Prometheus /alerts** | `AttackSpike` is firing (red) | "Alert rules fire automatically on an attack spike." |
| 9 | **Terminal** | `docker compose exec app sh -c id` | "Now someone gets a shell inside the production container..." |
| 10 | **Kibana SIEM dashboard** | Refresh (time range: last 24h) | "Fluent Bit ships app, Nginx, Falco and Wazuh logs into one Elasticsearch. **Falco** caught the shell in the container. **Wazuh** correlated the attacks: *automated SQL-injection scan, likely SQLMap* (level 13), *sustained web attack*, *account lockout*, each mapped to **MITRE ATT&CK** (T1190, T1110, T1059)." (13.3, 14.2, 14.3, E9, E10) |
| 11 | **Terminal** (cloud layer) | `./scripts/cloud_demo.sh` (SNS, then Puppet; ~2 min) | "On AWS, HIGH alerts go to **Amazon SNS** and the team gets an e-mail. Here, the same code publishes to SNS on LocalStack." (CAD brief) |
| 12 | **Terminal** | (same script, second half) | "**Puppet** configures servers identically per environment; the second run makes 0 changes, which proves it is idempotent." (CAD brief) |
| 13 | **Editor** | `infra/terraform/aws-eb/` | "Elastic Beanstalk + CloudFront + SNS are Terraform, validated but not deployed: we have no AWS account." |

### Optional extra experiments (if asked)

* **E1, secret detection**: `docker run --rm -v "$PWD:/repo" zricethezav/gitleaks:v8.24.2 dir /repo --redact --no-banner`
  finds the real passwords in our local `.env`. That file is git-ignored, which is exactly why it never reaches GitHub.
* **Wazuh live**: `docker compose exec wazuh tail -f /var/ossec/logs/alerts/alerts.log` while running the attack script.
* **Falco live**: `docker compose logs -f falco`, then `docker compose exec -u root app cat /etc/shadow`
  → *Sensitive file opened for reading by non-trusted program*.
* **Gate engine**: `python3 scripts/gate_check.py --env prod` exits 1 (BLOCK); `--env qa` exits 0.

---

## 4. Honest status (say this if asked "is it deployed on AWS?")

| Component | Status |
|---|---|
| App, WAF, alerting, CI/CD 9 gates, promotion gates, E7 | **Implemented** and running |
| Prometheus + Grafana, Fluent Bit + Elasticsearch + Kibana, Wazuh, Falco | **Implemented**, running locally (DEV) |
| SNS alerting | **Implemented** in the app, shown end to end on LocalStack (AWS emulator) |
| Puppet | **Implemented**, applied in a container for dev/qa/preprod/prod |
| EC2 (QA), Elastic Beanstalk + CloudFront (PRE-PROD), EKS (PROD) | **IaC validated**, not deployed (no AWS account) |
| Jenkins | `Jenkinsfile` written; GitHub Actions is the executed orchestrator |
| Suricata | **Proposed** |

The SRS (§5.2, §18) requires exactly this labelling: nothing unimplemented is called validated.

## 5. Cloud-layer commands

```bash
# Everything below in one command:
./scripts/cloud_demo.sh            # or: ./scripts/cloud_demo.sh prod

# Amazon SNS on LocalStack (starts LocalStack, recreates the app with SNS settings, shows the received message)
docker compose -f docker-compose.yml -f docker-compose.aws-local.yml --profile aws-local --profile monitoring --profile siem up -d --build
./scripts/sns_demo.sh
# afterwards: stop LocalStack and return the app to normal
docker compose -f docker-compose.yml -f docker-compose.aws-local.yml --profile aws-local rm -sf localstack
./scripts/deploy_on_mac.sh siem

# Puppet (throwaway Ubuntu container; run 1 applies, run 2 shows 0 changes)
./scripts/puppet_demo.sh qa
./scripts/puppet_demo.sh prod
```

Details: [CLOUD_DEPLOYMENT.md](CLOUD_DEPLOYMENT.md). Release gates: [SECURITY_GATES.md](SECURITY_GATES.md).

## 6. If something goes wrong

| Symptom | Fix |
|---|---|
| Login says "locked" / HTTP 429 | The brute-force demo locked you out (it's working!). `./scripts/deploy_on_mac.sh reset` |
| App shows **502 Bad Gateway** | `docker compose restart nginx` |
| Falco shows a container name like `812b…_sentinelstack-app-1` | Cosmetic (the app was recreated). `docker compose restart falco` |
| Kibana dashboard empty | Set the time range to *Last 24 hours*; run the attack script once more; wait 10 s. |
| Kibana "not ready" | It needs ~1 min after start. `./scripts/siem_setup.sh` re-imports the dashboard. |
| Grafana panels empty | Wait 30 s (Prometheus scrapes every 15 s); time range *Last 1 hour*. |
| Wazuh has no alerts | `docker compose exec wazuh /var/ossec/bin/wazuh-control status`; restart with `docker compose restart wazuh`. |
| Docker commands hang | Disk is probably full: free space, then quit and reopen Docker Desktop. |
| Laptop is slow | Skip the SIEM: `./scripts/deploy_on_mac.sh stop && ./scripts/deploy_on_mac.sh` (app + Grafana only) and show Kibana screenshots. |
| Everything is broken | `./scripts/deploy_on_mac.sh stop && ./scripts/deploy_on_mac.sh siem` |

## 7. SRS acceptance criteria → evidence

| AC | Evidence to show |
|---|---|
| 1 Versioned in Git/GitHub | Repo, Git Flow branches, tags `v0.5.0`, `v0.5.1` |
| 2 CI/CD runs automatically | GitHub Actions on every push / PR |
| 3 Secret, code, dependency, container controls | Gitleaks, Bandit (+SonarQube optional), pip-audit (+Dependency-Check optional), Trivy |
| 4 Dynamic testing on an authorised app | OWASP ZAP baseline + authenticated SQLMap in CI, against our own container |
| 5 Controlled issues detected | WAF 403s, Wazuh alerts, Falco events, Trivy 44 HIGH, Gitleaks on `.env` |
| 6 Findings traceable to tool + stage | `reports/summary.json`, `reports/promotion.json` (per-gate reasons), CI artifacts |
| 7 Gates influence promotion | PROD **blocked** by policy; promote jobs skip in CI |
| 8 DEV/QA/PRE-PROD/PROD represented | Pipeline page environment cards, Kustomize overlays, Puppet Hiera per env |
| 9 Components labelled | §4 above and README §4 |
| 10 Quantitative evaluation | E7: security jobs ≈ 83 % of runner time (`reports/overhead.json`) |
