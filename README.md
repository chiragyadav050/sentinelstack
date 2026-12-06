# SentinelStack

**Open-Source-First Cloud-Native DevSecOps Platform: Continuous Security, Managed Cloud Deployment, Configuration Automation, Observability and Threat Detection**

Major Project · B.Tech CSE (Cloud Computing & Virtualization Technology) · University of Petroleum & Energy Studies · 2026
**Team:** Chirag Yadav (500122577) · Manav Gupta (500122517) · Pranjali Kanda (500122961)
**Mentor:** Dr. Sandeep Pratap Singh, School of Computer Science

> Requirements: **Updated SRS** (FR-01 to FR-12, experiments E1 to E10, acceptance criteria 1 to 6). The
> requirement-by-requirement status is in [§4.1 SRS traceability](#41-srs-traceability).
>
> New to this project? Start with **[docs/LEARNING_GUIDE.md](docs/LEARNING_GUIDE.md)**: a step-by-step explanation of
> every part of SentinelStack, written for beginners.

---

## 1. What is SentinelStack?

Most teams check security **at the end**, just before an application goes live. By then, leaked passwords,
vulnerable libraries and insecure containers are already baked in, and attacks such as SQL injection often go
unnoticed because logs are scattered across many systems.

SentinelStack is a **DevSecOps platform** that builds security into **every stage** of delivering software:

```
 Development ─► Git/GitHub ─► CI/CD ─► Security Testing ─► Containerization ─► Cloud Deployment & Config Automation
             ─► Monitoring & Logging ─► SIEM, Runtime Security & Alerting
```

It has two halves that work together:

| Half | What it is |
|---|---|
| **The workload** | A secure Flask + MySQL web application (employee management) with its own attack detection, alerting and metrics. It is the "thing being protected". |
| **The platform** | Everything around it: Git workflow, Docker, a 9-gate security pipeline on GitHub Actions, Nginx, monitoring, and Terraform/Kubernetes code for AWS. |

---

## 2. Features

**Secure application**
- Login / registration with **bcrypt** password hashing and a strong password policy
- **CSRF** tokens on every form, strict **Content-Security-Policy** and other security headers
- **Role-based access** (admin vs user) and open-redirect protection
- **In-app WAF**: detects and blocks SQL injection, XSS and path traversal (HTTP 403)
- **Brute-force protection**: lockout after 5 failed logins in 15 minutes + Nginx rate limiting
- **Security Center** dashboard: attack timeline, severity split, top attacking IPs, event log
- **Real-time alerting** for HIGH-severity events (log file + Slack / Discord / Teams webhook)
- **Prometheus metrics** at `/metrics` and a JSON REST API at `/api/v1`

**DevSecOps platform**
- Git Flow branching with semantic version tags
- Hardened Docker image (multi-stage, non-root, read-only, no capabilities)
- Docker Compose stack: **Nginx → App → MySQL** (+ Prometheus and Grafana)
- **9 security gates** in CI: Gitleaks · Bandit · pip-audit · pytest · Docker build · Trivy · Syft SBOM · OWASP ZAP · SQLMap
- Prometheus alert rules: `AttackSpike`, `BruteForceSuspected`, `AppDown`, `HighErrorRate`
- Terraform for AWS: single hardened **EC2** (Phase 6) and **VPC / EKS / IAM / KMS / RDS / ECR** (Phases 7-8)
- Kubernetes manifests with Kustomize overlays for **dev / qa / preprod / prod**
- **Policy-as-code release gates** (`policy/security-gates.yml`): per-environment promote / warn / block decisions for DEV → QA → PRE-PROD → PROD
- **Centralized logging**: Fluent Bit ships app, alert, Nginx, Wazuh and Falco logs to **Elasticsearch**, searched in **Kibana**
- **Wazuh SIEM** with SentinelStack correlation rules mapped to **MITRE ATT&CK** (SQLMap-style scan, brute force, sustained attack)
- **Falco** runtime security (modern eBPF) with SentinelStack rules for the app container
- **Grafana** security & application dashboard (provisioned as code)
- **AWS cloud layer** (CAD brief): Elastic Beanstalk + CloudFront + SNS (Terraform), SNS alerting in the app, **Puppet** configuration management

---

## 3. Architecture

```
                      ┌──────────────────────────── GitHub Actions (every push / PR) ─────────────────────────────┐
  Developer ──git──►  │ Gitleaks → Bandit → pip-audit → pytest → Docker → Trivy → Syft → ZAP + SQLMap → Promotion │
                      │                                                    gates (policy-as-code) → DEV → QA → PRE-PROD → PROD │
                      └───────────────────────────────────────────────┬───────────────────────────────────────────┘
                                                                      │ image
                                                                      ▼
   Browser ──HTTP──►  Nginx (reverse proxy, rate limit) ──► Gunicorn + Flask app (WAF) ──► MySQL
                           │ access.json                      │ security.log / alerts.log      │ /metrics
                           ▼                                  ▼                                ▼
                     ┌──────────── Fluent Bit ◄───────────────┤                          Prometheus ──► Grafana
                     │       ▲          ▲                     ▼                         (alert rules)
                     │       │     Falco (eBPF) ──► Wazuh SIEM (correlation, MITRE ATT&CK)
                     ▼       └──────────────────────────────┘ alerts.json
              Elasticsearch ──► Kibana (SIEM dashboard)            HIGH alerts ──► Amazon SNS (e-mail) / webhook
```

Where it runs:

| Environment | Where | Status |
|---|---|---|
| DEV | Docker Compose on a laptop (app + monitoring + SIEM) | ✅ Running |
| QA | AWS EC2 via Terraform (`infra/terraform/ec2`) | 🟡 IaC validated, not deployed |
| PRE-PROD | AWS Elastic Beanstalk + CloudFront + SNS via Terraform (`infra/terraform/aws-eb`) | 🟡 IaC validated, not deployed |
| PROD | Amazon EKS via Terraform + Kustomize (`infra/terraform`, `k8s/overlays/prod`) | 🟡 IaC validated, not deployed |

Promotion between them is decided by `policy/security-gates.yml` on every CI run (see [docs/SECURITY_GATES.md](docs/SECURITY_GATES.md)).

## 4. Project status

Status labels follow SRS §5.2: **implemented** = runs and produces evidence; **validated** = code written and
checked (lint/validate/dry-run) but not run on real infrastructure; **proposed** = design only.

| Phase | Scope | Status |
|---|---|---|
| 0 | Prerequisites (Linux, networking, Git) | ✅ Complete |
| 1 | Secure Flask + MySQL application | ✅ Implemented |
| 2 | Git & versioning (Git Flow, tags `v0.5.0`, `v0.5.1`) | ✅ Implemented |
| 3 | Docker & Docker Compose (with Nginx) | ✅ Implemented |
| 4 | CI/CD with GitHub Actions (+ `Jenkinsfile` alternative, not executed) | ✅ Implemented |
| 5 | Security pipeline + attack testing + alerting | ✅ Implemented |
| 5b | Policy-as-code promotion gates DEV → QA → PRE-PROD → PROD (FR-05) and CI overhead measurement (E7) | ✅ Implemented |
| 6 | AWS: EC2 (QA) and Elastic Beanstalk + CloudFront (PRE-PROD) Terraform | 🟡 Validated, not deployed (no AWS account) |
| 6b | Amazon SNS security alerts | ✅ Implemented (in app; shown end to end on LocalStack) |
| 6c | Puppet configuration management (dev/qa/preprod/prod) | ✅ Implemented (applied in a container; idempotent) |
| 7-8 | Terraform for EKS + Kubernetes | 🟡 Validated (overlays render in CI) |
| 9 | Monitoring: Prometheus + provisioned Grafana dashboard | ✅ Implemented |
| 10 | Centralized logging: Fluent Bit → Elasticsearch → Kibana | ✅ Implemented (local) |
| 11 | Wazuh SIEM (correlation, MITRE ATT&CK) + Falco runtime security | ✅ Implemented (local) |
| 11b | Suricata network IDS | ⏳ Proposed |
| 12 | Final docs, demo runbook | ✅ [docs/DEMO_RUNBOOK.md](docs/DEMO_RUNBOOK.md) |

**Latest CI run** ([7 Dec 2026](https://github.com/chiragyadav050/sentinelstack/actions/runs/47703162222), all jobs green):
Gitleaks 0 secrets · Bandit 0 issues · pip-audit 0 known CVEs (30 packages) · 131/131 tests (91 % coverage of `app/`) ·
Trivy 0 critical / 54 high in the Debian base image · SBOM 2,894 components (CycloneDX) · OWASP ZAP 0 high / 0 medium /
0 low · SQLMap: no injectable parameters, WAF blocked every payload (HTTP 403).
**Release decision:** DEV allow · QA allow · PRE-PROD warn (54 high > 50) · **PROD blocked** (limit 0, no risk acceptance).
**E7:** security jobs take ≈ 83 % of CI runner time (4.8 of 5.8 runner-minutes, median of 8 runs).

### 4.1 SRS traceability

✅ implemented and producing evidence · 🟡 partial or validated only · ⏳ proposed.

**Functional requirements**

| ID | Requirement (short) | Status | Evidence |
|---|---|---|---|
| FR-01 | Code, IaC and Puppet in Git; CI on every push/PR | ✅ | `.github/workflows/devsecops.yml` (GitHub Actions); `Jenkinsfile` written, not executed |
| FR-02 | Gitleaks + SonarQube on every submission | 🟡 | Gitleaks (full history) and Bandit SAST on every push; SonarQube runs only when `SONAR_TOKEN` is set |
| FR-03 | Dependency-Check + Trivy before deployment | 🟡 | pip-audit (SCA), Trivy and Syft SBOM on every push; Dependency-Check job is wired but skipped until `NVD_API_KEY` is set |
| FR-04 | ZAP + SQLMap against authorized instances | ✅ | CI job 6 attacks only the app container inside the runner; `scripts/run_dast.sh` |
| FR-05 | Block / warn / allow promotion, archive evidence | ✅ | `policy/security-gates.yml`, `app/gates.py`, `reports/promotion.json`, CI jobs `promotion-gates` and `promote-*` |
| FR-06 | Docker image; Terraform AWS and Kubernetes/EKS | 🟡 | Hardened Docker image ✅; Terraform (EC2, VPC/EKS) and Kustomize overlays validated, not applied |
| FR-07 | Package and deploy to Elastic Beanstalk with health monitoring | 🟡 | `scripts/package_eb.sh`, `.ebextensions/`, `.platform/hooks/`, `infra/terraform/aws-eb`: validated, not deployed |
| FR-08 | CloudFront with the Beanstalk origin, HTTPS, cache rules | 🟡 | `infra/terraform/aws-eb` (HTTPS redirect, static-asset caching): validated, not deployed |
| FR-09 | Puppet automates packages, permissions, services | ✅ | `config-management/puppet` + Hiera per environment; `scripts/puppet_demo.sh`: 13 changes, then 0 on the second run |
| FR-10 | Structured security and deployment events to SNS | 🟡 | Security events ✅ (type, severity, source, time, status), shown end to end on LocalStack; deployment events not yet published |
| FR-11 | Prometheus/Grafana metrics; Fluent Bit → Elasticsearch → Kibana | ✅ | `monitoring/`, `logging/` (local Docker Compose) |
| FR-12 | Wazuh SIEM; Falco and Suricata runtime/network monitoring | 🟡 | Wazuh + Falco ✅ (local); Suricata ⏳ proposed |

**Experiments**

| Exp. | Scenario | Status | Result / evidence |
|---|---|---|---|
| E1 | Hard-coded secret | 🟡 | Gitleaks gate active on every push; it finds the real passwords in the git-ignored local `.env`. A controlled dummy-key commit has not been recorded yet |
| E2 | Insecure code pattern | 🟡 | Bandit gate active (0 issues); SonarQube optional; controlled insecure pattern not yet recorded |
| E3 | Known vulnerable library | 🟡 | pip-audit gate active (0 CVEs); Dependency-Check optional; controlled vulnerable version not yet recorded |
| E4 | Image with known CVEs | ✅ | Trivy: 54 high → PRE-PROD warn, PROD blocked |
| E5 | DAST in QA | ✅ | ZAP baseline report in every CI run: 0 high / 0 medium / 0 low |
| E6 | Authorized SQL injection | ✅ | Authenticated SQLMap: no injectable parameter; WAF returns 403 and logs `SQL_INJECTION` |
| E7 | Baseline vs security-enabled CI | ✅ | Security ≈ 83 % of runner time; `scripts/measure_pipeline_overhead.py`, `reports/overhead.json` |
| E8 | Beanstalk, CloudFront and SNS alert flow | 🟡 | SNS ✅ on LocalStack (alert received by the subscribed queue); Beanstalk + CloudFront validated, not deployed |
| E9 | Automated provisioning | ✅ | Puppet for dev / qa / preprod / prod, idempotent (second run: 0 changes) |
| E10 | Log centralization and SIEM alerting | ✅ | Kibana SIEM dashboard; Wazuh correlation (automated SQL-injection scan, level 13), Falco `/etc/shadow` read (level 12, T1003.008) |

**Acceptance criteria**

| AC | Status | Evidence |
|---|---|---|
| 1 Version control + automated CI/CD | ✅ | Git Flow (`feature/*` → `develop` → `main`), tags `v0.5.0`, `v0.5.1`, CI on every push/PR |
| 2 Secret, static, dependency and container checks with evidence | 🟡 | Gitleaks, Bandit, pip-audit and Trivy run automatically with reports; SonarQube and Dependency-Check need tokens |
| 3 ZAP + SQLMap on authorized environments | ✅ | CI job 6 |
| 4 Gates decide DEV → QA → PRE-PROD → PROD | ✅ | Promotion matrix on `/pipeline`; `promote-prod` skipped while blocked |
| 5 Beanstalk, CloudFront, SNS and Puppet integrated and documented | 🟡 | SNS and Puppet demonstrated; Beanstalk and CloudFront as validated Terraform ([docs/CLOUD_DEPLOYMENT.md](docs/CLOUD_DEPLOYMENT.md)) |
| 6 Honest status labels + quantitative metrics | ✅ | This section; E7 |

## 5. Tech stack

| Area | Tools |
|---|---|
| Application | Python 3.12, Flask, SQLAlchemy, Flask-Login, Flask-WTF, bcrypt, Gunicorn, HTML/CSS/JS, Chart.js |
| Database | MySQL 8.4 (SQLite for quick local runs and tests) |
| Version control | Git, GitHub (Git Flow) |
| Containers | Docker, Docker Compose, Nginx |
| CI/CD | GitHub Actions (executed), Jenkins (`Jenkinsfile`, alternative) |
| Security | Gitleaks, Bandit, SonarQube (optional), pip-audit, OWASP Dependency-Check (optional), Trivy, Syft, OWASP ZAP, SQLMap |
| Release gating | Policy-as-code (`policy/security-gates.yml`), risk acceptances with expiry |
| Monitoring | Prometheus, Grafana (provisioned dashboard) |
| Logging | Fluent Bit, Elasticsearch, Kibana |
| SIEM & runtime | Wazuh (manager, custom correlation rules), Falco (modern eBPF) |
| Cloud & IaC | AWS (EC2, VPC, IAM, EKS, RDS, ECR, KMS, Elastic Beanstalk, CloudFront, SNS, S3), Terraform, LocalStack (local SNS) |
| Configuration management | Puppet 8 (Hiera per environment) |
| Orchestration | Kubernetes, Kustomize, External Secrets |
| Proposed | Suricata (network IDS) |

---

## 6. Quick start

### On a Mac: one command

Install [Docker Desktop for Mac](https://www.docker.com/products/docker-desktop/), then:

```bash
gh repo clone chiragyadav050/sentinelstack     # or: git clone https://github.com/chiragyadav050/sentinelstack.git
cd sentinelstack
./scripts/deploy_on_mac.sh            # app + Nginx + MySQL + Prometheus + Grafana
./scripts/deploy_on_mac.sh siem       # ... plus Fluent Bit, Elasticsearch, Kibana, Wazuh and Falco
```

The script starts Docker if needed, creates `.env` with random secrets, picks a free port, builds and starts the
stack, loads demo data, checks health, configures Kibana, opens the browser and prints every URL and the admin
login. Other commands:

| Command | What it does |
|---|---|
| `./scripts/deploy_on_mac.sh reset` | fresh demo data (also clears login lockouts) |
| `./scripts/deploy_on_mac.sh status` | show containers and the URL |
| `./scripts/deploy_on_mac.sh logs` | follow the app logs |
| `./scripts/deploy_on_mac.sh stop` | stop everything (data is kept) |
| `./scripts/deploy_on_mac.sh wipe` | delete all SentinelStack containers and data volumes (asks first) |

Options: `SEED_ADMIN_PASSWORD='<password>' ./scripts/deploy_on_mac.sh` to choose the admin password on first run;
`NO_MONITORING=1` to skip Prometheus and Grafana. The SIEM profile needs about 3 GB of Docker memory and ~6 GB
of free disk for its images.

| Service | URL |
|---|---|
| SentinelStack (via Nginx) | http://localhost:8080 (or the port printed by the script) |
| Grafana (dashboard: *SentinelStack - Security & Application Overview*) | http://127.0.0.1:3000 |
| Prometheus (alerts at `/alerts`) | http://127.0.0.1:9090 |
| Kibana SIEM dashboard | http://127.0.0.1:5601/app/dashboards#/view/ss-siem-dashboard |

### Option A: fastest (no Docker, uses SQLite)

```bash
cd sentinelstack
pip install -r requirements-dev.txt          # Python 3.10+ recommended
export SEED_ADMIN_PASSWORD='<choose-a-password>'   # PowerShell: $env:SEED_ADMIN_PASSWORD='<choose-a-password>'
python scripts/seed.py                       # demo employees + 12 hours of past security events
python run.py                                # open http://127.0.0.1:5000  → login: admin / <your password>
```

### Option B: Docker Compose by hand

```bash
cp .env.example .env                                                     # then put real random values in .env
docker compose --profile monitoring up -d --build                        # app: http://localhost:8080
docker compose --profile monitoring --profile siem up -d --build         # + logging, SIEM, runtime security
bash scripts/siem_setup.sh                                               # Kibana data views + dashboard
docker compose exec app python scripts/seed.py                           # admin password = SEED_ADMIN_PASSWORD
```

## 7. Demo: see the security working

The full presenter script (what to click, what to say, fallbacks) is **[docs/DEMO_RUNBOOK.md](docs/DEMO_RUNBOOK.md)**.
Short version:

1. Log in as `admin` (do this **first**: the brute-force test below rate-limits your IP).
2. **Employees** → search `' OR 1=1 --` → **403 Request blocked** by the in-app WAF.
3. Attack the app on purpose (localhost only): `python3 scripts/simulate_attacks.py --base http://127.0.0.1:8080`
   (run it twice within 2 minutes to trigger Wazuh's "automated SQL-injection scan" correlation).
4. **Security Center** → the attacks with time, severity, source IP and payload.
5. **Grafana** → attack and request panels move; **Prometheus** `/alerts` → `AttackSpike`.
6. `docker compose exec app sh -c id` → **Falco** flags an unexpected process in the app container.
7. **Kibana** SIEM dashboard → Wazuh alerts (MITRE ATT&CK), correlated incidents, Falco, WAF and Nginx in one place.
8. **CI/CD Pipeline** page → 9 gate results, the **promotion matrix** (PROD blocked by HIGH CVEs) and E7 overhead.
9. Cloud layer in one command: `./scripts/cloud_demo.sh` (SNS on LocalStack, then Puppet, idempotent).

**Automated walkthrough:** `scripts/demo_walkthrough.py` drives a visible Chrome through all of the above with a
speaker caption on every screen and saves a backup screenshot of each one:

```bash
.venv/bin/pip install playwright                          # once; uses the installed Google Chrome
.venv/bin/python scripts/demo_walkthrough.py --manual     # press Enter for each step (or omit --manual)
```

## 8. Security pipeline

Defined in [`.github/workflows/devsecops.yml`](.github/workflows/devsecops.yml); runs on every push and pull request.

| # | Job | Tool(s) | Fails the build when |
|---|---|---|---|
| 1 | Secret detection | Gitleaks (full git history) | a secret is committed |
| 2 | SAST | Bandit (+ SonarQube if `SONAR_TOKEN` is set) | a medium/high code issue is found |
| 3 | SCA | pip-audit | a dependency has a known CVE |
| 4 | Tests | pytest + coverage | any test fails |
| 5 | Build & scan | Docker, Trivy, Syft | the image has a fixable CRITICAL CVE |
| 6 | DAST | OWASP ZAP baseline + authenticated SQLMap | ZAP finds a HIGH issue or SQLMap confirms an injection |
| 3b | SCA (optional) | OWASP Dependency-Check | runs only when the `NVD_API_KEY` secret is set |
| 7 | Release gates | `scripts/gate_check.py` + `policy/security-gates.yml` | never fails the build: it decides how far the build is promoted |
| 8 | Promote | `promote-dev` → `promote-qa` → `promote-preprod` → `promote-prod` | a job is skipped when its environment is blocked |

Run the same checks locally:

```bash
bash scripts/run_security_scans.sh                       # gates 1-7, needs Docker
SEED_ADMIN_PASSWORD='<password>' BASE=http://127.0.0.1:8080 \
  ZAP_TARGET=http://host.docker.internal:8080 bash scripts/run_dast.sh   # ZAP + SQLMap against the running stack
```

Reports are written to `reports/`; `reports/summary.json` feeds the **CI/CD Pipeline** page.

---

## 9. Tests

```bash
pytest -q --cov=app   # 131 tests, 91 % coverage: auth, CRUD, REST API, WAF, lockout, alerting, SNS, headers, RBAC, release gates, E7, metrics
```

---

## 10. Configuration (environment variables)

| Variable | Purpose | Default |
|---|---|---|
| `SECRET_KEY` | Signs session cookies and CSRF tokens | random per start |
| `DATABASE_URL` | SQLAlchemy URL, e.g. `mysql+pymysql://user:pass@db:3306/sentinelstack` | local SQLite file |
| `SEED_ADMIN_PASSWORD` | Admin password created by `scripts/seed.py` | random (printed once) |
| `MAX_FAILED_LOGINS` / `LOCKOUT_MINUTES` | Brute-force threshold and window | `5` / `15` |
| `ALERT_WEBHOOK_URL` | Slack / Discord / Teams incoming webhook (https) | empty = log only |
| `SESSION_COOKIE_SECURE` | Send cookies over HTTPS only | `false` |
| `APP_ENV` / `APP_VERSION` | Shown in the UI and logs | `dev` / `0.5.1` |
| `MYSQL_*`, `GF_SECURITY_ADMIN_PASSWORD`, `HTTP_PORT` | Docker Compose settings (see `.env.example`) | — |

Secrets live only in `.env` (git-ignored). Gitleaks checks every commit.

---

## 11. Deploying to AWS (Phase 6)

1. In AWS IAM, create a policy from [`infra/terraform/ec2/deployer-policy.json`](infra/terraform/ec2/deployer-policy.json)
   (least privilege), attach it to a new IAM user and create an access key.
2. `aws configure` (region `ap-south-1`).
3. `bash scripts/deploy_ec2.sh`: Terraform creates the VPC, subnet, Internet Gateway, Security Group (SSH only from
   your IP), IAM role, SSH key, encrypted EC2 instance (IMDSv2) and Elastic IP; the server hardens itself
   (ufw, fail2ban, key-only SSH, automatic updates); the stack starts behind Nginx; the script prints the URL.
4. When finished: `bash scripts/destroy_ec2.sh` removes everything and stops all charges.

---

## 12. Repository layout

```
sentinelstack/
├── app/                      Flask application
│   ├── __init__.py           app factory: wires config, DB, login, CSRF, security, metrics, routes
│   ├── config.py             all settings (read from environment variables)
│   ├── models.py             database tables: User, Employee, SecurityEvent
│   ├── auth.py               login / register / logout (+ lockout)
│   ├── main.py               dashboard, employees CRUD, Security Center, pipeline page, /healthz
│   ├── api.py                REST API /api/v1
│   ├── forms.py              form validation (password policy, email)
│   ├── metrics.py            Prometheus counters + /metrics
│   ├── pipeline.py           reads summary / promotion / overhead reports for the pipeline page
│   ├── gates.py              release-gate engine (policy-as-code, stdlib only)
│   ├── security/             detector (WAF rules) · events (logging) · bruteforce · alerts · headers
│   ├── templates/            HTML pages (Jinja2)
│   └── static/               CSS, JS, Chart.js
├── tests/                    pytest suite (131 tests)
├── scripts/                  deploy_on_mac · seed · simulate_attacks · run_security_scans · run_dast · summarize_reports
│                             gate_check · measure_pipeline_overhead · siem_setup · sns_demo · puppet_demo · cloud_demo
│                             demo_walkthrough · package_eb · deploy/destroy EC2
├── policy/                   security-gates.yml (per-environment release policy)
├── .github/workflows/        DevSecOps pipeline
├── nginx/                    reverse-proxy configuration
├── monitoring/               Prometheus config + alert rules, Grafana datasource + dashboard
├── logging/                  Fluent Bit pipeline, Kibana saved objects
├── siem/                     Wazuh manager (Dockerfile, ossec.conf, correlation rules), Falco rules
├── config-management/puppet/ Puppet module + Hiera data per environment
├── deploy/localstack/        LocalStack init (SNS topic + SQS subscriber) for the SNS demo
├── infra/terraform/ec2/      Phase 6: EC2 deployment (QA)
├── infra/terraform/aws-eb/   Elastic Beanstalk + CloudFront + SNS (PRE-PROD, CAD brief)
├── infra/terraform/          Phases 7-8: VPC, EKS, IAM, KMS, RDS, ECR
├── k8s/                      Kubernetes base + overlays (dev, qa, preprod, prod)
├── reports/                  summary.json · promotion.json (gate decisions) · overhead.json (E7)
├── Jenkinsfile               alternative CI orchestrator (not executed)
├── Dockerfile · docker-compose.yml · requirements*.txt · .env.example
└── docs/                     LEARNING_GUIDE · DEMO_RUNBOOK · SECURITY_GATES · CLOUD_DEPLOYMENT
```

---

## 13. Roadmap

- Deploy for real once an AWS account is available: `scripts/deploy_ec2.sh` (QA), `terraform apply` in
  `infra/terraform/aws-eb` (PRE-PROD, see [docs/CLOUD_DEPLOYMENT.md](docs/CLOUD_DEPLOYMENT.md)), EKS (PROD)
- Run Fluent Bit and Falco as Kubernetes DaemonSets on EKS; Wazuh agents on the EC2 / Beanstalk hosts
- Suricata network IDS feeding Wazuh (FR-12)
- Record the controlled experiments E1 to E3 (dummy secret, insecure pattern, vulnerable library) as CI evidence
- Enable SonarQube (`SONAR_TOKEN`) and OWASP Dependency-Check (`NVD_API_KEY`) in CI
- Publish deployment events (promotion decisions) to SNS as well (FR-10)
- Fix or formally risk-accept the HIGH base-image CVEs so the PROD gate can pass
- Cosign image signing on top of the existing Syft SBOM; Open Policy Agent for Terraform and Kubernetes

