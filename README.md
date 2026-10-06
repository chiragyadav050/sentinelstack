# SentinelStack

**An Enterprise DevSecOps Platform for Secure Cloud-Native Application Delivery**

Major Project · B.Tech CSE (Cloud Computing & Virtualization Technology) · University of Petroleum & Energy Studies · 2026
**Team:** Chirag Yadav (500122577) · Manav Gupta (500122517) · Pranjali Kanda (500122961)
**Mentor:** Dr. Sandeep Pratap Singh, School of Computer Science

> New to this project? Start with **[docs/LEARNING_GUIDE.md](docs/LEARNING_GUIDE.md)**: a step-by-step explanation of
> every part of SentinelStack, written for beginners.

---

## 1. What is SentinelStack?

Most teams check security **at the end**, just before an application goes live. By then, leaked passwords,
vulnerable libraries and insecure containers are already baked in, and attacks such as SQL injection often go
unnoticed because logs are scattered across many systems.

SentinelStack is a **DevSecOps platform** that builds security into **every stage** of delivering software:

```
 Develop ─► CI/CD ─► Security Testing ─► Containerize ─► Cloud / Kubernetes ─► Monitor ─► Log ─► SIEM & Detect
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

---

## 3. Architecture

```
                      ┌──────────────────── GitHub Actions (on every push / PR) ────────────────────┐
  Developer ──git──►  │ Gitleaks → Bandit → pip-audit → pytest → Docker build → Trivy → Syft → ZAP + SQLMap │
                      └──────────────────────────────────────┬───────────────────────────────────────┘
                                                             │ image
                                                             ▼
   Browser ──HTTP──►  Nginx (reverse proxy, rate limit) ──► Gunicorn + Flask app ──► MySQL
                                                               │      │
                                         security.log / alerts.log    /metrics ──► Prometheus ──► Grafana
                                                     │                                  (alert rules)
                                                     ▼
                              (planned) Fluent Bit → Elasticsearch → Kibana · Wazuh SIEM
```

Where it runs:

| Environment | Where | Status |
|---|---|---|
| DEV | Docker Compose on a laptop | ✅ Running |
| QA | AWS EC2 via Terraform (`infra/terraform/ec2`) | 🟡 Code complete & validated, deploy pending AWS account verification |
| PRE-PROD / PROD | Amazon EKS via Terraform + Kustomize | ⏳ Planned (code written) |

---

## 4. Project status

| Phase | Scope | Status |
|---|---|---|
| 0 | Prerequisites (Linux, networking, Git) | ✅ Complete |
| 1 | Secure Flask + MySQL application | ✅ Complete |
| 2 | Git & versioning (Git Flow, tags `v0.5.0`, `v0.5.1`) | ✅ Complete |
| 3 | Docker & Docker Compose (with Nginx) | ✅ Complete |
| 4 | CI/CD with GitHub Actions | ✅ Complete |
| 5 | Security pipeline + attack testing + alerting | ✅ Complete |
| 6 | AWS (EC2, VPC, Security Group, IAM, Elastic IP) | 🟡 Terraform validated, one-command deploy ready |
| 7-8 | Terraform for EKS + Kubernetes | 🟡 Written & validated |
| 9 | Monitoring (Prometheus + Grafana) | 🟡 Metrics + alert rules live, dashboards pending |
| 10-12 | Logging + SIEM, runtime security, final docs | ⏳ Planned |

**Latest security results:** Gitleaks 0 secrets · Bandit 0 issues · pip-audit 0 CVEs (9 found and fixed) ·
27/27 tests · Trivy 0 critical (44 high in Debian base image) · SBOM 120 components ·
OWASP ZAP 0 high / 0 medium / 0 low · SQLMap: no injectable parameters, 143 payloads blocked by the WAF.

---

## 5. Tech stack

| Area | Tools |
|---|---|
| Application | Python 3.12, Flask, SQLAlchemy, Flask-Login, Flask-WTF, bcrypt, Gunicorn, HTML/CSS/JS, Chart.js |
| Database | MySQL 8.4 (SQLite for quick local runs and tests) |
| Version control | Git, GitHub (Git Flow) |
| Containers | Docker, Docker Compose, Nginx |
| CI/CD | GitHub Actions |
| Security | Gitleaks, Bandit, SonarQube (optional), pip-audit, Trivy, Syft, OWASP ZAP, SQLMap |
| Monitoring | Prometheus, Grafana |
| Cloud & IaC | AWS (EC2, VPC, IAM, EKS, RDS, ECR, KMS), Terraform |
| Orchestration | Kubernetes, Kustomize, External Secrets |
| Planned | Fluent Bit, Elasticsearch, Kibana, Wazuh, Falco, Suricata |

---

## 6. Quick start

### On a Mac: one command

Install [Docker Desktop for Mac](https://www.docker.com/products/docker-desktop/), then:

```bash
gh repo clone chiragyadav050/sentinelstack     # or: git clone https://github.com/chiragyadav050/sentinelstack.git
cd sentinelstack
./scripts/deploy_on_mac.sh
```

The script starts Docker if needed, creates `.env` with random secrets, picks a free port, builds and starts
Nginx + app + MySQL + Prometheus + Grafana, loads demo data, checks health, opens the browser and prints the
admin login. Other commands:

| Command | What it does |
|---|---|
| `./scripts/deploy_on_mac.sh reset` | fresh demo data (also clears login lockouts) |
| `./scripts/deploy_on_mac.sh status` | show containers and the URL |
| `./scripts/deploy_on_mac.sh logs` | follow the app logs |
| `./scripts/deploy_on_mac.sh stop` | stop everything (data is kept) |

Options: `SEED_ADMIN_PASSWORD='<password>' ./scripts/deploy_on_mac.sh` to choose the admin password on first run;
`NO_MONITORING=1` to skip Prometheus and Grafana.

### Option A: fastest (no Docker, uses SQLite)

```bash
cd sentinelstack
pip install -r requirements-dev.txt          # Python 3.10+ recommended
export SEED_ADMIN_PASSWORD='<choose-a-password>'   # PowerShell: $env:SEED_ADMIN_PASSWORD='<choose-a-password>'
python scripts/seed.py                       # demo employees + 12 hours of past security events
python run.py                                # open http://127.0.0.1:5000  → login: admin / <your password>
```

### Option B: full stack with Docker (Nginx + App + MySQL + monitoring)

```bash
cd sentinelstack
cp .env.example .env                               # then put real random values in .env
docker compose --profile monitoring up -d --build  # app: http://localhost:8080
docker compose exec app python scripts/seed.py     # admin password = SEED_ADMIN_PASSWORD from .env
```

| Service | URL |
|---|---|
| SentinelStack (via Nginx) | http://localhost:8080 |
| Prometheus (alerts at `/alerts`) | http://127.0.0.1:9090 |
| Grafana | http://127.0.0.1:3000 |

> **OneDrive note (Windows):** Docker Desktop's builder can fail with `invalid file request` when the project is in
> a OneDrive-synced folder. Build from a copy outside OneDrive (`docker build -t sentinelstack:0.5.1 .`), then run
> `docker compose --profile monitoring up -d --no-build`.

---

## 7. Demo: see the security working

1. Log in as `admin` (do this **first**: the brute-force test below rate-limits your IP).
2. Go to **Employees** and search for `' OR 1=1 --` → you get **403 Request blocked**.
3. In a terminal, attack the app on purpose (localhost only):
   ```bash
   python scripts/simulate_attacks.py --base http://127.0.0.1:8080   # use :5000 for Option A
   ```
   SQL injection, XSS and path traversal are **BLOCKED**; the brute-force attempts are rejected, then rate-limited.
4. Open **Security Center**: the new attacks are listed with time, severity, source IP and payload.
5. Open **CI/CD Pipeline** to see the results of all 9 security gates.

Reset the demo at any time with `python scripts/seed.py` (or `docker compose exec app python scripts/seed.py`).

---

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
pytest -q     # 27 tests: auth, CRUD, REST API, WAF detection, lockout, alerting, headers, RBAC, open redirect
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
│   ├── pipeline.py           reads reports/summary.json for the pipeline page
│   ├── security/             detector (WAF rules) · events (logging) · bruteforce · alerts · headers
│   ├── templates/            HTML pages (Jinja2)
│   └── static/               CSS, JS, Chart.js
├── tests/                    pytest suite (27 tests)
├── scripts/                  seed · simulate_attacks · run_security_scans · run_dast · summarize_reports · deploy/destroy EC2
├── .github/workflows/        DevSecOps pipeline
├── nginx/                    reverse-proxy configuration
├── monitoring/               Prometheus config + alert rules, Grafana datasource
├── infra/terraform/ec2/      Phase 6: EC2 deployment
├── infra/terraform/          Phases 7-8: VPC, EKS, IAM, KMS, RDS, ECR
├── k8s/                      Kubernetes base + overlays (dev, qa, preprod, prod)
├── reports/summary.json      latest security pipeline summary
├── Dockerfile · docker-compose.yml · requirements*.txt · .env.example
└── docs/LEARNING_GUIDE.md    beginner's guide to everything above
```

---

## 13. Roadmap

- **Phase 6:** run `deploy_ec2.sh` once the AWS account is verified
- **Phases 7-8:** apply the EKS Terraform, deploy with `kubectl apply -k k8s/overlays/<env>`, promote dev → qa → preprod → prod
- **Phase 9:** Grafana dashboards (CPU, memory, requests, errors, attacks)
- **Phase 10:** Fluent Bit → Elasticsearch → Kibana, Wazuh SIEM rules for the JSON security log
- **Phase 11:** Falco (container runtime) and Suricata (network IDS)
- **Phase 12:** threat model, sequence diagrams, demo video, final report

---

*Academic project for UPES. Attack tools in this repository (`simulate_attacks.py`, SQLMap, ZAP) are configured to
target only your own local or deployed SentinelStack instance. Never point them at systems you do not own.*
