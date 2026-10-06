# SentinelStack

**An Enterprise DevSecOps Platform for Secure Cloud-Native Application Delivery**
Major Project · B.Tech CSE (CCVT) · UPES · 2026
Chirag Yadav (500122577) · Manav Gupta (500122517) · Pranjali Kanda (500122961) · Mentor: Dr. Sandeep Pratap Singh

SentinelStack integrates security into every stage of delivery:
Development → CI/CD → Security Testing → Containerization → Cloud/Kubernetes → Monitoring → Logging → SIEM.

## Status (mid-project review, v0.5.1)

| Phase | What | Status |
|---|---|---|
| 0–1 | Flask + MySQL app: auth, employee CRUD, REST API, RBAC, in-app WAF, brute-force lockout | ✅ Complete |
| 2 | Git Flow (`main`, `develop`, `feature/*`, `fix/*`, `release/*`), semantic version tags | ✅ Complete |
| 3 | Multi-stage non-root image; Compose stack: Nginx → app → MySQL (+ Prometheus, Grafana) | ✅ Complete |
| 4 | GitHub Actions: 6 jobs, every push / PR | ✅ Complete |
| 5 | 9 security gates: Gitleaks, Bandit, pip-audit, pytest, Trivy, Syft SBOM, OWASP ZAP, SQLMap + real-time alerting | ✅ Complete |
| 6 | AWS EC2 via Terraform (VPC, SG, IAM, key pair, Elastic IP) + hardened bootstrap + Nginx | 🟡 Code complete & validated — deploy pending AWS account verification |
| 7–8 | Terraform for VPC/EKS/IAM/KMS/RDS/ECR + Kustomize overlays (dev/qa/preprod/prod) | 🟡 Written & validated |
| 9 | Prometheus metrics + 4 alert rules; Grafana datasource | 🟡 Partial |
| 10–12 | Fluent Bit → Elasticsearch → Kibana, Wazuh, Falco, Suricata, final docs | ⏳ Planned |

## Run the demo locally (no Docker needed)

```bash
pip install -r requirements-dev.txt
export SEED_ADMIN_PASSWORD='choose-a-strong-one'   # PowerShell: $env:SEED_ADMIN_PASSWORD='...'
python scripts/seed.py          # demo employees + 12h of historical security events
python run.py                   # http://127.0.0.1:5000  (login: admin / your password)
```

**Live attack demo** — log in first, then in a second terminal:

```bash
python scripts/simulate_attacks.py   # SQLi, XSS, path traversal + brute force against localhost only
```

Refresh **Security Center**: the new events appear with source IP `127.0.0.1`.
Note: the brute-force step locks the source IP for 15 minutes (that is the protection working) — re-run `scripts/seed.py` to reset.

## Run the full stack with Docker Compose (Nginx + app + MySQL)

```bash
cp .env.example .env                               # fill in real values
docker compose --profile monitoring up -d --build  # http://localhost:8080 · Prometheus 127.0.0.1:9090 · Grafana 127.0.0.1:3000
docker compose exec app python scripts/seed.py
```

> **OneDrive note:** Docker Desktop's builder can fail with `invalid file request` when the project lives in a
> OneDrive-synced folder. Build from a copy outside OneDrive, then run `docker compose up -d --no-build`.

## Security pipeline

- CI: `.github/workflows/devsecops.yml` — secrets → SAST → SCA → tests → build + Trivy + SBOM → ZAP + SQLMap
- Locally: `bash scripts/run_security_scans.sh`, then with the stack running:
  `SEED_ADMIN_PASSWORD=... BASE=http://127.0.0.1:8080 ZAP_TARGET=http://host.docker.internal:8080 bash scripts/run_dast.sh`
- Results land in `reports/summary.json` and on the **CI/CD Pipeline** page.

Latest run: Gitleaks 0 secrets · Bandit 0 issues · pip-audit 0 CVEs (9 found and fixed) · 27/27 tests ·
Trivy 0 critical (44 high in Debian base packages) · SBOM 120 components · ZAP 0 high / 0 medium / 0 low ·
SQLMap: no injectable parameters, 143 payloads blocked by the WAF.

## Alerting

HIGH-severity events go to `logs/alerts.log`, and to Slack / Discord / Teams if `ALERT_WEBHOOK_URL` is set.
Prometheus rules: `AttackSpike`, `BruteForceSuspected`, `AppDown`, `HighErrorRate` (`monitoring/prometheus/alert.rules.yml`).

## Phase 6 — deploy to AWS EC2

1. Create IAM policy from `infra/terraform/ec2/deployer-policy.json` (least privilege), attach to an IAM user, create an access key.
2. `aws configure` (region `ap-south-1`).
3. `bash scripts/deploy_ec2.sh` → prints the public URL, admin password and SSH command.
4. After the review: `bash scripts/destroy_ec2.sh` (removes everything, stops all charges).

## Tests

```bash
pytest -q        # 27 tests: auth, CRUD, API, WAF detection, lockout, alerting, headers, RBAC, open redirect
```

## Layout

```
app/                Flask app (auth, main, api, security/ WAF + events, metrics)
tests/              pytest suite
scripts/            seed, attack simulation, security scans, DAST, EC2 deploy/destroy
.github/workflows/  DevSecOps pipeline
infra/terraform/    ec2/ = Phase 6 EC2 stack · root = VPC, EKS, IAM, KMS, RDS, ECR (Phase 7-8)
nginx/              reverse proxy config (rate limiting, real client IP)
k8s/                base manifests + overlays (dev, qa, preprod, prod)
monitoring/         Prometheus + Grafana provisioning
```
