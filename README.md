# SentinelStack

**An Enterprise DevSecOps Platform for Secure Cloud-Native Application Delivery**
Major Project · B.Tech CSE (CCVT) · UPES · 2026
Chirag Yadav (500122577) · Manav Gupta (500122517) · Pranjali Kanda (500122961) · Mentor: Dr. Sandeep Pratap Singh

SentinelStack integrates security into every stage of delivery:
Development → CI/CD → Security Testing → Containerization → Cloud/Kubernetes → Monitoring → Logging → SIEM.

## Status (mid-project review)

| Phase | What | Status |
|---|---|---|
| 0–1 | Flask + MySQL app: auth, employee CRUD, REST API, in-app WAF, brute-force lockout | ✅ Done |
| 2 | Git flow (`main`, `develop`, `feature/*`, `release/*`), semantic versioning | ✅ Done |
| 3 | Multi-stage non-root Dockerfile + Docker Compose (app, MySQL, Prometheus, Grafana) | ✅ Done |
| 4–5 | GitHub Actions: Gitleaks, Bandit/SonarQube, pip-audit, pytest, Trivy, Syft, ZAP | ✅ Done (ZAP job defined) |
| 6–7 | Terraform: VPC, EKS, IAM, KMS, RDS, ECR (`infra/terraform`) | 🟡 Written, not applied |
| 8 | Kubernetes manifests + Kustomize overlays for dev/qa/preprod/prod (`k8s/`) | 🟡 Written |
| 9 | Prometheus `/metrics` + Grafana datasource | 🟡 Partial |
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

## Run the full stack with Docker Compose

```bash
cp .env.example .env            # fill in real values
docker compose up -d --build    # app :8000 · Prometheus :9090 · Grafana :3000
docker compose exec app python scripts/seed.py
```

## Security pipeline

- CI: `.github/workflows/devsecops.yml` (runs on every push / PR)
- Locally: `bash scripts/run_security_scans.sh` → raw reports in `reports/`, summary in `reports/summary.json` (shown on the **CI/CD Pipeline** page)

Latest local run: Gitleaks 0 secrets · Bandit 0 issues · pip-audit 8 CVEs (fix: flask 3.1.3, cryptography 49.0.0, click 8.3.3) · 25/25 tests · Trivy 0 critical / 47 high (Debian base packages) · SBOM 120 components.

## Tests

```bash
pytest -q        # 25 tests: auth, CRUD, API, WAF detection, lockout, headers, RBAC, open redirect
```

## Layout

```
app/                Flask app (auth, main, api, security/ WAF + events, metrics)
tests/              pytest suite
scripts/            seed, attack simulation, security scans, report summarizer
.github/workflows/  DevSecOps pipeline
infra/terraform/    AWS VPC, EKS, IAM, KMS, RDS, ECR
k8s/                base manifests + overlays (dev, qa, preprod, prod)
monitoring/         Prometheus + Grafana provisioning
```
