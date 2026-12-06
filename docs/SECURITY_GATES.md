# Release gates and security overhead (AC7, AC8, AC10, E7, E8)

SentinelStack does not just run security scanners; it turns their results into a release decision per
environment. One YAML policy says how strict each environment is, a small engine evaluates it, and CI
promotes a build only as far as the policy allows.

| Piece | File |
|---|---|
| Policy (the rules) | `policy/security-gates.yml` |
| Engine (pure Python, stdlib only) | `app/gates.py` |
| CLI used by CI and locally | `scripts/gate_check.py` |
| Decision evidence | `reports/promotion.json` |
| CI wiring | `.github/workflows/devsecops.yml`: jobs `promotion-gates`, `promote-dev` to `promote-prod` |
| Alternative orchestrator (not executed) | `Jenkinsfile` |
| E7 measurement | `scripts/measure_pipeline_overhead.py` writes `reports/overhead.json` |
| Dashboard | `/pipeline`: "Promotion gates" matrix and "E7 · Security overhead" card |

## 1. The policy model

Each environment has one rule per gate. A gate is a number read from `reports/summary.json`:

| Gate | Measured by |
|---|---|
| `secrets` | Gitleaks findings |
| `sast_high`, `sast_medium` | Bandit issues by severity |
| `sca_vulns` | pip-audit CVEs in `requirements.txt` |
| `test_failures` | pytest failures + errors |
| `trivy_critical`, `trivy_high` | Trivy image vulnerabilities by severity |
| `zap_high`, `zap_medium` | OWASP ZAP alerts by risk |
| `sqlmap_injectable` | SQLMap confirmed injection points |

A rule is `{ max: N, action: block | warn }`. The gate is violated when the value is greater than `max`.

- **block**: the environment is blocked.
- **warn**: the build is promoted, and the warning is recorded.
- **fail_closed** (per environment): if a gate has no data (for example DAST did not run), a block rule
  blocks. "We could not prove it is safe" counts as unsafe. DEV is fail-open (missing data only warns).
- **risk_acceptable**: only PROD's `trivy_high` rule has it. A violation there can be accepted by a
  documented, unexpired risk acceptance (section 5).

An environment's decision is **block** if any rule blocks, **warn** if any rule warned or a risk
acceptance was used, otherwise **allow**.

## 2. The strictness ladder

Each step towards production adds blocking rules. PROD has the strictest policy, as the SRS requires.

| Gate | DEV | QA | PRE-PROD | PROD |
|---|---|---|---|---|
| secrets | **block** | **block** | **block** | **block** |
| test_failures | warn | **block** | **block** | **block** |
| sca_vulns | warn | **block** | **block** | **block** |
| sast_high | warn | **block** | **block** | **block** |
| trivy_critical | warn | warn | **block** | **block** |
| zap_high | warn | warn | **block** | **block** |
| sqlmap_injectable | warn | warn | **block** | **block** |
| sast_medium | warn | warn | warn | **block** |
| zap_medium | warn | warn | warn | **block** |
| trivy_high | warn above 200 | warn above 100 | warn above 50 | **block above 0** (risk-acceptable) |
| missing data | warns | fail-closed | fail-closed | fail-closed |

`trivy_high` has a shrinking budget (200, 100, 50, 0) because most HIGH image CVEs come from Debian
packages in the `python:3.12-slim` base image, many with no fix available yet. Lower environments
tolerate them. PROD does not, unless someone signs off.

The ladder is enforced in code: `gate_check.py` rejects a policy (exit code 3) in which a later
environment is looser than an earlier one: a weaker action, a higher `max`, dropping `fail_closed`, or
adding a risk acceptance that the earlier environment does not allow.

## 3. Today's decision (E8 evidence)

From the committed `reports/summary.json` (Trivy: 0 critical, 44 high):

```
$ python scripts/gate_check.py --env all
GATE                                 VALUE  DEV       QA        PRE-PROD  PROD
Image HIGH CVEs (Trivy)                 44  pass      pass      pass      BLOCK
... (the other 9 gates pass everywhere)
RELEASE DECISION                            ALLOW     ALLOW     ALLOW     BLOCK

PROD      BLOCK  Image HIGH CVEs (Trivy): 44 found, limit 0; no valid risk acceptance on file
```

**The gate stopped a release.** The same build goes DEV to QA to PRE-PROD, and PROD refuses it. That is a
policy decision, not a CI failure. In GitHub Actions the `Promote → PROD` job is skipped and the run
stays green. The reason appears as a warning annotation on the run page and in the job summary of
`7 · Promotion gates`.

Metric (promotions allowed / warned / blocked) for this build: **3 / 0 / 1**.

Exit codes for a single environment: `0` allow, `1` block, `2` allow with warnings, `3` bad input or
invalid policy. `--env all` always exits 0 (report mode; the decisions are in the JSON).

## 4. How CI uses it

```
secret-scan ┐
sast        ├─> build-and-scan ─> dast ─┐
sca         │                           ├─> promotion-gates ─> promote-dev ─> promote-qa ─> promote-preprod ─> promote-prod
test        ┘                           ┘
```

1. `promotion-gates` runs after the six existing jobs (even if one failed, unless the run was cancelled).
   It downloads every scan report artifact, rebuilds `summary.json` with the same summarizer as the local
   scripts, runs `gate_check.py --env all`, writes the decision table to the job summary, and uploads
   `promotion.json` as the `promotion-decision` artifact.
2. Its outputs (`dev`, `qa`, `preprod`, `prod`, each `allow`, `warn` or `block`) gate the `promote-*`
   chain. Each promote job runs only if its environment is not blocked and the previous promote job
   succeeded, so a block also stops every later environment.
3. There is no live cluster. A promote job renders `kubectl kustomize k8s/overlays/<env>` (which proves
   the manifests build) and records the decision.
4. The six existing jobs are unchanged. They remain the hard build gates, for example Bandit failing on
   MEDIUM and Trivy failing on a fixable CRITICAL.

`3b · OWASP Dependency-Check` runs only when an `NVD_API_KEY` repository secret is set (the same pattern
as the optional SonarQube step). Without the secret it prints a notice and passes. With it, it scans
`requirements.txt`, uploads a report, and never fails the build. pip-audit remains the SCA gate.

## 5. Adding a risk acceptance

To ship to PROD despite the 44 HIGH base-image CVEs, add a documented, time-boxed exception at the
bottom of `policy/security-gates.yml` (the file contains this example, commented out):

```yaml
risk_acceptances:
  - id: RA-2026-001
    gate: trivy_high
    justification: >-
      HIGH CVEs are in Debian packages of the python:3.12-slim base image with no fixed
      version available yet; none are reachable from the Flask app.
    approved_by: Security lead (name)
    expires: 2026-12-31
```

Then `python scripts/gate_check.py --env prod` shows `WARN ... accepted under RA-2026-001` (exit 2), and
PROD is promoted with a warning. The rules:

- All five fields are required. An incomplete entry is ignored, and the reason says which field is missing.
- After `expires` the entry stops counting automatically: `risk acceptance RA-2026-001 expired on ...`.
- Only rules marked `risk_acceptable` can be accepted. An acceptance for `secrets` is ignored and
  reported as ignored.

## 6. Reading `reports/promotion.json`

| Field | Meaning |
|---|---|
| `policy_version`, `policy_file` | Which policy made the decision |
| `generated_at`, `evaluated_on` | When it ran (UTC); `evaluated_on` is the date used for risk-acceptance expiry |
| `summary_generated_at` | When the scans that were evaluated ran |
| `metrics.<gate>` | `value` and `source` (for example `trivy.detail` or `trivy.counts.high`) |
| `totals` | Number of environments allowed / warned / blocked |
| `environments[]` | One entry per environment, in promotion order |
| `.decision`, `.exit_code` | `allow`/`warn`/`block`, and 0/2/1 |
| `.reasons`, `.warnings` | Human-readable explanation of every block and warning |
| `.blocked_upstream`, `.promotable` | Whether an earlier environment already stopped the chain |
| `.gates[]` | Per gate: `value`, `max`, `action`, `status` (`pass`/`warn`/`block`/`accepted`), `missing`, `reason`, `risk_acceptance` |

`scripts/summarize_reports.py` now also writes structured `counts` for every stage (for example
`trivy.counts.high`). The engine prefers those and falls back to the older `findings` and `detail`
fields, so older summaries such as the committed one still evaluate correctly.

## 7. E7: security overhead (AC10)

Source: the GitHub Actions API, covering the 8 successful runs of the DevSecOps workflow (all
successful runs that exist; 10 were requested), all on 2026-10-06. Generated by
`python scripts/measure_pipeline_overhead.py`.

| Metric | Mean | Median |
|---|---:|---:|
| Total runner-minutes per run | 5.81 | 5.74 |
| Baseline runner-minutes | 0.99 | 0.97 |
| Security runner-minutes | 4.82 | 4.78 |
| Security share of runner time (%) | 82.92 | 83.30 |
| Wall-clock run duration (min) | 5.04 | 5.00 |
| Execution span, first job start to last scan job end (min) | 4.99 | 4.96 |
| Baseline-only critical path, estimated (min) | 0.99 | 0.97 |
| Wall-clock overhead vs baseline-only path (%) | 407.80 | 401.81 |

| Job | Category | Mean (s) | Share of runner time |
|---|---|---:|---:|
| 1 · Secret detection (Gitleaks) | security | 11.1 | 3.2% |
| 2 · SAST (Bandit + SonarQube) | security | 34.2 | 9.8% |
| 3 · Dependency scan (pip-audit) | security | 20.9 | 6.0% |
| 4 · Unit & security tests | baseline | 32.0 | 9.2% |
| 5 · Docker build, Trivy & SBOM | mixed (55.9 s security) | 83.5 | 24.0% |
| 6 · DAST (OWASP ZAP) + SQLMap | security | 166.9 | 47.9% |

**In one sentence:** the security layer takes about 83% of the CI runner time. A run takes about 5 minutes,
where a plain test-and-build pipeline would take about 1 minute (about 5 times longer). DAST alone is
almost half of all runner time.

How it is measured:

- **Baseline** is work a plain CI/CD pipeline does anyway: checkout, unit tests and `docker build`.
  **Security** is Gitleaks, Bandit, pip-audit, Trivy, Syft, the image hand-off to DAST, and ZAP + SQLMap.
  The mixed build job is split step by step.
- **Wall-clock overhead** compares the measured span with an estimated baseline-only critical path
  (tests, then the image build). The estimate ignores the few seconds of queueing between jobs, so the
  percentage is a slight over-estimate.
- Gitleaks, SAST and SCA run in parallel with the tests, so they cost runner time but almost no wall-clock
  time. The sequential Trivy/SBOM steps and DAST are what make the run longer.

Findings worth mentioning:

- About 23 s of the 34 s SAST job (8-run mean) goes to building the SonarQube action container, even
  though `SONAR_TOKEN` is not set and the scan itself is skipped. Bandit takes about 1 s.
- DAST cost is mostly the passive ZAP baseline and authenticated SQLMap (about 2.3 min). It could run
  only on `develop`/`main`, or nightly, if feedback time mattered more than scanning every push.

Limitations: 8 runs from a single day, on GitHub-hosted runners (noisy timing). The baseline is derived
from the same runs, not measured from a separate baseline-only workflow.

## 8. Mapping to the SRS

| Requirement | Where it is satisfied |
|---|---|
| **AC7**: configured gates influence promotion | `policy/security-gates.yml`, then `promotion-gates` outputs, then conditional `promote-*` jobs. Today PROD is blocked and its job is skipped. |
| **AC8**: DEV, QA, PRE-PROD, PROD represented; what is implemented is documented | All four are in the policy, the Kustomize overlays, the CI promote chain and the `/pipeline` page. **Running:** DEV (Docker Compose, local). **Infrastructure as code only, not live:** QA (AWS EC2, Terraform), PRE-PROD (Elastic Beanstalk + CloudFront, Terraform), PROD (EKS, Terraform + Kustomize). CI renders the overlays; nothing is deployed to the cloud. |
| **AC10**: quantitative comparison, security-enabled vs baseline | Section 7 (`reports/overhead.json`) |
| **E7**: execution-time overhead | Section 7 |
| **E8**: DEV, QA, PRE-PROD promotion and gate decisions | Section 3, `reports/promotion.json`, the `promotion-decision` CI artifact, and the job summary of `7 · Promotion gates` |
| Metric: builds/promotions blocked, warned or allowed | `totals` in `promotion.json` (today 3 allowed, 0 warned, 1 blocked), shown on `/pipeline` |
| PROD uses the strictest policy | Every PROD rule blocks at `max: 0` and is fail-closed. Enforced by the ladder check and by `tests/test_gates.py` |

## 9. Commands

```bash
python scripts/gate_check.py                      # all environments, table + reports/promotion.json
python scripts/gate_check.py --env prod; echo $?  # 1 = blocked
python scripts/gate_check.py --today 2027-01-15   # replay a date, e.g. to show an acceptance expiring
python scripts/measure_pipeline_overhead.py       # refresh E7 from GitHub (needs `gh auth login`)
.venv/bin/pytest -q tests/test_gates.py tests/test_pipeline_page.py tests/test_pipeline_overhead.py
```
