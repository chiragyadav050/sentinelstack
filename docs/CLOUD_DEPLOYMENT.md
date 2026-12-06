# SentinelStack: Cloud Deployment on AWS

This document covers the cloud layer of the CAD "Cloud-Based Major Project Deployment" brief.
It explains how SentinelStack runs on AWS: **Amazon CloudFront** in front of **AWS Elastic Beanstalk**,
with **Amazon SNS** delivering security alerts and **Puppet** managing configuration. Everything is
written as code. The table below shows what has run for real and what has only been validated.

## Status

| Service | Status | Evidence |
|---|---|---|
| **Amazon SNS** (security alerts) | **Implemented in the app and demonstrated end to end on LocalStack** (attack, WAF 403, `sns:Publish`, topic, subscribed SQS queue). Unit-tested with a mocked boto3 client. | `tests/test_sns.py` (12 tests), `scripts/sns_demo.sh` |
| **Elastic Beanstalk** (hosting) | **Terraform written and validated, not deployed.** The source bundle builds. | `terraform validate` passes. `scripts/package_eb.sh` produced a 49-file bundle. |
| **CloudFront** (HTTPS edge/CDN) | **Terraform written and validated, not deployed.** | `terraform validate` and `terraform fmt -check` pass |
| **Puppet** (configuration management) | **Applied in a throwaway Ubuntu 24.04 container** (Puppet 8.4) for dev, qa, preprod and prod. The second run makes 0 changes every time. Not yet applied to a real VM. | `scripts/puppet_demo.sh <env>` |

No AWS account was used: nothing has been created in AWS and no AWS cost was incurred. The final
section, "Deploying for real later", lists the exact commands to go live.

## The 30-second version (for the presenter)

> A user opens the **CloudFront** HTTPS URL. CloudFront serves cached CSS and JS from the edge and
> forwards every other request to **Elastic Beanstalk**. Beanstalk builds the app's Dockerfile on a
> hardened Amazon Linux 2023 instance and runs the container. When the in-app WAF blocks a
> high-severity attack, the app publishes an alert to an **SNS** topic, and the security team gets
> an e-mail within seconds. **Puppet** sets up the self-managed servers the same way in every
> environment (dev, qa, preprod, prod): Docker, the `.env` file, the systemd service and OS hardening.

## Architecture

```
                 HTTPS (default *.cloudfront.net certificate)
   User ─────────────────────────────►  Amazon CloudFront
                                        ├─ /static/*  → cached at the edge (Managed-CachingOptimized)
                                        └─ everything else → not cached (Managed-CachingDisabled
                                           + Managed-AllViewer: cookies, query strings and headers forwarded)
                                               │ HTTP (origin = EB environment CNAME)
                                               ▼
                         AWS Elastic Beanstalk - Docker on Amazon Linux 2023, single t3.small, IMDSv2 only
                         EB nginx :80  ──►  SentinelStack container (gunicorn :8000, non-root user)
                                               │ HIGH event (SQL injection, path traversal, account lockout)
                                               │ boto3 sns:Publish (instance role: this one topic only)
                                               ▼
                         Amazon SNS topic "sentinelstack-security-alerts" (KMS-encrypted, alias/aws/sns)
                                               └──► e-mail subscription (confirmed by the recipient)

   Puppet (config-management/puppet): Docker, git, /opt/sentinelstack, .env (0600), systemd unit, ufw, fail2ban,
   unattended-upgrades and sshd hardening on the self-managed Ubuntu hosts (the EC2 / VM path in infra/terraform/ec2).
   Elastic Beanstalk instances are configured by EB itself (.ebextensions/ and .platform/ in the bundle).
```

---

## 1. Amazon SNS: security notifications

**What it is.** SNS (Simple Notification Service) is AWS's managed publish/subscribe service. An
application publishes a message to a *topic* once, and SNS fans it out to every *subscriber*:
e-mail, SMS, an SQS queue, a Lambda function or an HTTPS endpoint.

**How SentinelStack uses it.** The app already logged every HIGH event to `logs/alerts.log` and
could post to a Slack, Discord or Teams webhook. SNS is a third channel:

1. The WAF (`app/security/__init__.py`) detects an attack and calls `record_event(...)`.
2. `notify()` in `app/security/alerts.py` checks for `severity == "HIGH"` and a well-formed `SNS_TOPIC_ARN`.
3. It builds the message while still inside the request, then publishes from a **daemon thread**.
   A slow or unavailable SNS can therefore never slow down or break the user's request.
4. Each attempt increments the Prometheus counter
   `sentinelstack_alerts_total{channel="sns",result="ok"|"error"}`. A failure is logged and
   counted, never raised.
5. `boto3` is imported lazily inside the publish function, so the app still runs without it.

Here is a real message produced by `build_sns_message()`. The subject is always under 100 ASCII
characters, as SNS requires.

```
Subject: SentinelStack PROD HIGH alert: SQL_INJECTION BLOCKED from 203.0.113.45

SentinelStack security alert

Environment       : PROD
Event type        : SQL_INJECTION
Severity          : HIGH
Response status   : BLOCKED
Source IP         : 203.0.113.45
Request path      : /employees
Detection time    : 2026-12-08T09:15:02Z
Detail            : field=q payload=' OR 1=1 --

Mitigation: the SentinelStack WAF rejected the request (HTTP 403).
```

The message also carries SNS **message attributes** `severity`, `event_type` and `env`. A
subscription can use them as a filter, for example to page only on `env=PROD`. Attacker-controlled
fields (path, detail, IP) are stripped of control characters, so an attacker cannot forge extra
lines in the e-mail.

**Configuration** (`app/config.py`, documented in `.env.example`):

| Variable | Meaning |
|---|---|
| `SNS_TOPIC_ARN` | Topic to publish to. Empty disables SNS. |
| `SNS_ENDPOINT_URL` | Only for emulators such as LocalStack (`http://localstack:4566`). |
| `AWS_REGION` | Defaults to `ap-south-1` (Mumbai). |

No AWS keys are configured anywhere. On Elastic Beanstalk, boto3 gets temporary credentials from
the instance role, and that role may only `sns:Publish` to this one topic.

**Files:** `app/security/alerts.py`, `app/config.py`, `requirements.txt` (`boto3==1.44.19`),
`tests/test_sns.py`, `infra/terraform/aws-eb/sns.tf`, `docker-compose.aws-local.yml`,
`deploy/localstack/init-aws.sh`, `scripts/sns_demo.sh`.

**Tests** (`tests/test_sns.py`, no network: boto3 is replaced by a fake client through
`monkeypatch`) cover:
- the message contains every required field, and the subject is under 100 characters;
- BLOCKED vs DETECTED status;
- header and line injection are neutralised;
- only HIGH events are published (an XSS attack, which is MEDIUM, is not);
- nothing is published when the ARN is unset or when `TESTING` is on;
- a publish exception is swallowed, the request still gets its 403, and the error counter goes up;
- a missing boto3 is counted as an error;
- a successful publish is counted as ok.

### Local SNS demo (LocalStack, no AWS account)

LocalStack emulates SNS and SQS in one container. The init hook creates the topic
`sentinelstack-security-alerts` and an SQS "inbox" queue subscribed to it. The demo script fires
one SQL-injection request through Nginx and prints the SNS message that arrived on the queue,
which is exactly what an e-mail subscriber would receive.

```bash
# uses the image localstack/localstack:4.14.0 (1.8 GB, already pulled on the demo Mac; no LocalStack account needed)
docker compose -f docker-compose.yml -f docker-compose.aws-local.yml --profile aws-local up -d --build
./scripts/sns_demo.sh

# afterwards: stop LocalStack and go back to the normal stack (SNS off)
docker compose -f docker-compose.yml -f docker-compose.aws-local.yml --profile aws-local rm -sf localstack
docker compose --profile monitoring up -d --build
```

Sample output (real run): `HTTP 403 - blocked by the SentinelStack WAF`, then
`Subject : SentinelStack DEV HIGH alert: SQL_INJECTION BLOCKED from 192.168.65.1`, followed by the message body above.

`docker-compose.yml` is not modified. The override adds the `localstack` service (profile
`aws-local`) and sets the app's `SNS_TOPIC_ARN`, `SNS_ENDPOINT_URL` and LocalStack's dummy
credentials (`test`/`test`, which are not real keys). The script runs `awslocal` inside the
LocalStack container, so the host needs no AWS CLI. Nginx resolves the `app` container only at
startup. Recreating the app with the override would therefore leave Nginx pointing at the old
container (HTTP 502). The override restarts Nginx with the app (`depends_on.restart`), and the
script restarts Nginx once if it still sees a 502.

---

## 2. AWS Elastic Beanstalk: application hosting

**What it is.** Elastic Beanstalk is AWS's Platform-as-a-Service. You upload a source bundle and
EB provisions and runs the EC2 instance, security group, web proxy, health monitoring, log
streaming and platform patching.

**How SentinelStack uses it** (`infra/terraform/aws-eb/beanstalk.tf`):
- **Platform:** the newest *"64bit Amazon Linux 2023 … running Docker"* solution stack, found with
  `data "aws_elastic_beanstalk_solution_stack"` and a `name_regex`. EB builds the image from the
  repo's root **Dockerfile**: multi-stage, non-root user, the same image the CI pipeline scans with
  Trivy.
- **Single instance, t3.small**, enhanced health reporting with health check path **`/healthz`**,
  **IMDSv2 required** (`DisableIMDSv1 = true`, which blocks SSRF credential theft), gp3 root volume,
  and logs streamed to CloudWatch for 7 days.
- **Environment variables:** `APP_ENV`, `SNS_TOPIC_ARN` (wired to the Terraform topic), `AWS_REGION`
  and `SESSION_COOKIE_SECURE=true`. The secrets `SECRET_KEY`, `SEED_ADMIN_PASSWORD` and
  `DATABASE_URL` are sensitive Terraform variables with **no defaults in Git**. Pass them as
  `TF_VAR_*`.
- **IAM, least privilege** (`iam.tf`):
  - The instance role gets the AWS-managed `AWSElasticBeanstalkWebTier` policy plus one inline
    statement: `sns:Publish` on this one topic.
  - A separate EB service role handles enhanced health and managed updates.
- **Source bundles** are stored in a private S3 bucket (`s3.tf`) with:
  - all public access blocked and ACLs disabled;
  - SSE-S3 encryption and versioning;
  - TLS-only access.

  The bucket name starts with `elasticbeanstalk-` on purpose: the managed WebTier policy already
  lets instances read such buckets, so no extra S3 permission is needed.

**Packaging** (`scripts/package_eb.sh`) builds `dist/sentinelstack-eb-<version>.zip`:
- It starts from `git archive HEAD`, limited to the runtime files: `Dockerfile`, `.dockerignore`,
  `requirements.txt`, `run.py`, `app/`, `scripts/`, `.ebextensions/` and `.platform/`.
- It overlays the working-tree versions of those files. `.gitignore` is respected, so `.env`,
  logs and `*.db` can never get in.
- **`docker-compose.yml` is deliberately left out.** If it were present, EB would switch to Docker
  Compose mode (nginx, MySQL and `.env`) instead of the single Dockerfile.
- The script fails if the bundle contains a compose file, `.env`, `*.db`, `*.pem` or `*.tfstate`.
- Uncommitted builds are labelled `-dirty-<timestamp>`, because EB refuses to reuse a version label.

**Files shipped inside the bundle:**
- `.ebextensions/01-sentinelstack.config` sets the health check URL, the nginx proxy and
  `DATABASE_URL=sqlite:////tmp/sentinelstack.db`. The container runs as the non-root `app` user,
  which cannot write to `/app`, so the default SQLite path would fail. `/tmp` is writable but
  **not persistent**, which is fine for a demo. For production, point `DATABASE_URL` at RDS MySQL
  (`infra/terraform/rds.tf`).
- `.platform/hooks/postdeploy/01_seed_if_empty.sh` loads the demo data (admin user, employees,
  sample events) **only if the database has no users**, because `seed.py` drops all tables. It
  never fails a deployment.

---

## 3. Amazon CloudFront: HTTPS edge and CDN

**What it is.** CloudFront is AWS's content delivery network. It terminates HTTPS at edge locations
close to users, caches static content and forwards everything else to an *origin*.

**How SentinelStack uses it** (`infra/terraform/aws-eb/cloudfront.tf`):
- **Origin:** the Elastic Beanstalk environment CNAME, as an **http-only** custom origin, because a
  single-instance EB environment has no TLS listener.
- **Viewer protocol:** `redirect-to-https` with the default `*.cloudfront.net` certificate, so users
  always get HTTPS. That is why the app runs with `SESSION_COOKIE_SECURE=true`.
- **Default behaviour:** the managed **CachingDisabled** cache policy plus the managed **AllViewer**
  origin request policy.
  - Pages such as the dashboard, employees and Security Center are personalised and authenticated
    with a session cookie, so they must **never** be cached.
  - Every cookie, header and query string reaches the app unchanged, so logins, CSRF tokens and the
    WAF (which inspects query strings and form bodies) behave exactly as they do locally.
- **`/static/*` behaviour:** the managed **CachingOptimized** policy, so CSS, JS and images are
  served from the edge.
- HTTP/2 and HTTP/3, IPv6, compression, and `PriceClass_200`, which includes Indian edge locations.

---

## 4. Puppet: configuration management

**What it is.** Puppet is declarative configuration management. You describe the desired state of a
server (packages, files, users, services) and `puppet apply` converges the machine to it.
Re-running it changes nothing: Puppet is **idempotent**.

**Where it fits.** Elastic Beanstalk configures its own instances through `.ebextensions` and
`.platform`. Puppet covers the **self-managed hosts**: the hardened Ubuntu VM or EC2 path
(`infra/terraform/ec2/`) that runs the full docker-compose stack.

**Module layout** (`config-management/puppet/`):

| File | Role |
|---|---|
| `manifests/site.pp` | Node definition. Refuses to run unless the `sentinelstack_env` fact is dev, qa, preprod or prod. |
| `modules/sentinelstack/manifests/init.pp` | Typed parameters, all from Hiera. Ordering is `install → config ~> service` (+ `hardening`). Refuses to deploy `CHANGE_ME` secrets unless explicitly allowed. |
| `…/install.pp` | Docker (`docker.io`, `docker-compose-v2`), git, and an unprivileged `sentinel` account with no shell and **not** in the docker group. |
| `…/config.pp` | `/opt/sentinelstack` (owner `sentinel`, **0750**), an optional git checkout, and **`.env` rendered from Hiera with mode 0600**. The `.env` content is `Sensitive`, so Puppet logs never show secrets. |
| `…/service.pp` | `sentinelstack.service`, a systemd oneshot unit running `docker compose [--profile …] up -d` / `down`. A change to `.env` restarts the stack. |
| `…/hardening.pp` | **ufw** (default deny; 22/80/443 allowed; SSH rate-limited in strict mode), **fail2ban** (sshd jail), **unattended-upgrades**, and an **sshd** drop-in with `PasswordAuthentication no`. |
| `hiera.yaml`, `data/…` | Hiera 5 hierarchy: `runtime/<runtime>.yaml` → `env/<env>.yaml` → `common.yaml` |

**Per-environment settings** (`data/env/*.yaml`):

| | dev | qa | preprod | prod |
|---|---|---|---|---|
| `APP_ENV` | dev | qa | preprod | prod |
| compose profiles | monitoring | monitoring | monitoring | none (app only) |
| log level | DEBUG | INFO | INFO | WARNING |
| hardening | off | baseline | strict | strict (+ 24 h bans, auto-reboot for kernel fixes) |
| placeholder secrets | allowed | refused | refused | refused |

Secrets are only placeholders in Git (`CHANGE_ME`). `hiera.yaml` shows where an encrypted
`hiera-eyaml` level plugs in for real secrets.

**Toggles for containers:** `manage_packages`, `manage_service`, `manage_repo`,
`manage_hardening` and `hardening::manage_firewall`. The fact `sentinelstack_runtime=container`
selects `data/runtime/container.yaml`, which turns off apt, systemd and ufw (none of them work in a
container). Every config file is still rendered, so the demo shows the real output.

### Local Puppet demo (throwaway container)

```bash
./scripts/puppet_demo.sh qa      # or dev | preprod | prod
```

The demo runs in a throwaway `ubuntu:24.04` container:
1. it installs the distribution's Puppet package and runs `puppet parser validate` and `puppet epp validate`;
2. it applies the code (changes reported);
3. it applies **again** and requires exit code 0 with **0 changes**, which proves idempotency;
4. it prints the rendered `.env` (placeholders only), the systemd unit, the sshd, fail2ban and
   unattended-upgrades files, and the `0750`/`0600` permissions.

Run `qa` and then `prod` to show the per-environment differences.

By default the first run caches a small image, `sentinelstack-puppet-demo:local`. Use
`PUPPET_DEMO_CACHE=0` to install Puppet in the container on every run instead. To free the space
afterwards, run `docker image rm sentinelstack-puppet-demo:local ubuntu:24.04`.

---

## Presenter demo runbook

```bash
cd sentinelstack

# 1. SNS alert, live on the laptop (LocalStack image already pulled)
docker compose -f docker-compose.yml -f docker-compose.aws-local.yml --profile aws-local up -d --build
./scripts/sns_demo.sh
docker compose -f docker-compose.yml -f docker-compose.aws-local.yml --profile aws-local rm -sf localstack
docker compose --profile monitoring up -d --build        # back to the normal stack

# 2. Puppet: the same code, two environments, idempotent
./scripts/puppet_demo.sh qa
./scripts/puppet_demo.sh prod

# 3. Elastic Beanstalk + CloudFront + SNS as code (offline validation only)
terraform -chdir=infra/terraform/aws-eb init -backend=false
terraform -chdir=infra/terraform/aws-eb validate
terraform fmt -check -recursive infra/terraform
./scripts/package_eb.sh && ls -lh dist/

# 4. SNS unit tests
.venv/bin/pytest -q tests/test_sns.py
```

---

## Deploying for real later (not done; needs an AWS account)

Prerequisites: an AWS account, `aws configure` with a deployer user, and Terraform 1.6 or newer.
**t3.small is not free-tier eligible**, so destroy the stack as soon as the demo is over.

```bash
# 1. Package the app
./scripts/package_eb.sh                                  # -> dist/sentinelstack-eb-<version>.zip

# 2. Provide secrets through the environment (never in a file that is committed)
export TF_VAR_secret_key="$(openssl rand -hex 32)"
export TF_VAR_seed_admin_password="$(openssl rand -base64 18)"

# 3. Create everything: S3 bucket, EB app, version and environment, IAM roles, SNS topic, CloudFront
cd infra/terraform/aws-eb
terraform init
terraform apply \
  -var "bundle_path=$(ls -t ../../../dist/sentinelstack-eb-*.zip | head -n 1)" \
  -var "alert_email=you@example.com"
#   EB needs ~10 min (it builds the image on the instance); CloudFront needs ~5-15 min.

# 4. Confirm the SNS e-mail subscription: click the link in "AWS Notification - Subscription Confirmation".

# 5. Test end to end
terraform output cloudfront_url                          # open it, log in as admin
curl -s -o /dev/null -w '%{http_code}\n' "$(terraform output -raw cloudfront_url)/employees?q=%27%20OR%201%3D1%20--"
#   -> 403 from the WAF, and an SNS e-mail arrives within seconds

# 6. Tear down: removes everything Terraform created, including the uploaded bundles
terraform destroy
```

To ship a new version, run `package_eb.sh` again, then `terraform apply` with the new `bundle_path`.

## Security notes and known limitations (honest list)

- **CloudFront → EB is plain HTTP** (as specified). Browser traffic is HTTPS, but the hop from the
  edge to the origin is not. Production fix: a load-balanced EB environment with an ACM certificate,
  and `origin_protocol_policy = "https-only"`.
- **The EB URL is also directly reachable**, which bypasses CloudFront. Production fix: allow
  port 80 only from the AWS-managed CloudFront origin-facing prefix list, or require a secret
  origin header.
- **SQLite in `/tmp` is ephemeral.** Every redeploy starts with a fresh, re-seeded database. Use RDS
  for persistence.
- **Secrets end up in the Terraform state and the EB configuration.** Keep state in an encrypted,
  private backend (S3 with SSE and locking). Better still, move to AWS Secrets Manager.
- **`X-Forwarded-For`:** behind CloudFront the app logs the first address in the header, which a
  client can pre-set. Production fix: trust only the address CloudFront appends
  (`CloudFront-Viewer-Address`).
- **LocalStack is an emulator.** It does not enforce IAM or the KMS key policy, so the LocalStack
  demo proves the application side (message, threading, metrics), not the AWS permissions.
- **SNS e-mail subscriptions must be confirmed** by the recipient before anything is delivered.

## Validation evidence

| Check | Command | Result |
|---|---|---|
| Unit tests | `.venv/bin/pytest -q` | all pass (12 of them are the new SNS tests) |
| SAST | `.venv/bin/bandit -r app -ll` | No issues identified |
| Dependency CVEs | `.venv/bin/pip-audit -r requirements.txt` | No known vulnerabilities found (with `boto3==1.44.19`) |
| Terraform | `terraform -chdir=infra/terraform/aws-eb init -backend=false` / `validate` | Success, the configuration is valid (hashicorp/aws 5.100.0) |
| Terraform style | `terraform fmt -check -recursive infra/terraform` | clean |
| Compose override | `docker compose -f docker-compose.yml -f docker-compose.aws-local.yml --profile aws-local config -q` | valid |
| EB bundle | `./scripts/package_eb.sh` | 49 files, 144 KB, no compose file, `.env` or `*.db` |
| Puppet syntax | `puppet parser validate` + `puppet epp validate` (inside the demo) | OK: 6 manifests, 5 templates |
| Puppet idempotency | `./scripts/puppet_demo.sh dev\|qa\|preprod\|prod` | run 1: 13 changes (dev: 5, hardening off); run 2: 0 changes, exit 0, PASS for all four |
| SNS end to end | `./scripts/sns_demo.sh` (LocalStack 4.14.0) | HTTP 403, then the SNS message received on the subscribed SQS queue; 0 SNS delivery errors in `alerts.log` |
