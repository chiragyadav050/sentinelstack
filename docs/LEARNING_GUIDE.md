# SentinelStack: The Learning Guide

*A beginner-friendly, step-by-step explanation of what SentinelStack is, how every part works, and how to use it.*

This guide assumes you know **nothing** about DevOps or security. Read it **in order**: each chapter builds on the
previous one, exactly in the sequence the project was built (Phase 0 → Phase 6). Every chapter has four parts:

1. **The idea**: what the concept is, in plain words (often with a real-life comparison).
2. **Why we need it**: the problem it solves.
3. **Where it is in our project**: the exact files.
4. **Try it**: a small hands-on step so the knowledge sticks.

At the end you will find a request walk-through, a glossary, a self-check quiz and a learning path.

---

## Table of contents

- [Chapter 0: The big picture](#chapter-0-the-big-picture)
- [Chapter 1: Prerequisites you actually need (Phase 0)](#chapter-1-prerequisites-you-actually-need-phase-0)
- [Chapter 2: The application (Phase 1)](#chapter-2-the-application-phase-1)
- [Chapter 3: Security inside the application (Phase 1, continued)](#chapter-3-security-inside-the-application-phase-1-continued)
- [Chapter 4: Git and versioning (Phase 2)](#chapter-4-git-and-versioning-phase-2)
- [Chapter 5: Docker and Docker Compose (Phase 3)](#chapter-5-docker-and-docker-compose-phase-3)
- [Chapter 6: Nginx, the reverse proxy (Phase 3 / 6)](#chapter-6-nginx-the-reverse-proxy-phase-3--6)
- [Chapter 7: CI/CD with GitHub Actions (Phase 4)](#chapter-7-cicd-with-github-actions-phase-4)
- [Chapter 8: The security pipeline (Phase 5)](#chapter-8-the-security-pipeline-phase-5)
- [Chapter 9: Monitoring and alerting (Phase 5 / 9)](#chapter-9-monitoring-and-alerting-phase-5--9)
- [Chapter 10: AWS and Terraform (Phase 6)](#chapter-10-aws-and-terraform-phase-6)
- [Chapter 11: What comes next (Phases 7-12)](#chapter-11-what-comes-next-phases-7-12)
- [Chapter 12: Follow one request through the whole system](#chapter-12-follow-one-request-through-the-whole-system)
- [Chapter 13: Everyday commands (cheat sheet)](#chapter-13-everyday-commands-cheat-sheet)
- [Chapter 14: Troubleshooting](#chapter-14-troubleshooting)
- [Chapter 15: Glossary](#chapter-15-glossary)
- [Chapter 16: Self-check quiz](#chapter-16-self-check-quiz)
- [Chapter 17: Where to learn more](#chapter-17-where-to-learn-more)

---

## Chapter 0: The big picture

### What problem are we solving?

Imagine a company that builds a website. Developers write code, push it, and it goes live. In the traditional way,
a security team checks it **only at the very end**. Problems found there are expensive and slow to fix, and many
are never found:

- a developer accidentally commits a **password or API key** into the code,
- the code uses a **library with a known security hole** (a "CVE"),
- the container image is built on an **old, vulnerable operating system**,
- an attacker tries **SQL injection** or **guesses passwords**, and nobody notices because the logs are everywhere.

### What is DevSecOps?

- **Dev** = development (writing code)
- **Ops** = operations (running the software on servers)
- **DevOps** = automating the path from code to running software
- **DevSecOps** = DevOps **with security checks built into every step**, automatically

> **Analogy: airport security.** An airport does not check passengers only at the plane door. It checks the ticket,
> scans the bag, scans the passenger, checks the passport, and keeps cameras running the whole time.
> SentinelStack does the same for software: many small automatic checkpoints instead of one big check at the end.

### What is SentinelStack made of?

| Part | What it is | Analogy |
|---|---|---|
| **The app** | A small employee-management website (Flask + MySQL) | The passenger we protect |
| **In-app security** | Firewall rules, lockout, alerts inside the app | The bodyguard travelling with the passenger |
| **Git + GitHub** | Where the code lives with its full history | The project's diary |
| **Docker** | Packs the app into a portable box | A shipping container |
| **CI/CD pipeline** | Robot that tests and scans every change | The airport security checkpoints |
| **Nginx** | The front door of the website | The reception desk |
| **Prometheus** | Collects numbers about the app | The CCTV control room |
| **Terraform + AWS** | Builds servers in the cloud from code | An architect's blueprint the builders follow exactly |

### The flow, in one line

```
You write code → push to GitHub → robots scan & test it → it is packed into Docker → runs behind Nginx
→ attacks are blocked & logged → Prometheus watches → (Phase 6) Terraform puts it on AWS
```

---

## Chapter 1: Prerequisites you actually need (Phase 0)

You do not need to be an expert. You need these basics:

### 1.1 The terminal

A terminal is a text window where you type commands. On Windows you have **PowerShell** and **Git Bash**.

| Command | What it does |
|---|---|
| `cd folder` | go into a folder |
| `ls` (or `dir`) | list files |
| `cat file` | show a file's content |
| `python file.py` | run a Python program |

### 1.2 How the web works (HTTP)

When you open a website, your browser sends a **request** and the server sends back a **response**.

- **GET** = "give me a page" (e.g. open the dashboard)
- **POST** = "here is some data" (e.g. submit the login form)
- **Status codes**: `200` OK · `302` redirect · `403` forbidden (blocked) · `404` not found · `429` too many requests · `500` server error

You will see **403** and **429** a lot in this project: they are our security blocking attackers.

### 1.3 Ports

A computer runs many programs; each listens on a numbered "door" called a **port**.
In this project: the app uses `5000` (local) or `8000` (inside Docker), Nginx uses `8080` on your laptop,
MySQL `3306`, Prometheus `9090`, Grafana `3000`.

### 1.4 Environment variables

Settings given to a program from outside, instead of being written in the code, e.g.
`SEED_ADMIN_PASSWORD=...`. We use them so **passwords never appear in the code**.

> **Try it:** open PowerShell and type `python --version` and `docker --version`. If both print a version, you are ready.

---

## Chapter 2: The application (Phase 1)

### 2.1 The idea

The application is a website where an admin manages employees (add, view, edit, delete), plus security pages.
It is intentionally simple: **the project is about protecting it, not about the website itself.**

### 2.2 The building blocks

| Technology | Role in one sentence |
|---|---|
| **Python** | The programming language |
| **Flask** | A small Python framework that turns functions into web pages |
| **SQLAlchemy** | Talks to the database for us, safely |
| **MySQL** | The database (in Docker); **SQLite** is used for quick local runs and tests |
| **Jinja2 templates** | HTML files with placeholders that Flask fills with data |
| **Gunicorn** | A production web server that runs Flask with several worker processes |
| **Chart.js** | Draws the charts in the browser |

### 2.3 How the code is organised

Read these files in this order. Each one is short.

| # | File | What it does |
|---|---|---|
| 1 | `run.py` | The starting point. Creates the app and runs it. |
| 2 | `app/config.py` | All settings, read from environment variables (database URL, lockout limits, log paths). |
| 3 | `app/__init__.py` | The **app factory** `create_app()`: plugs everything together (database, login, CSRF, security, metrics, pages). |
| 4 | `app/models.py` | The **database tables**: `User`, `Employee`, `SecurityEvent`. |
| 5 | `app/forms.py` | Form rules: required fields, valid email, strong password policy. |
| 6 | `app/auth.py` | Login, register, logout. |
| 7 | `app/main.py` | Dashboard, employee pages, Security Center, Pipeline page, `/healthz`. |
| 8 | `app/api.py` | The REST API under `/api/v1` (returns JSON instead of HTML). |
| 9 | `app/templates/` | The HTML pages. `base.html` is the shared layout (sidebar + top bar). |
| 10 | `app/static/` | CSS (the dark theme) and JavaScript (charts). |

### 2.4 Key idea: a "route"

In Flask, a **route** connects a URL to a Python function:

```python
@bp.route("/employees")          # when someone opens /employees ...
@login_required                  # ... and only if they are logged in ...
def employees():                 # ... run this function
    ...
    return render_template("employees/list.html", employees=...)   # ... and send back this page
```

### 2.5 Key idea: the database tables

```
User            Employee                    SecurityEvent
-----------     ------------------------    -------------------------------------
id              id                          id
username        name, email                 event_type  (SQL_INJECTION, LOGIN_FAILURE, ...)
email           department, role, status    severity    (HIGH, MEDIUM, INFO)
password_hash   created_at, updated_at      source_ip, username, path, detail
role (admin/user)                           blocked (yes/no), timestamp
```

Notice: we store `password_hash`, **never the password itself** (see Chapter 3).

### 2.6 The pages

| Page | URL | Who can see it |
|---|---|---|
| Login / Register | `/login`, `/register` | everyone |
| Dashboard | `/` | logged-in users |
| Employees (CRUD) | `/employees` | logged-in users (delete = admin only) |
| Security Center | `/security` | admin only |
| CI/CD Pipeline | `/pipeline` | logged-in users |
| Health check | `/healthz` | everyone (used by Docker to know the app is alive) |
| Metrics | `/metrics` | Prometheus (hidden from the public by Nginx) |
| REST API | `/api/v1/employees`, `/api/v1/security/events` | logged-in users / admin |

### 2.7 Demo data

`scripts/seed.py` wipes the database and fills it with 14 employees, an `admin` user and 12 hours of
**fake past attacks** (from documentation-only IP addresses like `203.0.113.45`) so the charts are not empty.

> **Try it (no Docker needed):**
> ```powershell
> cd sentinelstack
> pip install -r requirements-dev.txt
> $env:SEED_ADMIN_PASSWORD = "<choose-a-password>"
> python scripts\seed.py
> python run.py
> ```
> Open http://127.0.0.1:5000, log in as `admin`, add an employee, edit it, delete it. You just used CRUD
> (**C**reate, **R**ead, **U**pdate, **D**elete).

---

## Chapter 3: Security inside the application (Phase 1, continued)

This is the heart of the project. The app defends itself in **seven layers**.

### 3.1 Password hashing with bcrypt (`app/models.py`)

- **Idea:** we never store passwords. We store a **hash**: a one-way scrambled version.
  When you log in, we hash what you typed and compare hashes.
- **Why bcrypt:** it is deliberately **slow** and adds a random **salt**, so stolen hashes are very hard to crack.
- **Where:** `User.set_password()` and `User.check_password()`.

> Analogy: a fingerprint. You can check whether a finger matches, but you cannot rebuild the finger from the print.

### 3.2 Password policy (`app/forms.py`)

Registration requires at least 10 characters with upper case, lower case, a digit and a symbol.

### 3.3 CSRF protection (`app/extensions.py`, every form)

- **Attack:** a malicious website tricks your logged-in browser into submitting a form to our site.
- **Defence:** every form contains a secret, random **CSRF token**; a request without the right token is rejected.
- **Where:** `CSRFProtect` in `extensions.py`; `{{ form.hidden_tag() }}` / `csrf_token()` in the templates.

### 3.4 The in-app WAF: attack detection (`app/security/detector.py`, `app/security/__init__.py`)

- **WAF** = Web Application Firewall: it inspects incoming requests and blocks malicious ones.
- **How ours works:** before *every* request, `detect_attacks()` looks at all URL parameters, form fields and JSON
  values and tests them against **signature rules** (regular expressions) for three attack families:

| Attack | What the attacker tries | Example payload | Our severity |
|---|---|---|---|
| **SQL injection** | trick the database into running their SQL | `' OR 1=1 --` | HIGH |
| **XSS** (cross-site scripting) | inject JavaScript into a page | `<script>alert(1)</script>` | MEDIUM |
| **Path traversal** | read files outside the website | `../../etc/passwd` | HIGH |

- If a rule matches, the request is **blocked with HTTP 403**, and the event is **logged** and possibly **alerted**.
- Passwords are skipped on purpose (they are hashed, never put into SQL, and a strong password may contain symbols).

> **Important viva point:** the WAF is *not* our main SQL-injection defence. The real defence is that **every
> database query uses SQLAlchemy with bound parameters**, so user input is never pasted into SQL text.
> The WAF adds **detection, logging and alerting**: it tells us *someone is attacking*.

### 3.5 Brute-force protection (`app/security/bruteforce.py`, `app/auth.py`)

- **Attack:** guessing passwords again and again.
- **Defence:** every failed login is saved as a `LOGIN_FAILURE` event. Before checking a password, `is_locked()`
  counts failures for that **username or IP address** in the last **15 minutes**; at **5 or more**, the login is
  refused with HTTP **429** and an `ACCOUNT_LOCKOUT` event is recorded.
- Nginx adds a second layer (Chapter 6).

### 3.6 Security headers (`app/security/__init__.py`)

After every response the app adds headers that tell the browser to be strict:

| Header | Protects against |
|---|---|
| `Content-Security-Policy` | running scripts/styles from other websites (XSS) |
| `X-Frame-Options: DENY` | our page being hidden inside another site (clickjacking) |
| `X-Content-Type-Options: nosniff` | the browser guessing file types dangerously |
| `Referrer-Policy`, `Permissions-Policy` | leaking URLs; access to camera/mic/location |
| `Cross-Origin-*-Policy` | other origins interacting with our pages |

Because of the strict CSP, our HTML has **no inline JavaScript or styles**. Chart data is passed in
`<script type="application/json">` blocks and read by `static/js/app.js`.

### 3.7 Access control and safe redirects

- `@login_required` hides pages from anonymous visitors; `@admin_required` (in `main.py`) limits the Security Center
  and delete actions to admins (others get 403).
- After login, the `next=` redirect only accepts **relative** URLs, so attackers cannot use our login page to bounce
  users to a phishing site (an "open redirect").

### 3.8 Logging every security event (`app/security/events.py`)

`record_event()` is called for every security-relevant action. It writes the event to **three places**:

1. the `security_events` **database table** → shown in the Security Center,
2. `logs/security.log` as **one JSON line per event** → ready for log tools like Wazuh/Kibana (Phase 10),
3. a **Prometheus counter** → numbers for monitoring (Chapter 9),

and then calls `notify()` for alerting (Chapter 9).

> **Try it:** with the app running and logged in, search Employees for `' OR 1=1 --`.
> You get "403 Request blocked". Now open Security Center: your attack is at the top.
> Then run `python scripts\simulate_attacks.py` and refresh Security Center again.

---

## Chapter 4: Git and versioning (Phase 2)

### 4.1 The idea

**Git** records every change to the code as a **commit** (a snapshot with a message). **GitHub** stores the
repository online so the team can share it.

### 4.2 Branches: Git Flow

A **branch** is a parallel line of work. We use the **Git Flow** model:

| Branch | Purpose |
|---|---|
| `main` | Only finished, released versions |
| `develop` | Where finished features are combined |
| `feature/*` | One new feature each, e.g. `feature/alerting` |
| `fix/*` | One bug fix each, e.g. `fix/cves-and-mysql-startup` |
| `release/*` | Preparing a release, e.g. `release/v0.5.1` |

Flow: `feature/x` → merged into `develop` → `release/v…` → merged into `main` → **tagged**.

### 4.3 Tags and semantic versioning

A **tag** is a permanent name on a commit, e.g. `v0.5.1`. Semantic versioning = `MAJOR.MINOR.PATCH`:
- `v0.5.0`: first review build (Phases 0-5 started)
- `v0.5.1`: patch release (CVE fixes, alerting, Nginx, DAST, Phase 6 code)

### 4.4 Commit messages

We use "conventional commits": `feat:` new feature, `fix:` bug fix, `ci:` pipeline change, `chore:` housekeeping,
`docs:` documentation.

> **Try it:**
> ```bash
> git log --oneline --graph --all     # the whole history as a tree
> git branch -a                       # all branches
> git tag                             # v0.5.0, v0.5.1
> git show v0.5.1 --stat              # what that release contains
> ```

---

## Chapter 5: Docker and Docker Compose (Phase 3)

### 5.1 The idea

"It works on my laptop" is a classic problem. **Docker** packs the app *and everything it needs* (Python, libraries,
settings) into one **image**. Running an image creates a **container**. It runs the same on any machine.

> Analogy: an **image** is a recipe, a **container** is a dish cooked from it. You can cook many identical dishes.

### 5.2 Our Dockerfile, explained (`Dockerfile`)

| Step | What it does | Why |
|---|---|---|
| **Stage 1 "builder"** | installs/compiles all Python libraries into "wheels" | build tools stay out of the final image |
| **Stage 2 "runtime"** | starts again from a clean `python:3.12-slim` and copies only the wheels + our code | smaller image, fewer vulnerabilities (**multi-stage build**) |
| `useradd ... app` + `USER app` | the app runs as a normal user, **not root** | if hacked, the attacker has little power |
| `HEALTHCHECK` | Docker calls `/healthz` every 30 s | Docker knows when the app is actually ready/healthy |
| `CMD gunicorn ... --preload` | starts 3 workers; `--preload` sets up the database once before they start | avoids workers racing to create tables (a real bug we found on MySQL) |

### 5.3 Docker Compose: many containers together (`docker-compose.yml`)

Compose starts several containers with one command and connects them:

| Service | Image | Role | Reachable from your laptop? |
|---|---|---|---|
| `nginx` | nginx:1.27-alpine | front door, rate limiting | **yes**, port 8080 |
| `app` | our image | the Flask app | no, only via Nginx |
| `db` | mysql:8.4 | the database | **no**, internal network only |
| `prometheus` | prom/prometheus | collects metrics + alert rules | yes, 127.0.0.1:9090 (`monitoring` profile) |
| `grafana` | grafana/grafana | dashboards | yes, 127.0.0.1:3000 (`monitoring` profile) |

Security choices in the compose file:
- **Two networks:** `frontend` and `backend` (marked `internal`). MySQL lives only on `backend`, so it cannot be
  reached from outside at all.
- The app container is `read_only`, drops all Linux **capabilities**, sets `no-new-privileges` and has a memory limit.
- **Volumes** keep data when containers restart (database files, logs).
- **Profiles:** Prometheus/Grafana only start with `--profile monitoring`, so the small cloud server is not overloaded.

> **Try it:**
> ```powershell
> docker compose --profile monitoring up -d --no-build
> docker compose ps                 # all services "Up", app "healthy"
> docker compose logs app --tail 20 # see the app's logs
> docker compose exec app python scripts/seed.py
> ```
> Open http://localhost:8080.

---

## Chapter 6: Nginx, the reverse proxy (Phase 3 / 6)

### 6.1 The idea

A **reverse proxy** sits in front of the app. Visitors talk to Nginx; Nginx forwards the request to the app and
returns the answer. The app is never exposed directly.

> Analogy: the reception desk of an office. Visitors never walk straight into the manager's room.

### 6.2 What our Nginx does (`nginx/nginx.conf`, `nginx/proxy_params.conf`)

| Feature | Setting | Why |
|---|---|---|
| Hides the app server | `server_tokens off` | attackers learn less about our software |
| **Login rate limit** | 10 requests/minute per IP (+ burst 5) on `/login`, else **429** | stops password guessing early |
| General rate limit | 20 requests/second per IP | slows down floods and scanners |
| **Real client IP** | overwrites `X-Forwarded-For` with the real address | attackers cannot fake their IP in our logs |
| Hides `/metrics` | returns 404 for `/metrics` | internal numbers stay internal (Prometheus reads them directly) |
| JSON access logs | `log_format json` | ready for central logging (Phase 10) |

> **Try it:** after running `simulate_attacks.py --base http://127.0.0.1:8080`, look at the brute-force output:
> the first attempts are "rejected" by the app, then "RATE-LIMITED by Nginx". Two layers working together.

---

## Chapter 7: CI/CD with GitHub Actions (Phase 4)

### 7.1 The idea

- **CI (Continuous Integration):** every time code is pushed, a robot automatically builds and tests it.
- **CD (Continuous Delivery/Deployment):** the robot can then deliver it to an environment.
- **GitHub Actions** is GitHub's robot. Its instructions are a YAML file: `.github/workflows/devsecops.yml`.

### 7.2 How our workflow is organised

- **Triggers (`on:`):** pushes to `main`, `develop`, `feature/**`, `release/**`, pull requests, or a manual button.
- **Jobs** run on fresh Linux machines. `needs:` sets the order:

```
 ┌ 1 secret-scan ┐
 ├ 2 sast        ┤
 ├ 3 sca         ┼──► 5 build-and-scan ──► 6 dast
 └ 4 test        ┘
```

Jobs 1-4 run **in parallel** (fast). Only if *all four pass* is the image built (job 5), and only if the image is
safe is it attacked (job 6). If any gate fails, the pipeline stops: **insecure code never moves forward.**

- **Artifacts:** every job uploads its report (JSON/HTML) so you can download and inspect it.
- **Secrets:** CI uses GitHub Secrets (e.g. `SONAR_TOKEN`); passwords for the test run are generated per run.

> **Try it:** on GitHub open the repository → **Actions** tab → click the latest run → click a job to see its log.

---

## Chapter 8: The security pipeline (Phase 5)

Four kinds of security testing, each catching different problems:

| Type | Full name | Looks at | Analogy |
|---|---|---|---|
| **Secret scan** | — | the git history | checking nobody left keys under the doormat |
| **SAST** | Static Application Security Testing | source code, without running it | proofreading a building plan |
| **SCA** | Software Composition Analysis | third-party libraries | checking ingredients against a recall list |
| **DAST** | Dynamic Application Security Testing | the **running** app, from outside | a professional burglar testing your doors |

### 8.1 The 9 gates

| # | Gate | Tool | What it found for us |
|---|---|---|---|
| 1 | Secret detection | **Gitleaks** scans every commit ever made | 0 secrets |
| 2 | SAST | **Bandit** (Python security linter); SonarQube optional | 0 issues |
| 3 | SCA | **pip-audit** checks `requirements.txt` against vulnerability databases | **9 CVEs found → fixed → 0** |
| 4 | Tests | **pytest**, 27 tests incl. security tests | 27/27 pass |
| 5 | Build | **Docker** builds the image | multi-stage, non-root |
| 6 | Container scan | **Trivy** scans every OS package and library in the image | 0 critical, 44 high (Debian base) |
| 7 | SBOM | **Syft** lists every component in the image | 120 components |
| 8 | DAST | **OWASP ZAP** baseline scan of the running app | 0 high / 0 medium / 0 low |
| 9 | Attack test | **SQLMap**, a real SQL-injection tool, logged in as admin | nothing injectable; 143 payloads blocked |

### 8.2 Real stories from this project (great for the viva)

- **The CVE story:** pip-audit found known vulnerabilities in `flask 3.0.3`, `cryptography 43.0.1` and
  `click 8.1.8`. We upgraded them; a few hours later a *new* advisory appeared for `cryptography 49.0.0`, so we
  upgraded again to `50.0.0`. That is exactly why scanning must run **on every push**, not once.
- **The SQLMap story:** SQLMap first reported "parameter appears to be injectable", because our WAF blocked some
  test payloads (403) but not harmless ones (200), and SQLMap read the difference as true/false answers. SQLMap then
  ran its own false-positive check and concluded *"false positive … all tested parameters do not appear to be
  injectable"*. Our real protection (bound parameters) plus the WAF held.
- **The Trivy story:** the 44 HIGH findings are in Debian packages of the base image, not in our code. The gate
  fails only on **fixable CRITICAL** issues; HIGHs are fixed by rebuilding on newer base images.

### 8.3 What is an SBOM?

A **Software Bill of Materials**: the "ingredients list" of our image (CycloneDX format). When a new vulnerability
like Log4Shell is announced, we can instantly search the SBOM to know whether we are affected.

### 8.4 Where the results go

- Each tool writes a report into `reports/`.
- `scripts/summarize_reports.py` turns them into `reports/summary.json` (pass/warning/fail + a one-line result).
- The app's **CI/CD Pipeline** page (`app/pipeline.py` + `templates/pipeline.html`) shows that summary.

> **Try it:**
> ```bash
> bash scripts/run_security_scans.sh                     # gates 1-7 (Git Bash, Docker running)
> # with the Docker stack running:
> SEED_ADMIN_PASSWORD='<password>' BASE=http://127.0.0.1:8080 \
>   ZAP_TARGET=http://host.docker.internal:8080 bash scripts/run_dast.sh
> ```
> Then refresh the CI/CD Pipeline page. Open `reports/zap.html` in a browser to read the ZAP report.

---

## Chapter 9: Monitoring and alerting (Phase 5 / 9)

### 9.1 Metrics with Prometheus (`app/metrics.py`, `monitoring/prometheus/`)

- The app counts things: requests per page and status, response time, **security events by type and severity**,
  alerts sent. It publishes them at `/metrics` in Prometheus text format.
- **Prometheus** visits `/metrics` every 15 seconds ("scraping") and stores the numbers over time.
- **Grafana** (Phase 9) will draw dashboards from Prometheus. Its data source is already configured.

### 9.2 Alert rules (`monitoring/prometheus/alert.rules.yml`)

| Rule | Fires when |
|---|---|
| `AttackSpike` | more than 5 SQLi/XSS/traversal attempts in 5 minutes (e.g. someone runs SQLMap) |
| `BruteForceSuspected` | more than 10 failed logins in 5 minutes |
| `AppDown` | Prometheus cannot reach the app for 1 minute |
| `HighErrorRate` | more than 5% of requests fail with 5xx errors |

### 9.3 Real-time alerts from the app (`app/security/alerts.py`)

Every **HIGH** event (SQL injection, path traversal, account lockout):
1. is written to `logs/alerts.log`, and
2. if `ALERT_WEBHOOK_URL` is set, is pushed to Slack / Discord / Microsoft Teams in a background thread,
   so a slow webhook never slows the website.

This completes the requirement from our phase plan: *"Your application should **detect it, log it, alert it**."*

> **Try it:** open http://127.0.0.1:9090/alerts to see the four rules. Open http://127.0.0.1:9090, type
> `sentinelstack_security_events_total` and press Execute to see the attack counters.
> To receive real alerts, create a Discord channel webhook, put it in `.env` as `ALERT_WEBHOOK_URL=...`,
> restart the app and search for `' OR 1=1 --`.

---

## Chapter 10: AWS and Terraform (Phase 6)

> **Status:** all Phase 6 code is written and `terraform validate` passes. Deployment waits only for AWS account
> verification. Then it is one command.

### 10.1 Cloud concepts you need

| Term | Meaning | Analogy |
|---|---|---|
| **Region** | a group of AWS data centres (we use `ap-south-1`, Mumbai) | a city |
| **VPC** | your own private network inside AWS | a gated housing society |
| **Subnet** | a smaller part of the VPC; "public" means it can reach the internet | one street in the society |
| **Internet Gateway** | the VPC's connection to the internet | the society's main gate |
| **Security Group** | a firewall around a server: which ports from which addresses | the gate guard's list |
| **EC2** | a virtual server | a rented flat |
| **Elastic IP** | a fixed public IP address | a permanent postal address |
| **IAM** | who/what is allowed to do what in AWS | ID cards with access levels |
| **Key pair** | SSH key used to log in to the server | the flat's key |
| **IMDSv2** | the safer way a server reads its own AWS info | a locked mailbox instead of an open tray |

### 10.2 Terraform: Infrastructure as Code

- **Idea:** instead of clicking around the AWS website, you **describe** the servers and networks in code files.
  Terraform reads them and creates exactly that. Run it again and it changes only what is different.
- **Why:** repeatable, reviewable in Git, identical environments, and one command to delete everything.
- **The four commands:**
  - `terraform init`: download the AWS "plugin" (provider)
  - `terraform plan`: show what *would* change (safe, changes nothing)
  - `terraform apply`: create/update the resources
  - `terraform destroy`: delete everything
- **State:** Terraform remembers what it created in a state file (git-ignored, because it can contain secrets).

### 10.3 What our Phase 6 code creates (`infra/terraform/ec2/`)

| File | Contents |
|---|---|
| `main.tf` | VPC, public subnet, Internet Gateway, route table, **Security Group** (80/443 open, **SSH only from your IP**), IAM role with only SSM + CloudWatch permissions, ED25519 SSH key, **EC2 t3.micro** (Ubuntu 24.04, encrypted disk, IMDSv2 required), **Elastic IP** |
| `variables.tf` | region, instance size, and `ssh_cidr`, with a rule that **refuses** `0.0.0.0/0` (SSH open to the world) |
| `outputs.tf` | prints the public IP, URL and SSH command after `apply` |
| `user_data.sh` | runs once on the new server's first boot: 2 GB swap, updates, **ufw** firewall, **key-only SSH**, root login disabled, **fail2ban**, automatic security updates, Docker |
| `deployer-policy.json` | a **least-privilege** IAM policy for the human/CI deploy user: EC2 only in Mumbai, IAM only on `sentinelstack-*` roles |

### 10.4 The deploy script (`scripts/deploy_ec2.sh`), step by step

1. Finds your public IP so only *you* can SSH in.
2. `terraform apply` builds the network, firewall, IAM role, key and server.
3. Waits until the server finishes hardening itself.
4. Packs **only committed files** with `git archive` (no `.env`, no local database, no keys).
5. Generates fresh random production passwords (kept locally in the git-ignored `keys/` folder).
6. Copies everything over SSH, runs `docker compose up -d --build`, seeds demo data.
7. Checks `http://<public-ip>/healthz` from the internet and prints the URL, admin password and SSH command.

`scripts/destroy_ec2.sh` runs `terraform destroy` to delete everything and stop all charges.

> **Try it now (no AWS account needed):**
> ```bash
> cd infra/terraform/ec2
> terraform init -backend=false
> terraform validate        # "Success! The configuration is valid."
> ```

---

## Chapter 11: What comes next (Phases 7-12)

Some of this is already written as a head start:

| Phase | Plan | Already in the repo |
|---|---|---|
| 7 Terraform (full) | VPC across 2 zones, **EKS** cluster, node group, IAM, **KMS** encryption, **RDS** MySQL, **ECR** registry, VPC flow logs | `infra/terraform/*.tf` (validated) |
| 8 Kubernetes | Deployment, Service, Ingress, ConfigMap, **External Secrets** (from AWS Secrets Manager), HPA autoscaling, **NetworkPolicy**, one overlay per environment | `k8s/base`, `k8s/overlays/{dev,qa,preprod,prod}` |
| 9 Monitoring | Grafana dashboards: CPU, memory, requests, errors, attacks | Prometheus + datasource ready |
| 10 Logging + SIEM | Fluent Bit ships `security.log` and Nginx logs → Elasticsearch → **Kibana** dashboards; **Wazuh** rules and alerts | logs are already JSON |
| 11 Runtime security | **Falco** (alerts when someone opens a shell in a container), **Suricata** (detects port scans) | — |
| 12 Final polish | threat model, sequence diagrams, demo video, report | this guide, README |

Kubernetes in one paragraph: instead of one server running Docker Compose, **Kubernetes** runs containers across many
servers, restarts them if they crash, scales them with traffic (HPA) and isolates environments with **namespaces**.
**Kustomize** lets one base configuration be adjusted per environment (e.g. 1 replica in dev, 3 in prod).

---

## Chapter 12: Follow one request through the whole system

Let's trace an **attack**: someone types `' OR 1=1 --` into the Employees search box.

```
 1. Browser ──GET /employees?q=' OR 1=1 -- ──► Nginx (port 8080)
 2. Nginx: rate limit OK → sets X-Forwarded-For to the real IP → forwards to app:8000
 3. Gunicorn hands the request to Flask
 4. metrics.py  _start_timer()                       ← starts timing
 5. security/__init__.py  detect_attacks()           ← BEFORE any page code runs
      collects q = "' OR 1=1 --"
      detector.inspect_items() → matches SQL-injection rule  ' OR 1=1
 6. events.record_event("SQL_INJECTION", "HIGH", ...)
      ├─ INSERT into security_events table (MySQL)
      ├─ append JSON line to logs/security.log
      ├─ Prometheus counter +1
      └─ alerts.notify() → logs/alerts.log (+ webhook if configured)
 7. abort(403) → error.html "Request blocked by SentinelStack WAF (SQL_INJECTION)"
 8. security headers added → metrics recorded → Nginx returns 403 to the browser
 9. Admin opens Security Center → sees the event; Prometheus sees the counter rise;
    if it happens >5 times in 5 minutes, the AttackSpike alert fires.
```

Now a **normal** search like `Sharma`: steps 1-5 pass, the `employees()` route runs a **parameterised** query
(`Employee.name.ilike(:pattern)`), the template renders the table, status **200**.

---

## Chapter 13: Everyday commands (cheat sheet)

Run from the `sentinelstack` folder.

| I want to… | Command |
|---|---|
| Set everything up on a Mac (one command) | `./scripts/deploy_on_mac.sh` (then `reset` / `status` / `logs` / `stop`) |
| Run the app quickly (SQLite) | `python scripts/seed.py` then `python run.py` → http://127.0.0.1:5000 |
| Start the full Docker stack | `docker compose --profile monitoring up -d --no-build` → http://localhost:8080 |
| See container status | `docker compose ps` |
| Reset demo data | `docker compose exec app python scripts/seed.py` |
| Watch app logs | `docker compose logs -f app` |
| Stop the stack | `docker compose --profile monitoring down` |
| Run the tests | `python -m pytest -q` |
| Attack it (demo) | `python scripts/simulate_attacks.py --base http://127.0.0.1:8080` |
| Run security scans | `bash scripts/run_security_scans.sh` |
| Run ZAP + SQLMap | `bash scripts/run_dast.sh` (see Chapter 8) |
| Check Terraform | `cd infra/terraform/ec2 && terraform init -backend=false && terraform validate` |
| Deploy to AWS | `bash scripts/deploy_ec2.sh` (after `aws configure`) |
| Delete the AWS deployment | `bash scripts/destroy_ec2.sh` |
| See git history | `git log --oneline --graph --all` |

---

## Chapter 14: Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| "Too many failed attempts" or 429 on login | brute-force protection (working as designed) | wait 1 minute; reset with `seed.py` |
| Login works but the attack demo locked me out | the demo brute-forces from your own IP | always log in **before** running `simulate_attacks.py` |
| `docker build` fails with `invalid file request` | Docker Desktop + OneDrive folder | build from a copy outside OneDrive; use `--no-build` |
| `localhost:8080` does not open | stack not running | `docker compose ps`, then `up -d --no-build` |
| App container "unhealthy" | database not ready / config error | `docker compose logs app --tail 50` |
| `pip install` fails for `click==8.3.3` | Python older than 3.10 | use Python 3.12 (as Docker and CI do) |
| `terraform` / `aws` not found | new PATH not loaded | open a new terminal |

---

## Chapter 15: Glossary

| Term | Meaning |
|---|---|
| **API** | a way for programs to talk to each other (ours returns JSON) |
| **Artifact** | a file produced by a CI job (report, image) |
| **bcrypt** | slow, salted password-hashing algorithm |
| **CI/CD** | automatic build/test (CI) and delivery (CD) |
| **Container / Image** | a running packaged app / the package itself |
| **CRUD** | Create, Read, Update, Delete |
| **CSRF** | attack that makes your browser submit forms you did not intend |
| **CSP** | browser rule listing which scripts/styles may run |
| **CVE** | a publicly catalogued security vulnerability (e.g. CVE-2024-xxxx) |
| **DAST / SAST / SCA** | testing the running app / the code / the libraries |
| **DevSecOps** | DevOps with automated security at every stage |
| **Git Flow** | branching model with main, develop, feature, release |
| **Hash** | one-way fingerprint of data |
| **IaC** | Infrastructure as Code (Terraform) |
| **IAM / least privilege** | AWS permissions / give only the minimum permissions needed |
| **Lockout** | temporarily refusing logins after repeated failures |
| **Metric** | a number measured over time (requests, errors, attacks) |
| **Reverse proxy** | server in front of the app (Nginx) |
| **SBOM** | list of all software components in an image |
| **Security Group** | AWS firewall for a server |
| **Shift-left** | doing security checks earlier in the process |
| **SIEM** | system that collects logs from everywhere and detects threats (Wazuh) |
| **SQL injection** | attack that sneaks SQL commands through user input |
| **VPC / Subnet** | private cloud network / part of it |
| **WAF** | Web Application Firewall: blocks malicious web requests |
| **XSS** | attack that injects JavaScript into pages |

---

## Chapter 16: Self-check quiz

Answer these out loud. If you can, you understand the project. (Answers below.)

1. In one sentence, what is DevSecOps?
2. Why do we store a password hash instead of the password?
3. What is the *real* protection against SQL injection in our app, and what does the WAF add?
4. Name the four kinds of security testing in the pipeline and what each one looks at.
5. Why does the pipeline build the Docker image only after jobs 1-4 pass?
6. What two layers stop a brute-force attack?
7. Why is MySQL on an `internal` Docker network?
8. What is an SBOM useful for?
9. What does `terraform plan` do, and why run it before `apply`?
10. Why does our Terraform refuse `ssh_cidr = 0.0.0.0/0`?
11. Where does a blocked attack get recorded? (four places)
12. What is the difference between a 403 and a 429 in our app?

<details>
<summary><b>Show answers</b></summary>

1. Automating software delivery with security checks built into every stage, so problems are caught early.
2. A hash cannot be turned back into the password, so a database leak does not reveal passwords (bcrypt is slow + salted).
3. SQLAlchemy **bound parameters**: input is never pasted into SQL. The WAF adds detection, blocking, logging and alerting.
4. Secret scan (git history), SAST (source code), SCA (third-party libraries), DAST (the running app).
5. Building and attack-testing an image is wasted effort, and risky, if the code already failed security or tests: fail fast.
6. App lockout (5 failures / 15 min per user or IP → 429) and Nginx rate limiting on `/login` (10/min → 429).
7. So it cannot be reached from outside at all; only the app can talk to it.
8. Knowing exactly which components we ship, so we can instantly check exposure to new vulnerabilities.
9. Shows what would change without changing anything, so mistakes are caught before they happen.
10. That would let anyone on the internet try to SSH into the server; we allow only the admin's IP.
11. The `security_events` database table, `logs/security.log` (JSON), a Prometheus counter, and `logs/alerts.log` (+ webhook) if HIGH.
12. 403 = the request itself was malicious and was blocked by the WAF; 429 = too many attempts (lockout or rate limit).

</details>

---

## Chapter 17: Where to learn more

Learn in this order; each topic maps to a phase you have already seen:

1. **Linux & networking basics:** "Linux Journey" (linuxjourney.com); HTTP status codes on MDN Web Docs
2. **Git:** "Pro Git" book (git-scm.com/book), chapters 1-3
3. **Flask:** official Flask tutorial (flask.palletsprojects.com)
4. **Web security:** **OWASP Top 10** (owasp.org/Top10) and PortSwigger Web Security Academy (free labs on SQLi/XSS)
5. **Docker:** Docker's "Get started" guide (docs.docker.com/get-started)
6. **GitHub Actions:** docs.github.com/actions, "Quickstart"
7. **DevSecOps tools:** the official docs for Gitleaks, Trivy, Syft, OWASP ZAP, SQLMap
8. **AWS:** AWS Skill Builder "Cloud Practitioner Essentials" (free)
9. **Terraform:** HashiCorp tutorials "Get Started – AWS" (developer.hashicorp.com/terraform/tutorials)
10. **Kubernetes:** kubernetes.io "Learn Kubernetes Basics" interactive tutorial
11. **Standards behind this project:** NIST SP 800-218 (Secure Software Development Framework) and NIST SP 800-190 (Container Security)

> **Best way to learn this project:** change something small and watch the pipeline react.
> For example, on a new branch change `Flask==3.1.3` back to `Flask==3.0.3` in `requirements.txt`, push it, and
> watch the **pip-audit** gate turn red because of the known CVE. Then change it back and watch it turn green.
> (Do not experiment by committing fake secrets: Gitleaks scans the *entire* history, so a committed secret keeps
> failing the pipeline even after you delete the file.)
