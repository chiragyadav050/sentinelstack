#!/usr/bin/env bash
# Runs the same security gates as the CI pipeline, locally, and writes reports/ + reports/summary.json.
# Requires: Docker (gitleaks, trivy, syft run as containers), Python with requirements-dev.txt.
set -uo pipefail
cd "$(dirname "$0")/.."
mkdir -p reports
IMAGE="${IMAGE:-sentinelstack:0.5.0}"
# Git-Bash on Windows needs a Windows-style path for docker -v and no path mangling.
ROOT="$(pwd -W 2>/dev/null || pwd)"
export MSYS_NO_PATHCONV=1

echo "[1/7] Gitleaks - secret detection"
# Scans the full git history (same as CI). Git-ignored local files such as .env are never committed.
docker run --rm -v "$ROOT:/repo" zricethezav/gitleaks:v8.18.4 detect --source /repo --config /repo/.gitleaks.toml \
  --redact --report-format json --report-path /repo/reports/gitleaks.json --exit-code 0 >/dev/null 2>&1

echo "[2/7] Bandit - SAST"
python -m bandit -r app -f json -o reports/bandit.json -q || true

echo "[3/7] pip-audit - dependency vulnerabilities (SCA)"
# Run under Python 3.12 (same as the image and CI) so pins like click>=8.3 resolve.
docker run --rm -v "$ROOT:/w" python:3.12-slim sh -c \
  "pip install -q pip-audit==2.7.3 >/dev/null 2>&1; cd /w && pip-audit -r requirements.txt -f json -o reports/pip-audit.json" >/dev/null 2>&1 || true

echo "[4/7] pytest - unit & security tests"
python -m pytest -q --junitxml=reports/junit.xml >/dev/null 2>&1 || true

echo "[5/7] Docker build"
if docker image inspect "$IMAGE" >/dev/null 2>&1 || docker build -t "$IMAGE" . >/dev/null; then
  echo '{"status":"passed"}' > reports/docker.json
else
  echo '{"status":"failed"}' > reports/docker.json
fi

echo "[6/7] Trivy - container image scan"
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$ROOT/reports:/out" aquasec/trivy:0.55.2 \
  image --quiet --format json --output /out/trivy.json --severity LOW,MEDIUM,HIGH,CRITICAL "$IMAGE"

echo "[7/7] Syft - SBOM generation"
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock anchore/syft:v1.14.0 \
  "docker:$IMAGE" -o cyclonedx-json > reports/sbom.cdx.json 2>/dev/null

python scripts/summarize_reports.py
