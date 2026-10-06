#!/usr/bin/env bash
# Phase 5 dynamic testing: OWASP ZAP baseline scan + authenticated SQLMap run against a RUNNING SentinelStack.
# Usage: SEED_ADMIN_PASSWORD=... BASE=http://127.0.0.1:8080 bash scripts/run_dast.sh
#   ZAP_TARGET overrides the URL ZAP (in Docker) uses, e.g. http://host.docker.internal:8080 on Docker Desktop.
# Only ever point this at systems you own.
set -uo pipefail
cd "$(dirname "$0")/.."
mkdir -p reports
BASE="${BASE:-http://127.0.0.1:8080}"
ZAP_TARGET="${ZAP_TARGET:-$BASE}"
ROOT="$(pwd -W 2>/dev/null || pwd)"
export MSYS_NO_PATHCONV=1

echo "[1/2] SQLMap - authenticated SQL injection test of /employees?q="
COOKIE="$(python - "$BASE" <<'EOF'
import os, re, sys, urllib.parse, urllib.request
from http.cookiejar import CookieJar
base = sys.argv[1]
jar = CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
page = opener.open(base + "/login", timeout=10).read().decode()
token = re.search(r'name="csrf_token" type="hidden" value="([^"]+)"', page).group(1)
data = urllib.parse.urlencode({"csrf_token": token, "username": "admin",
                               "password": os.environ["SEED_ADMIN_PASSWORD"]}).encode()
opener.open(base + "/login", data=data, timeout=10)
print("; ".join(f"{c.name}={c.value}" for c in jar))
EOF
)"
sqlmap -u "$BASE/employees?q=test" -p q --cookie="$COOKIE" --batch --level=2 --risk=1 \
  --delay=0.1 --timeout=10 --retries=1 --flush-session --output-dir=reports/sqlmap-out \
  > reports/sqlmap.log 2>&1
grep -E "WAF|IPS|not injectable|do not appear|is vulnerable|might be injectable|403" reports/sqlmap.log | tail -5

echo "[2/2] OWASP ZAP baseline (passive) scan of $ZAP_TARGET"
docker run --rm ${ZAP_DOCKER_ARGS:-} -v "$ROOT/reports:/zap/wrk:rw" -t ghcr.io/zaproxy/zaproxy:stable \
  zap-baseline.py -t "$ZAP_TARGET" -J zap.json -r zap.html -I > reports/zap.log 2>&1
tail -3 reports/zap.log

python scripts/summarize_reports.py
