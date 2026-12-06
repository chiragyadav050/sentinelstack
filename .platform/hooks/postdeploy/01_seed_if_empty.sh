#!/bin/bash
# Elastic Beanstalk postdeploy hook: load demo data (admin user, employees, sample security events)
# ONLY when the database has no users yet. scripts/seed.py drops all tables, so it must never run
# against a database that already holds data. Never fails the deployment.
set -uo pipefail

log() { echo "[sentinelstack-seed] $*"; }

cid="$(docker ps -q --filter "ancestor=aws_beanstalk/current-app" | head -n 1)"
[ -n "$cid" ] || cid="$(docker ps -q | head -n 1)"
if [ -z "$cid" ]; then
  log "no running container found - skipping"
  exit 0
fi

users="$(docker exec -i "$cid" python - <<'PY' 2>/dev/null | sed -n 's/^USERS=//p' | tail -n 1
from app import create_app
from app.models import User

with create_app().app_context():
    print(f"USERS={User.query.count()}")
PY
)"

if [ "$users" = "0" ]; then
  log "empty database - seeding demo data"
  docker exec "$cid" python scripts/seed.py 2>&1 | grep -vi password || true
else
  log "database already has ${users:-unknown} users - not seeding"
fi
exit 0
