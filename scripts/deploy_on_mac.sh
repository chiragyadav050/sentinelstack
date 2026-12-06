#!/usr/bin/env bash
# SentinelStack - one-command local deployment for macOS (Apple Silicon or Intel).
#
#   ./scripts/deploy_on_mac.sh            build + start everything (first run also seeds demo data)
#   ./scripts/deploy_on_mac.sh siem       same, plus Fluent Bit -> Elasticsearch -> Kibana, Wazuh SIEM and Falco
#   ./scripts/deploy_on_mac.sh reset      wipe demo data and re-seed (also clears login lockouts)
#   ./scripts/deploy_on_mac.sh status     show containers and URLs
#   ./scripts/deploy_on_mac.sh logs       follow the app logs (Ctrl+C to exit)
#   ./scripts/deploy_on_mac.sh stop       stop everything (data is kept)
#   ./scripts/deploy_on_mac.sh wipe       delete all SentinelStack containers + data volumes (asks first)
#
# Options (environment variables):
#   SEED_ADMIN_PASSWORD=...   choose the admin password on first run (default: random, printed at the end)
#   NO_MONITORING=1           skip Prometheus + Grafana (lighter)
#   WITH_SIEM=1               same as the 'siem' command (needs ~3 GB of Docker memory, ~6 GB of disk for images)
#
# Requires: Docker Desktop for Mac. Written for the bash 3.2 that ships with macOS.
set -euo pipefail

cd "$(dirname "$0")/.."
CMD="${1:-up}"
FIRST_RUN=0

bold() { printf '\033[1m%s\033[0m\n' "$*"; }
ok()   { printf '  \033[32m✔\033[0m %s\n' "$*"; }
warn() { printf '  \033[33m!\033[0m %s\n' "$*"; }
die()  { printf '  \033[31m✘ %s\033[0m\n' "$*" >&2; exit 1; }

PROFILE_ARGS="--profile monitoring"
[ "${NO_MONITORING:-0}" = "1" ] && PROFILE_ARGS=""
WITH_SIEM="${WITH_SIEM:-0}"
case "$CMD" in siem) WITH_SIEM=1; CMD=up ;; esac
# stop/status/logs must also see the SIEM containers if they are running
case "$CMD" in up|deploy|start) ;; *) [ -n "$(docker ps -q --filter name=sentinelstack-wazuh-1 2>/dev/null)" ] && WITH_SIEM=1 ;; esac
[ "$WITH_SIEM" = "1" ] && PROFILE_ARGS="--profile monitoring --profile siem"

compose() { docker compose $PROFILE_ARGS "$@"; }

env_value() {  # env_value KEY -> value from .env (empty if missing)
  if [ -f .env ]; then grep -E "^$1=" .env | tail -n 1 | cut -d= -f2- || true; fi
}

app_url() {
  local port
  port="$(env_value HTTP_PORT)"
  echo "http://localhost:${port:-8080}"
}

# ---------------------------------------------------------------- checks
check_platform() {
  if [ "$(uname -s)" != "Darwin" ]; then
    warn "This script is written for macOS; continuing anyway on $(uname -s)."
  else
    ok "macOS $(sw_vers -productVersion 2>/dev/null || echo '') on $(uname -m)"
  fi
  [ -f docker-compose.yml ] || die "Run this from inside the sentinelstack repository."
}

check_docker() {
  command -v docker >/dev/null 2>&1 || die "Docker not found. Install Docker Desktop: https://www.docker.com/products/docker-desktop/"
  if ! docker info >/dev/null 2>&1; then
    warn "Docker is installed but not running - starting Docker Desktop..."
    if command -v open >/dev/null 2>&1; then open -a Docker || true; fi
    local i=0
    until docker info >/dev/null 2>&1; do
      i=$((i + 1))
      [ "$i" -gt 60 ] && die "Docker did not start within 2 minutes. Open Docker Desktop manually and retry."
      sleep 2
    done
  fi
  docker compose version >/dev/null 2>&1 || die "'docker compose' is missing. Update Docker Desktop."
  ok "Docker $(docker version --format '{{.Server.Version}}' 2>/dev/null) is running"
}

port_in_use() {
  if command -v lsof >/dev/null 2>&1; then
    lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1
  else
    (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
  fi
}

# ---------------------------------------------------------------- .env
PROJECT_VOLUMES="sentinelstack_db-data sentinelstack_grafana-data sentinelstack_app-logs sentinelstack_nginx-logs sentinelstack_es-data sentinelstack_wazuh-logs sentinelstack_falco-events sentinelstack_fluentbit-state"

# Remove every SentinelStack container and data volume (demo data only; asks first).
wipe_data() {
  local reason="$1" answer=""
  warn "$reason"
  if [ ! -t 0 ]; then
    die "Run './scripts/deploy_on_mac.sh wipe' in a terminal to delete the old SentinelStack data, then retry."
  fi
  printf '  Delete ALL SentinelStack containers and data volumes (demo data, logs, dashboards)? [y/N] '
  read -r answer
  case "$answer" in y|Y|yes|YES) ;; *) die "Nothing deleted." ;; esac
  local ids
  ids="$(docker ps -aq --filter label=com.docker.compose.project=sentinelstack)"
  [ -n "$ids" ] && docker rm -f $ids >/dev/null
  for v in $PROJECT_VOLUMES; do docker volume rm "$v" >/dev/null 2>&1 || true; done
  ok "Old SentinelStack containers and volumes removed"
}

# A database volume created with other credentials makes MySQL skip initialisation, so the app
# then fails with "Access denied". That happens when .env is new but the volume is not.
check_stale_volume() {
  if docker volume inspect sentinelstack_db-data >/dev/null 2>&1; then
    wipe_data "A SentinelStack database from an earlier install exists, but its .env (passwords) is gone."
  fi
}

# Keep the configured port, unless something other than our own Nginx is listening on it.
check_port() {
  local port
  port="$(env_value HTTP_PORT)"; port="${port:-8080}"
  if port_in_use "$port" && [ -z "$(docker ps -q --filter name=sentinelstack-nginx-1)" ]; then
    local new=$((port + 1))
    while port_in_use "$new"; do new=$((new + 1)); done
    warn "Port $port is used by another program - switching SentinelStack to $new"
    sed -i '' "s/^HTTP_PORT=.*/HTTP_PORT=${new}/" .env
  fi
}

create_env() {
  if [ -f .env ]; then
    ok ".env already exists - keeping your secrets"
    check_port
    return
  fi
  command -v openssl >/dev/null 2>&1 || die "openssl not found (it ships with macOS)."
  check_stale_volume
  local port=8080
  while port_in_use "$port"; do
    warn "Port $port is busy, trying $((port + 1))"
    port=$((port + 1))
  done
  local admin_pw="${SEED_ADMIN_PASSWORD:-Sentinel-$(openssl rand -hex 4)}"
  umask 077
  cat > .env <<EOF
SECRET_KEY=$(openssl rand -hex 32)
MYSQL_DATABASE=sentinelstack
MYSQL_USER=sentinel
MYSQL_PASSWORD=$(openssl rand -hex 16)
MYSQL_ROOT_PASSWORD=$(openssl rand -hex 16)
SEED_ADMIN_PASSWORD=${admin_pw}
GF_SECURITY_ADMIN_PASSWORD=$(openssl rand -hex 12)
SESSION_COOKIE_SECURE=false
HTTP_PORT=${port}
APP_ENV=dev
ALERT_WEBHOOK_URL=
EOF
  ok "Created .env with random secrets (git-ignored, never pushed)"
  FIRST_RUN=1
}

# ---------------------------------------------------------------- actions
wait_healthy() {
  local id i=0 state=""
  id="$(compose ps -q app)"
  [ -n "$id" ] || die "App container did not start. Run: ./scripts/deploy_on_mac.sh logs"
  printf '  … waiting for the app to become healthy'
  while [ "$state" != "healthy" ]; do
    state="$(docker inspect -f '{{.State.Health.Status}}' "$id" 2>/dev/null || echo starting)"
    i=$((i + 1))
    if [ "$i" -gt 90 ]; then
      echo
      compose logs app --tail 30
      die "App not healthy after 3 minutes (logs above)."
    fi
    printf '.'
    sleep 2
  done
  echo
  ok "App is healthy"
}

seed() {
  local out
  out="$(compose exec -T app python scripts/seed.py 2>&1)" \
    || { echo "$out" | grep -v -i "password" | tail -20; die "Seeding failed (output above)."; }
  echo "$out" | grep -i "^Seeded" || true
  ok "Demo data loaded (14 employees + 12h of security events)"
}

# True when the admin user is missing - e.g. an earlier run created .env but died before seeding.
needs_seed() {
  ! compose exec -T app python -c 'from app import create_app
from app.models import User
with create_app().app_context():
    raise SystemExit(0 if User.query.filter_by(username="admin").first() else 1)' >/dev/null 2>&1
}

summary() {
  local url
  url="$(app_url)"
  echo
  bold "SentinelStack is running"
  echo "  App ............ $url"
  echo "  Login .......... admin / $(env_value SEED_ADMIN_PASSWORD)"
  if [ -n "$PROFILE_ARGS" ]; then
    echo "  Prometheus ..... http://127.0.0.1:9090   (alert rules: /alerts)"
    echo "  Grafana ........ http://127.0.0.1:3000   (admin / value of GF_SECURITY_ADMIN_PASSWORD in .env)"
  fi
  if [ "$WITH_SIEM" = "1" ]; then
    echo "  Kibana (SIEM) .. http://127.0.0.1:5601/app/dashboards#/view/ss-siem-dashboard"
    echo "  Wazuh alerts ... docker compose exec wazuh tail -f /var/ossec/logs/alerts/alerts.log"
    echo "  Falco events ... docker compose logs -f falco"
  fi
  echo
  echo "  Attack demo (log in FIRST):  python3 scripts/simulate_attacks.py --base http://127.0.0.1:${url##*:}"
  echo "  Reset demo / clear lockout:  ./scripts/deploy_on_mac.sh reset"
  echo "  Stop everything:             ./scripts/deploy_on_mac.sh stop"
}

do_up() {
  bold "SentinelStack - deploy on Mac"
  check_platform
  check_docker
  create_env
  bold "Building and starting containers (first time downloads ~1-2 GB)..."
  # On a brand-new machine MySQL initialises itself first; if compose gives up early we keep waiting.
  compose up -d --build || warn "Containers are still starting - waiting for them..."
  wait_healthy
  compose up -d >/dev/null 2>&1 || true   # start anything that was waiting on the app (nginx)
  if [ "$FIRST_RUN" = "1" ] || needs_seed; then seed; else ok "Existing data kept (use 'reset' for fresh demo data)"; fi
  curl -fsS "$(app_url)/healthz" >/dev/null && ok "Nginx → app → MySQL verified at $(app_url)/healthz"
  if [ "$WITH_SIEM" = "1" ]; then
    bold "Configuring Kibana (data views, saved searches, SIEM dashboard)..."
    ./scripts/siem_setup.sh || warn "Kibana setup did not finish - rerun ./scripts/siem_setup.sh in a minute"
  fi
  summary
  if command -v open >/dev/null 2>&1; then open "$(app_url)" || true; fi
}

case "$CMD" in
  up|deploy|start) do_up ;;
  reset)  check_docker; compose up -d >/dev/null 2>&1; wait_healthy; seed; summary ;;
  status) compose ps; echo; echo "App: $(app_url)" ;;
  logs)   compose logs -f app ;;
  stop|down) compose down && ok "Stopped (data volumes kept). Start again with ./scripts/deploy_on_mac.sh" ;;
  wipe)   check_docker; wipe_data "This deletes the SentinelStack database, logs and dashboards (your .env is kept)." ;;
  *) die "Unknown command '$CMD'. Use: up | siem | reset | status | logs | stop | wipe" ;;
esac
