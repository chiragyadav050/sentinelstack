#!/usr/bin/env bash
# SentinelStack - Puppet configuration-management demo (no VM or cloud account needed).
#
#   ./scripts/puppet_demo.sh <dev|qa|preprod|prod>
#
# Runs `puppet apply` for the chosen environment inside a throwaway ubuntu:24.04 container:
#   1. syntax check   - puppet parser validate (manifests) + puppet epp validate (templates)
#   2. first apply    - creates the service user, /opt/sentinelstack (0750), .env (0600),
#                       the systemd unit and the hardening config files
#   3. second apply   - must report 0 changes: proves the code is idempotent
#   4. shows the rendered files and their permissions
#
# The container sets FACTER_sentinelstack_runtime=container, which selects
# config-management/puppet/data/runtime/container.yaml: no apt installs, no systemd, no ufw
# (none of those work inside a container). Everything else is the code a real host runs.
#
# Options (environment variables):
#   PUPPET_DEMO_CACHE=0     keep no image: apt-get install puppet inside the throwaway container on
#                           every run (~1 min, needs internet, leaves nothing behind but ubuntu:24.04)
#   PUPPET_DEMO_REBUILD=1   rebuild the cached image (ubuntu:24.04 + apt-get install puppet)
# Free the disk space afterwards: docker image rm sentinelstack-puppet-demo:local ubuntu:24.04
#
# Requires Docker. Written for the bash 3.2 that ships with macOS.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PUPPET_DIR="$ROOT/config-management/puppet"
IMAGE="sentinelstack-puppet-demo:local"
ENV_NAME="${1:-}"

case "$ENV_NAME" in
  dev|qa|preprod|prod) ;;
  *) echo "usage: $0 <dev|qa|preprod|prod>" >&2; exit 64 ;;
esac

bold() { printf '\033[1m%s\033[0m\n' "$*"; }

command -v docker >/dev/null 2>&1 || { echo "Docker is required." >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "Docker is not running - start Docker Desktop first." >&2; exit 1; }
[ -f "$PUPPET_DIR/manifests/site.pp" ] || { echo "Missing $PUPPET_DIR/manifests/site.pp" >&2; exit 1; }

RUN_IMAGE="$IMAGE"
INSTALL_PUPPET=0
if [ "${PUPPET_DEMO_CACHE:-1}" = "0" ]; then
  # No cached image: install Puppet inside the throwaway container itself.
  RUN_IMAGE="ubuntu:24.04"
  INSTALL_PUPPET=1
elif [ "${PUPPET_DEMO_REBUILD:-0}" = "1" ] || ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  # One-time image: stock ubuntu:24.04 plus the distribution's Puppet package (reused by later runs).
  bold "Building $IMAGE (ubuntu:24.04 + apt-get install puppet) - first run only, ~1 min"
  docker build -q -t "$IMAGE" - <<'DOCKERFILE'
FROM ubuntu:24.04
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends puppet \
 && rm -rf /var/lib/apt/lists/*
DOCKERFILE
fi

CONTAINER="sentinelstack-puppet-demo-${ENV_NAME}-$$"
cleanup() { docker rm -f "$CONTAINER" >/dev/null 2>&1 || true; }
trap cleanup EXIT INT TERM

bold "Puppet demo - environment '$ENV_NAME' in throwaway container $CONTAINER"

# Both applies run in the SAME container, so the second one sees the state the first one created.
docker run --rm -i --name "$CONTAINER" \
  -e FACTER_sentinelstack_env="$ENV_NAME" \
  -e FACTER_sentinelstack_runtime=container \
  -e RUBYOPT=-W0 \
  -e INSTALL_PUPPET="$INSTALL_PUPPET" \
  -v "$PUPPET_DIR:/srv/puppet/sentinelstack:ro" \
  "$RUN_IMAGE" bash -s <<'IN_CONTAINER'
set -uo pipefail
if [ "$INSTALL_PUPPET" = "1" ]; then
  echo "Installing Puppet from the Ubuntu 24.04 archive inside the container (~1 min)..."
  if ! { apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends puppet; } >/tmp/apt.log 2>&1; then
    tail -20 /tmp/apt.log; echo "FAIL: could not install puppet"; exit 1
  fi
fi
CODE=/srv/puppet/sentinelstack
APP_DIR=/opt/sentinelstack
hr() { printf '\n\033[1;36m== %s ==\033[0m\n' "$*"; }
papply() {
  puppet apply --environmentpath /srv/puppet --environment sentinelstack \
    --detailed-exitcodes --color=false "$CODE/manifests/site.pp"
}
changes_of_last_run() {
  awk '/^changes:/{getline; print $2}' "$(puppet config print lastrunfile)" 2>/dev/null
}

. /etc/os-release
hr "Puppet $(puppet --version) on $PRETTY_NAME - sentinelstack_env=$FACTER_sentinelstack_env, runtime=$FACTER_sentinelstack_runtime"

hr "1/4 Syntax check"
cd "$CODE"
if puppet parser validate manifests/site.pp modules/sentinelstack/manifests/*.pp \
   && puppet epp validate modules/sentinelstack/templates/*.epp; then
  echo "OK: $(ls manifests/*.pp modules/sentinelstack/manifests/*.pp | wc -l | tr -d ' ') manifests, $(ls modules/sentinelstack/templates/*.epp | wc -l | tr -d ' ') templates"
else
  echo "FAIL: syntax errors above"; exit 1
fi

hr "2/4 First puppet apply (expect changes)"
papply; rc1=$?
echo "-> exit code $rc1 (2 = changes applied, 0 = nothing to do, 4/6 = failures), resources changed: $(changes_of_last_run)"
if [ "$rc1" -ne 0 ] && [ "$rc1" -ne 2 ]; then echo "FAIL: first run reported failures"; exit 1; fi

hr "3/4 Second puppet apply (idempotency check: expect 0 changes)"
papply; rc2=$?
n2="$(changes_of_last_run)"
echo "-> exit code $rc2, resources changed: ${n2:-0}"
if [ "$rc2" -eq 0 ]; then
  printf '\033[1;32mPASS: idempotent - the second run changed nothing\033[0m\n'
else
  printf '\033[1;31mFAIL: second run exit code %s (expected 0)\033[0m\n' "$rc2"; exit 1
fi

hr "4/4 What Puppet configured"
echo "--- service account"; id sentinel
echo "--- permissions"
stat -c '%a %U:%G %n' "$APP_DIR" "$APP_DIR/.env" /etc/systemd/system/sentinelstack.service
ls -la "$APP_DIR"
echo "--- $APP_DIR/.env (any secret that is not a CHANGE_ME placeholder is masked here)"
sed -E '/=CHANGE_ME$/! s/^((SECRET_KEY|[A-Z_]*PASSWORD)=).+$/\1******** (redacted)/' "$APP_DIR/.env"
echo "--- /etc/systemd/system/sentinelstack.service"
cat /etc/systemd/system/sentinelstack.service
for f in /etc/ssh/sshd_config.d/10-sentinelstack-hardening.conf \
         /etc/fail2ban/jail.d/sentinelstack.local \
         /etc/apt/apt.conf.d/20auto-upgrades \
         /etc/apt/apt.conf.d/52sentinelstack-unattended-upgrades; do
  if [ -f "$f" ]; then echo "--- $f"; cat "$f"; fi
done
if [ ! -f /etc/ssh/sshd_config.d/10-sentinelstack-hardening.conf ]; then
  echo "--- hardening: disabled for this environment (sentinelstack::manage_hardening: false)"
fi
echo "--- skipped in the container (data/runtime/container.yaml): apt packages, systemd services, ufw rules"
IN_CONTAINER

bold "Done - container removed. Re-run with another environment to compare: dev | qa | preprod | prod"
