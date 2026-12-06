#!/usr/bin/env bash
# SentinelStack - cloud layer demo in one command: Amazon SNS alerts (on LocalStack) + Puppet.
#
#   ./scripts/cloud_demo.sh            SNS demo, back to the normal stack, then Puppet for qa
#   ./scripts/cloud_demo.sh prod       ... Puppet for another environment (dev | qa | preprod | prod)
#
# Needs the stack running (./scripts/deploy_on_mac.sh siem) and ~400 MB of free Docker memory for LocalStack.
# Written for the bash 3.2 that ships with macOS.
set -euo pipefail
cd "$(dirname "$0")/.."
PUPPET_ENV="${1:-qa}"
OVERRIDE="-f docker-compose.yml -f docker-compose.aws-local.yml"
bold() { printf '\n\033[1m%s\033[0m\n' "$*"; }

bold "=== 1/2  Amazon SNS security alerts (LocalStack, no AWS account) ==="
docker compose $OVERRIDE --profile aws-local --profile monitoring --profile siem up -d --wait localstack app nginx
./scripts/sns_demo.sh

bold "--- back to the normal stack (LocalStack off, app without SNS settings) ---"
docker compose $OVERRIDE --profile aws-local rm -sf localstack
docker compose --profile monitoring --profile siem up -d --wait app nginx
docker compose --profile siem restart falco >/dev/null 2>&1 || true   # refresh Falco's container names

bold "=== 2/2  Puppet configuration management ($PUPPET_ENV environment) ==="
./scripts/puppet_demo.sh "$PUPPET_ENV"
printf '\n\033[1;32mCloud layer demo finished.\033[0m\n'
