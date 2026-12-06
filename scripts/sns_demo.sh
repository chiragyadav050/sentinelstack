#!/usr/bin/env bash
# SentinelStack - live Amazon SNS alert demo on LocalStack (no AWS account, no AWS CLI on the host).
#
#   1. docker compose -f docker-compose.yml -f docker-compose.aws-local.yml --profile aws-local up -d --build
#   2. ./scripts/sns_demo.sh
#
# It sends ONE SQL-injection request through Nginx, the in-app WAF blocks it (HIGH event), the app
# publishes the alert to the SNS topic, and this script prints the message that arrived on the SQS
# queue subscribed to that topic - i.e. exactly what an e-mail / SMS / Lambda subscriber would get.
# Written for the bash 3.2 that ships with macOS.
set -euo pipefail

cd "$(dirname "$0")/.."

TOPIC_NAME="sentinelstack-security-alerts"
QUEUE_NAME="sentinelstack-security-alerts-inbox"
ATTACK_PATH="/employees?q=%27%20OR%201%3D1%20--"     # ' OR 1=1 --  -> SQL_INJECTION, severity HIGH

bold() { printf '\033[1m%s\033[0m\n' "$*"; }
ok()   { printf '  \033[32m+\033[0m %s\n' "$*"; }
die()  { printf '  \033[31mx %s\033[0m\n' "$*" >&2; exit 1; }

compose() { docker compose -f docker-compose.yml -f docker-compose.aws-local.yml --profile aws-local "$@"; }
aws_local() { compose exec -T localstack awslocal "$@"; }

env_value() {  # env_value KEY -> value from .env (empty if missing)
  if [ -f .env ]; then grep -E "^$1=" .env | tail -n 1 | cut -d= -f2- || true; fi
}

PORT="$(env_value HTTP_PORT)"
BASE_URL="http://127.0.0.1:${PORT:-8080}"

bold "SentinelStack - Amazon SNS alert demo (LocalStack)"

# ---------------------------------------------------------------- preflight
[ -n "$(compose ps --status running -q localstack 2>/dev/null)" ] || die "LocalStack is not running. Start it with:
    docker compose -f docker-compose.yml -f docker-compose.aws-local.yml --profile aws-local up -d --build"

i=0
until aws_local sns list-topics --query 'Topics[].TopicArn' --output text 2>/dev/null | grep -q "$TOPIC_NAME"; do
  i=$((i + 1))
  [ "$i" -gt 30 ] && die "Topic $TOPIC_NAME was not created - check: docker compose ... logs localstack"
  sleep 2
done
TOPIC_ARN="$(aws_local sns list-topics --query 'Topics[].TopicArn' --output text | tr '\t' '\n' | grep "$TOPIC_NAME" | head -n 1)"
QUEUE_URL="$(aws_local sqs get-queue-url --queue-name "$QUEUE_NAME" --query QueueUrl --output text)"
ok "SNS topic  : $TOPIC_ARN"
ok "SQS inbox  : $QUEUE_URL (subscribed to the topic)"

APP_ARN="$(compose exec -T app printenv SNS_TOPIC_ARN 2>/dev/null || true)"
[ -n "$APP_ARN" ] || die "The app container has no SNS_TOPIC_ARN - recreate it with the override:
    docker compose -f docker-compose.yml -f docker-compose.aws-local.yml --profile aws-local up -d --build"
ok "App publishes HIGH events to: $APP_ARN"

# Empty the inbox (receive + delete) so we show the alert for THIS attack only.
while :; do
  HANDLES="$(aws_local sqs receive-message --queue-url "$QUEUE_URL" --max-number-of-messages 10 \
               --wait-time-seconds 0 --query 'Messages[].ReceiptHandle' --output text 2>/dev/null || true)"
  case "$(printf '%s' "$HANDLES" | tr -d '[:space:]')" in ""|None) break ;; esac
  for handle in $HANDLES; do
    aws_local sqs delete-message --queue-url "$QUEUE_URL" --receipt-handle "$handle" >/dev/null || true
  done
done

# ---------------------------------------------------------------- attack
echo
bold "1) Attacker sends:  GET ${BASE_URL}/employees?q=' OR 1=1 --"
STATUS="$(curl -s -o /dev/null -w '%{http_code}' "${BASE_URL}${ATTACK_PATH}" || true)"
if [ "$STATUS" = "502" ]; then
  # Nginx still points at the previous app container (it resolves "app" only at startup).
  ok "Nginx returned 502 (stale upstream after the app was recreated) - restarting Nginx once"
  compose restart nginx >/dev/null 2>&1 || true
  sleep 3
  STATUS="$(curl -s -o /dev/null -w '%{http_code}' "${BASE_URL}${ATTACK_PATH}" || true)"
fi
[ "$STATUS" = "403" ] || die "Expected HTTP 403 from the WAF, got '${STATUS}'. Is the app up at ${BASE_URL}?"
ok "HTTP 403 - blocked by the SentinelStack WAF (event type SQL_INJECTION, severity HIGH)"

# ---------------------------------------------------------------- receive
echo
bold "2) Waiting for the SNS notification on the subscribed queue..."
MESSAGE=""
for attempt in 1 2 3 4; do
  MESSAGE="$(aws_local sqs receive-message --queue-url "$QUEUE_URL" --max-number-of-messages 1 \
               --wait-time-seconds 5 --output json 2>/dev/null || true)"
  printf '%s' "$MESSAGE" | grep -q '"Body"' && break
  MESSAGE=""
done
[ -n "$MESSAGE" ] || die "No SNS message arrived within 20s. Check: docker compose ... logs app | grep -i sns"

echo
bold "3) Message delivered by Amazon SNS (LocalStack):"
printf '%s' "$MESSAGE" | compose exec -T localstack python3 -c '
import json, sys
body = json.loads(json.load(sys.stdin)["Messages"][0]["Body"])   # SNS -> SQS envelope
attrs = {k: v.get("Value") for k, v in (body.get("MessageAttributes") or {}).items()}
print("  TopicArn   :", body.get("TopicArn"))
print("  MessageId  :", body.get("MessageId"))
print("  Timestamp  :", body.get("Timestamp"))
print("  Subject    :", body.get("Subject"))
print("  Attributes :", json.dumps(attrs, sort_keys=True))
print("  ----------------------------------------------------------------")
for line in body.get("Message", "").splitlines():
    print("  " + line)
'

HANDLE="$(printf '%s' "$MESSAGE" | compose exec -T localstack python3 -c 'import json,sys; print(json.load(sys.stdin)["Messages"][0]["ReceiptHandle"])')"
aws_local sqs delete-message --queue-url "$QUEUE_URL" --receipt-handle "$HANDLE" >/dev/null || true
echo
ok "Done. In AWS the same publish fans out to the confirmed e-mail subscription (see docs/CLOUD_DEPLOYMENT.md)."
