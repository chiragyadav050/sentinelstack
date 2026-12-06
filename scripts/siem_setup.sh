#!/usr/bin/env bash
# Imports SentinelStack's Kibana data views, saved searches and SIEM dashboard.
# Run after `docker compose --profile monitoring --profile siem up -d` (deploy_on_mac.sh siem does it for you).
set -euo pipefail
cd "$(dirname "$0")/.."
KIBANA="${KIBANA_URL:-http://127.0.0.1:5601}"

kibana_ready() {  # capture first: `curl | grep -q` fails under pipefail when grep exits early
  local status
  status="$(curl -fs "$KIBANA/api/status" 2>/dev/null || true)"
  case "$status" in *'"overall":{"level":"available"'*) return 0 ;; *) return 1 ;; esac
}

printf '  … waiting for Kibana at %s' "$KIBANA"
for _ in $(seq 1 90); do
  if kibana_ready; then break; fi
  printf '.'; sleep 2
done
echo
kibana_ready || { echo "Kibana is not ready" >&2; exit 1; }

curl -fsS -X POST "$KIBANA/api/saved_objects/_import?overwrite=true" \
  -H "kbn-xsrf: sentinelstack" \
  --form file=@logging/kibana/sentinelstack-saved-objects.ndjson > /tmp/sentinelstack-kibana-import.json
grep -o '"successCount":[0-9]*,"success":[a-z]*' /tmp/sentinelstack-kibana-import.json || cat /tmp/sentinelstack-kibana-import.json
curl -fsS -X POST "$KIBANA/api/data_views/default" -H "kbn-xsrf: sentinelstack" -H "Content-Type: application/json" \
  -d '{"data_view_id":"ss-all","force":true}' >/dev/null
echo "  Kibana dashboard: $KIBANA/app/dashboards#/view/ss-siem-dashboard"
