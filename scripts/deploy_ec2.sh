#!/usr/bin/env bash
# Phase 6: provision AWS (Terraform) and deploy SentinelStack to EC2 behind Nginx.
# Prereqs: AWS credentials configured (aws configure), terraform, git, ssh/scp.
# Usage: bash scripts/deploy_ec2.sh
set -euo pipefail
cd "$(dirname "$0")/.."

TF=infra/terraform/ec2
ENV_NAME=qa
KEY="$TF/keys/sentinelstack-$ENV_NAME.pem"
SERVER_ENV="$TF/keys/server.env"

MYIP="$(curl -fsS https://checkip.amazonaws.com | tr -d '[:space:]')"
echo "==> Admin IP for SSH allow-list: $MYIP/32"

echo "==> [1/6] Terraform: VPC, subnet, IGW, Security Group, IAM role, key pair, EC2, Elastic IP"
terraform -chdir="$TF" init -input=false -upgrade >/dev/null
terraform -chdir="$TF" apply -auto-approve -input=false -var "ssh_cidr=$MYIP/32" -var "environment=$ENV_NAME"
IP="$(terraform -chdir="$TF" output -raw public_ip)"
chmod 600 "$KEY" 2>/dev/null || true
SSH_OPTS=(-i "$KEY" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 -o ServerAliveInterval=30)

echo "==> [2/6] Waiting for SSH + cloud-init hardening on $IP"
for _ in $(seq 1 60); do
  if ssh "${SSH_OPTS[@]}" "ubuntu@$IP" 'test -f /var/lib/sentinelstack-bootstrap-done' 2>/dev/null; then break; fi
  sleep 10
done
ssh "${SSH_OPTS[@]}" "ubuntu@$IP" 'test -f /var/lib/sentinelstack-bootstrap-done' || { echo "bootstrap did not finish"; exit 1; }

echo "==> [3/6] Packaging committed code (git archive - no .env, no local DB, no keys)"
ARCHIVE="$(mktemp -u).tar.gz"
git archive --format=tar.gz -o "$ARCHIVE" HEAD

echo "==> [4/6] Generating server secrets (kept locally in $SERVER_ENV, git-ignored)"
if [ ! -f "$SERVER_ENV" ]; then
  python - "$SERVER_ENV" <<'EOF'
import secrets, sys
vals = {"SECRET_KEY": secrets.token_hex(32), "MYSQL_DATABASE": "sentinelstack", "MYSQL_USER": "sentinel",
        "MYSQL_PASSWORD": secrets.token_urlsafe(18), "MYSQL_ROOT_PASSWORD": secrets.token_urlsafe(18),
        "SEED_ADMIN_PASSWORD": "Sentinel@" + secrets.token_urlsafe(6), "GF_SECURITY_ADMIN_PASSWORD": secrets.token_urlsafe(12),
        "SESSION_COOKIE_SECURE": "false", "HTTP_PORT": "80", "APP_ENV": "qa", "ALERT_WEBHOOK_URL": ""}
open(sys.argv[1], "w").write("".join(f"{k}={v}\n" for k, v in vals.items()))
EOF
fi

echo "==> [5/6] Shipping and starting the stack (nginx + app + MySQL)"
scp "${SSH_OPTS[@]}" "$ARCHIVE" "ubuntu@$IP:/tmp/sentinelstack.tar.gz"
scp "${SSH_OPTS[@]}" "$SERVER_ENV" "ubuntu@$IP:/tmp/sentinelstack.env"
ssh "${SSH_OPTS[@]}" "ubuntu@$IP" bash -s <<'REMOTE'
set -euo pipefail
cd /opt/sentinelstack
tar -xzf /tmp/sentinelstack.tar.gz && rm /tmp/sentinelstack.tar.gz
install -m 600 /tmp/sentinelstack.env .env && rm /tmp/sentinelstack.env
mkdir -p reports
sudo docker compose up -d --build
for _ in $(seq 1 40); do
  [ "$(sudo docker inspect -f '{{.State.Health.Status}}' sentinelstack-app-1 2>/dev/null)" = "healthy" ] && break
  sleep 5
done
sudo docker compose exec -T app python scripts/seed.py | grep -v password || true
sudo docker compose ps
REMOTE
rm -f "$ARCHIVE"

echo "==> [6/6] Verifying from the internet"
curl -fsS "http://$IP/healthz" && echo
echo
echo "SentinelStack is live:  http://$IP"
echo "Admin login:            admin / $(grep SEED_ADMIN_PASSWORD "$SERVER_ENV" | cut -d= -f2)"
echo "SSH:                    ssh -i $KEY ubuntu@$IP"
echo "Tear down after review: bash scripts/destroy_ec2.sh"
