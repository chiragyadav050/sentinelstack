#!/usr/bin/env bash
# Tears down everything deploy_ec2.sh created (stops all AWS charges, incl. the Elastic IP).
set -euo pipefail
cd "$(dirname "$0")/.."
MYIP="$(curl -fsS https://checkip.amazonaws.com | tr -d '[:space:]')"
terraform -chdir=infra/terraform/ec2 destroy -auto-approve -input=false -var "ssh_cidr=$MYIP/32" -var "environment=qa"
rm -f infra/terraform/ec2/keys/server.env
echo "All Phase 6 AWS resources destroyed."
