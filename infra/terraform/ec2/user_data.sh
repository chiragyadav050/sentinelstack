#!/bin/bash
# EC2 bootstrap (cloud-init): OS hardening + Docker. Runs once at first boot.
set -euxo pipefail
export DEBIAN_FRONTEND=noninteractive

# 2 GB swap so MySQL + app + build fit on a 1 GB t3.micro
if [ ! -f /swapfile ]; then
  fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile
  echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

apt-get update -y
apt-get upgrade -y
apt-get install -y docker.io docker-compose-v2 fail2ban unattended-upgrades ufw

# Automatic security patches
dpkg-reconfigure -f noninteractive unattended-upgrades

# Host firewall (defence in depth behind the AWS Security Group)
ufw default deny incoming
ufw default allow outgoing
ufw allow 22/tcp
ufw allow 80/tcp
ufw allow 443/tcp
ufw --force enable

# SSH hardening: keys only, no root login
sed -i 's/^#\?PasswordAuthentication .*/PasswordAuthentication no/' /etc/ssh/sshd_config
sed -i 's/^#\?PermitRootLogin .*/PermitRootLogin no/' /etc/ssh/sshd_config
systemctl restart ssh || systemctl restart sshd

# fail2ban protects SSH from brute force
systemctl enable --now fail2ban

systemctl enable --now docker
usermod -aG docker ubuntu
mkdir -p /opt/sentinelstack && chown ubuntu:ubuntu /opt/sentinelstack
touch /var/lib/sentinelstack-bootstrap-done
