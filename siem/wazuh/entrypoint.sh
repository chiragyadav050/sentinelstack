#!/bin/sh
# Start the Wazuh manager daemons and keep the container in the foreground on its log.
set -e
mkdir -p /var/ossec/logs/alerts /var/ossec/logs/archives /var/ossec/logs/api /var/ossec/logs/cluster /var/ossec/logs/firewall /var/ossec/logs/wazuh
chown -R wazuh:wazuh /var/ossec/logs
/var/ossec/bin/wazuh-control start
trap '/var/ossec/bin/wazuh-control stop; exit 0' TERM INT
tail -F /var/ossec/logs/ossec.log &
wait $!
