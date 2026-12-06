# Wazuh manager built natively (arm64 on Apple Silicon, amd64 elsewhere) from Wazuh's official apt repository.
# The upstream wazuh/wazuh-manager image is amd64-only; this keeps the SIEM native and light for the demo.
FROM ubuntu:24.04
ARG WAZUH_VERSION=4.12.0-1
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl gnupg lsb-release procps \
 && curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg \
 && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
      > /etc/apt/sources.list.d/wazuh.list \
 && apt-get update \
 && apt-get install -y --no-install-recommends "wazuh-manager=${WAZUH_VERSION}" \
 && apt-get purge -y gnupg && apt-get autoremove -y && apt-get clean && rm -rf /var/lib/apt/lists/*
COPY --chown=root:wazuh ossec.conf /var/ossec/etc/ossec.conf
COPY --chown=wazuh:wazuh local_rules.xml /var/ossec/etc/rules/local_rules.xml
COPY entrypoint.sh /entrypoint.sh
RUN chmod 0660 /var/ossec/etc/ossec.conf /var/ossec/etc/rules/local_rules.xml && chmod 0755 /entrypoint.sh
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=10 \
  CMD /var/ossec/bin/wazuh-control status | grep -q "wazuh-analysisd is running"
ENTRYPOINT ["/entrypoint.sh"]
