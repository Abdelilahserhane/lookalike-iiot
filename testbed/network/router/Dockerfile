# Router / firewall between zones: IP forwarding + allowlist iptables filtering.
# BASE can be changed for offline tests; on the VPS: fixed Alpine.
ARG BASE=alpine:3.20.3
FROM ${BASE}
RUN if command -v apk >/dev/null; then apk add --no-cache bash iptables iproute2; fi
COPY routeur.sh /usr/local/bin/routeur
RUN chmod 755 /usr/local/bin/routeur
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD [ "$(cat /proc/sys/net/ipv4/ip_forward)" = "1" ] && iptables -S FORWARD | grep -q -- "-P FORWARD DROP"
ENTRYPOINT ["/usr/local/bin/routeur"]
