# Network control plane: host rules, routes and netem applied to the containers.
# Runs on the host (host network and PID namespace), OUTSIDE the captured zones.
ARG BASE=alpine:3.20.3
FROM ${BASE}
RUN if command -v apk >/dev/null; then \
      apk add --no-cache bash docker-cli iproute2 iproute2-tc iptables iptables-legacy util-linux-misc; fi
COPY reseau.sh /usr/local/bin/reseau
RUN chmod 755 /usr/local/bin/reseau
ENTRYPOINT ["/usr/local/bin/reseau"]
