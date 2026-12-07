# PCAP capture of the testbed zones (tcpdump, rotation, SHA-256 digests)
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends tcpdump ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 1000 --no-create-home --shell /usr/sbin/nologin capture
COPY capture.sh /usr/local/bin/capture.sh
COPY post-rotate /usr/local/bin/post-rotate
RUN chmod 755 /usr/local/bin/capture.sh /usr/local/bin/post-rotate
ENTRYPOINT ["/usr/local/bin/capture.sh"]
