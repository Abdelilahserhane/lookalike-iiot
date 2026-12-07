# Testbed PLC: OpenPLC v3 at a fixed version, program compiled at build time,
# Modbus slaves configured and automatic start in RUN mode.
#   docker build --build-arg PLC=plc1 -t iiot/plc1:0.3 testbed/plc
FROM debian:trixie-20251020 AS openplc
ARG OPENPLC_REPO=https://github.com/thiagoralves/OpenPLC_v3.git
ARG OPENPLC_COMMIT=b5d41356dab4aeadca0dd7ca64ba542f870b595d
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && git clone "$OPENPLC_REPO" /workdir \
 && git -C /workdir checkout --quiet "$OPENPLC_COMMIT"
# Concurrency fix of the Modbus server (testbed/plc/README.md): applied BEFORE
# compilation; recompilations at upload time start again from these fixed sources.
COPY openplc-concurrence.patch /tmp/openplc-concurrence.patch
RUN git -C /workdir apply --check /tmp/openplc-concurrence.patch \
 && git -C /workdir apply /tmp/openplc-concurrence.patch \
 && grep -q "thread_local int MessageLength" /workdir/webserver/core/modbus.cpp
WORKDIR /workdir
# background_installer.sh called directly: install.sh hides its return code (| tee)
RUN ./background_installer.sh docker \
 && test -x webserver/core/openplc \
 && rm -rf /docker_persistent /var/lib/apt/lists/*

FROM openplc AS plc
ARG PLC
COPY configure_plc.py /opt/iiot/configure_plc.py
COPY ${PLC}/ /opt/iiot/plc/
RUN python3 /opt/iiot/configure_plc.py /opt/iiot/plc
COPY entrypoint.sh /opt/iiot/entrypoint.sh
EXPOSE 502 8080
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --retries=3 \
  CMD python3 -c "import socket; socket.create_connection(('127.0.0.1', 502), 2).close()"
ENTRYPOINT ["/opt/iiot/entrypoint.sh"]
