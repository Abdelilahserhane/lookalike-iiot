# Zeek journals of the closed captures: conn, modbus, modbus_detailed (ICSNPP),
# mqtt, opcua_binary (ICSNPP, if the module compiles with this Zeek version).
# 0.3: http, files (SHA-256), MQTT without payload truncation.
# Zeek 7.0 (LTS). The official image only contains the runtime libraries:
# the ICSNPP OPC UA module (C++/binpac plugin) needs the development headers
# (OpenSSL, zlib, pcap, maxminddb, libuv, Python) and bison/flex, installed below.
ARG ZEEK=zeek/zeek:7.0.11
FROM ${ZEEK}
ARG OPCUA=1
RUN mkdir -p /opt \
 && apt-get update \
 && apt-get install -y --no-install-recommends cmake make g++ git ca-certificates \
      bison flex libfl-dev libpcap-dev libssl-dev zlib1g-dev libmaxminddb-dev libuv1-dev python3-dev \
 && zkg autoconfig --force \
 && zkg refresh \
 && (zkg install --force --skiptests icsnpp-modbus || zkg install --force icsnpp-modbus) \
 && if [ "$OPCUA" = "1" ]; then \
      ( (zkg install --force --skiptests icsnpp-opcua-binary || zkg install --force icsnpp-opcua-binary) \
        && echo "ICSNPP OPC UA: installed") \
      || { echo "WARNING: ICSNPP OPC UA not compiled (conn.log remains available for OPC UA)"; \
           for l in /usr/local/zeek/var/lib/zkg/logs/icsnpp-opcua-binary-build.log \
                    /root/.zkg/logs/icsnpp-opcua-binary-build.log; do \
             [ -f "$l" ] && grep -iE -A6 "CMake Error|Could NOT find|error:" "$l" | head -n 40; done; true; }; \
    fi \
 && zkg list installed > /opt/zkg-installes.txt \
 && rm -rf /var/lib/apt/lists/* /root/.zkg/scratch \
 && useradd --uid 1000 --no-create-home --shell /usr/sbin/nologin zeek-iiot
COPY iiot.zeek /opt/iiot/iiot.zeek
# MQTT analyzer: loaded by default (base/) in recent Zeek versions, otherwise in policy/
RUN SD="$(zeek-config --script_dir)"; \
    if [ -d "$SD/policy/protocols/mqtt" ]; then echo "@load policy/protocols/mqtt" > /opt/iiot/mqtt.zeek; \
    elif [ -d "$SD/base/protocols/mqtt" ]; then echo "@load base/protocols/mqtt" > /opt/iiot/mqtt.zeek; \
    else echo "# MQTT : analyseur introuvable dans cette version de Zeek" > /opt/iiot/mqtt.zeek; \
         echo "ATTENTION : pas d'analyseur MQTT"; fi; \
    echo "MQTT : $(cat /opt/iiot/mqtt.zeek)"; ls "$SD/base/protocols" | tr '\n' ' '
COPY zeek_watch.py /opt/iiot/zeek_watch.py
# The policy must load without error (otherwise the build fails, not the first PCAP)
RUN zeek -a /opt/iiot/iiot.zeek && echo "politique Zeek : OK"
USER zeek-iiot
ENTRYPOINT ["python3", "/opt/iiot/zeek_watch.py"]
