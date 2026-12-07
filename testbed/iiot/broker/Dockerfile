# Mosquitto MQTT broker of the IIoT zone: authentication + ACL per sensor
FROM eclipse-mosquitto:2.0.20
COPY mosquitto.conf acl /mosquitto/config/
COPY entrypoint.sh /usr/local/bin/broker-entrypoint
# ACL read by mosquitto after it drops its privileges: owner mosquitto, 0600
RUN chmod 755 /usr/local/bin/broker-entrypoint \
 && chmod 644 /mosquitto/config/mosquitto.conf \
 && chown mosquitto:mosquitto /mosquitto/config/acl && chmod 0600 /mosquitto/config/acl
EXPOSE 1883
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD nc -z 127.0.0.1 1883 || exit 1
ENTRYPOINT ["/usr/local/bin/broker-entrypoint"]
