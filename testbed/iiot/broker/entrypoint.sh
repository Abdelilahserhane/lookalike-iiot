#!/bin/sh
# Generates the MQTT accounts then starts Mosquitto.
#   MQTT_SECRET : testbed secret (.env file)
#   MQTT_USERS  : accounts to create, separated by spaces
# Password of an account = first 24 hexadecimal characters of
# SHA-256("<MQTT_SECRET>:<account>"): each device has its own password,
# derived from the secret (same computation in sensor.py and for Telegraf).
set -eu
: "${MQTT_SECRET:?MQTT_SECRET manquant}"
: "${MQTT_USERS:?MQTT_USERS manquant}"
d=/tmp/mosquitto
mkdir -p "$d"
f="$d/passwd"
rm -f "$f"
for u in $MQTT_USERS; do
  p="$(printf '%s' "$MQTT_SECRET:$u" | sha256sum | cut -c1-24)"
  if [ -f "$f" ]; then mosquitto_passwd -b "$f" "$u" "$p"; else mosquitto_passwd -c -b "$f" "$u" "$p"; fi
done
# permissions BEFORE the change of owner: without CAP_FOWNER (cap_drop ALL), root can no
# longer change the permissions of a file it does not own
chmod 0700 "$d"; chmod 0600 "$f"
chown -R mosquitto:mosquitto "$d"
echo "comptes MQTT : $MQTT_USERS"
exec mosquitto -c /mosquitto/config/mosquitto.conf
