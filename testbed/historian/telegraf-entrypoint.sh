#!/bin/bash
# Derives the MQTT password of the historian (same computation as the broker), waits until the
# broker is reachable through the router, then starts the standard Telegraf entry point.
#
# Waiting avoids a failed start: the route to the IIoT zone is set by the
# "reseau" service about one second after the container starts, and Telegraf stops
# if it cannot reach the broker at launch.
set -eu
: "${MQTT_SECRET:?MQTT_SECRET manquant}"
MQTT_PASS_HISTORIAN="$(printf '%s' "$MQTT_SECRET:historian" | sha256sum | cut -c1-24)"
export MQTT_PASS_HISTORIAN

BROKER="${BROKER_HOTE:-172.30.30.10}"; PORT="${BROKER_PORT:-1883}"
for i in $(seq 60); do
  if timeout 2 bash -c ": > /dev/tcp/$BROKER/$PORT" 2>/dev/null; then
    echo "broker $BROKER:$PORT joignable"
    break
  fi
  [[ $i == 1 ]] && echo "attente du broker $BROKER:$PORT (route posée par le service reseau)..."
  sleep 2
done
exec /entrypoint.sh telegraf --config /etc/telegraf/telegraf.conf
