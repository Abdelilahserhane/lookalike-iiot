#!/bin/bash
# Continuous capture of the testbed zones on the Docker bridges (promiscuous mode).
#   CAPTURE_IFACES : "bridge:name bridge:name"   (default: the three zones)
#   ROTATE_S       : duration of one file in seconds (default 300)
# Files: /captures/encours/<name>_YYYYMMDDTHHMMSSZ.pcap; when a file is closed,
# post-rotate computes its SHA-256 and moves it to /captures/pret/.
set -euo pipefail
export TZ=UTC
IFACES="${CAPTURE_IFACES:-br-iiot-terrain:terrain br-iiot-sup:supervision br-iiot-iiot:iiot}"
ROTATE="${ROTATE_S:-300}"
OUT="${CAPTURE_DIR:-/captures}"
USER_CAP="${CAPTURE_USER:-capture}"
export CAPTURE_DIR="$OUT"

# The container runs as root WITHOUT CAP_DAC_OVERRIDE: the capture user
# (uid 1000 = ubuntu on the host) must be able to write, so the test runs under its identity.
for d in encours pret; do
  if ! setpriv --reuid="$USER_CAP" --regid="$USER_CAP" --clear-groups test -d "$OUT/$d" -a -w "$OUT/$d"; then
    echo "ERROR: $OUT/$d missing or not writable by $USER_CAP (uid $(id -u "$USER_CAP"))."
    echo "         On the host: install -d -o 1000 -g 1000 <captures folder>/{encours,pret}"
    sleep 30; exit 1        # avoids a restart loop that is too fast
  fi
done

# Files left open by a previous stop: close them now
for f in "$OUT"/encours/*.pcap; do
  [[ -e "$f" ]] && setpriv --reuid="$USER_CAP" --regid="$USER_CAP" --clear-groups /usr/local/bin/post-rotate "$f"
done

for pair in $IFACES; do
  iface="${pair%%:*}"; name="${pair##*:}"
  for _ in $(seq 60); do [[ -e "/sys/class/net/$iface" ]] && break; sleep 1; done
  [[ -e "/sys/class/net/$iface" ]] || { echo "ERROR: interface $iface not found"; exit 1; }
  echo "capture $name on $iface, rotation ${ROTATE}s"
  tcpdump -i "$iface" -nn -s 0 -U -G "$ROTATE" -Z "$USER_CAP" \
          -z /usr/local/bin/post-rotate \
          -w "$OUT/encours/${name}_%Y%m%dT%H%M%SZ.pcap" 2>&1 | sed -u "s/^/[$name] /" &
done
wait -n
echo "ERROR: a tcpdump stopped"
exit 1
