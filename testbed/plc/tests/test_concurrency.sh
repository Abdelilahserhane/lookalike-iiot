#!/bin/bash
# Test of the concurrency fix of the OpenPLC Modbus server, outside Docker.
# Builds the OpenPLC Modbus server (server.cpp + modbus.cpp, commit pinned in the Dockerfile) into
# a small harness, ORIGINAL then FIXED (openplc-concurrence.patch), and loads it with concurrent
# short-session clients (testbed profile in reconnect mode: HMI x2 / 500 ms, OPC UA / 1 s,
# EWS / 200 ms). Expected: failures on the original, NONE on the fixed version.
# Requirements: git, g++, python3 + pymodbus 3.11.
#   bash testbed/plc/tests/test_concurrency.sh [duration_s=60]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DURATION="${1:-60}"
COMMIT="$(sed -n 's/^ARG OPENPLC_COMMIT=//p' "$HERE/../Dockerfile")"
W="$(mktemp -d)"; trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$W"' EXIT
git clone -q --filter=blob:none --no-checkout https://github.com/thiagoralves/OpenPLC_v3 "$W/src"
git -C "$W/src" checkout -q "$COMMIT"
C="$W/src/webserver/core"
build() {   # $1 = name
  g++ -w -fpermissive -pthread -I"$C" -I"$C/lib" "$C/server.cpp" "$C/modbus.cpp" \
      "$HERE/harness_stubs.cpp" -o "$W/srv_$1"
}
build original
git -C "$W/src" apply "$HERE/../openplc-concurrence.patch"
build fixed
status=0
for v in original fixed; do
  "$W/srv_$v" 15502 >/dev/null 2>&1 & P=$!; sleep 1
  echo "== $v"
  out="$(python3 "$HERE/short_session_load.py" 15502 "$DURATION")"; echo "$out"
  if ! kill -0 $P 2>/dev/null; then echo "  ($v server STOPPED during the load: crash)"; [[ $v == fixed ]] && status=1; else kill $P; fi
  wait $P 2>/dev/null || true
  n="$(echo "$out" | sed -n 's/.*TOTAL failures \([0-9]*\)\/.*/\1/p')"
  if [[ $v == fixed && "$n" != 0 ]]; then echo "FAILED: $n failures on the fixed version"; status=1; fi
  if [[ $v == original && "$n" == 0 ]]; then echo "(note: defect not reproduced on the original this time)"; fi
done
[[ $status == 0 ]] && echo "OK: fixed version without failure"
exit $status
