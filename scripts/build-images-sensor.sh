#!/bin/bash
# Builds the sensor image variants for pair 5 (image update).
# Run once on the VPS, from the repository root:
#   bash scripts/build-images-sensor.sh
#
#   iiot/capteur:0.2    announced firmware 0.2 (legitimate update, B5)
#   iiot/capteur:0.2-m  spoofed firmware 0.2 + modified behaviour (unauthorized image, D5)
# The base image iiot/capteur:0.1 is still built by `docker compose ... build`.
set -euo pipefail
ICI="$(cd "$(dirname "$0")/.." && pwd)"     # repository root
CTX="$ICI/testbed/iiot/capteur"

b() { local tag="$1"; shift; docker build -q "$@" -t "iiot/capteur:$tag" "$CTX" >/dev/null && echo "  iiot/capteur:$tag"; }
b 0.1
b 0.2 --build-arg FW_VERSION=0.2
b 0.2-m --build-arg FW_VERSION=0.2 --build-arg VARIANT=m          # v2 batches
# v3 collection: one tag per firmware, digest distinct from the announced image
b 0.3 --build-arg FW_VERSION=0.3 --build-arg PERIODE_FW=1
for m in 15 8 4; do
  b "0.1-m$m" --build-arg BIAIS=-0.$(printf '%02d' "$m")
  b "0.2-m$m" --build-arg FW_VERSION=0.2 --build-arg BIAIS=-0.$(printf '%02d' "$m")
  b "0.3-m$m" --build-arg FW_VERSION=0.3 --build-arg PERIODE_FW=1 --build-arg BIAIS=-0.$(printf '%02d' "$m")
done
b 0.1-fige --build-arg FIGE=1
b 0.1-s1 --build-arg SUJET_ID=capteur-1
b 0.1-p8 --build-arg BIAIS=0.08

echo "OK: sensor images built."
docker image ls iiot/capteur
