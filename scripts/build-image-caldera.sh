#!/usr/bin/env bash
# Builds the Caldera image (adversary emulation) for campaign C9.
# ISOLATED testbed: the image is built on the VPS (which has Internet), then Caldera runs in an
# internal zone WITHOUT Internet. Caldera version FIXED by tag. Run from the repository root:
#   bash scripts/build-image-caldera.sh
#
#   iiot/caldera-base:5.3.0  fixed official Apache image (VARIANT=slim: without atomic/emu)
#   iiot/caldera:0.1         thin headless child image (entrypoint + testbed configuration)
set -euo pipefail
CALDERA_TAG="${CALDERA_TAG:-5.3.0}"
BASE_IMAGE="${CALDERA_BASE_IMAGE:-iiot/caldera-base:5.3.0}"
IMAGE="${CALDERA_IMAGE:-iiot/caldera:0.1}"
ICI="$(cd "$(dirname "$0")/.." && pwd)"     # repository root
SRC="$(mktemp -d)"
trap 'rm -rf "$SRC"' EXIT

if docker image inspect "$BASE_IMAGE" >/dev/null 2>&1; then
  echo ">> Base image $BASE_IMAGE already present: rebuild skipped (docker rmi to force)."
else
  echo ">> Cloning apache/caldera $CALDERA_TAG + submodules (plugins)…"
  git clone --depth 1 --branch "$CALDERA_TAG" --recursive \
      https://github.com/apache/caldera.git "$SRC/caldera"
  echo ">> Building base image $BASE_IMAGE (VARIANT=slim: without atomic/emu data)…"
  docker build --build-arg VARIANT=slim -t "$BASE_IMAGE" "$SRC/caldera"
fi

echo ">> Building testbed image $IMAGE (headless, configuration derived at start)…"
docker build -t "$IMAGE" "$ICI/orchestrator/caldera"

echo "OK : $IMAGE construite."
docker image ls | grep -E 'caldera' || true
