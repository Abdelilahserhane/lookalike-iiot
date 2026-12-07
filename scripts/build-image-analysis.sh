#!/bin/bash
# Builds the analysis image iiot/analyse-ml:public from analysis/Dockerfile, labelled with the
# commit of the working copy (checked by scripts/evaluate.sh and scripts/false-alarm-drift.sh).
# Requires analysis/ unmodified, so that the label names exactly the code in the image.
#   bash scripts/build-image-analysis.sh            (about 3-5 min the first time)
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="${IMAGE:-iiot/analyse-ml:public}"
cd "$REPO"
[[ -z $(git status --porcelain --untracked-files=no -- analysis) ]] || { echo "STOP: analysis/ modified" >&2; exit 3; }
docker build --label "org.opencontainers.image.revision=$(git rev-parse HEAD)" -t "$IMAGE" analysis
echo "$IMAGE built from commit $(git rev-parse --short HEAD)"
