#!/bin/bash
# Composition figures (RUN ON THE VPS) of the "Composition" section of the Datasheets for
# Datasets, read from dataset-v3-pub (read only, about 1-2 min, throttled I/O) -> runs/a11.
# See analysis/composition.py. Publishable aggregates only (no identifier).
#
#   bash scripts/composition.sh
set -euo pipefail
BASE="${BASE:-/srv/iiot}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
PUB="$BASE/captures/dataset-v3-pub"
A11="$BASE/runs/a11"
cd "$REPO"
[[ -d $PUB/plis ]] || { echo "missing: $PUB" >&2; exit 1; }
mkdir -p "$A11"
git log -1 --format='code : %H' | tee "$A11/code.txt"
echo "== start $(date -u +%FT%TZ)"
ionice -c3 nice -n19 python3 analysis/composition.py --dataset "$PUB" --output "$A11" \
  || { st=$?; echo "STOP: code $st (1 = non-compliant check)" >&2; exit $st; }
echo "== end $(date -u +%FT%TZ)"
