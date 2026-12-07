#!/bin/bash
# Nightly pass (RUN ON THE VPS): LABEL then ARCHIVE, in that order.
# Goal: produce the *.labeled.csv files (which survive archiving) BEFORE archive-nas.sh
# copies then purges the *.flows.csv files. The assembly (subsample.py, which only reads
# the *.labeled.csv files) then works even after the purge, without fetching the flows from the NAS.
#
# Steps:
#   1. refuses to run while a run_plan.py is running (as archive-nas.sh does): collection in progress;
#   2. label_flows.py --truth runs/orchestrator --flow-rows captures/pret -> one <name>.labeled.csv per
#      closed <name>.flows.csv (background traffic = normal, no interval required);
#   3. archive-nas.sh (all options received are passed on: --dry-run, --no-purge,
#      --nas-base, --base): SHA-256 verified copy to the NAS then purge of the flows (the labeled
#      files stay local).
#
# Idempotent: relabelling flows already processed simply rewrites their labeled files; once the
# flows are purged, their existing labeled files are not regenerated (no source left) and are kept.
#
# Usage (cron 03:20, before or instead of direct archiving):
#   20 3 * * * /srv/iiot/lookalike-iiot/scripts/label-and-archive.sh >> /srv/iiot/runs/etiqueter-et-archiver.log 2>&1
#   # while tuning: --dry-run (skips labelling and simulates archiving)
#   #              --no-purge (labels + NAS copy, without purging the VPS)
set -euo pipefail

BASE="/srv/iiot"
DRY=0
PASS=()                                   # options passed unchanged to archive-nas.sh

while [[ $# -gt 0 ]]; do
  case "$1" in
    --base)       BASE="$2"; PASS+=(--base "$2"); shift 2 ;;
    --dry-run)    DRY=1; PASS+=(--dry-run); shift ;;
    --no-purge) PASS+=(--no-purge); shift ;;
    --nas-base)   PASS+=(--nas-base "$2"); shift 2 ;;
    -h|--help)    sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

REPO="$(cd "$(dirname "$0")/.." && pwd)"
PRET="$BASE/captures/pret"
TRUTH="$BASE/runs/orchestrator"
OUTILS="$REPO/scripts"
log() { echo "$(date -u +%FT%TZ) $*"; }

# --- Safeguards ---------------------------------------------------------------
# "orchestrator/run_plan" also covers run_plan_v3.py (v3 collection: use archive.sh)
if pgrep -f "orchestrator/run_plan" >/dev/null 2>&1; then
  log "run_plan running (v2 or v3) -> labelling/archiving postponed."; exit 0
fi
exec 9>"/tmp/etiqueter-et-archiver.lock"
flock -n 9 || { log "another instance is already running -> giving up."; exit 0; }

# --- 1. Labelling (produces the *.labeled.csv files from the closed *.flows.csv files) ----
if [[ $DRY -eq 1 ]]; then
  log "[dry] labelling skipped (label_flows.py --truth $TRUTH --flow-rows $PRET)."
else
  if compgen -G "$PRET/"'*.flows.csv' >/dev/null; then
    log "labelling the flows of $PRET (truth: $TRUTH)…"
    python3 "$REPO/analysis/label_flows.py" --truth "$TRUTH" --flow-rows "$PRET"
    log "labelling finished."
  else
    log "no *.flows.csv in $PRET -> nothing to label."
  fi
fi

# --- 2. Archiving (verified copy to the NAS then purge; the *.labeled.csv files stay) -----
log "archivage…"
exec bash "$OUTILS/archive-nas.sh" "${PASS[@]}"
