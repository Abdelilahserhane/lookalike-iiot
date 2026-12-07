#!/bin/bash
# Nightly pass of the v3 confirmation collection, RUN ON THE VPS.
# Replaces label-and-archive.sh during the collection (no labelling; the v3 flows are
# extracted from the pcap afterwards). Runs WHILE run_plan_v3.py runs: only CLOSED files are read.
#
#   1. captures (closed pcap, flows, zeek), truth of past hours, firewall of past days
#      -> NAS through archive-nas.sh --skip-archived --retention-days $RETENTION (SHA-256 verified
#      copy; only verified captures older than RETENTION days are purged from the VPS);
#   2. PRIVATE files (collecte-v3/prive: plan, tickets, identifiers; runs/orchestrator-v3:
#      journals, progress) -> a dated, verified tar.gz archive in <NAS>/prive/YYYY-MM-DD/
#      (nothing is deleted on the VPS);
#   3. summary -> runs/b12/archive-derniere.json, then daily report (tools/collection/daily_report.py)
#      appended to runs/b12/releve.jsonl.
# Lowest priority (nice 19, ionice class 3) so as not to disturb the testbed. No secret and no
# packet content displayed.
#
# cron (installed by scripts/collect.sh install):
#   30 3 * * * bash /srv/iiot/lookalike-iiot/scripts/archive.sh >> /srv/iiot/runs/b12/archiver-v3.log 2>&1
set -uo pipefail
BASE="${BASE:-/srv/iiot}"
NAS_BASE="${NAS_BASE:-/mnt/nas/iiot-banc}"
RETENTION="${RETENTION:-2}"
COL="${COL:-$BASE/collecte-v3}"
ORCH="${ORCH:-$BASE/runs/orchestrator-v3}"
B12="$BASE/runs/b12"
OUTILS="$(cd "$(dirname "$0")" && pwd)"
DEPOT="$(cd "$OUTILS/../.." && pwd)"
log() { echo "$(date -u +%FT%TZ) $*"; }
mkdir -p "$B12"
exec 8>"/tmp/archiver-v3.lock"
flock -n 8 || { log "another instance is already running -> giving up."; exit 0; }
debut="$(date -u +%FT%TZ)"

# --- 1. captures, truth, firewall ------------------------------------------------------
log "archiving the captures (retention ${RETENTION} d)…"
sortie1="$(BASE="$BASE" NAS_BASE="$NAS_BASE" nice -n 19 ionice -c3 \
  bash "$OUTILS/archive-nas.sh" --skip-archived --retention-days "$RETENTION" 2>&1)"; rc1=$?
printf '%s\n' "$sortie1"

# --- 2. private files -------------------------------------------------------------------
rc2=0; prive=""; sha_prive=""
if ls "$NAS_BASE" >/dev/null 2>&1; then
  srcs=(); for d in "$COL/prive" "$ORCH"; do [[ -d $d ]] && srcs+=("${d#"$BASE"/}"); done
  if (( ${#srcs[@]} )); then
    jour="$(date -u +%F)"; prive="prive-v3_$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
    tmp="$(mktemp -d)"
    if nice -n 19 tar -C "$BASE" -czf "$tmp/$prive" "${srcs[@]}"; then
      sha_prive="$(sha256sum "$tmp/$prive" | cut -d' ' -f1)"
      dest="$NAS_BASE/prive/$jour"; mkdir -p "$dest"
      cp -- "$tmp/$prive" "$dest/.$prive.part" && mv -f -- "$dest/.$prive.part" "$dest/$prive"
      if [[ "$(sha256sum "$dest/$prive" | cut -d' ' -f1)" == "$sha_prive" ]]; then
        echo "$(date -u +%FT%TZ),$prive,prive,$(stat -c %s "$dest/$prive"),$sha_prive" >> "$NAS_BASE/manifeste.csv"
        log "private: $prive verified ($(du -h "$dest/$prive" | cut -f1))."
      else
        log "private: NON-COMPLIANT DIGEST ($prive)"; rc2=1
      fi
    else
      log "private: archive impossible"; rc2=1
    fi
    rm -rf -- "$tmp"
  else
    log "private: nothing to archive (collection not started)."
  fi
else
  log "private: NAS inaccessible."; rc2=1
fi

# --- 3. summary and daily report --------------------------------------------------------
ok=$([[ $rc1 -eq 0 && $rc2 -eq 0 ]] && ! grep -q "NON-COMPLIANT DIGEST\|REFUSED" <<< "$sortie1" && echo true || echo false)
printf '%s\n' "$sortie1" | python3 -c '
import json, re, sys
from datetime import datetime, timezone
f, debut, ok, rc1, rc2, prive, sha = sys.argv[1:8]
t = sys.stdin.read()
n = lambda motif: int(m.group(1)) if (m := re.search(motif, t)) else 0
json.dump({"debut": debut, "fin": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "ok": ok == "true", "code_captures": int(rc1), "code_prive": int(rc2),
           "verifies": n(r"(\d+) verified and stored"), "rejets": n(r"(\d+) rejected"),
           "deja": n(r"(\d+) already archived"), "purges": n(r"purge: (\d+) file"),
           "refus_purge": n(r"purge: \d+ file\(s\) deleted, (\d+) refused"),
           "rien": "nothing to archive" in t, "nas_inaccessible": "NAS inaccessible" in t,
           "prive": prive or None, "prive_sha256": sha or None},
          open(f, "w"), ensure_ascii=False, indent=1)
' "$B12/archive-derniere.json" "$debut" "$ok" "$rc1" "$rc2" "$prive" "$sha_prive"
log "bilan : ok=$ok"
python3 "$DEPOT/tools/collection/daily_report.py" releve --base "$BASE" --nas-base "$NAS_BASE" --collection "$COL" \
  --engine "$ORCH" --write "$B12/releve.jsonl" || log "daily report: error"
[[ $ok == true ]]
