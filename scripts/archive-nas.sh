#!/bin/bash
# Transfer of the captures from the VPS to the NAS, RUN ON THE VPS (the NAS is mounted over
# CIFS through Tailscale, see /etc/fstab + testbed/network/…, mount point /mnt/nas). Same NAS
# layout and same SHA-256 verification contract as the transfer from the PC.
#
# Steps:
#   1. list-ready.sh gives the READY files (closed PCAP/flows/zeek + .sha256, truth of
#      past hours, firewall of past days): "sha <TAB> size <TAB> relpath".
#   2. each file is copied into <NAS>/_transfert, its SHA-256 is recomputed and compared;
#   3. if it matches: stored in <NAS>/<category>/YYYY-MM-DD/ and a line is appended to
#      <NAS>/manifeste.csv; otherwise: moved to <NAS>/_rejets and KEPT on the VPS;
#   4. purge.sh deletes from the VPS only the verified files (it checks the digest again).
#
# Safety: never touches live writes (lister-prets only lists CLOSED files),
# refuses to run while a run_plan.py is in progress, flock against concurrent runs, and
# with the `soft` mount a NAS outage makes the copy fail without blocking the testbed.
#
# v3 options (disabled by default: the earlier behaviour is unchanged):
#   --skip-archived       a file already recorded in the NAS manifest with the same digest, and
#                        present at its place, is not copied again (it stays a purge candidate);
#   --retention-days N  the purge only touches verified captures (pcap, flows, zeek) whose
#                        UTC day is more than N days old; truth and firewall files are
#                        copied but never purged; without date: never purged.
#
# Usage:
#   scripts/archive-nas.sh [--dry-run] [--no-purge] [--skip-archived] [--retention-days N]
#       [--nas-base PATH] [--base /srv/iiot]
set -euo pipefail

BASE="${BASE:-/srv/iiot}"
NAS_BASE="${NAS_BASE:-/mnt/nas/iiot-banc}"
DRY=0; SANS_PURGE=0; IGNORER_DEJA=0; RETENTION=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)    DRY=1; shift ;;
    --no-purge) SANS_PURGE=1; shift ;;
    --skip-archived) IGNORER_DEJA=1; shift ;;
    --retention-days) RETENTION="$2"; [[ $RETENTION =~ ^[0-9]+$ ]] || { echo "--retention-days N" >&2; exit 2; }; shift 2 ;;
    --nas-base)   NAS_BASE="$2"; shift 2 ;;
    --base)       BASE="$2"; shift 2 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

OUTILS="$(cd "$(dirname "$0")" && pwd)"
log() { echo "$(date -u +%FT%TZ) $*"; }

# --- Safeguards ---------------------------------------------------------------
command -v sha256sum >/dev/null || { echo "sha256sum missing" >&2; exit 1; }
if pgrep -f "run_plan.py" >/dev/null 2>&1; then
  log "run_plan.py running -> archiving refused (run again once the collection is finished)."; exit 0
fi
# Lock: a single instance at a time.
exec 9>"/tmp/archiver-nas.lock"
flock -n 9 || { log "another instance is already running -> giving up."; exit 0; }
# NAS access (triggers the automount); with `soft`, a missing NAS fails here without blocking.
if ! ls "$NAS_BASE" >/dev/null 2>&1; then
  log "NAS inaccessible ($NAS_BASE): mounted? -> giving up."; exit 1
fi

TRANSFERT="$NAS_BASE/_transfert"; REJETS="$NAS_BASE/_rejets"
MANIFESTE="$NAS_BASE/manifeste.csv"
mkdir -p "$TRANSFERT" "$REJETS"
[[ -e "$MANIFESTE" ]] || echo "date_copie_utc,fichier,categorie,taille_octets,sha256" > "$MANIFESTE"

# --- 1. List of the ready files ----------------------------------------------
liste="$(BASE="$BASE" bash "$OUTILS/list-ready.sh")"
[[ -n "$liste" ]] || { log "nothing to archive."; exit 0; }
n_total=$(printf '%s\n' "$liste" | grep -c .)
log "$n_total file(s) ready$([[ $DRY -eq 1 ]] && echo ' [dry-run]')."

categorie_de() {                      # $1 = file name -> category
  case "$1" in
    *.flows.csv)     echo flux ;;
    *.zeek.tar.gz)   echo zeek ;;
    process_truth_*) echo verite ;;
    parefeu_*)       echo parefeu ;;
    *)               echo captures ;;
  esac
}
jour_de() {                           # $1 = name -> YYYY-MM-DD from _YYYYMMDD(T|.), otherwise sans-date
  if [[ "$1" =~ _([0-9]{4})([0-9]{2})([0-9]{2})(T|\.) ]]; then
    echo "${BASH_REMATCH[1]}-${BASH_REMATCH[2]}-${BASH_REMATCH[3]}"
  else echo "sans-date"; fi
}

# already archived (--skip-archived): name -> digest, from the NAS manifest
declare -A DEJA=()
if [[ $IGNORER_DEJA -eq 1 ]]; then
  while IFS=, read -r _d f _c _t s; do [[ -n "${f:-}" ]] && DEJA["$f"]="$s"; done < <(tail -n +2 "$MANIFESTE")
fi
# purge allowed for this file? (--retention-days)
purgeable() {                          # $1 = category, $2 = day YYYY-MM-DD
  [[ -z $RETENTION ]] && return 0
  case "$1" in captures|flux|zeek) ;; *) return 1 ;; esac
  [[ $2 == sans-date ]] && return 1
  [[ $2 < $(date -u -d "-$RETENTION days" +%F) ]]
}

# --- 2-3. Copy, verification, storage, manifest -------------------------------
verifies=()                            # "sha relpath" of the compliant files (for the purge)
n_ok=0; n_ko=0; n_deja=0
maintenant="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
while IFS=$'\t' read -r sha taille rel; do
  [[ -n "${rel:-}" ]] || continue
  nom="${rel##*/}"; src="$BASE/$rel"
  cat="$(categorie_de "$nom")"; jour="$(jour_de "$nom")"
  if [[ $IGNORER_DEJA -eq 1 && "${DEJA[$nom]:-}" == "$sha" && -e "$NAS_BASE/$cat/$jour/$nom" ]]; then
    n_deja=$((n_deja+1))
    [[ $DRY -eq 0 ]] && purgeable "$cat" "$jour" && verifies+=("$sha $rel")
    continue
  fi
  if [[ $DRY -eq 1 ]]; then
    log "[dry] $rel -> $cat/$jour/"
    continue
  fi
  [[ -e "$src" ]] || { log "source missing (already purged?): $rel"; continue; }
  part="$TRANSFERT/.$nom.part"; tmp="$TRANSFERT/$nom"
  cp -- "$src" "$part" && mv -f -- "$part" "$tmp"      # copy then atomic rename on the NAS side
  sha_nas="$(sha256sum "$tmp" | cut -d' ' -f1)"
  taille_nas="$(stat -c %s "$tmp")"
  if [[ "$sha_nas" == "$sha" && "$taille_nas" == "$taille" ]]; then
    dest="$NAS_BASE/$cat/$jour"; mkdir -p "$dest"
    mv -f -- "$tmp" "$dest/$nom"
    echo "$maintenant,$nom,$cat,$taille,$sha" >> "$MANIFESTE"
    purgeable "$cat" "$jour" && verifies+=("$sha $rel")
    n_ok=$((n_ok+1))
  else
    log "NON-COMPLIANT DIGEST: $nom (kept on the VPS)"
    mv -f -- "$tmp" "$REJETS/$nom" 2>/dev/null || true
    n_ko=$((n_ko+1))
  fi
done <<< "$liste"

if [[ $DRY -eq 1 ]]; then
  log "dry-run finished: $n_total file(s) would be transferred (no copy, no purge)."; exit 0
fi
log "$n_ok verified and stored, $n_ko rejected$([[ $IGNORER_DEJA -eq 1 ]] && echo ", $n_deja already archived")$([[ -n $RETENTION ]] && echo ", ${#verifies[@]} to purge (retention $RETENTION d)")."

# --- 4. VPS purge (verified files only) ---------------------------------------
if [[ $SANS_PURGE -eq 1 || ${#verifies[@]} -eq 0 ]]; then
  log "purge skipped."; exit 0
fi
printf '%s\n' "${verifies[@]}" | BASE="$BASE" bash "$OUTILS/purge.sh"
log "archiving finished."
