#!/bin/bash
# Assembly of the v3 confirmation batch, RUN ON THE VPS, testbed stopped.
# Rule for non-compliant executions:
# protocol/B13-controle.json. No model is applied here.
#
#   verify            safeguards (no collection or computation, NAS mounted, iiot/flows image, disk) (< 1 min)
#   segments          window, cuts inside the normal blocks, NAS pcap per segment           (about 1 min)
#   pilot             extraction of segment s01 only, 3 zones in parallel (duration measurement)
#   extract           complete extraction, 3 zones in parallel (nohup advised; see "status")
#   status            extraction progress (journals per zone)
#   extraction-checks     Modbus check and rotation test per zone
#   label             label_flows.py (orchestrator-v3 truth, v3 writes, v3 actors)
#   windows           v3 J6 windows (modbus_v3) then relabelling (etiqueter_fenetres)
#   assemble          complete batch, compliance check (N1-N5), execution table
#   check             v3 EQ-01 to 03 (exit code 1 if not compliant)
#   publishable       publishable form (NOT published) + SHA256SUMS
#   nas               private archive + publishable form -> <NAS>/dataset-cv3/YYYY-MM-DD/, digests verified
#   after-extraction  extraction-checks, label, windows, assemble, check, publishable, nas
# Reads neither testbed/.env nor packet content; writes nothing into dataset-v3 or dataset-v3-pub.
set -euo pipefail
export TZ=UTC
BASE="${BASE:-/srv/iiot}"
DEPOT="$(cd "$(dirname "$0")/.." && pwd)"
NAS_BASE="${NAS_BASE:-/mnt/nas/iiot-banc}"
ORCH="$BASE/runs/orchestrator-v3"
PLAN="$BASE/collecte-v3/prive/plan.csv"
B13="$BASE/collecte-v3/b13"
EXT="$B13/extraction"
FEN="$B13/fenetres"
SEG="$B13/segments.json"
DS="$BASE/captures/dataset-cv3"           # private: execution identifiers, tickets, baseline
PUB="$BASE/captures/dataset-cv3-pub"      # publishable form, not published
IMAGE="${IMAGE_FLUX:-iiot/flows:0.1}"
ZONES=(terrain supervision iiot)
MODE="${1:-}"; shift || true
cd "$DEPOT"
mkdir -p "$B13"
arret() { echo "STOP: $*" >&2; exit 3; }
libre_go() { df --output=avail -BG "$1" | tail -1 | tr -dc 0-9; }

verifier() {
  pgrep -f "orchestrator/run_plan|archiver-v3|etiqueter-et-archiver" >/dev/null && arret "collection or archiving in progress"
  pgrep -f "cv3_extract.py extract" >/dev/null && arret "a cv3 extraction is already running"
  ls "$NAS_BASE/captures" >/dev/null 2>&1 || arret "NAS not mounted: $NAS_BASE"
  docker image inspect "$IMAGE" >/dev/null 2>&1 || arret "image missing: $IMAGE"
  [[ -f $PLAN ]] || arret "private plan missing: $PLAN"
  (( $(libre_go "$BASE") >= 15 )) || arret "less than 15 GB free on the VPS"
  (( $(libre_go "$NAS_BASE") >= 10 )) || arret "less than 10 GB free on the NAS"
  echo "verify: OK (VPS $(libre_go "$BASE") GB free, NAS $(libre_go "$NAS_BASE") GB; commit $(git rev-parse --short HEAD))"
}

extract() {   # $1 = optional --until option
  verifier
  [[ -f $SEG ]] || arret "run « segments » first"
  mkdir -p "$EXT"
  local pids=() ko=0
  for z in "${ZONES[@]}"; do
    python3 analysis/cv3_extract.py extract --segments "$SEG" --zone "$z" --output "$EXT" --image "$IMAGE" "$@" \
      > "$B13/extraire-$z.log" 2>&1 & pids+=($!)
  done
  for p in "${pids[@]}"; do wait "$p" || ko=1; done
  tail -n 3 "$B13"/extraire-*.log
  (( ko == 0 )) || arret "extraction failed (see $B13/extraire-<zone>.log)"
  echo "extraction finished ($(date -u +%FT%TZ)); VPS $(libre_go "$BASE") GB free"
}

fenetre_ms() { python3 -c 'import json,sys; s=json.load(open(sys.argv[1]))["fenetre_s"]; print(s[0]*1000, s[1]*1000)' "$SEG"; }

case "$MODE" in
  verify) verifier ;;
  segments)
    python3 analysis/cv3_extract.py segments --truth "$ORCH" --nas "$NAS_BASE" --output "$SEG"
    sha256sum "$SEG" ;;
  pilot) extract --until s01 ;;
  extract) extract ;;
  status)
    for z in "${ZONES[@]}"; do echo "== $z"; tail -n 2 "$B13/extraire-$z.log" 2>/dev/null || echo "(no journal)"; done
    pgrep -af "cv3_extract.py extract" | grep -v pgrep || echo "no extraction running"
    echo "VPS $(libre_go "$BASE") GB free" ;;
  extraction-checks)
    python3 analysis/modbus_parser.py check --dossier "$EXT" > "$B13/controle-modbus.json" \
      && echo "Modbus check: compliant" || echo "Modbus check: NOT COMPLIANT (see $B13/controle-modbus.json)"
    for z in "${ZONES[@]}"; do
      python3 analysis/flows.py rotation "$EXT"/${z}_*.flows.csv > "$B13/rotation-$z.json" 2>&1 \
        && echo "rotation $z: compliant" || echo "rotation $z: NOT COMPLIANT (see $B13/rotation-$z.json)"
    done ;;
  label)
    IIOT_ACTEURS_V3=1 python3 analysis/label_flows.py --truth "$ORCH" --flow-rows "$EXT" --writes-v3 "$EXT" \
      --actors-v3 | tee "$B13/etiquetage.log" | tail -n 30 ;;
  windows)
    mkdir -p "$FEN"
    read -r T0 T1 < <(fenetre_ms)
    IIOT_ACTEURS_V3=1 python3 - "$EXT" "$ORCH" "$T0" "$T1" "$FEN" <<'PY'
import json, sys
from pathlib import Path
sys.path.insert(0, "analysis")
import modbus_parser as M
ext, orch, t0, t1, fen = Path(sys.argv[1]), Path(sys.argv[2]), float(sys.argv[3]), float(sys.argv[4]), Path(sys.argv[5])
b = M.windows(ext, ("terrain", "supervision", "iiot"), orch, t0, t1, fen / "fenetres-brutes.csv.gz")
(fen / "bilan-fenetres.json").write_text(json.dumps(dict(b), indent=1, ensure_ascii=False))
print("raw windows:", dict(b))
PY
    IIOT_ACTEURS_V3=1 python3 analysis/label_windows.py --truth "$ORCH" --input-path "$FEN/fenetres-brutes.csv.gz" \
      --output "$FEN/fenetres-etiq.csv.gz" | tee "$FEN/etiquetage-fenetres.log" ;;
  assemble)
    python3 analysis/cv3_assemble.py assembler --extraction "$EXT" --windows "$FEN/fenetres-etiq.csv.gz" \
      --truth "$ORCH" --plan "$PLAN" --segments "$SEG" --rule protocol/B13-controle.json --output "$DS"
    chmod 700 "$DS" ;;
  check)
    python3 analysis/cv3_assemble.py check --dataset "$DS" --plan "$PLAN" --segments "$SEG" ;;
  publishable)
    python3 analysis/cv3_assemble.py publishable --dataset "$DS" --output "$PUB"
    ( cd "$DS" && sha256sum flux.csv flux.sans-id.csv.gz fenetres.csv.gz executions.csv assemblage.json \
        qualite.json > SHA256SUMS && cat SHA256SUMS )
    cat "$PUB/SHA256SUMS" ;;
  nas)
    jour="$(date -u +%F)"; dest="$NAS_BASE/dataset-cv3/$jour"; tmp="$B13/archives"; mkdir -p "$tmp" "$dest"
    nom="dataset-cv3_$(date -u +%Y%m%dT%H%M%SZ)"
    nice -n 19 tar -C "$BASE" -czf "$tmp/$nom-prive.tar.gz" captures/dataset-cv3 collecte-v3/b13/segments.json \
      collecte-v3/b13/fenetres/bilan-fenetres.json collecte-v3/b13/controle-modbus.json \
      $(cd "$BASE" && ls collecte-v3/b13/rotation-*.json collecte-v3/b13/extraction/*.json collecte-v3/b13/*.log 2>/dev/null)
    nice -n 19 tar -C "$BASE/captures" -czf "$tmp/$nom-pub.tar.gz" dataset-cv3-pub
    for f in "$tmp/$nom-prive.tar.gz" "$tmp/$nom-pub.tar.gz"; do
      s="$(sha256sum "$f" | cut -c1-64)"
      cp -- "$f" "$dest/.$(basename "$f").part" && mv -f -- "$dest/.$(basename "$f").part" "$dest/$(basename "$f")"
      [[ "$(sha256sum "$dest/$(basename "$f")" | cut -c1-64)" == "$s" ]] || arret "NAS digest differs: $f"
      echo "$s  $(basename "$f")" | tee -a "$dest/SHA256SUMS"
      rm -f -- "$f"
    done
    echo "NAS copy verified: $dest" ;;
  after-extraction)
    for e in extraction-checks label windows assemble check publishable nas; do
      echo "===== $e ($(date -u +%T))"; bash "$0" "$e"
    done ;;
  *) sed -n '2,20p' "$0"; exit 2 ;;
esac
