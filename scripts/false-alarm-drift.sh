#!/bin/bash
# EXPLORATORY analysis of the false alarms of normal traffic on the cv3 batch, on the VPS, from
# main up to date, testbed stopped. No effect on the confirmatory verdicts: seed 0 models reread, no
# threshold and no retraining. Code: analysis/false_alarm_drift.py (iiot/analyse-ml:public image,
# see analysis/Dockerfile).
#
#   test        tests of the drift analysis inside the analysis image (about 1 min)
#   evaluate    profiles, KS, deviations under the frozen preprocessing, autoencoder decomposition, LightGBM
#               SHAP -> runs/rc1b/resultats (refused if the folder exists; about 10-25 min; nohup advised)
#   extraction  NFStream images and options of the development and cv3 batches (journals), without recomputation (about 10 s)
#   digests     SHA256SUMS of the results (about 10 s)
#   nas         archive runs/rc1b -> <NAS>/rc1b/YYYY-MM-DD/, verified digest (about 1 min)
# Reads neither testbed/.env nor any secret.
set -euo pipefail
export TZ=UTC
BASE="${BASE:-/srv/iiot}"
DEPOT="$(cd "$(dirname "$0")/.." && pwd)"
NAS_BASE="${NAS_BASE:-/mnt/nas/iiot-banc}"
DS="$BASE/captures/dataset-cv3"; PUB="$BASE/captures/dataset-v3-pub"; MOD="$BASE/runs/gel/modeles"
RB="$BASE/runs/rc1b"; IMAGE="${IMAGE:-iiot/analyse-ml:public}"
CPUS="${CPUS:-5}"; MEM="${MEM:-9g}"
MODE="${1:-}"; shift || true
case "$MODE" in test|evaluate|extraction|digests|nas) ;; *) sed -n '2,13p' "$0"; exit 2 ;; esac
cd "$DEPOT"; mkdir -p "$RB"
arret() { echo "STOP: $*" >&2; exit 3; }
verifier() {
  docker ps --format '{{.Names}}' | grep -q '^iiot-banc' && arret "testbed running"
  pgrep -f "confirmatory_eval.py evaluate|false_alarm_drift.py evaluate|p61_evaluer|p62_anomalies" >/dev/null && arret "a computation is already running"
  [[ $(git rev-parse --abbrev-ref HEAD) == main ]] || arret "switch to the main branch"
  [[ -z $(git status --porcelain --untracked-files=no) ]] || arret "working copy modified"
  [[ $(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$IMAGE" 2>/dev/null) == "$(git rev-parse HEAD)" ]] || \
    arret "image $IMAGE missing or not built from this commit (bash scripts/build-image-analysis.sh)"
  [[ -e $MOD/g0/.fait-config && -d $PUB/plis ]] || arret "g0 models or dataset-v3-pub missing"
  echo "verify: OK (commit $(git rev-parse --short HEAD))"
}
case "$MODE" in
test)
  docker run --rm --network none --read-only --tmpfs /tmp:size=1g --user 1000:1000 -w /tmp \
    -e RC1_FREEZE_CODE=/opt/analysis -v "$DEPOT/analysis:/a:ro" -v "$DEPOT/protocol:/protocoles:ro" \
    --entrypoint python "$IMAGE" -m unittest discover -s /a/tests -p 'test_false_alarm_drift.py' 2>&1 | tail -4 ;;
evaluate)
  verifier
  [[ -e $RB/resultats ]] && arret "$RB/resultats exists"
  mkdir -p "$RB/resultats"
  echo "== start $(date -u +%FT%TZ); code $(git rev-parse HEAD)"
  docker run --rm --network none --read-only --tmpfs /tmp:size=4g --cap-drop ALL \
    --security-opt no-new-privileges:true --cpus "$CPUS" --memory "$MEM" --user 1000:1000 \
    -e RC1_FREEZE_CODE=/opt/analysis -e PYTHONPATH=/opt/analysis \
    -v "$DS:/cv3:ro" -v "$PUB:/donnees/dataset:ro" -v "$MOD:/gel:ro" \
    -v "$DEPOT/analysis/confirmatory_eval.py:/rc1code/confirmatory_eval.py:ro" \
    -v "$DEPOT/analysis/false_alarm_drift.py:/rc1code/false_alarm_drift.py:ro" \
    -v "$RB/resultats:/sortie" --entrypoint python "$IMAGE" /rc1code/false_alarm_drift.py evaluate \
    --cv3 /cv3 --freeze /gel --dataset-dev /donnees/dataset --output /sortie
  echo "== end $(date -u +%FT%TZ)" ;;
extraction)
  echo "image iiot/flows:0.1: $(docker image inspect -f '{{.Id}}' iiot/flows:0.1 2>/dev/null | cut -c1-19 || echo missing)"
  for d in "$BASE/collecte-v3/b13" "$BASE/runs/a1" "$BASE/runs/ra1" "$BASE/collecte-v3/a1"; do
    [[ -d $d ]] || continue
    echo "== $d"
    grep -rhoE 'iiot/flows:[^ "]+|idle_timeout[^,}]*|active_timeout[^,}]*|statistical_analysis[^,}]*|splt_analysis[^,}]*' \
      "$d" --include='*.json' --include='*.log' --include='*.txt' 2>/dev/null | sort | uniq -c | head -12
  done
  echo "== options in the code (flows.py)"
  grep -nE 'NFStreamer\(|idle_timeout|active_timeout|statistical_analysis|splt|n_dissections|accounting' analysis/flows.py | head -12 ;;
digests)
  [[ -f $RB/resultats/journal.json ]] || arret "analysis not finished"
  ( cd "$RB/resultats" && find . -maxdepth 1 -type f ! -name SHA256SUMS -printf '%f\n' | sort | xargs sha256sum > SHA256SUMS )
  sha256sum "$RB/resultats/SHA256SUMS" ;;
nas)
  [[ -f $RB/resultats/SHA256SUMS ]] || arret "run « digests » first"
  ls "$NAS_BASE" >/dev/null 2>&1 || arret "NAS not mounted: $NAS_BASE"
  dest="$NAS_BASE/rc1b/$(date -u +%F)"; mkdir -p "$dest"
  f="$BASE/runs/rc1b_$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
  nice -n 19 tar -C "$BASE/runs" -czf "$f" rc1b
  s="$(sha256sum "$f" | cut -c1-64)"
  cp -- "$f" "$dest/.$(basename "$f").part" && mv -f -- "$dest/.$(basename "$f").part" "$dest/$(basename "$f")"
  [[ "$(sha256sum "$dest/$(basename "$f")" | cut -c1-64)" == "$s" ]] || arret "NAS digest differs"
  echo "$s  $(basename "$f")" | tee -a "$dest/SHA256SUMS"; rm -f -- "$f"
  echo "NAS copy verified: $dest" ;;
esac
