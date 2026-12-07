#!/bin/bash
# Confirmatory evaluation of the paper on the cv3 batch, RUN ON THE VPS, from
# the repository up to date on main, testbed STOPPED. Fixed procedure: protocol/RC1-procedure.json; code:
# analysis/confirmatory_eval.py (run in the iiot/analyse-ml:public image built from analysis/Dockerfile:
# bash scripts/build-image-analysis.sh).
#
#   verify         safeguards: testbed and computations stopped, analysis image of this commit, models, batch digests, disk (about 3 min)
#   test           tests of the confirmatory evaluation inside the analysis image (about 1 min)
#   prepare        baseline inputs, WITHOUT model: A7 windows (process truth) then A8 writes
#                  (cv3 transactions) -> runs/rc1/prep (about 30-90 min, throttled I/O; nohup advised)
#   check          model digests, batch columns against model columns, inputs -> runs/rc1/controle
#                  (no model applied; about 5 min)
#   timestamp      digests of the procedure, the code, the inputs and the check -> runs/rc1/pre-calcul.sha256
#                  + OTS (BEFORE the application; about 10 s)
#   evaluate       the SINGLE APPLICATION of the freeze models to the cv3 batch, statistics and verdicts
#                  -> runs/rc1/resultats (refused if the folder exists; about 1.5-3 h; nohup advised)
#   digests        SHA256SUMS of the results + OTS, BEFORE any reading (about 1 min)
#   nas            archive runs/rc1 -> <NAS>/rc1/YYYY-MM-DD/, verified digest (about 2 min)
#   status         progress (journals), without any metric
# Reads neither testbed/.env nor any secret; writes nothing into the batches or into runs/gel. Displays no metric.
set -euo pipefail
export TZ=UTC
BASE="${BASE:-/srv/iiot}"
DEPOT="$(cd "$(dirname "$0")/.." && pwd)"
NAS_BASE="${NAS_BASE:-/mnt/nas/iiot-banc}"
DS="$BASE/captures/dataset-cv3"
PUB="$BASE/captures/dataset-v3-pub"
MOD="$BASE/runs/gel/modeles"
ORCH="$BASE/runs/orchestrator-v3"
EXT="$BASE/collecte-v3/b13/extraction"
RC1="${RC1:-$BASE/runs/rc1}"     # second pass: RC1=$BASE/runs/rc1-v2
PREP="${PREP:-$RC1/prep}"         # second pass: PREP=$BASE/runs/rc1/prep (A7/A8 inputs unchanged)
OTS="${OTS:-$HOME/ots-venv/bin/ots}"
IMAGE="${IMAGE:-iiot/analyse-ml:public}"
CPUS="${CPUS:-5}"
MEM="${MEM:-12g}"
MODE="${1:-}"; shift || true
case "$MODE" in verify|test|prepare|check|timestamp|evaluate|digests|nas|status) ;; *) sed -n '2,20p' "$0"; exit 2 ;; esac
cd "$DEPOT"
mkdir -p "$RC1"
arret() { echo "STOP: $*" >&2; exit 3; }
libre_go() { df --output=avail -BG "$1" | tail -1 | tr -dc 0-9; }

verifier() {
  pgrep -f "orchestrator/run_plan|etiqueter-et-archiver|archiver-v3" >/dev/null && arret "collection or archiving in progress"
  docker ps --format '{{.Names}}' | grep -q '^iiot-banc' && arret "testbed running"
  pgrep -f "p61_evaluer|p62_anomalies|confirmatory_eval.py (check|evaluate|a7|a8)|b13_" >/dev/null && arret "a computation is already running"
  [[ $(git rev-parse --abbrev-ref HEAD) == main ]] || arret "switch to the main branch"
  [[ -z $(git status --porcelain --untracked-files=no) ]] || arret "working copy modified"
  [[ $(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$IMAGE" 2>/dev/null) == "$(git rev-parse HEAD)" ]] || \
    arret "image $IMAGE missing or not built from this commit (bash scripts/build-image-analysis.sh)"
  for d in g0 g1 g2 g3 g4 baselines; do [[ -e $MOD/$d/.fait-config ]] || arret "$MOD/$d incomplet"; done
  ( cd "$DS" && sha256sum --quiet -c SHA256SUMS ) || arret "digests of the cv3 batch not compliant"
  [[ -d $ORCH && -d $EXT && -d $PUB/plis ]] || arret "orchestrator-v3, B13 extraction or dataset-v3-pub missing"
  (( $(libre_go "$BASE") >= 10 )) || arret "less than 10 GB free on the VPS"
  [[ -e /var/run/reboot-required ]] && echo "note: VPS reboot pending"
  echo "verify: OK (commit $(git rev-parse --short HEAD), $(libre_go "$BASE") GB free, image $IMAGE)"
}

conteneur() {   # conteneur <output folder mounted on /sortie> args...
  local S="$1"; shift
  docker run --rm --network none --read-only --tmpfs /tmp:size=4g --cap-drop ALL \
    --security-opt no-new-privileges:true --cpus "$CPUS" --memory "$MEM" --user 1000:1000 \
    -e RC1_FREEZE_CODE=/opt/analysis -e PYTHONPATH=/opt/analysis \
    -v "$DS:/cv3:ro" -v "$PUB:/donnees/dataset:ro" -v "$MOD:/gel:ro" -v "$PREP:/prep:ro" -v "$ORCH:/orch:ro" \
    -v "$DEPOT/analysis/confirmatory_eval.py:/rc1code/confirmatory_eval.py:ro" -v "$DEPOT/protocol:/protocoles:ro" \
    -v "$S:/sortie" --entrypoint python "$IMAGE" /rc1code/confirmatory_eval.py "$@"
}
COMMUN=(--cv3 /cv3 --freeze /gel --prep /prep --procedure /protocoles/RC1-procedure.json --output /sortie)

case "$MODE" in
verify) verifier ;;
test)
  docker run --rm --network none --read-only --tmpfs /tmp:size=1g --user 1000:1000 -w /tmp \
    -e RC1_FREEZE_CODE=/opt/analysis -v "$DEPOT/analysis:/a:ro" -v "$DEPOT/protocol:/protocoles:ro" \
    --entrypoint python "$IMAGE" -m unittest discover -s /a/tests -p 'test_confirmatory_eval.py' 2>&1 | tail -4 ;;
prepare)
  verifier
  mkdir -p "$RC1/prep"
  git log -1 --format='code : %H' | tee "$RC1/prep/code.txt"
  if [[ ! -f $RC1/prep/fenetres-a7-cv3.csv.gz ]]; then
    echo "== a7 : $(date -u +%FT%TZ)"
    ionice -c3 nice -n19 python3 analysis/confirmatory_eval.py a7 --truth "$ORCH" --output "$RC1/prep/fenetres-a7-cv3.csv.gz"
  fi
  if [[ ! -f $RC1/prep/ecritures-cv3.csv.gz ]]; then
    echo "== a8 : $(date -u +%FT%TZ)"
    ionice -c3 nice -n19 python3 analysis/confirmatory_eval.py a8 --extraction "$EXT" --output "$RC1/prep/ecritures-cv3.csv.gz"
  fi
  ( cd "$RC1/prep" && sha256sum fenetres-a7-cv3.csv.gz ecritures-cv3.csv.gz > SHA256SUMS && cat SHA256SUMS )
  echo "== end $(date -u +%FT%TZ)" ;;
check)
  verifier
  [[ -f $PREP/SHA256SUMS ]] || arret "run « prepare » first"
  ( cd "$PREP" && sha256sum --quiet -c SHA256SUMS ) || arret "A7/A8 inputs modified"
  mkdir -p "$RC1/controle"
  conteneur "$RC1/controle" check "${COMMUN[@]}" ;;
timestamp)
  [[ -f $RC1/controle/controle.json ]] || arret "run « check » first"
  python3 -c 'import json,sys; e=json.load(open(sys.argv[1]))["erreurs"]; sys.exit(1 if e else 0)' "$RC1/controle/controle.json" \
    || arret "the check has errors"
  [[ -f $RC1/pre-calcul.sha256.ots ]] && { echo "already timestamped: $RC1/pre-calcul.sha256"; exit 0; }
  { echo "# RC.1 avant application, commit $(git rev-parse HEAD), $(date -u +%FT%TZ)"
    sha256sum protocol/RC1-procedure.json protocol/A1-confirmatoire.json protocol/ecarts.md \
      analysis/confirmatory_eval.py scripts/evaluate.sh
    sha256sum "$PREP/fenetres-a7-cv3.csv.gz" "$PREP/ecritures-cv3.csv.gz" "$RC1/controle/controle.json"
  } > "$RC1/pre-calcul.sha256"
  "$OTS" stamp "$RC1/pre-calcul.sha256"
  sha256sum "$RC1/pre-calcul.sha256" ;;
evaluate)
  verifier
  [[ -f $RC1/pre-calcul.sha256.ots ]] || arret "run 'timestamp' first (procedure timestamped before the application)"
  grep -q "$(sha256sum protocol/RC1-procedure.json | cut -c1-64)" "$RC1/pre-calcul.sha256" || arret "procedure modified since the timestamp"
  grep -q "$(sha256sum analysis/confirmatory_eval.py | cut -c1-64)" "$RC1/pre-calcul.sha256" || arret "code modified since the timestamp"
  [[ -e $RC1/resultats ]] && arret "$RC1/resultats exists: the models are applied only once"
  mkdir -p "$RC1/resultats"
  git log -1 --format='code : %H' > "$RC1/evaluer-code.txt"
  echo "== evaluate: start $(date -u +%FT%TZ)"
  conteneur "$RC1/resultats" evaluate "${COMMUN[@]}" --seed-freeze /protocoles/graine-v1.json \
    --dataset-dev /donnees/dataset --engine /orch --n-jobs "$CPUS"
  echo "== evaluate: end $(date -u +%FT%TZ)" ;;
digests)
  [[ -f $RC1/resultats/journal.json ]] || arret "evaluation not finished"
  [[ -f $RC1/resultats/SHA256SUMS.ots ]] && { echo "already timestamped"; exit 0; }
  ( cd "$RC1/resultats" && find . -maxdepth 1 -type f ! -name 'SHA256SUMS*' -printf '%f\n' | sort | xargs sha256sum > SHA256SUMS )
  "$OTS" stamp "$RC1/resultats/SHA256SUMS"
  echo "files: $(wc -l < "$RC1/resultats/SHA256SUMS")" ; sha256sum "$RC1/resultats/SHA256SUMS" ;;
nas)
  [[ -f $RC1/resultats/SHA256SUMS.ots ]] || arret "run « digests » first"
  ls "$NAS_BASE" >/dev/null 2>&1 || arret "NAS not mounted: $NAS_BASE"
  jour="$(date -u +%F)"; dest="$NAS_BASE/$(basename "$RC1")/$jour"; mkdir -p "$dest"
  f="$BASE/runs/$(basename "$RC1")_$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
  nice -n 19 tar -C "$(dirname "$RC1")" -czf "$f" "$(basename "$RC1")"
  s="$(sha256sum "$f" | cut -c1-64)"
  cp -- "$f" "$dest/.$(basename "$f").part" && mv -f -- "$dest/.$(basename "$f").part" "$dest/$(basename "$f")"
  [[ "$(sha256sum "$dest/$(basename "$f")" | cut -c1-64)" == "$s" ]] || arret "NAS digest differs"
  echo "$s  $(basename "$f")" | tee -a "$dest/SHA256SUMS"
  rm -f -- "$f"
  echo "NAS copy verified: $dest" ;;
status)
  ls -la "$RC1" "$RC1/prep" 2>/dev/null | grep -v '^total'
  for l in "$RC1"/*.log; do [[ -f $l ]] && { echo "== $l"; tail -n 3 "$l"; }; done ;;
esac
