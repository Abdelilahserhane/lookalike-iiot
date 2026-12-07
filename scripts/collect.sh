#!/bin/bash
# v3 confirmation collection, RUN ON THE VPS, from the repository up to date on main.
#
#   bash scripts/collect.sh plan          PRIVATE plan from the freeze seed (protocol/
#                                                graine-v1.json): seed recomputed and compared
#   bash scripts/collect.sh install       scheduled task: removes the earlier nightly
#                                                archiving, sets archive.sh at 03:30 UTC
#                                                (crontab saved in runs/b12/)
#   bash scripts/collect.sh check         all the safeguards of "start", without starting
#   bash scripts/collect.sh start         run_plan_v3 (about 14 days); same command to resume
#                                                (idempotent resumption); run under nohup
#   bash scripts/collect.sh status        current report (read only)
#   bash scripts/collect.sh archive       nightly pass by hand (archive.sh)
#   bash scripts/collect.sh verify-archive [--recompute]
#                                                end criterion: NAS archive at 100 % (about 5 min;
#                                                --recompute: SHA-256 of everything, about 2-3 h)
#   bash scripts/collect.sh uninstall     removes the archiver-v3 task (after the collection)
#
# Safeguards of demarrer: methode-v1 tag and committed seed present, compliant manifest, plan
# derived from this seed, no other computation running, no run_plan in progress, only the v3 nightly task
# installed, capture running, all images of the compose file and scenarios present, >= 20 GB free on the VPS and >= 60 GB on the NAS, no leftover of
# the acceptance run rv3. Displays neither testbed/.env nor any secret; the plan stays private.
set -euo pipefail
export TZ=UTC
BASE="${BASE:-/srv/iiot}"
DEPOT="$(cd "$(dirname "$0")/.." && pwd)"
COL="$BASE/collecte-v3"
ORCH="$BASE/runs/orchestrator-v3"
B12="$BASE/runs/b12"
NAS_BASE="${NAS_BASE:-/mnt/nas/iiot-banc}"
PREFIXE=cv3
ECHECS="${ECHECS:-3}"
GRAINE_JSON="$DEPOT/protocol/graine-v1.json"
MAN="$DEPOT/protocol/manifeste-v1.sha256"
TACHE="30 3 * * * bash $DEPOT/scripts/archive.sh >> $B12/archiver-v3.log 2>&1"
MODE="${1:-}"; shift || true
case "$MODE" in plan|install|check|start|status|archive|verify-archive|uninstall) ;;
  *) sed -n '2,23p' "$0"; exit 2 ;; esac
cd "$DEPOT"
mkdir -p "$B12"
RELEVE=(--base "$BASE" --nas-base "$NAS_BASE" --collection "$COL" --engine "$ORCH")
arret() { echo "STOP: $*" >&2; exit 3; }
champ() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1]))
for k in sys.argv[2].split("."): d=d[k]
print(d)' "$1" "$2"; }

garde_gel() {
  git rev-parse -q --verify refs/tags/methode-v1 >/dev/null || arret "tag methode-v1 missing (git fetch --tags)"
  git ls-files --error-unmatch protocol/graine-v1.json >/dev/null 2>&1 || arret "graine-v1.json not committed"
  [[ -z $(git status --porcelain --untracked-files=no) ]] || arret "working copy modified"
}
garde_plan() {
  [[ -f $COL/prive/plan.meta.json ]] || arret "plan missing: run « plan » first"
  [[ $(champ "$COL/prive/plan.meta.json" graine) == "$(champ "$GRAINE_JSON" graine)" ]] || \
    arret "the plan does not come from the freeze seed"
}
garde_lot_a() {
  if pgrep -af "$(python3 -c 'import sys; sys.path.insert(0,"tools/collection"); import daily_report; print(daily_report.BATCH_A)')" \
       >/dev/null || docker ps --format '{{.Image}}' | grep -q '^iiot/analyse-ml'; then
    arret "a development computation is running (no other computation on the VPS during the collection)"
  fi
}
garde_cron() {
  local c; c="$(crontab -l 2>/dev/null | grep -vE '^\s*#' || true)"
  grep -qE 'etiqueter-et-archiver|archiver-nas|purger\.sh' <<< "$c" && \
    arret "old archiving task still scheduled: run 'install'"
  grep -qF 'scripts/archive.sh' <<< "$c" || arret "archiver-v3 task missing: run 'install'"
}
garde_espace() {
  local v n
  v=$(df -BG --output=avail "$BASE" | tail -1 | tr -dc 0-9)
  (( v >= 20 )) || arret "VPS: ${v} GB free < 20"
  ls "$NAS_BASE" >/dev/null 2>&1 || arret "NAS inaccessible ($NAS_BASE)"
  n=$(df -BG --output=avail "$NAS_BASE" | tail -1 | tr -dc 0-9)
  (( n >= 60 )) || arret "NAS: ${n} GB free < 60"
  echo "space: VPS ${v} GB, NAS ${n} GB"
}
garde_banc() {
  pgrep -f "orchestrator/run_plan" >/dev/null && arret "a run_plan is already running"
  docker ps --format '{{.Names}}' | grep -q '^iiot-banc-capture' || arret "capture stopped (start the testbed)"
  if grep -rlqs 'rv3-' "$COL" 2>/dev/null; then arret "leftovers of the rv3 acceptance test in $COL"; fi
  return 0
}
garde_images() {   # all images named by the compose file (all profiles) and the scenarios
  local i manq=()
  while read -r i; do
    [[ -n $i ]] && ! docker image inspect "$i" >/dev/null 2>&1 && manq+=("$i")
  done < <({ docker compose -f testbed/compose.yaml --profile '*' config --images 2>/dev/null
             grep -rhoE 'iiot/[a-z0-9-]+:[0-9A-Za-z.-]+' orchestrator/scenarios/v3 orchestrator/*.py \
               testbed/compose.yaml; } | sort -u)
  (( ${#manq[@]} == 0 )) || arret "images missing: ${manq[*]} (e.g. bash scripts/build-image-caldera.sh)"
  echo "images: all present"
}
controler() {
  garde_gel; garde_plan; garde_lot_a; garde_cron; garde_espace; garde_banc; garde_images
  echo "== freeze manifest recomputed on methode-v1 (about 1 min; without 'ots upgrade', which would modify the tracked .ots)"
  python3 tools/freeze/manifest.py verifier --repo . --commit methode-v1 --manifest "$MAN" \
    --external "$BASE/runs/gel/modeles" ${FREEZE_EXTERNALS:+--external "$FREEZE_EXTERNALS"} --image iiot/analyse-ml:gel \
    > "$B12/controle-manifeste.txt" 2>&1 || true
  head -3 "$B12/controle-manifeste.txt"
  grep -q "MANIFEST COMPLIANT" "$B12/controle-manifeste.txt" || arret "freeze manifest not compliant"
  echo "safeguards: compliant"
}

case "$MODE" in
plan)
  garde_gel
  [[ -f $COL/prive/plan.csv ]] && arret "plan already generated ($COL/prive/plan.csv): do not generate it again"
  bloc="$(champ "$GRAINE_JSON" bloc_suivant.empreinte)"
  python3 orchestrator/plan_generator.py --manifest "$MAN" --block "$bloc" --prefix "$PREFIXE" \
    --output "$COL/prive" | tail -n 12
  garde_plan
  echo "plan: seed $(champ "$GRAINE_JSON" graine | cut -c1-16)…, block $(champ "$GRAINE_JSON" bloc_suivant.hauteur)," \
       "$(champ "$COL/prive/plan.meta.json" controle.executions) executions; sha256 of the plan:"
  sha256sum "$COL/prive/plan.csv" | cut -c1-64
  ;;
install)
  actuelle="$(crontab -l 2>/dev/null || true)"            # read in full before rewriting
  printf '%s\n' "$actuelle" > "$B12/crontab-avant-$(date -u +%Y%m%dT%H%M%SZ).txt"
  { grep -vE 'etiqueter-et-archiver|archiver-nas|purger\.sh|tools/vps/archiver-v3\.sh|^$' <<< "$actuelle" || true
    echo "$TACHE"; } | crontab -
  echo "scheduled tasks:"; crontab -l | grep -vE '^\s*#'
  ;;
uninstall)
  actuelle="$(crontab -l 2>/dev/null || true)"
  { grep -vE 'scripts/archive\.sh|^$' <<< "$actuelle" || true; } | crontab -
  crontab -l 2>/dev/null | grep -vE '^\s*#' || echo "(no task)"
  ;;
check) controler ;;
start)
  controler
  mkdir -p "$ORCH"
  echo "== cv3 collection ($(date -u +%FT%TZ)), commit $(git rev-parse --short HEAD), tag methode-v1," \
       "--max-failures $ECHECS, ≈ 14 j"
  python3 orchestrator/run_plan_v3.py --plan "$COL/prive/plan.csv" --collection "$COL" --prefix "$PREFIXE" \
    --output "$ORCH" --max-failures "$ECHECS"
  echo "== end of the collection ($(date -u +%FT%TZ)); wait ≈ 10 min, then « archive » and « verify-archive »"
  ;;
status) python3 tools/collection/daily_report.py releve "${RELEVE[@]}" ;;
archive) bash scripts/archive.sh ;;
verify-archive)
  python3 tools/collection/daily_report.py archive "${RELEVE[@]}" --output "$B12/archive-finale.json" "$@"
  ;;
esac
