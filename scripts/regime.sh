#!/bin/bash
# Modbus connection regime of the supervision for the v3 collection. ON THE VPS.
#
#   bash scripts/regime.sh P [--hmi-ms N] [--opcua-s S] [--compose-dir DIR]
#   bash scripts/regime.sh R [--hmi-ms N] [--opcua-s S] [--compose-dir DIR]
#   bash scripts/regime.sh cadence --hmi-ms N --opcua-s S [--compose-dir DIR]
#   bash scripts/regime.sh status [--compose-dir DIR]
#   option --no-docker: writes the .env block without applying anything (script tests)
#
# P': persistent connections (FUXA HMI and OPC UA gateway direct; corrected OpenPLC).
# R': sessions of 1.5 to 5 s: HMI and gateway go through the side-car relays
#      relais-hmi and relais-opcua in session mode (testbed/relais-modbus).
# cadence: polling periods of the HMI (ms) and of the gateway (s), drawn per normal
#      block in the v3 plan; the current regime is kept.
# The field network (PLC -> process), MQTT and OPC UA -> Telegraf do not change.
#
# Writes a tagged block into <compose-dir>/.env (read by every docker compose command of the
# project), removes the block of scripts/variant.sh if present (timestamped backup
# before each write, last 20 kept), then recreates opcua, the relays and hmi-init,
# and checks: FUXA reconfigured (via, cadence), gateway (via, cadence, PLC online),
# relays present in R' and absent in P'. Non-zero exit code if a check fails.
# Called by orchestrator/run_plan_v3.py at the start of each segment and of each normal block.
# The rest of the .env is never displayed.
set -euo pipefail

DEPOT="$(cd "$(dirname "$0")/.." && pwd)"
DIR="$DEPOT/testbed"
DEBUT="# >>> regime v3 (scripts/regime.sh)"
FIN="# <<< regime v3"
DEBUT_P60="# >>> variante P6.0 (scripts/variant.sh)"
FIN_P60="# <<< variante P6.0"
CLES='COMPOSE_PROFILES|MODBUS_CONNEXION|HMI_MODBUS_VIA|OPCUA_MODBUS_VIA|HMI_POLL_MS|SCRUTATION_S|REGIME_V3'
HMI_MIN=100; HMI_MAX=3300          # period < RELAIS_SESSION_MAX_S − MIN (3.35 s)
OPC_MIN=0.5; OPC_MAX=3.3

usage() { sed -n '2,22p' "$0" >&2; exit 2; }
echec() { echo "regime-v3 : $*" >&2; exit 1; }

mode="${1:-}"; shift || true
hmi=""; opc=""; sans_docker=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --compose-dir) DIR="$2"; shift 2 ;;
    --hmi-ms) hmi="$2"; shift 2 ;;
    --opcua-s) opc="$2"; shift 2 ;;
    --no-docker) sans_docker=1; shift ;;
    *) usage ;;
  esac
done
case "$mode" in P|R|cadence|status) ;; *) usage ;; esac
DIR="$(cd "$DIR" && pwd)"
ENVF="$DIR/.env"
C=(docker compose -f "$DIR/compose.yaml" --project-directory "$DIR")
[[ -f "$ENVF" ]] || echec "missing: $ENVF"

# Value of a key in the current v3 block (empty if missing)
du_bloc() {
  awk -v d="$DEBUT" -v f="$FIN" -v k="$1" '$0==d{in_=1;next} $0==f{in_=0} in_ && index($0,k"=")==1{print substr($0,length(k)+2)}' "$ENVF"
}

if [[ $mode == status ]]; then
  r="$(du_bloc REGIME_V3)"
  echo "v3 regime: ${r:-no block}  HMI ${hmi:-$(du_bloc HMI_POLL_MS)} ms  OPC UA $(du_bloc SCRUTATION_S) s"
  if (( ! sans_docker )); then
    "${C[@]}" ps --format '{{.Service}} {{.Image}} {{.Status}}' opcua hmi 2>/dev/null | sed 's/^/  /'
    "${C[@]}" --profile reconnexion ps --format '{{.Service}} {{.Image}} {{.Status}}' \
      relais-hmi relais-opcua 2>/dev/null | sed 's/^/  /' || true
  fi
  exit 0
fi

# --- Parameters --------------------------------------------------------------------------
if [[ $mode == cadence ]]; then
  [[ -n $hmi && -n $opc ]] || echec "cadence: --hmi-ms and --opcua-s required"
  regime="$(du_bloc REGIME_V3)"
  [[ $regime == P || $regime == R ]] || echec "cadence: no v3 regime in place (run P or R first)"
else
  regime="$mode"
fi
hmi="${hmi:-$(du_bloc HMI_POLL_MS)}"; hmi="${hmi:-500}"
opc="${opc:-$(du_bloc SCRUTATION_S)}"; opc="${opc:-1}"
[[ $hmi =~ ^[0-9]+$ ]] && (( hmi >= HMI_MIN && hmi <= HMI_MAX )) \
  || echec "--hmi-ms outside the bounds [$HMI_MIN ; $HMI_MAX]: $hmi"
[[ $opc =~ ^[0-9]+(\.[0-9])?$ ]] && awk -v x="$opc" -v a="$OPC_MIN" -v b="$OPC_MAX" 'BEGIN{exit !(x>=a && x<=b)}' \
  || echec "--opcua-s outside the bounds [$OPC_MIN ; $OPC_MAX] (step 0.1): $opc"

if (( ! sans_docker )) && pgrep -f "orchestrator/run_plan.py" >/dev/null 2>&1; then
  echec "run_plan.py (v2) running: no regime change during a v2 collection"
fi

# --- 1. Tagged block of the .env -----------------------------------------------------------
sauve="$ENVF.regime-v3.$(date -u +%Y%m%dT%H%M%S%NZ).bak"
cp -p "$ENVF" "$sauve"
ls -1t "$ENVF".regime-v3.*.bak 2>/dev/null | tail -n +21 | xargs -r rm -f
tmp="$(mktemp "$ENVF.XXXX")"
awk -v d="$DEBUT" -v f="$FIN" -v d6="$DEBUT_P60" -v f6="$FIN_P60" \
    '$0==d||$0==d6{skip=1;next} $0==f||$0==f6{skip=0;next} !skip' "$ENVF" > "$tmp"
if grep -qE "^($CLES)=" "$tmp"; then
  rm -f "$tmp"
  echec "regime keys defined outside the tagged blocks of testbed/.env ($CLES): remove them then run again"
fi
if [[ $regime == R ]]; then via=relais; cx=session; else via=direct; cx=persistante; fi
{
  echo "$DEBUT"
  echo "REGIME_V3=$regime"
  [[ $regime == R ]] && echo "COMPOSE_PROFILES=reconnexion"
  echo "MODBUS_CONNEXION=$cx"
  echo "HMI_MODBUS_VIA=$via"
  echo "OPCUA_MODBUS_VIA=$via"
  echo "HMI_POLL_MS=$hmi"
  echo "SCRUTATION_S=$opc"
  echo "$FIN"
} >> "$tmp"
chmod --reference="$ENVF" "$tmp"
mv -f "$tmp" "$ENVF"
echo "regime $regime ($cx, via $via); HMI polling $hmi ms, OPC UA $opc s; .env updated"
(( sans_docker )) && exit 0

# --- 2. Application ------------------------------------------------------------------------
depuis="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
if [[ $regime == R ]]; then
  "${C[@]}" up -d --build --force-recreate opcua >/dev/null
  "${C[@]}" up -d --build --force-recreate relais-hmi relais-opcua >/dev/null
else
  "${C[@]}" --profile reconnexion stop relais-hmi relais-opcua >/dev/null 2>&1 || true
  "${C[@]}" --profile reconnexion rm -f relais-hmi relais-opcua >/dev/null 2>&1 || true
  "${C[@]}" up -d --build --force-recreate opcua >/dev/null
fi
"${C[@]}" up -d --build --force-recreate hmi-init >/dev/null

# --- 3. Checks (60 s at most) --------------------------------------------------------------
ok_fuxa=0; ok_opc=0; ok_ligne=0
opc_aff="$(awk -v x="$opc" 'BEGIN{printf "%.1f", x}')"
for _ in $(seq 1 12); do
  sleep 5
  ok_fuxa=$("${C[@]}" logs --no-log-prefix --since "$depuis" hmi-init 2>/dev/null \
            | grep -c "via $via .*scrutation $hmi ms)" || true)
  jo="$("${C[@]}" logs --no-log-prefix --since "$depuis" opcua 2>/dev/null || true)"
  ok_opc=$(grep -c "scrutation $opc_aff s, connexion Modbus .* (via $via)" <<<"$jo" || true)
  ok_ligne=$(grep -cE "PLC[123] en ligne .*via $via" <<<"$jo" || true)
  (( ok_fuxa >= 3 && ok_opc >= 1 && ok_ligne >= 3 )) && break
done
relais="$("${C[@]}" --profile reconnexion ps --status running --format '{{.Service}}' \
          relais-hmi relais-opcua 2>/dev/null | sort | tr '\n' ' ' || true)"
n_sess=0
if [[ $regime == R ]]; then
  for s in relais-hmi relais-opcua; do
    n=$("${C[@]}" --profile reconnexion logs --no-log-prefix --since "$depuis" "$s" 2>/dev/null \
        | grep -c "(session, inactivité" || true)
    n_sess=$((n_sess + n))
  done
fi

echo "checks: FUXA $ok_fuxa/3, gateway $ok_opc/1, PLC online $ok_ligne/3, relays [${relais% }], session links $n_sess"
erreurs=()
(( ok_fuxa >= 3 )) || erreurs+=("FUXA not reconfigured (via $via, $hmi ms)")
(( ok_opc >= 1 )) || erreurs+=("gateway not restarted with $opc_aff s via $via")
(( ok_ligne >= 3 )) || erreurs+=("PLC non joints par la passerelle")
if [[ $regime == R ]]; then
  [[ $relais == "relais-hmi relais-opcua " ]] || erreurs+=("relais absents : [${relais% }]")
  (( n_sess >= 6 )) || erreurs+=("liens des relais pas en mode session ($n_sess/6)")
else
  [[ -z ${relais// /} ]] || erreurs+=("relais encore actifs en P' : [${relais% }]")
fi
if (( ${#erreurs[@]} )); then
  printf 'ÉCHEC : %s\n' "${erreurs[@]}" >&2
  exit 1
fi
echo "OK: regime $regime applied"
