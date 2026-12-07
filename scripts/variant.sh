#!/bin/bash
# Switches the Modbus connection model of the supervision. RUN ON THE VPS.
#
#   bash scripts/variant.sh reconnect     # HMI through the side-car relay + OPC UA par_cycle
#   bash scripts/variant.sh persistent    # reference testbed
#   bash scripts/variant.sh status        # shows the active variant, without changing anything
#
# Writes (or removes) a tagged block in testbed/.env: COMPOSE_PROFILES, MODBUS_CONNEXION,
# HMI_MODBUS_VIA. The .env is read by EVERY docker compose command of the project (orchestrator,
# run_plan, scripts), even with -f: the variant cannot be lost during a collection.
# Then applies: (re)creates opcua, relais-hmi and restarts hmi-init (which reconfigures FUXA).
# The field network (PLC -> process), MQTT and OPC UA -> Telegraf do not change.
# The rest of the .env is never displayed.
set -euo pipefail

DEPOT="$(cd "$(dirname "$0")/.." && pwd)"
ENVF="$DEPOT/testbed/.env"
C=(docker compose -f "$DEPOT/testbed/compose.yaml")
DEBUT="# >>> variante P6.0 (scripts/variant.sh)"
FIN="# <<< variante P6.0"

[[ -f "$ENVF" ]] || { echo "missing: $ENVF" >&2; exit 2; }
mode="${1:-}"

etat() {
  local v
  v="$("${C[@]}" config 2>/dev/null | grep -E '^\s+(MODBUS_CONNEXION|HMI_MODBUS_VIA):' | sort -u | tr -s ' ' || true)"
  echo "configuration effective :"; echo "$v" | sed 's/^/  /'
  if "${C[@]}" config --services 2>/dev/null | grep -qx relais-hmi; then
    echo "  relais-hmi : actif (profil reconnexion)"
  else
    echo "  relais-hmi : inactif"
  fi
}

case "$mode" in
  status) etat; exit 0 ;;
  reconnect|persistent) ;;
  *) sed -n '2,13p' "$0"; exit 2 ;;
esac

if pgrep -f "orchestrator/run_plan.py" >/dev/null 2>&1; then
  echo "run_plan.py running: the variant is not changed during a collection." >&2; exit 1
fi

# 1. Tagged block of the .env (timestamped backup, permissions kept)
cp -p "$ENVF" "$ENVF.$(date -u +%Y%m%dT%H%M%SZ).bak"
tmp="$(mktemp "$ENVF.XXXX")"
awk -v d="$DEBUT" -v f="$FIN" '$0==d{skip=1;next} $0==f{skip=0;next} !skip' "$ENVF" > "$tmp"
if grep -qE '^(COMPOSE_PROFILES|MODBUS_CONNEXION|HMI_MODBUS_VIA)=' "$tmp"; then
  rm -f "$tmp"
  echo "COMPOSE_PROFILES / MODBUS_CONNEXION / HMI_MODBUS_VIA already defined outside the tagged block:" \
       "remove them from testbed/.env, then run again." >&2
  exit 1
fi
if [[ $mode == reconnect ]]; then
  printf '%s\nCOMPOSE_PROFILES=reconnexion\nMODBUS_CONNEXION=par_cycle\nHMI_MODBUS_VIA=relais\n%s\n' \
         "$DEBUT" "$FIN" >> "$tmp"
fi
chmod --reference="$ENVF" "$tmp"
mv -f "$tmp" "$ENVF"

# 2. Application
if [[ $mode == reconnect ]]; then
  "${C[@]}" up -d --build relais-hmi opcua
else
  "${C[@]}" --profile reconnexion stop relais-hmi >/dev/null 2>&1 || true
  "${C[@]}" --profile reconnexion rm -f relais-hmi >/dev/null 2>&1 || true
  "${C[@]}" up -d opcua
fi
"${C[@]}" up -d --build --force-recreate hmi-init
sleep 15
"${C[@]}" logs --no-log-prefix hmi-init 2>/dev/null | tail -4
etat
