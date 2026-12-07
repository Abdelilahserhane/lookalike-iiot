#!/bin/bash
# Network control plane of the testbed, started by the "reseau" service.
#
# 1. Host: allows in DOCKER-USER the traffic internal to each bridge of the testbed.
#    Without these rules, Docker ("internal" networks) drops the packets whose
#    destination leaves the subnet, even if they go to the router of the same bridge.
#    Direct passage from one bridge to another through the host stays blocked by Docker:
#    the router is the only path between zones.
# 2. Containers: routes and netem (RESEAU_CONF file), applied inside the network
#    namespace of each container from the host (nsenter): no testbed container
#    needs network privileges.
# 3. Watches container starts (docker events) and applies again; checks
#    everything every VERIF_S seconds (idempotent).
set -uo pipefail
CONF="${RESEAU_CONF:-/etc/reseau/reseau.conf}"
PROJET="${PROJET:-iiot-banc}"
VERIF="${VERIF_S:-60}"

log() { echo "$(date -u +%FT%TZ) $*"; }
declare -A FAIT        # netem already applied: "service pid interface" -> parameters

# host iptables: same backend as Docker (nft or legacy), chosen by the presence
# of the DOCKER-USER chain
IPT=""
for cand in iptables-nft iptables-legacy iptables; do
  if command -v "$cand" >/dev/null && "$cand" -S DOCKER-USER >/dev/null 2>&1; then IPT="$cand"; break; fi
done
[[ -n "$IPT" ]] || { log "ERREUR : chaîne DOCKER-USER introuvable (Docker démarré ?)"; sleep 30; exit 1; }
log "iptables hôte : $IPT"

lignes() { grep -E "^[[:space:]]*$1[[:space:]]" "$CONF" | sed 's/#.*//'; }

regles_hote() {
  local _ pont
  while read -r _ pont; do
    [[ -z "$pont" ]] && continue
    "$IPT" -C DOCKER-USER -i "$pont" -o "$pont" -j ACCEPT 2>/dev/null \
      || { "$IPT" -I DOCKER-USER -i "$pont" -o "$pont" -j ACCEPT && log "hôte : trafic interne autorisé sur $pont"; }
  done < <(lignes pont)
}

pid_de() {   # PID of a service of the project (empty if missing or stopped)
  local cid
  cid="$(docker ps -q --filter "label=com.docker.compose.project=$PROJET" \
                      --filter "label=com.docker.compose.service=$1" | head -1)"
  [[ -n "$cid" ]] && docker inspect -f '{{.State.Pid}}' "$cid" 2>/dev/null
}

appliquer() {   # $1 = service
  local svc="$1" pid _ s net via ip params ifc actuel err
  pid="$(pid_de "$svc")"
  [[ -z "$pid" || "$pid" == "0" ]] && return 0
  while read -r _ s net via; do
    [[ "$s" != "$svc" ]] && continue
    if ! nsenter -t "$pid" -n ip route show "$net" | grep -q "via $via"; then
      nsenter -t "$pid" -n ip route replace "$net" via "$via" \
        && log "$svc : route $net via $via" || log "ERREUR : route $net via $via pour $svc"
    fi
  done < <(lignes route)
  while read -r _ s ip params; do
    [[ "$s" != "$svc" ]] && continue
    ifc="$(nsenter -t "$pid" -n ip -o -4 addr show | awk -v ip="$ip" '$4 ~ "^"ip"/" {print $2; exit}')"
    [[ -z "$ifc" ]] && { log "ERREUR : $svc n'a pas l'adresse $ip"; continue; }
    ifc="${ifc%%@*}"
    actuel="$(nsenter -t "$pid" -n tc qdisc show dev "$ifc" root 2>/dev/null)"
    # already applied to this container (same PID) with the same parameters: nothing to do
    [[ "${FAIT["$svc $pid $ifc"]:-}" == "$params" && "$actuel" == *netem* ]] && continue
    [[ "${FAIT["$svc $pid $ifc"]:-}" == "ECHEC $params" ]] && continue     # error already reported
    if err="$(nsenter -t "$pid" -n tc qdisc replace dev "$ifc" root netem $params 2>&1)"; then
      FAIT["$svc $pid $ifc"]="$params"
      log "$svc : netem sur $ifc ($ip) : $params"
    else
      FAIT["$svc $pid $ifc"]="ECHEC $params"
      log "ERREUR : netem $svc/$ifc : $err (module sch_netem chargé ?)"
    fi
  done < <(lignes netem)
}

services() { { lignes route; lignes netem; } | awk '{print $2}' | sort -u; }

tout() { regles_hote; for s in $(services); do appliquer "$s"; done; }

[[ -r "$CONF" ]] || { log "ERREUR : $CONF illisible"; exit 1; }
log "configuration $CONF, projet $PROJET"

# Applied again at each start of a testbed container. Listening starts BEFORE
# the first pass: a container started at the same time as this service (compose up)
# is therefore not missed.
docker events --filter type=container --filter event=start \
       --filter "label=com.docker.compose.project=$PROJET" \
       --format '{{index .Actor.Attributes "com.docker.compose.service"}}' |
  while read -r svc; do sleep 1; appliquer "$svc"; done &
sleep 1
tout

trap 'log "arrêt"; kill 0; exit 0' TERM INT
while true; do
  sleep "$VERIF" & wait $!
  tout
done
