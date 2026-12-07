#!/bin/bash
# Router / firewall between the testbed zones.
#
# IP forwarding between the zones the container is attached to, FORWARD filtering
# as an ALLOWLIST (DROP policy) from /etc/routeur/regles.conf, then
# journal of the firewall counters every JOURNAL_S seconds.
#
# regles.conf, one rule per line:
#   accept  <source>  <destination>  <tcp|udp|icmp|all>  <port|->  [comment]
# Connections already established (replies) are always accepted.
#
# Journal: /data/routeur/parefeu_YYYYMMDD.jsonl (one line per reading: packet/byte
# counters of each rule and of the refusals). Serves as the "firewall" modality and
# to check that no unplanned flow crosses the zones.
set -euo pipefail
REGLES="${REGLES:-/etc/routeur/regles.conf}"
OUT="${JOURNAL_DIR:-/data/routeur}"
PERIODE="${JOURNAL_S:-30}"
PROPRIO="${JOURNAL_UID:-1000}"

log() { echo "$(date -u +%FT%TZ) $*"; }

[[ "$(cat /proc/sys/net/ipv4/ip_forward)" == "1" ]] || { log "ERREUR : ip_forward = 0 (sysctl manquant)"; exit 1; }
[[ -r "$REGLES" ]] || { log "ERREUR : $REGLES illisible"; exit 1; }

log "interfaces : $(ip -o -4 addr show | awk '$2 != "lo" {printf "%s=%s ", $2, $4}')"

# --- Filtering ----------------------------------------------------------------
iptables -F FORWARD
iptables -P FORWARD DROP
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A FORWARD -m conntrack --ctstate INVALID -j DROP
n=0
while read -r action src dst proto port comment; do
  [[ -z "${action:-}" || "$action" == \#* ]] && continue
  [[ "$action" == "accept" ]] || { log "ERREUR : action inconnue '$action'"; exit 1; }
  args=(-s "$src" -d "$dst")
  [[ "$proto" != "all" ]] && args+=(-p "$proto")
  [[ "$port" != "-" && "$proto" =~ ^(tcp|udp)$ ]] && args+=(--dport "$port")
  iptables -A FORWARD "${args[@]}" -m conntrack --ctstate NEW \
           -m comment --comment "${comment:-regle}" -j ACCEPT
  n=$((n + 1))
  log "autorisé : $src -> $dst $proto/$port  ${comment:-}"
done < "$REGLES"
iptables -A FORWARD -m comment --comment "refus" -j DROP
log "$n règle(s) chargée(s), politique FORWARD = DROP"

# --- Counter journal --------------------------------------------------------------
mkdir -p "$OUT"
releve() {
  local ts f
  ts="$(date -u +%FT%T.000Z)"
  f="$OUT/parefeu_$(date -u +%Y%m%d).jsonl"
  iptables -L FORWARD -v -n -x | awk -v ts="$ts" '
    NR > 2 {
      c = ""
      if (match($0, /\/\* [^*]* \*\//)) c = substr($0, RSTART + 3, RLENGTH - 6)
      else if ($0 ~ /RELATED,ESTABLISHED/) c = "etablies"
      else if ($0 ~ /INVALID/) c = "invalides"
      printf "%s{\"regle\":\"%s\",\"src\":\"%s\",\"dst\":\"%s\",\"paquets\":%s,\"octets\":%s}", \
             (n++ ? "," : ""), c, $8, $9, $1, $2
    }
    BEGIN { printf "{\"ts\":\"%s\",\"forward\":[", ts }
    END   { print "]}" }' >> "$f"
  chown "$PROPRIO:$PROPRIO" "$f" 2>/dev/null || true
}
trap 'releve; log "arrêt"; exit 0' TERM INT
log "journal du pare-feu : $OUT (toutes les ${PERIODE}s)"
while true; do
  releve
  sleep "$PERIODE" &
  wait $!
done
