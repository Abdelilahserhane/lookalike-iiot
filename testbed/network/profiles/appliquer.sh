#!/bin/bash
# Applies a netem profile to the testbed WITHOUT modifying reseau.conf (tracked by git, mounted
# read-only): the active file reseau.active.conf is rebuilt at each call =
#   topology (bridge/route lines of reseau.conf) + netem block of the chosen profile,
# then the "reseau" service is pointed to it (RESEAU_CONF) and restarted to reload.
#
# Usage:  appliquer.sh <nominal|degrade|perte_forte> [--compose-dir DIR] [--no-restart]
#
# reseau.active.conf is gitignored: it stays local to the VPS and does not disturb "git pull --ff-only".
set -euo pipefail

ICI="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"      # testbed/network/profiles
RESEAU_DIR="$(dirname "$ICI")"                           # testbed/network
COMPOSE_DIR="$(dirname "$RESEAU_DIR")"                   # testbed
RESTART=1
PROFIL=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --compose-dir) COMPOSE_DIR="$2"; shift 2 ;;
    --no-restart)  RESTART=0; shift ;;
    -*)            echo "option inconnue : $1" >&2; exit 2 ;;
    *)             PROFIL="$1"; shift ;;
  esac
done

[[ -n "$PROFIL" ]] || { echo "usage : appliquer.sh <nominal|degrade|perte_forte> [--compose-dir DIR] [--no-restart]" >&2; exit 2; }
NETEM="$RESEAU_DIR/profils/$PROFIL.netem"
[[ -r "$NETEM" ]] || { echo "profil introuvable : $NETEM" >&2; exit 2; }

BASE="$RESEAU_DIR/reseau.conf"
ACTIF="$RESEAU_DIR/reseau.active.conf"

# Topology = all lines of reseau.conf EXCEPT the netem lines; then the profile is appended.
{
  echo "# Fichier ACTIF reconstruit par profils/appliquer.sh — NE PAS COMMITTER (gitignoré)."
  echo "# Profil netem : $PROFIL   (reconstruit le $(date -u +%FT%TZ))"
  echo
  grep -vE '^[[:space:]]*netem[[:space:]]' "$BASE" | sed '/^[[:space:]]*$/N;/^\n$/D'
  echo
  cat "$NETEM"
} > "$ACTIF"

echo "profil netem « $PROFIL » -> $ACTIF"

if [[ "$RESTART" -eq 1 ]]; then
  # up -d sets RESEAU_CONF to the active file (recreates only if the environment changed),
  # then restart forces a reload when only the content changed.
  ( cd "$COMPOSE_DIR" && RESEAU_CONF=/etc/reseau/reseau.active.conf docker compose up -d reseau \
      && docker compose restart reseau )
  echo "service reseau rechargé sur le profil « $PROFIL »"
else
  echo "(--no-restart : fichier actif écrit, service non redémarré)"
fi
