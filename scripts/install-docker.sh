#!/usr/bin/env bash
# =============================================================================
# install-docker.sh: installation of Docker Engine + Compose (official Docker repository)
#
# Usage (on the VPS, after hardening the server):
#   sudo bash install-docker.sh
#
# Key points:
#   - "ip": "127.0.0.1": a port published without IP (e.g. "8080:8080") listens
#     ONLY on the loopback. Required because Docker bypasses UFW.
#     Access to the testbed HMIs through a tunnel:  ssh -L 8080:127.0.0.1:8080 <vps>
#   - Dedicated address pool 172.30.0.0/16 in /24: predictable subnets
#     for the testbed zones (control of IP shortcuts, EQ-01/EQ-02).
#   - Container journals capped ("local" driver).
#   - Docker packages are excluded from automatic updates
#     (versions fixed during collections): manual update between
#     two campaigns.
# =============================================================================
set -euo pipefail

ADMIN_USER="${ADMIN_USER:-${SUDO_USER:-ubuntu}}"

log() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
die() { printf '\n\033[1;31mERREUR : %s\033[0m\n' "$*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || die "run with sudo."

export DEBIAN_FRONTEND=noninteractive

log "Removing possibly conflicting packages"
for p in docker.io docker-doc docker-compose docker-compose-v2 podman-docker containerd runc; do
  apt-get remove -y -q "$p" >/dev/null 2>&1 || true
done

log "Official Docker repository"
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc
# Expected fingerprint of the Docker key: 9DC8 5822 9FC7 DD38 854A  E2D8 8D81 803C 0EBF CD88
gpg --show-keys --with-fingerprint /etc/apt/keyrings/docker.asc 2>/dev/null \
  | tr -d ' ' | grep -q '9DC858229FC7DD38854AE2D88D81803C0EBFCD88' \
  || die "unexpected fingerprint of the Docker GPG key."
. /etc/os-release
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu ${VERSION_CODENAME} stable" \
  > /etc/apt/sources.list.d/docker.list
apt-get update -q

log "Installation Docker Engine + Buildx + Compose"
apt-get install -y -q docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

log "Daemon configuration (/etc/docker/daemon.json)"
mkdir -p /etc/docker
[[ -f /etc/docker/daemon.json ]] && cp /etc/docker/daemon.json "/etc/docker/daemon.json.$(date +%s).bak"
cat > /etc/docker/daemon.json <<'EOF'
{
  "ip": "127.0.0.1",
  "log-driver": "local",
  "log-opts": { "max-size": "20m", "max-file": "5" },
  "live-restore": true,
  "userland-proxy": false,
  "default-address-pools": [ { "base": "172.30.0.0/16", "size": 24 } ]
}
EOF
jq . /etc/docker/daemon.json >/dev/null || die "daemon.json invalide."
systemctl enable docker containerd
systemctl restart docker

log "Docker access for ${ADMIN_USER}"
# Note: the docker group is equivalent to root. Acceptable here: a single account,
# reachable only with an SSH key.
usermod -aG docker "$ADMIN_USER"

log "Arborescence de travail"
install -d -o "$ADMIN_USER" -g "$ADMIN_USER" -m 0750 /srv/iiot /srv/iiot/captures /srv/iiot/runs

log "Tests"
docker run --rm hello-world | grep -q "Hello from Docker" && echo "  hello-world : OK"
docker version --format '  Engine  : {{.Server.Version}}'
docker compose version | sed 's/^/  /'
docker info --format '  Cgroup  : {{.CgroupDriver}} v{{.CgroupVersion}}  |  Stockage : {{.Driver}}'

# Checks that a port published without IP is NOT exposed on the Internet
docker run -d --rm --name test-bind -p 18080:80 nginx:alpine >/dev/null
sleep 2
if ss -ltnH | awk '{print $4}' | grep -q '^127.0.0.1:18080$'; then
  echo "  Published port bound to 127.0.0.1: OK (not exposed on the Internet)"
else
  ss -ltn | grep 18080 || true
  docker stop test-bind >/dev/null
  die "the test port is not limited to 127.0.0.1."
fi
docker stop test-bind >/dev/null
docker image rm -f nginx:alpine hello-world >/dev/null 2>&1 || true

log "Done. Log out then log in again to use docker without sudo."
