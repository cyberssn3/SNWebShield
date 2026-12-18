#!/usr/bin/env bash
# Cyberssn on AWS EC2, Ubuntu 24.04: one-time server setup. Safe to run again: every step checks first. It holds no secrets and asks for none.
#
#   sudo bash setup.sh
#
# What it does: a 4 GB swap file (the server has 4 GB RAM), the service user "cyberssn" (no password), folders, the firewall (ufw: 22, 80, 443 only), fail2ban, SSH hardening
# (keys only, no root login), Python 3.12, Node 22, Nginx, certbot, nftables (for the engine egress rules, see egress.sh).
# Ubuntu 24.04 (Python 3.12) or 26.04 (Python 3.14, not yet proven: run test-on-server.sh after first-install.sh).
# What it does NOT do: get the code (first-install.sh), create keys or the .env file, get the certificate (enable-https.sh).
set -euo pipefail

APP_USER=cyberssn
APP_DIR=/opt/cyberssn
DATA_DIR=/var/lib/cyberssn
BACKUP_DIR=/var/backups/cyberssn
NODE_MAJOR=22

say() { printf '==> %s\n' "$*"; }
[ "$(id -u)" -eq 0 ] || { echo "Run as root: sudo bash $0" >&2; exit 1; }
# shellcheck disable=SC1091
. /etc/os-release
[ "${ID:-}" = "ubuntu" ] && { [ "${VERSION_ID:-}" = "24.04" ] || [ "${VERSION_ID:-}" = "26.04" ]; } || { echo "This kit is for Ubuntu 24.04 or 26.04 (found: ${PRETTY_NAME:-unknown}). Nothing was changed." >&2; exit 1; }
export DEBIAN_FRONTEND=noninteractive

say "Packages"
apt-get update -qq
# Python: 3.12 where the system has it (24.04: the version the project was built and tested on), else 3.14 (26.04: untested until test-on-server.sh passes).
PYVER=""
for candidate in 3.12 3.14; do
  if [ -n "$(apt-cache policy "python${candidate}" 2>/dev/null | awk '/Candidate:/ && $2 != "(none)" {print $2}')" ]; then PYVER="$candidate"; break; fi
done
[ -n "${PYVER}" ] || { echo "Neither python3.12 nor python3.14 is available from apt. Nothing was changed after this point." >&2; exit 1; }
say "Python ${PYVER}"
apt-get install -y -qq ufw fail2ban nginx certbot nftables git curl ca-certificates gnupg sqlite3 \
  "python${PYVER}" "python${PYVER}-venv" python3-pip python3-systemd build-essential unattended-upgrades util-linux
install -d -m 0755 /etc/cyberssn
echo "python${PYVER}" > /etc/cyberssn/python

say "Node ${NODE_MAJOR}"
if ! command -v node >/dev/null 2>&1 || [ "$(node -p 'process.versions.node.split(".")[0]')" != "${NODE_MAJOR}" ]; then
  install -d -m 0755 /etc/apt/keyrings
  if [ ! -s /etc/apt/keyrings/nodesource.gpg ]; then
    curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key | gpg --dearmor -o /etc/apt/keyrings/nodesource.gpg
  fi
  echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_${NODE_MAJOR}.x nodistro main" > /etc/apt/sources.list.d/nodesource.list
  apt-get update -qq
  apt-get install -y -qq nodejs
fi
node --version

say "Service user and folders"
if ! id "${APP_USER}" >/dev/null 2>&1; then
  adduser --system --group --home "${DATA_DIR}" --shell /bin/bash "${APP_USER}"
fi
# One group per engine. egress.sh uses them to block each engine's own direct network access (the engines may only talk to the per-scan proxy on this computer).
getent group cyberssn-nuclei >/dev/null || groupadd --system cyberssn-nuclei
getent group cyberssn-zap >/dev/null || groupadd --system cyberssn-zap
install -d -o "${APP_USER}" -g "${APP_USER}" -m 0750 "${DATA_DIR}" "${DATA_DIR}/evidence"
install -d -o "${APP_USER}" -g "${APP_USER}" -m 0755 "${APP_DIR}"
install -d -o "${APP_USER}" -g "${APP_USER}" -m 0700 "${BACKUP_DIR}" "${DATA_DIR}/.ssh"
install -d -m 0755 /var/www/certbot

say "Swap file (4 GB) and swappiness 10: this server has only 4 GB of RAM"
SWAPFILE=/swapfile
if ! swapon --show=NAME --noheadings | grep -qx "${SWAPFILE}"; then
  if [ ! -f "${SWAPFILE}" ]; then
    free_gb="$(df --output=avail -BG / | tail -n 1 | tr -dc '0-9')"
    [ "${free_gb:-0}" -ge 12 ] || { echo "Less than 12 GB free on the disk: not creating a 4 GB swap file. Nothing else was changed after this point." >&2; exit 1; }
    fallocate -l 4G "${SWAPFILE}" || dd if=/dev/zero of="${SWAPFILE}" bs=1M count=4096 status=none
    chmod 600 "${SWAPFILE}"
    mkswap "${SWAPFILE}" >/dev/null
  fi
  swapon "${SWAPFILE}"
fi
grep -q "^${SWAPFILE} " /etc/fstab || echo "${SWAPFILE} none swap sw 0 0" >> /etc/fstab
echo "vm.swappiness=10" > /etc/sysctl.d/99-cyberssn.conf
sysctl -q -p /etc/sysctl.d/99-cyberssn.conf
swapon --show | sed 's/^/    /'

say "Firewall (ufw): inbound 22, 80, 443 only; outbound open (the scanner needs it)"
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
ufw allow 22/tcp >/dev/null
ufw allow 80/tcp >/dev/null
ufw allow 443/tcp >/dev/null
ufw --force enable >/dev/null
ufw status | sed 's/^/    /'

say "fail2ban"
cat > /etc/fail2ban/jail.d/cyberssn.local <<'EOF'
[DEFAULT]
bantime  = 1h
findtime = 10m
maxretry = 5

[sshd]
enabled = true
backend = systemd
EOF
systemctl enable --now fail2ban >/dev/null
systemctl reload fail2ban 2>/dev/null || systemctl restart fail2ban

say "SSH: keys only, no root login (checked before it is applied)"
cat > /etc/ssh/sshd_config.d/10-cyberssn.conf <<'EOF'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
EOF
if sshd -t; then
  systemctl reload ssh
else
  rm -f /etc/ssh/sshd_config.d/10-cyberssn.conf
  echo "sshd rejected the new settings; they were removed. SSH is unchanged." >&2
fi

say "Automatic security updates"
dpkg-reconfigure -f noninteractive unattended-upgrades >/dev/null 2>&1 || true

say "nftables (the rules themselves come from egress.sh, after the engines are installed)"
systemctl enable nftables >/dev/null

say "Nginx and certbot are installed; the site itself is set up by enable-https.sh"
systemctl enable nginx >/dev/null

cat <<EOF

Done. Next (see deploy/DEPLOY.md):
  1. As ${APP_USER}: create a read-only deploy key, add it on GitHub, then run first-install.sh.
  2. Create ${APP_DIR}/backend/.env from .env.production.example (you type the secrets, on the server).
  3. Run enable-https.sh once the domain points at this server's Elastic IP.
EOF
