#!/usr/bin/env bash
# First installation of the code on the server. Run as root after setup.sh and after the read-only deploy key is added on GitHub:
#   sudo bash first-install.sh
# It clones the repository as the service user, builds the app and installs the service. It never creates secrets: you create
# backend/.env yourself first (from deploy/ec2/.env.production.example). Safe to run again; it stops if the code is already installed.
set -euo pipefail
APP_USER=cyberssn
APP_DIR=/opt/cyberssn
REPO="${REPO:-git@github.com:cyberssn3/SNWebShield.git}"
DOMAIN="${1:-cyberssn.com}"
say() { printf '==> %s\n' "$*"; }
[ "$(id -u)" -eq 0 ] || { echo "Run as root." >&2; exit 1; }
as_app() { runuser -u "$APP_USER" -- env HOME=/var/lib/cyberssn "$@"; }

if systemctl is-enabled cyberssn >/dev/null 2>&1; then echo "Already installed (the service exists). Use update.sh."; exit 0; fi
[ -s /var/lib/cyberssn/.ssh/id_ed25519 ] || { echo "No deploy key for $APP_USER yet (see deploy/DEPLOY.md, step 5). Nothing was changed." >&2; exit 1; }
as_app mkdir -p /var/lib/cyberssn/.ssh
as_app sh -c 'ssh-keyscan -t ed25519 github.com >> /var/lib/cyberssn/.ssh/known_hosts 2>/dev/null; sort -u -o /var/lib/cyberssn/.ssh/known_hosts /var/lib/cyberssn/.ssh/known_hosts'

say "Code"
if [ ! -d "$APP_DIR/.git" ]; then
  as_app git clone --quiet "$REPO" "$APP_DIR"
fi
if [ ! -f "$APP_DIR/backend/.env" ]; then
  cat >&2 <<MSG
The code is in $APP_DIR. Now create the settings file yourself, on this server:
  sudo -u $APP_USER cp $APP_DIR/deploy/ec2/.env.production.example $APP_DIR/backend/.env
  sudo -u $APP_USER chmod 600 $APP_DIR/backend/.env
  sudo -u $APP_USER nano $APP_DIR/backend/.env     (replace every CHANGE_ME; create the three keys as the comments say)
then run this script again. It carries on from here.
MSG
  exit 1
fi
left="$(grep -cE '^[A-Z_]+=CHANGE_ME' "$APP_DIR/backend/.env" || true)"      # only a count is shown, never a value
[ "${left:-0}" -eq 0 ] || { echo "$APP_DIR/backend/.env still has $left CHANGE_ME line(s). Fill them in, then run this again." >&2; exit 1; }
for key in JWT_SECRET_KEY MFA_ENCRYPTION_KEY WEBHOOK_ENCRYPTION_KEY; do      # the three secrets must be there (only "set" or "empty" is checked, never the value)
  grep -qE "^${key}=.+" "$APP_DIR/backend/.env" || { echo "$key is empty in $APP_DIR/backend/.env. Create it first (deploy/DEPLOY.md step 7), then run this again." >&2; exit 1; }
done

say "Python environment"
PYBIN="$(cat /etc/cyberssn/python 2>/dev/null || true)"
command -v "$PYBIN" >/dev/null 2>&1 || { echo "Run setup.sh first (it chooses and installs the Python)." >&2; exit 1; }
echo "Using $($PYBIN --version)"
[ -x "$APP_DIR/backend/.venv/bin/python" ] || as_app "$PYBIN" -m venv "$APP_DIR/backend/.venv"
as_app "$APP_DIR/backend/.venv/bin/python" -m pip install --quiet -r "$APP_DIR/backend/requirements.txt"

say "Web app"
( cd "$APP_DIR/frontend" && as_app npm ci --silent && as_app env VITE_API_BASE_URL="https://$DOMAIN/api/v1" npm run build --silent )

say "Database"
( cd "$APP_DIR/backend" && as_app .venv/bin/python -m alembic upgrade head )

say "Service"
install -m 0644 "$APP_DIR/deploy/ec2/cyberssn.service" /etc/systemd/system/cyberssn.service
install -m 0644 "$APP_DIR/deploy/ec2/cyberssn-backup.service" /etc/systemd/system/cyberssn-backup.service
install -m 0644 "$APP_DIR/deploy/ec2/cyberssn-backup.timer" /etc/systemd/system/cyberssn-backup.timer
chmod 0755 "$APP_DIR"/deploy/ec2/*.sh
systemctl daemon-reload
systemctl enable --now cyberssn cyberssn-backup.timer
sleep 5
curl -fsS http://127.0.0.1:8000/api/v1/health && echo
say "Installed. Next: enable-https.sh (certificate), then create the admin account (deploy/DEPLOY.md)."
