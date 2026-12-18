#!/usr/bin/env bash
# Updates the server to the latest main and restarts the app, with the same safety as scripts/update-run.ps1.
#   sudo bash /opt/cyberssn/deploy/ec2/update.sh [ref]       (default ref: main)
#
# Always in this order: check, stop the app, back up the database (a verified copy), update the code and rebuild, upgrade the database,
# start, check that the API and the web site answer. If anything fails after the code changed, the app is stopped, the previous code is checked out
# and built, the backup is restored when the database upgrade had been started, and the previous version is started. If that way back fails too,
# the app is left STOPPED and the message says where the backup is. Nothing is reported as updated unless the health check passed.
# It does not start at all with less than 2 GB free, with changed files in the code folder, or when the service does not exist.
# WRITTEN BUT NOT YET TESTED ON LINUX.
set -uo pipefail
APP_USER=cyberssn
APP_DIR=/opt/cyberssn
BACKEND="$APP_DIR/backend"
BACKUP_DIR=/var/backups/cyberssn
SERVICE=cyberssn
REF="${1:-main}"
DOMAIN="${DOMAIN:-$(grep -E '^SITE_DOMAIN=' "$BACKEND/.env" 2>/dev/null | head -n 1 | cut -d= -f2- | tr -d '"' | tr -d "'")}"
DOMAIN="${DOMAIN:-cyberssn.com}"

[ "$(id -u)" -eq 0 ] || { echo "Run as root." >&2; exit 1; }
as_app() { runuser -u "$APP_USER" -- env HOME=/var/lib/cyberssn "$@"; }
die() { echo "$*" >&2; exit 1; }

# --- checks, before anything is stopped or changed ---
[ -d "$APP_DIR/.git" ] || die "NOTHING was changed. $APP_DIR is not installed: run first-install.sh first."
systemctl cat "$SERVICE" >/dev/null 2>&1 || die "NOTHING was changed. The service $SERVICE does not exist."
systemctl is-enabled "$SERVICE" >/dev/null 2>&1 || die "NOTHING was changed. $SERVICE is disabled: systemctl enable $SERVICE, then run this again."
[ -z "$(as_app git -C "$APP_DIR" status --porcelain)" ] || die "NOTHING was changed. $APP_DIR has changed files; it is never edited by hand. Look with: git -C $APP_DIR status"
FREE_KB="$(df --output=avail -k "$APP_DIR" | tail -n 1 | tr -d ' ')"
[ "$FREE_KB" -ge 2097152 ] || die "NOTHING was changed. Only $((FREE_KB / 1024)) MB is free; an update needs at least 2 GB."
as_app git -C "$APP_DIR" fetch --quiet origin || die "NOTHING was changed. Could not fetch from GitHub (is the deploy key still added?)."
PREVIOUS="$(as_app git -C "$APP_DIR" rev-parse HEAD)"
TARGET="$(as_app git -C "$APP_DIR" rev-parse "origin/$REF^{commit}" 2>/dev/null)" || die "NOTHING was changed. Unknown ref origin/$REF."
echo "Server: ${PREVIOUS:0:7} -> ${TARGET:0:7} ($REF)"

# The database helper is copied aside BEFORE the code changes, so the way back does not depend on the version that is checked out.
GUARD_DIR="$(mktemp -d)"
trap 'rm -rf "$GUARD_DIR"' EXIT
install -m 0644 "$BACKEND/app/cli/db_guard.py" "$GUARD_DIR/db_guard.py"
chmod 0755 "$GUARD_DIR"
DB="$(cd "$BACKEND" && as_app .venv/bin/python -m app.cli.database_file --path | tail -n 1)" || die "NOTHING was changed. Could not find the database path."

app_answers() { curl -fsS --max-time 4 http://127.0.0.1:8000/api/v1/health 2>/dev/null | grep -q '"status" *: *"ok"'; }
web_answers() { [ "$(curl -ksS -o /dev/null -w '%{http_code}' --max-time 6 --resolve "$DOMAIN:443:127.0.0.1" "https://$DOMAIN/")" = "200" ]; }
stop_app() {
  systemctl stop "$SERVICE" || return 1
  for _ in $(seq 1 10); do app_answers || return 0; sleep 3; done
  return 1
}
start_app() { systemctl start "$SERVICE"; }
healthy() {
  for _ in $(seq 1 30); do sleep 3; if app_answers && web_answers; then return 0; fi; done
  return 1
}
build() {
  as_app "$BACKEND/.venv/bin/python" -m pip install --quiet -r "$BACKEND/requirements.txt" || return 1
  ( cd "$APP_DIR/frontend" && as_app npm ci --silent && as_app env VITE_API_BASE_URL="https://$DOMAIN/api/v1" npm run build --silent ) || return 1
}
checkout() { as_app git -C "$APP_DIR" checkout --quiet --detach "$1"; }

# 1. stop
stop_app || { start_app; die "NOTHING was changed. The app did not stop cleanly; it was started again."; }

# 2. back up
SAVED=""
if [ -f "$DB" ]; then
  SAVED="$(as_app "$BACKEND/.venv/bin/python" "$GUARD_DIR/db_guard.py" backup "$DB" "$BACKUP_DIR" | tail -n 1)" \
    || { start_app; die "The database backup failed, so NOTHING was changed and the app was started again."; }
  echo "Database backed up and checked: $SAVED"
fi

# 3-6. update, migrate, start, health check
MIGRATING=0
fail_reason=""
if checkout "$TARGET" && build; then
  MIGRATING=1
  if ( cd "$BACKEND" && as_app .venv/bin/python -m alembic upgrade head ) && start_app && healthy; then
    echo "Updated to ${TARGET:0:7}. Running: API ok, web site ok."
    # Old backups: of the "before-update" copies the newest 10 are kept and none older than 30 days. Nothing else is touched.
    mapfile -t old < <(ls -1t "$BACKUP_DIR"/snwebshield-before-update-*.db 2>/dev/null || true)
    i=0
    for f in "${old[@]}"; do
      i=$((i + 1))
      [ "$f" = "$SAVED" ] && continue
      if [ "$i" -gt 10 ] || [ -n "$(find "$f" -mtime +30 -print 2>/dev/null)" ]; then rm -f -- "$f"; fi
    done
    exit 0
  fi
  fail_reason="the database upgrade, the start or the health check failed"
else
  fail_reason="the checkout or the build failed"
fi

# --- the way back ---
echo "Update failed: $fail_reason. Going back to ${PREVIOUS:0:7}." >&2
back_ok=1
stop_app || back_ok=0
checkout "$PREVIOUS" || back_ok=0
if [ "$MIGRATING" -eq 1 ] && [ -n "$SAVED" ]; then
  as_app "$BACKEND/.venv/bin/python" "$GUARD_DIR/db_guard.py" restore "$SAVED" "$DB" || back_ok=0
fi
build || back_ok=0
if [ "$back_ok" -eq 1 ] && start_app; then
  if healthy; then die "UPDATE FAILED. The previous version (${PREVIOUS:0:7}) is running again. Reason: $fail_reason."; fi
  die "UPDATE FAILED. The previous version was put back but does not answer. See: journalctl -u $SERVICE -n 100. Database backup: ${SAVED:-none}."
fi
systemctl stop "$SERVICE" 2>/dev/null
die "UPDATE FAILED AND SO DID THE WAY BACK. The app is STOPPED; do not start it before this is sorted out. Previous commit: $PREVIOUS. Database backup: ${SAVED:-none}. Reason: $fail_reason."
