#!/usr/bin/env bash
# A verified copy of the database (SQLite's own backup, then an integrity and row-count check), kept in /var/backups/cyberssn.
# Run daily by cyberssn-backup.timer, or by hand:  sudo bash /opt/cyberssn/deploy/ec2/backup.sh
# Keeps the newest 14 daily copies and deletes daily copies older than 30 days. update.sh's own "before-update" copies have their own rule (newest 10, none older than 30 days).
# The .env file and its keys are NOT in this copy: keep those apart (docs/RUNBOOK.md). Nothing is printed from the database.
set -euo pipefail
APP_USER=cyberssn
APP_DIR=/opt/cyberssn
BACKUP_DIR=/var/backups/cyberssn
[ "$(id -u)" -eq 0 ] || { echo "Run as root." >&2; exit 1; }
as_app() { runuser -u "$APP_USER" -- env HOME=/var/lib/cyberssn "$@"; }

DB="$(cd "$APP_DIR/backend" && as_app .venv/bin/python -m app.cli.database_file --path | tail -n 1)"
[ -f "$DB" ] || { echo "No database file at the configured path; nothing to back up." >&2; exit 1; }
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
DEST="$BACKUP_DIR/snwebshield-daily-$STAMP.db"
# The guard tool in the installed code writes snwebshield-before-update-*; for a daily copy use the same verified copy function directly.
( cd "$APP_DIR/backend" && as_app .venv/bin/python -c "
import sys
from pathlib import Path
from app.cli import db_guard
db_guard.copy_verified(Path(sys.argv[1]), Path(sys.argv[2]))
" "$DB" "$DEST" )
chmod 0600 "$DEST"
echo "Database backed up and checked: $DEST"

# Retention for daily copies only.
mapfile -t daily < <(ls -1t "$BACKUP_DIR"/snwebshield-daily-*.db 2>/dev/null || true)
i=0
for f in "${daily[@]}"; do
  i=$((i + 1))
  if [ "$i" -gt 14 ] || [ -n "$(find "$f" -mtime +30 -print 2>/dev/null)" ]; then rm -f -- "$f"; fi
done
