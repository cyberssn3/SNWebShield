#!/usr/bin/env bash
# Runs the project's own test suite ON THIS SERVER with the Python it uses (24.04: 3.12; 26.04: 3.14, which has never been tried). The tests use their own
# temporary database and never touch the real one, the .env file or the internet. It takes a while on a small machine, so it runs in the background and
# keeps going if you disconnect:
#   sudo bash /opt/cyberssn/deploy/ec2/test-on-server.sh          start it
#   tail -n 5 /var/lib/cyberssn/server-tests.log                   look at it (the last lines say "N passed" or what failed)
set -euo pipefail
APP_USER=cyberssn
APP_DIR=/opt/cyberssn
LOG=/var/lib/cyberssn/server-tests.log
[ "$(id -u)" -eq 0 ] || { echo "Run as root." >&2; exit 1; }
[ -x "$APP_DIR/backend/.venv/bin/python" ] || { echo "Run first-install.sh first." >&2; exit 1; }
pgrep -f "pytest.*p no:cacheprovider" >/dev/null && { echo "A test run is already going. Look at: tail -n 5 $LOG"; exit 0; }
cd "$APP_DIR/backend"
: > "$LOG"; chown "$APP_USER:$APP_USER" "$LOG"
# The server's .env is read by the tests too: neutralise the small-server settings that would change what the tests expect (one scan at a time, the memory wait).
runuser -u "$APP_USER" -- env HOME=/var/lib/cyberssn SCAN_MAX_CONCURRENT=3 SCAN_MIN_FREE_MEMORY_MB=0 SERVER_PUBLIC_IPS= nohup nice -n 10 \
  .venv/bin/python -m pytest -q -p no:cacheprovider --maxfail=25 > "$LOG" 2>&1 &
echo "Started (python: $(.venv/bin/python --version)). Look at it with:  tail -n 5 $LOG"
