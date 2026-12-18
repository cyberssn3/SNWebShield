#!/usr/bin/env bash
# Tests that the engine egress rules REALLY block (it does not just look for the rule's name), and writes the result for the app to read:
#   /run/cyberssn/egress-state     owned by root, not writable by anyone else (the service user cannot change it). Format:
#       # cyberssn-egress-state v1
#       ruleset_sha256 <64 hex: fingerprint of the live rules>
#       <engine> ok|fail <seconds since 1970> <reason>        (one line per engine)
#   The app (nuclei_selftest.judge_egress_state) trusts it only if it is root-owned, not writable by others and under 90 seconds old.
#   If the live rules differ from the ones egress.sh loaded (/etc/cyberssn/egress-rules.sha256), every engine is "fail ruleset_changed".
# Run by cyberssn-egress-verify.timer every 30 seconds, or by hand. It changes no rule. WRITTEN BUT NOT YET TESTED ON LINUX.
# An engine that is not installed is reported "fail not_installed": never "ok".
#
# The test: as the service user with the engine's group, try to open a connection to 192.0.2.1 (a documentation address that is not routed).
# A rule that rejects makes the attempt fail AT ONCE; no rule makes it hang until the time-out (exit 124). The same test must still be able to
# open a connection to this computer (loopback), or the rule is too tight to be useful.
set -uo pipefail
APP_USER=cyberssn
APP_DIR=/opt/cyberssn
STATE_DIR=/run/cyberssn
[ "$(id -u)" -eq 0 ] || { echo "Run as root." >&2; exit 1; }
install -d -m 0755 "$STATE_DIR"
now="$(date +%s)"
uid="$(id -u "$APP_USER")"
tmp="$(mktemp)"
ruleset="$(nft list ruleset 2>/dev/null || true)"
live_hash="$(nft list table inet cyberssn_egress 2>/dev/null | sha256sum | cut -d' ' -f1)"
expected_hash="$(cat /etc/cyberssn/egress-rules.sha256 2>/dev/null || true)"
[ "$live_hash" = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" ] && live_hash="$(printf 'none' | sha256sum | cut -d' ' -f1)"      # no table at all
exit_code=0

engine_path() {
  ( cd "$APP_DIR/backend" && runuser -u "$APP_USER" -- env HOME=/var/lib/cyberssn .venv/bin/python - "$1" <<'PY' 2>/dev/null || true
import sys
from app.services import nuclei_lock, zap_lock
try:
    print(nuclei_lock.binary_path() if sys.argv[1] == "nuclei" else zap_lock.java_path())
except Exception:
    pass
PY
  )
}
try_connect() {      # try_connect <gid> <host> <port>: exit code of one connection attempt made with that group (2 s limit)
  timeout 2 setpriv --reuid="$uid" --regid="$1" --clear-groups bash -c "exec 3<>/dev/tcp/$2/$3" 2>/dev/null
}

for engine in nuclei zap; do
  gid="$(getent group "cyberssn-$engine" | cut -d: -f3)"
  file="$(engine_path "$engine")"
  result="ok active"
  if [ -z "$gid" ]; then result="fail no_group"
  elif [ -z "$file" ] || [ ! -f "$file" ]; then result="fail not_installed"
  elif ! grep -qF "snwebshield-$engine-egress" <<<"$ruleset"; then result="fail rule_missing"
  elif [ -z "$expected_hash" ] || [ "$live_hash" != "$expected_hash" ]; then result="fail ruleset_changed"
  elif [ "$(stat -c '%U:%G:%a' "$file")" != "root:cyberssn-$engine:2755" ]; then result="fail file_not_root_owned_setgid"
  else
    try_connect "$gid" 192.0.2.1 443; rc=$?
    if [ "$rc" -eq 0 ] || [ "$rc" -eq 124 ]; then result="fail direct_access_not_blocked"
    else
      try_connect "$gid" 127.0.0.1 22 || { [ -n "$(ss -ltn 'sport = :22' 2>/dev/null | tail -n +2)" ] && result="fail loopback_blocked"; }
    fi
  fi
  echo "$engine $result $now" | awk '{print $1, $2, $NF, ($3 != $NF ? $3 : "")}' >> "$tmp"
  case "$result" in ok*) ;; *) exit_code=1 ;; esac
done
{ echo "# cyberssn-egress-state v1"; echo "ruleset_sha256 $live_hash"; cat "$tmp"; } > "$tmp.full"
chown root:root "$tmp.full"
install -o root -g root -m 0644 "$tmp.full" "$STATE_DIR/egress-state.new" && mv -f "$STATE_DIR/egress-state.new" "$STATE_DIR/egress-state"
rm -f "$tmp" "$tmp.full"
cat "$STATE_DIR/egress-state"
exit "$exit_code"
