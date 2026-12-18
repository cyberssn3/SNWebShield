#!/usr/bin/env bash
# Linux egress rules for the two engines (this replaces the Windows firewall rules in scripts/*-firewall-dev.ps1).
#   sudo bash egress.sh            apply (safe to run again)
#   sudo bash egress.sh --undo     remove the rules and the group permissions
# WRITTEN BUT NOT YET TESTED ON LINUX. Run verify-egress.sh afterwards: it tests that the rules really block.
#
# How it works. Nuclei and ZAP's Java may only talk to this computer (the per-scan egress proxy listens on 127.0.0.1); the proxy decides where traffic
# may go. Each engine's program file is owned by root, has its own group (cyberssn-nuclei, cyberssn-zap) and the set-group-ID bit, so the process that
# runs it carries that group. nftables then rejects every packet from that group that does not go out on the loopback interface. The rule carries
# the comments the app looks for: snwebshield-nuclei-egress and snwebshield-zap-egress. The service user itself is also blocked from the cloud
# metadata address (169.254.169.254): this server never needs it, and nothing a scan finds may ever reach it.
set -euo pipefail
APP_USER=cyberssn
APP_DIR=/opt/cyberssn
RULES=/etc/cyberssn-egress.nft
[ "$(id -u)" -eq 0 ] || { echo "Run as root." >&2; exit 1; }
say() { printf '==> %s\n' "$*"; }
as_app() { runuser -u "$APP_USER" -- env HOME=/var/lib/cyberssn "$@"; }

engine_path() {      # engine_path nuclei|zap: the pinned file the app will start (empty if it is not installed or has no Linux pin)
  ( cd "$APP_DIR/backend" && as_app .venv/bin/python - "$1" <<'PY' 2>/dev/null || true
import sys
from app.services import nuclei_lock, zap_lock
try:
    print(nuclei_lock.binary_path() if sys.argv[1] == "nuclei" else zap_lock.java_path())
except Exception:
    pass
PY
  )
}

if [ "${1:-}" = "--undo" ]; then
  say "Removing the egress rules"
  nft delete table inet cyberssn_egress 2>/dev/null || true
  rm -f "$RULES" /etc/cyberssn/egress-rules.sha256 /run/cyberssn/egress-state
  sed -i '\#include "/etc/cyberssn-egress.nft"#d' /etc/nftables.conf
  for engine in nuclei zap; do
    file="$(engine_path "$engine")"
    [ -n "$file" ] && [ -f "$file" ] && { chown "$APP_USER:$APP_USER" "$file"; chmod 0755 "$file"; }
  done
  echo "Removed. The engines will fail their firewall self-test and stay OFF."
  exit 0
fi

getent group cyberssn-nuclei >/dev/null && getent group cyberssn-zap >/dev/null || { echo "Run setup.sh first (it creates the engine groups)." >&2; exit 1; }
for engine in nuclei zap; do
  file="$(engine_path "$engine")"
  if [ -n "$file" ] && [ -f "$file" ]; then
    say "$engine: $file -> root:cyberssn-$engine, set-group-ID"
    chown "root:cyberssn-$engine" "$file"
    chmod 2755 "$file"
  else
    say "$engine is not installed (or has no Linux pin yet): its rule is still written, the engine stays OFF"
  fi
done

say "Writing $RULES"
cat > "$RULES" <<'NFT'
table inet cyberssn_egress
delete table inet cyberssn_egress
table inet cyberssn_egress {
  chain output {
    type filter hook output priority 0; policy accept;
    meta skuid cyberssn ip daddr 169.254.169.254 reject comment "cyberssn-metadata-block"
    meta skgid cyberssn-nuclei oifname "lo" accept comment "snwebshield-nuclei-egress loopback allowed"
    meta skgid cyberssn-nuclei reject comment "snwebshield-nuclei-egress"
    meta skgid cyberssn-zap oifname "lo" accept comment "snwebshield-zap-egress loopback allowed"
    meta skgid cyberssn-zap reject comment "snwebshield-zap-egress"
  }
}
NFT
chmod 0644 "$RULES"
nft -c -f "$RULES"        # check first, then load
nft -f "$RULES"
# The fingerprint of the loaded rules (no counters in them, so it stays the same). verify-egress.sh compares the live rules with it every 30 seconds.
install -d -m 0755 /etc/cyberssn
nft list table inet cyberssn_egress | sha256sum | cut -d' ' -f1 > /etc/cyberssn/egress-rules.sha256
chmod 0644 /etc/cyberssn/egress-rules.sha256
grep -qF "include \"$RULES\"" /etc/nftables.conf || printf '\ninclude "%s"\n' "$RULES" >> /etc/nftables.conf     # loaded again at every boot
systemctl enable nftables >/dev/null
install -m 0644 "$APP_DIR/deploy/ec2/cyberssn-egress-verify.service" /etc/systemd/system/
install -m 0644 "$APP_DIR/deploy/ec2/cyberssn-egress-verify.timer" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now cyberssn-egress-verify.timer >/dev/null
say "Done. Test it now:  sudo bash $APP_DIR/deploy/ec2/verify-egress.sh"
