#!/usr/bin/env bash
# Re-installs the HTTPS Nginx site from nginx-cyberssn.conf (for example after the badge page /badge/ was added), safely:
#   sudo bash /opt/cyberssn/deploy/ec2/nginx-update.sh
# Only when the certificate exists (enable-https.sh did the first install). The current site file is copied aside first; if the new one
# fails `nginx -t`, the old one is put back and Nginx is not reloaded, so the site keeps running as it was. Nothing else is touched.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run as root." >&2; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
SITE=/etc/nginx/sites-available/cyberssn
DOMAIN="${DOMAIN:-$(grep -E '^SITE_DOMAIN=' /opt/cyberssn/backend/.env 2>/dev/null | head -n 1 | cut -d= -f2- | tr -d '"' | tr -d "'")}"
DOMAIN="${DOMAIN:-cyberssn.com}"
[[ "$DOMAIN" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]] || { echo "NOTHING was changed. Odd domain: $DOMAIN" >&2; exit 1; }
[ -s "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" ] || { echo "NOTHING was changed. No certificate for $DOMAIN: run enable-https.sh first." >&2; exit 1; }
[ -f "$SITE" ] || { echo "NOTHING was changed. $SITE does not exist: run enable-https.sh first." >&2; exit 1; }
SAVED="/root/nginx-cyberssn-before-$(date -u +%Y%m%dT%H%M%SZ).conf"
cp -p "$SITE" "$SAVED"
sed "s/__DOMAIN__/$DOMAIN/g" "$HERE/nginx-cyberssn.conf" > "$SITE.new"
if cmp -s "$SITE.new" "$SITE"; then rm -f "$SITE.new" "$SAVED"; echo "Nginx site already up to date. Nothing changed."; exit 0; fi
mv "$SITE.new" "$SITE"
if nginx -t 2>&1; then
  systemctl reload nginx
  echo "Nginx site updated and reloaded. The old file is kept at $SAVED"
else
  cp -p "$SAVED" "$SITE"
  echo "The new Nginx site FAILED the test, so the old one was put back and Nginx was NOT reloaded (the site runs as before). Send Claude the lines above." >&2
  exit 1
fi
