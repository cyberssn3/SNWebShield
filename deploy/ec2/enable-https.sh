#!/usr/bin/env bash
# Gets the Let's Encrypt certificate and switches Nginx to the HTTPS site. Run as root AFTER the domain's A record points at this server's
# Elastic IP and the repository is installed (first-install.sh):   sudo bash enable-https.sh cyberssn.com you@example.com
# Safe to run again (certbot only renews when needed). The contact email is given by you on the command line; it is not stored in the repository.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run as root." >&2; exit 1; }
DOMAIN="${1:-}"; EMAIL="${2:-}"
[[ "$DOMAIN" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]] && [ -n "$EMAIL" ] || { echo "Usage: sudo bash enable-https.sh <domain> <your-email>" >&2; exit 2; }
HERE="$(cd "$(dirname "$0")" && pwd)"
SITE=/etc/nginx/sites-available/cyberssn

say() { printf '==> %s\n' "$*"; }
rm -f /etc/nginx/sites-enabled/default
if [ ! -s "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" ]; then
  say "HTTP-only site, for the certificate check"
  sed "s/__DOMAIN__/$DOMAIN/g" "$HERE/nginx-http.conf" > "$SITE"
  ln -sf "$SITE" /etc/nginx/sites-enabled/cyberssn
  nginx -t && systemctl reload nginx
  say "Certificate"
  certbot certonly --webroot -w /var/www/certbot -d "$DOMAIN" --email "$EMAIL" --agree-tos --no-eff-email --non-interactive
fi
say "HTTPS site"
sed "s/__DOMAIN__/$DOMAIN/g" "$HERE/nginx-cyberssn.conf" > "$SITE"
ln -sf "$SITE" /etc/nginx/sites-enabled/cyberssn
nginx -t
systemctl reload nginx
# certbot's own timer renews the certificate; this makes Nginx pick up the new one.
install -d /etc/letsencrypt/renewal-hooks/deploy
printf '#!/bin/sh\nsystemctl reload nginx\n' > /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh
chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh
say "Done: https://$DOMAIN/"
