#!/usr/bin/env bash
# Gets the Let's Encrypt certificate and switches Nginx to the HTTPS site. Run as root AFTER the domain's A record points at this server's
# Elastic IP and the repository is installed (first-install.sh):   sudo bash enable-https.sh cyberssn.com you@example.com
# Safe to run again (certbot only renews when needed). An existing certificate (for example from an older install) is kept and its renewal is moved to the webroot method; it must cover both the domain and www. The contact email is given by you on the command line; it is not stored in the repository.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run as root." >&2; exit 1; }
DOMAIN="${1:-}"; EMAIL="${2:-}"
[[ "$DOMAIN" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]] && [ -n "$EMAIL" ] || { echo "Usage: sudo bash enable-https.sh <domain> <your-email>" >&2; exit 2; }
HERE="$(cd "$(dirname "$0")" && pwd)"
SITE=/etc/nginx/sites-available/cyberssn

say() { printf '==> %s\n' "$*"; }
rm -f /etc/nginx/sites-enabled/default
# Any other Nginx site that answers for this domain (an older install's) must be moved away first, or the two fight over the same name.
others="$(grep -lE "server_name[^;]*\b${DOMAIN//./\.}\b" /etc/nginx/sites-enabled/* 2>/dev/null | grep -v "/cyberssn$" || true)"
if [ -n "$others" ]; then echo "Another Nginx site answers for $DOMAIN: $others
Move it away first (see deploy/DEPLOY.md, step 5), then run this again. Nothing was changed." >&2; exit 1; fi
say "HTTP-only site, for the certificate check"
sed "s/__DOMAIN__/$DOMAIN/g" "$HERE/nginx-http.conf" > "$SITE"
ln -sf "$SITE" /etc/nginx/sites-enabled/cyberssn
nginx -t && systemctl reload nginx
if [ -s "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" ]; then
  say "A certificate for $DOMAIN already exists: its renewal is switched to the webroot method (this site), then tested"
  certbot reconfigure --cert-name "$DOMAIN" --authenticator webroot --installer None --webroot-path /var/www/certbot --non-interactive \
    || echo "WARNING: could not switch the renewal method. The site still works with the certificate it has, but it will NOT renew by itself until this is fixed: send Claude this output." >&2
else
  say "Certificate (for $DOMAIN and www.$DOMAIN)"
  certbot certonly --webroot -w /var/www/certbot -d "$DOMAIN" -d "www.$DOMAIN" --email "$EMAIL" --agree-tos --no-eff-email --non-interactive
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
certbot renew --dry-run || echo "WARNING: the renewal test FAILED: the certificate will not renew by itself. Send Claude this output before the certificate expires." >&2
say "Done: https://$DOMAIN/ (the line above must say the dry run succeeded; it proves the certificate will renew)"
