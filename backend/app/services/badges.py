"""The "Scanned by Cyberssn" badge and its public page (owner decision, 19 Dec 2026).

Off by default; the owner switches it on per website. It SHOWS only when all of these are true, otherwise it shows nothing at all (an
empty image, and the page says there is no current result, without naming the website):
  * the account is active and the website is still verified (not removed, not lost);
  * the latest finished full scan (not a recheck) finished completely: "incomplete" never gets a badge, and a scan that could not see the
    website has no grade, so it gets none either;
  * its grade is B or better. Stricter than the owner's own view: only findings proven fixed are set aside; accepted risks still count,
    so accepting a risk can never earn a badge;
  * that scan ended at most 30 days ago.
Only the website name, the grade and the date are public: no findings, ports, technologies or account details. The address uses a random
id, never the domain. Answers may be cached for 10 minutes (browsers) and 1 minute (this server), so a change shows within minutes.
"""
import html
import re
import secrets
import time
from datetime import timedelta
from urllib.parse import urlsplit

from sqlalchemy import select

from app.core.config import settings
from app.core.time import as_utc, utc_now
from app.models.badge import WebsiteBadge
from app.models.scan import Scan
from app.models.website import Website

GOOD_GRADES = ("A", "B")
MAX_AGE_DAYS = 30
BROWSER_CACHE_SECONDS = 600
SERVER_CACHE_SECONDS = 60
SLUG = re.compile(r"[A-Za-z0-9_-]{16,32}")
REASONS = {
    "off": "The badge is switched off.",
    "account": "The account is not active.",
    "not_verified": "Ownership of this website is not verified at the moment.",
    "no_scan": "There is no finished scan yet.",
    "incomplete": "The latest scan did not finish completely.",
    "not_scored": "The latest scan could not see the website, so it has no grade.",
    "low_grade": "The latest grade is below B. The badge shows for grade A or B.",
    "too_old": f"The latest scan is more than {MAX_AGE_DAYS} days old. Run a new scan.",
}
_cache: dict[str, tuple[float, dict | None]] = {}


def new_slug() -> str:
    return secrets.token_urlsafe(12)        # 16 characters, 96 random bits


def of(db, website_id: int) -> WebsiteBadge | None:
    return db.scalar(select(WebsiteBadge).where(WebsiteBadge.website_id == website_id))


def switch(db, website: Website, enabled: bool) -> WebsiteBadge:
    now = utc_now()
    badge = of(db, website.id)
    if badge is None:
        badge = WebsiteBadge(website_id=website.id, slug=new_slug(), enabled=enabled, created_at=now, updated_at=now)
        db.add(badge)
    else:
        forget_cached(badge.slug)
        badge.enabled, badge.updated_at = enabled, now
    db.flush()
    return badge


def replace_slug(db, badge: WebsiteBadge) -> WebsiteBadge:
    """A new address; the old one shows nothing from now on."""
    forget_cached(badge.slug)
    badge.slug, badge.updated_at = new_slug(), utc_now()
    db.flush()
    return badge


def remove_for_website(db, website_id: int) -> None:
    badge = of(db, website_id)
    if badge is not None:
        forget_cached(badge.slug)
        db.delete(badge)


def forget_cached(slug: str) -> None:
    _cache.pop(slug, None)


def latest_finished(db, website_id: int) -> Scan | None:
    """The newest full scan that has ended (a running one does not count yet; rechecks never count)."""
    return db.scalar(select(Scan).where(Scan.website_id == website_id, Scan.scan_type != "recheck", Scan.status.in_(("completed", "incomplete")))
                     .order_by(Scan.requested_at.desc()).limit(1))


def evaluate(*, enabled: bool, account_running: bool, website: Website, scan: Scan | None, summary: dict | None, now=None) -> dict:
    """{"showing", "reason", "grade", "scanned_at"}. Pure: the caller passes the scan and its summary (the one the owner sees)."""
    now = now or utc_now()

    def no(reason):
        return {"showing": False, "reason": reason, "message": REASONS[reason], "grade": None, "scanned_at": None}
    if not enabled:
        return no("off")
    if not account_running:
        return no("account")
    if website.removed_at is not None or website.verification_status != "verified":
        return no("not_verified")
    if scan is None or summary is None:
        return no("no_scan")
    if scan.status != "completed" or summary.get("incomplete"):
        return no("incomplete")
    grade = summary.get("grade")
    if summary.get("not_scored") or grade is None:
        return no("not_scored")
    if grade not in GOOD_GRADES:
        return no("low_grade")
    ended = as_utc(scan.ended_at or scan.requested_at)
    if now - ended > timedelta(days=MAX_AGE_DAYS):
        return no("too_old")
    return {"showing": True, "reason": None, "message": None, "grade": grade, "scanned_at": ended.isoformat()}


def cached(slug: str, compute):
    """compute() -> dict or None, kept for SERVER_CACHE_SECONDS per slug."""
    hit = _cache.get(slug)
    if hit and hit[0] > time.monotonic():
        return hit[1]
    value = compute()
    if len(_cache) > 5000:
        _cache.clear()
    _cache[slug] = (time.monotonic() + SERVER_CACHE_SECONDS, value)
    return value


def public_origin() -> str:
    parts = urlsplit(settings.public_app_url)
    return f"{parts.scheme}://{parts.netloc}"


def urls(slug: str) -> dict:
    base = f"{public_origin()}/api/v1/badge/{slug}"
    image, page = f"{base}.svg", base
    alt = f"Scanned by {settings.brand_short}"
    return {"image": image, "page": page, "embed": f'<a href="{page}"><img src="{image}" alt="{alt}" height="20"></a>'}


def date_text(iso: str) -> str:
    from datetime import datetime
    day = as_utc(datetime.fromisoformat(iso))
    return f"{day.day} {day:%b %Y}"


def _width(text: str) -> int:
    return 10 + round(len(text) * 6.4)


def svg(state: dict | None) -> str:
    """The badge image. Nothing to show: an empty 1 x 1 image (never a "failed" badge)."""
    if not state or not state.get("showing"):
        return '<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1" viewBox="0 0 1 1"/>'
    left = f"Scanned by {settings.brand_short}"
    right = f"Grade {state['grade']} · {date_text(state['scanned_at'])}"
    lw, rw = _width(left), _width(right)
    colour = "#2e7d32" if state["grade"] == "A" else "#1f6f8b"
    label = html.escape(f"{left}: {right}")
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{lw + rw}" height="20" role="img" aria-label="{label}">'
            f'<title>{label}</title>'
            f'<rect width="{lw}" height="20" rx="3" fill="#24292f"/><rect x="{lw}" width="{rw}" height="20" rx="3" fill="{colour}"/>'
            f'<rect x="{lw - 3}" width="6" height="20" fill="{colour}"/>'
            f'<g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11">'
            f'<text x="{lw / 2:.0f}" y="14" text-anchor="middle">{html.escape(left)}</text>'
            f'<text x="{lw + rw / 2:.0f}" y="14" text-anchor="middle">{html.escape(right)}</text></g></svg>')


PAGE_STYLE = ("body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;max-width:640px;margin:48px auto;padding:0 20px;color:#1f2328;line-height:1.5}"
              "h1{font-size:1.4rem;margin:0 0 4px}.grade{display:inline-block;font-size:2.4rem;font-weight:700;padding:4px 18px;border-radius:8px;color:#fff}"
              ".a{background:#2e7d32}.b{background:#1f6f8b}.muted{color:#57606a;font-size:.92rem}a{color:#0969da}")


def page(state: dict | None, domain: str | None) -> str:
    brand = html.escape(settings.brand_name)
    about = f"https://{html.escape(settings.site_domain)}/scanner/"
    head = (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<meta name="robots" content="noindex"><style>{PAGE_STYLE}</style>')
    if not state or not state.get("showing") or not domain:
        return (f"{head}<title>No current result · {brand}</title></head><body><h1>No current result</h1>"
                f"<p>There is no current {brand} result to show for this badge.</p>"
                f'<p class="muted"><a href="{about}">About the {brand} scanner</a></p></body></html>')
    name, grade, when = html.escape(domain), html.escape(state["grade"]), html.escape(date_text(state["scanned_at"]))
    return (f"{head}<title>{name} · Scanned by {brand}</title></head><body>"
            f"<p class=\"muted\">Scanned by {brand}</p><h1>{name}</h1>"
            f'<p><span class="grade {grade.lower()}">{grade}</span></p>'
            f"<p>Latest complete scan: <b>{when}</b>. The owner has proven that they control this website.</p>"
            f"<h2>What this grade covers</h2><p>An outside scan: {brand} looked at the website the way anyone on the internet can, for example "
            f"software versions with known weaknesses, open services, web security settings, the certificate, and email and DNS settings.</p>"
            f"<h2>What it does not cover</h2><p>It does not look inside the server, test the website's code or log in, and it is not a guarantee "
            f"that the website is secure. The grade is from the date above; the website may have changed since.</p>"
            f'<p class="muted"><a href="{about}">About the {brand} scanner</a></p></body></html>')
