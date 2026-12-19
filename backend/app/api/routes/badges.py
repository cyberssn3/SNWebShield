"""Badge: the owner's switch (signed in) and the public image and page (no sign-in, random id, nothing but name, grade and date)."""
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.routes.websites import _owned
from app.core.security import get_current_account
from app.services.auth_audit import client_ip
from app.db.session import get_db
from app.models.admin import Admin
from app.models.badge import WebsiteBadge
from app.models.scan import Scan, ScanFinding
from app.models.website import Website
from app.services import badges, finding_states, scans, scoring
from app.services import job_engine as engine

router = APIRouter(tags=["Badge"])
public_router = APIRouter(tags=["Badge"])      # no /api/v1 prefix: https://SITE_DOMAIN/badge/<id>
PUBLIC_CACHE = f"public, max-age={badges.BROWSER_CACHE_SECONDS}"
PAGE_CSP = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
IMAGE_CSP = "default-src 'none'; style-src 'unsafe-inline'"


class BadgeSwitch(BaseModel):
    enabled: bool


def badge_summary(db: Session, scan: Scan | None) -> dict | None:
    """The grade for the PUBLIC badge. Stricter than the owner's own view: only findings proven fixed (on the website's latest scan) are set aside.
    Accepted risks and "access now blocked" still count, so accepting a risk can never earn a badge."""
    if scan is None:
        return None
    fixed = set()
    latest = scans.latest_scan(db, scan.website_id)
    if latest is not None and latest.id == scan.id:
        fixed = {fp for fp, state in finding_states.states_for(db, scan.website_id).items() if state.status == "fixed"}
    rows = db.execute(select(ScanFinding.severity, ScanFinding.confidence, ScanFinding.group, ScanFinding.fingerprint, ScanFinding.check_id, ScanFinding.title,
                             ScanFinding.you_have).where(ScanFinding.scan_id == scan.id)).all()
    summary = scoring.summarize([{"severity": r[0], "confidence": r[1], "group": r[2], "fingerprint": r[3], "check_id": r[4], "title": r[5], "you_have": r[6]}
                                 for r in rows], incomplete=scan.status == "incomplete", excluded=lambda item: item["fingerprint"] in fixed)
    unseen = scoring.not_scored(scan.result)
    if unseen:
        summary.update(score=None, grade=None, not_scored=unseen)
    return summary


def _state(db: Session, website: Website, badge: WebsiteBadge | None) -> dict:
    scan = badges.latest_finished(db, website.id)
    owner = db.get(Admin, website.owner_id) if website.owner_id else None
    return badges.evaluate(enabled=bool(badge and badge.enabled), account_running=bool(owner and owner.running), website=website,
                           scan=scan, summary=badge_summary(db, scan))


def _view(db: Session, website: Website, request: Request) -> dict:
    badge = badges.of(db, website.id)
    out = {"enabled": bool(badge and badge.enabled), **_state(db, website, badge), "min_grade": "B", "max_age_days": badges.MAX_AGE_DAYS,
           "cache_minutes": badges.BROWSER_CACHE_SECONDS // 60}
    if badge is not None:
        out.update(badges.urls(badge.slug, str(request.base_url)))
    return out


@router.get("/websites/{website_id}/badge")
def read_badge(website_id: int, request: Request, account: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    return _view(db, _owned(db, account, website_id), request)


@router.post("/websites/{website_id}/badge")
def switch_badge(website_id: int, payload: BadgeSwitch, request: Request, account: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    website = _owned(db, account, website_id)
    badge = badges.switch(db, website, payload.enabled)
    engine.event(db, "badge_switched_on" if payload.enabled else "badge_switched_off", resource_id=website.id, actor_id=account.id,
                 detail={"website_id": website.id, "domain": website.domain})
    db.commit()
    badges.forget_cached(badge.slug)
    return _view(db, website, request)


@router.post("/websites/{website_id}/badge/new-address")
def new_address(website_id: int, request: Request, account: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    website = _owned(db, account, website_id)
    badge = badges.of(db, website.id)
    if badge is None:
        raise HTTPException(404, "Switch the badge on first.")
    old = badge.slug
    badges.replace_slug(db, badge)
    engine.event(db, "badge_address_replaced", resource_id=website.id, actor_id=account.id, detail={"website_id": website.id})
    db.commit()
    badges.forget_cached(old)
    return _view(db, website, request)


def _public(db: Session, slug: str) -> tuple[dict | None, str | None]:
    if not badges.SLUG.fullmatch(slug):
        return None, None

    def compute():
        badge = db.scalar(select(WebsiteBadge).where(WebsiteBadge.slug == slug))
        website = db.get(Website, badge.website_id) if badge else None
        if website is None:
            return None
        state = _state(db, website, badge)
        return {"state": state, "domain": website.domain} if state["showing"] else None
    found = badges.cached(slug, compute)
    return (found["state"], found["domain"]) if found else (None, None)


TOO_MANY = {"Retry-After": "60", "Cache-Control": "no-store"}


@router.get("/badge/{slug}.svg")
def badge_image(slug: str, request: Request, db: Session = Depends(get_db)):
    if not badges.allowed("image", client_ip(request)):
        return Response(badges.svg(None), status_code=429, media_type="image/svg+xml", headers={**TOO_MANY, "Content-Security-Policy": IMAGE_CSP})
    state, _ = _public(db, slug)
    return Response(badges.svg(state), media_type="image/svg+xml", headers={
        "Cache-Control": PUBLIC_CACHE, "Cross-Origin-Resource-Policy": "cross-origin", "Content-Security-Policy": IMAGE_CSP})


@public_router.get("/badge/{slug}")
def badge_page(slug: str, request: Request, db: Session = Depends(get_db)):
    if not badges.allowed("page", client_ip(request)):
        return HTMLResponse(badges.too_many_page(), status_code=429, headers={**TOO_MANY, "Content-Security-Policy": PAGE_CSP})
    state, domain = _public(db, slug)
    return HTMLResponse(badges.page(state, domain), status_code=200 if state else 404,
                        headers={"Cache-Control": PUBLIC_CACHE, "Content-Security-Policy": PAGE_CSP})
