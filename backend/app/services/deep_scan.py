"""The Deep web app scan: the opt-in scan that SENDS ATTACK REQUESTS (ZAP's active rules) to a site its owner has verified.

Rules (from the product spec, section "Deep web app scan"):
* Pro and Business only (plans.json `deep_scan`), a daily number of them (`deep_scans_per_day`), never on a test target.
* Every single scan needs a fresh consent: the exact text below, ticked for that scan. The text is versioned and hashed;
  the version, the hash, who and when are stored (`deep_scan_consents`) and written to the audit log with the scan.
* It is never started automatically and never rescheduled.
* Off unless ZAP_ENABLED and ZAP_ACTIVE_ENABLED are both on, and the pinned ZAP self-test passes (the engine checks that).
"""
import hashlib

from fastapi import HTTPException

from app.core import environment
from app.core.config import settings
from app.core.time import utc_now
from app.models.scan import DeepScanConsent
from app.services import limits, plans

CONSENT_VERSION = "2026-12-1"
CONSENT_TEXT = ("This sends attack requests to your website and may create or change data on it. Test on a staging copy if you can. "
                "I own this website, I accept that risk, and I want this scan to run.")
CONSENT_SHA256 = hashlib.sha256(CONSENT_TEXT.encode("utf-8")).hexdigest()


def available(account=None) -> bool:
    """The engine is on (ZAP + its attack switch) AND either the customer switch DEEP_SCAN_ENABLED is on, or this is an administrator in development.
    In production only DEEP_SCAN_ENABLED opens it, for everyone."""
    if not (settings.zap_enabled and settings.zap_active_enabled):
        return False
    if settings.deep_scan_enabled:
        return True
    return bool(account is not None and getattr(account, "role", "") == "admin" and not environment.is_production())


def consent_info() -> dict:
    return {"version": CONSENT_VERSION, "text": CONSENT_TEXT, "sha256": CONSENT_SHA256}


def used_today(db, account, since) -> int:
    from app.services import scans
    return scans._count_events(db, "deep_scan_requested", since=since, actor_id=account.id)


def status_for(db, plan: dict, account, website, since) -> dict:
    """What the page needs to draw the Deep scan button: whether the plan has it, whether this server has it on, how many are left today."""
    from app.services import scans
    limit = int(plan.get("deep_scans_per_day", 0)) if plan.get("deep_scan") else 0
    used = used_today(db, account, since) if limit else 0
    on = available(account)
    return {"plan_allows": bool(plan.get("deep_scan")) and not scans.is_test_target(website), "server_on": on, "limit": limit,
            "remaining": max(0, limit - used), "consent": consent_info(),
            # only an administrator is told WHY it is off here; a customer only ever sees "coming soon"
            "engine_off": bool(not on and getattr(account, "role", "") == "admin" and not (settings.zap_enabled and settings.zap_active_enabled)),
            "upgrade": limits.upgrade_helps(plan, "deep_scan") if not plan.get("deep_scan") else False}


def check_request(plan: dict, website, consent_version, used_so_far: int, account=None) -> None:
    """Refuse (HTTPException) unless a Deep scan may be queued now. Called for a manual request only."""
    from app.services import scans      # circular at import time: scans imports this module for the run-time re-check
    if scans.is_test_target(website):
        raise HTTPException(422, "Test targets only allow standard scans.")
    if not available(account):
        raise HTTPException(403, {"code": "deep_scan_unavailable", "message": "The Deep web app scan is not available yet. It is coming soon."})
    if not plan.get("deep_scan"):
        details = limits.info("deep_scan", f"The Deep web app scan is not part of the {plan['label']} plan.", upgrade=limits.upgrade_helps(plan, "deep_scan"))
        raise limits.refused(402, "plan_feature", details, plan=plan["name"], plan_label=plan["label"])
    if consent_version != CONSENT_VERSION:       # missing, ticked for an older text, or invented: never queued
        raise HTTPException(422, {"code": "consent_required", "message": "Tick the consent box for this scan first.", "consent": consent_info()})
    limit = int(plan.get("deep_scans_per_day", 0))
    if used_so_far >= limit:
        now = utc_now()
        details = limits.info("deep_scans", f"You've used today's {limit} Deep scan{'s' if limit != 1 else ''}.", next="Next Deep scan",
                              available_at=limits.next_utc_day(now), upgrade=limits.upgrade_helps(plan, "deep_scans_per_day"))
        raise limits.refused(429, "limit_reached", details, scope="account", max=limit, plan_label=plan["label"])


def record_consent(db, scan, account) -> DeepScanConsent:
    row = DeepScanConsent(scan_id=scan.id, website_id=scan.website_id, account_id=account.id, consent_version=CONSENT_VERSION,
                          consent_text_sha256=CONSENT_SHA256, accepted_at=utc_now())
    db.add(row)
    return row


def still_allowed(db, scan, owner) -> str | None:
    """Re-checked when the scan starts (the plan or the switch may have changed since it was requested): a reason, or None."""
    if not plans.for_account(owner).get("deep_scan"):
        return "plan_changed"
    if not available(owner):
        return "not_switched_on"
    consent = db.query(DeepScanConsent).filter_by(scan_id=scan.id).first()
    if consent is None or consent.consent_version != CONSENT_VERSION:
        return "no_consent_on_record"
    return None
