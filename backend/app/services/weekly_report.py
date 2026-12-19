"""The weekly email report: one email a week per account with the grade of each verified website, the change since a week ago and what is open.

On by default (the "weekly_report" switch in Settings, stored like the alert switches). Every email has an unsubscribe link that works without
logging in (a signed link that can only switch this one email off) and a List-Unsubscribe header. The email is a summary with links: the full
report and its PDF stay behind the login, so a forwarded email does not carry the findings.

Sending stays well under the mailbox's limit (Hostinger: 1,000 messages a day per mailbox on Business Starter, and the limit may count received
mail too): each account has a weekday (spread by account number), at most WEEKLY_REPORT_DAILY_LIMIT reports go out in any 24 hours and at most
BATCH per monitor run. Whatever does not fit waits for the next run; nothing is dropped. A failed send is logged and tried once more; after two
failures in a week the account waits for next week. A website whose latest scan did not finish is shown as incomplete, never as clean.
"""
import hashlib
import hmac
from datetime import timedelta
from urllib.parse import urlencode, urljoin

from sqlalchemy import func, select

from app.core.config import settings
from app.core.time import as_utc, utc_now
from app.models.admin import Admin
from app.models.jobs import ExecutionEvent
from app.models.watch import ScoreHistory
from app.models.website import Website
from app.services import alerts, mailer, ownership
from app.services import job_engine as engine

TYPE = "weekly_report"
BATCH = 20                       # per monitor run (every 5 minutes): about one email every 15 seconds at most
SENT, FAILED, OFF = "weekly_report_sent", "weekly_report_failed", "weekly_report_unsubscribed"
RESEND_AFTER = timedelta(days=6)
OVERDUE_AFTER = timedelta(days=8)    # a week was missed (server down, limit reached): send on any day


def token(account_id: int) -> str:
    """A signed value that can only switch off this account's weekly email. It is not a login and opens nothing else."""
    key = settings.jwt_secret_key.get_secret_value().encode() or b"development-only"
    return hmac.new(key, f"unsubscribe:{TYPE}:{int(account_id)}".encode(), hashlib.sha256).hexdigest()


def token_ok(account_id, value: str) -> bool:
    try:
        return hmac.compare_digest(token(int(account_id)), str(value or ""))
    except (TypeError, ValueError):
        return False


def unsubscribe_url(account_id: int) -> str:
    base = settings.public_api_url or urljoin(settings.public_app_url, "/api/v1/")
    return base.rstrip("/") + "/email/unsubscribe?" + urlencode({"a": account_id, "t": token(account_id)})


def _events(db, action: str, account_id: int | None, since) -> int:
    conditions = [ExecutionEvent.action == action, ExecutionEvent.occurred_at >= since]
    if account_id is not None:
        conditions.append(ExecutionEvent.actor_id == account_id)
    return db.scalar(select(func.count()).select_from(ExecutionEvent).where(*conditions)) or 0


def _last_sent(db, account_id: int):
    value = db.scalar(select(func.max(ExecutionEvent.occurred_at)).where(ExecutionEvent.action == SENT, ExecutionEvent.actor_id == account_id))
    return as_utc(value) if value else None


def verified_sites(db, account: Admin, now) -> list[Website]:
    rows = db.scalars(select(Website).where(Website.owner_id == account.id, Website.removed_at.is_(None), Website.verification_status == "verified")
                      .order_by(Website.id))
    return [w for w in rows if ownership.has_valid_verification(db, w, now)]


def due(db, account: Admin, now) -> bool:
    if not account.running or account.email_verified_at is None or not account.email or not alerts.enabled(db, account.id, TYPE):
        return False
    last = _last_sent(db, account.id)
    if last is not None and now - last < RESEND_AFTER:
        return False
    if _events(db, FAILED, account.id, now - RESEND_AFTER) >= 2:
        return False
    on_its_day = now.weekday() == account.id % 7
    overdue = last is not None and now - last >= OVERDUE_AFTER
    return on_its_day or overdue


def _line(db, website: Website, now) -> list[str]:
    name = alerts.website_name(website)
    latest = db.scalar(select(ScoreHistory).where(ScoreHistory.website_id == website.id).order_by(ScoreHistory.scored_at.desc()).limit(1))
    if latest is None:
        return [f"{name}: no finished scan yet.", f"  {alerts.website_link(website)}"]
    week_ago = db.scalar(select(ScoreHistory).where(ScoreHistory.website_id == website.id, ScoreHistory.scored_at <= now - timedelta(days=6))
                         .order_by(ScoreHistory.scored_at.desc()).limit(1))
    counts = latest.counts or {}
    open_text = ", ".join(f"{counts.get(k, 0)} {k}" for k in ("critical", "high", "medium", "low"))
    when = as_utc(latest.scored_at).date().isoformat()
    text = f"{name}: {latest.grade} ({latest.score}/100)"
    if latest.incomplete:
        text += ", from a scan that did not finish, so the real grade may be lower"
    if week_ago is not None and week_ago.scan_id != latest.scan_id:
        text += f", a week ago {week_ago.grade} ({week_ago.score})"
    stale = now - as_utc(latest.scored_at) > timedelta(days=8)
    lines = [text + ".", f"  Open: {open_text}. Last scan: {when}{' (no newer scan)' if stale else ''}.", f"  {alerts.website_link(website)}"]
    return lines


def compose(db, account: Admin, sites: list[Website], now) -> tuple[str, str]:
    start = (now - timedelta(days=7)).date().isoformat()
    subject = f"Your weekly {settings.brand_name} report: {len(sites)} website{'s' if len(sites) != 1 else ''}"
    lines = [f"Your weekly report for {start} to {now.date().isoformat()}.", ""]
    for website in sites[:50]:
        lines += _line(db, website, now) + [""]
    if len(sites) > 50:
        lines += [f"And {len(sites) - 50} more websites in the app.", ""]
    lines += ["This is a summary. The full report, with how to fix each item and its PDF, is in the app after you log in.",
              "", f"You get this email once a week because the weekly report is on. Turn it off with one click: {unsubscribe_url(account.id)}",
              f"Or in Settings: {alerts.settings_link(TYPE)}"]
    return subject, "\n".join(lines)


def tick(db, now=None) -> dict:
    """Send the weekly reports that are due, within the daily and per-run limits."""
    now = now or utc_now()
    result = {"sent": 0, "failed": 0, "waiting": 0}
    room = min(BATCH, settings.weekly_report_daily_limit - _events(db, SENT, None, now - timedelta(days=1)))
    for account in db.scalars(select(Admin).where(Admin.is_active.is_(True), Admin.email_verified_at.is_not(None)).order_by(Admin.id)):
        if not due(db, account, now):
            continue
        sites = verified_sites(db, account, now)
        if not sites:
            continue
        if room <= 0:
            result["waiting"] += 1
            continue
        subject, body = compose(db, account, sites, now)
        try:
            mailer.send(account.email, subject, body, headers={"List-Unsubscribe": f"<{unsubscribe_url(account.id)}>",
                                                              "List-Unsubscribe-Post": "List-Unsubscribe=One-Click"})
            engine.event(db, SENT, actor_id=account.id, detail={"websites": len(sites), "channel": mailer.channel()})
            result["sent"] += 1
            room -= 1
        except Exception as error:      # a mail problem never stops the monitor; it is recorded and tried once more on a later run
            engine.event(db, FAILED, actor_id=account.id, detail={"error": type(error).__name__[:80]})
            result["failed"] += 1
        db.commit()
    return result


def unsubscribe(db, account_id, value: str) -> bool:
    """Switch the weekly email off from the link in the email. Audit-logged. False for a bad link (nothing changes)."""
    if not token_ok(account_id, value):
        return False
    account = db.get(Admin, int(account_id))
    if account is None:
        return False
    alerts.set_preference(db, account, TYPE, False)
    engine.event(db, OFF, actor_id=account.id, detail={"via": "email_link"})
    db.commit()
    return True
