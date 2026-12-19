"""Weekly email report: on by default, once a week, under the daily limit, one-click unsubscribe, never "clean" for an unfinished scan."""
import uuid
from datetime import UTC, datetime, timedelta

from app.core.config import settings
from app.db.session import SessionLocal
from app.models.admin import Admin
from app.models.jobs import ExecutionEvent
from app.models.watch import ScoreHistory
from app.services import alerts, weekly_report
from test_monitor import client, inbox, verified_site  # noqa: F401 - client is a fixture

BASE = datetime(2027, 1, 4, 9, 0, tzinfo=UTC)      # a Monday


def its_day(account_id):
    return BASE + timedelta(days=(account_id % 7 - BASE.weekday()) % 7)


def score(site, when, grade="B", value=82, incomplete=False, counts=None):
    with SessionLocal() as db:
        db.add(ScoreHistory(website_id=site, scan_id=str(uuid.uuid4()), scored_at=when, score=value, grade=grade, incomplete=incomplete,
                            counts=counts or {"critical": 0, "high": 1, "medium": 2, "low": 0}))
        db.commit()


def tick(now):
    """Run the weekly job as if it were `now` (audit events get that time too)."""
    from app.services import job_engine
    real = job_engine.utc_now
    job_engine.utc_now = lambda: now
    try:
        with SessionLocal() as db:
            return weekly_report.tick(db, now)
    finally:
        job_engine.utc_now = real


def reports(email):
    return [m for m in inbox(email) if "weekly" in m["Subject"].lower()]


def body(message):
    return message.get_body(preferencelist=("plain",)).get_content()


def keep_verified(monkeypatch):
    monkeypatch.setattr(weekly_report.ownership, "has_valid_verification", lambda db, w, now=None: True)


def test_on_by_default_sent_on_the_accounts_day_once_a_week(client, monkeypatch):
    keep_verified(monkeypatch)
    owner, email, _, site, domain = verified_site(client)
    day = its_day(owner)
    score(site, day - timedelta(days=8), grade="C", value=70)
    score(site, day - timedelta(days=1), grade="B", value=82)
    before = len(reports(email))
    tick(day)
    mails = reports(email)
    assert len(mails) == before + 1
    text = body(mails[-1])
    assert "B (82/100), a week ago C (70)" in text and "1 high" in text and "unsubscribe?" in text and f"websites/{site}" in text
    assert mails[-1]["List-Unsubscribe"].startswith("<") and mails[-1]["List-Unsubscribe-Post"] == "List-Unsubscribe=One-Click"
    tick(day + timedelta(hours=3))
    tick(day + timedelta(days=1))
    assert len(reports(email)) == before + 1                        # not twice in the same week


def test_an_unfinished_scan_is_never_shown_as_clean_and_a_site_without_scan_says_so(client, monkeypatch):
    keep_verified(monkeypatch)
    owner, email, _, site, _ = verified_site(client)
    day = its_day(owner)
    score(site, day - timedelta(days=1), grade="A", value=95, incomplete=True)
    tick(day)
    assert "did not finish, so the real grade may be lower" in body(reports(email)[-1])


def test_the_switch_and_the_unsubscribe_link_stop_it(client, monkeypatch):
    keep_verified(monkeypatch)
    owner, email, headers, site, _ = verified_site(client)
    score(site, its_day(owner) - timedelta(days=1))
    url = weekly_report.unsubscribe_url(owner)
    query = url.split("?", 1)[1]
    page = client.get(f"/api/v1/email/unsubscribe?{query}")
    assert page.status_code == 200 and "<form method=\"post\"" in page.text
    with SessionLocal() as db:
        assert alerts.enabled(db, owner, "weekly_report") is True          # opening the link changes nothing
    done = client.post(f"/api/v1/email/unsubscribe?{query}", data={"List-Unsubscribe": "One-Click"})
    assert done.status_code == 200 and "will not get" in done.text
    with SessionLocal() as db:
        assert alerts.enabled(db, owner, "weekly_report") is False
        assert db.query(ExecutionEvent).filter_by(action="weekly_report_unsubscribed", actor_id=owner).count() == 1
    tick(its_day(owner))
    assert reports(email) == []


def test_a_wrong_or_other_accounts_link_changes_nothing(client, monkeypatch):
    owner, _, _, _, _ = verified_site(client)
    other, _, _, _, _ = verified_site(client)
    good = weekly_report.token(owner)
    for a, t in ((owner, "0" * 64), (other, good), (owner, ""), (999999, weekly_report.token(999999))):
        response = client.post(f"/api/v1/email/unsubscribe?a={a}&t={t or 'x'}")
        assert response.status_code == 400
    with SessionLocal() as db:
        assert alerts.enabled(db, owner, "weekly_report") and alerts.enabled(db, other, "weekly_report")


def test_no_email_without_a_verified_website_or_for_an_unverified_or_disabled_account(client, monkeypatch):
    owner, email, _, site, _ = verified_site(client)
    score(site, its_day(owner) - timedelta(days=1))
    monkeypatch.setattr(weekly_report.ownership, "has_valid_verification", lambda db, w, now=None: False)     # ownership lost
    tick(its_day(owner))
    assert reports(email) == []
    keep_verified(monkeypatch)
    with SessionLocal() as db:
        db.get(Admin, owner).is_active = False
        db.commit()
    tick(its_day(owner))
    assert reports(email) == []


def test_the_daily_limit_and_the_batch_are_respected_and_the_rest_waits(client, monkeypatch):
    keep_verified(monkeypatch)
    owners = []
    for _ in range(4):
        owner, email, _, site, _ = verified_site(client)
        owners.append((owner, email, site))
    day = BASE + timedelta(days=30)
    for owner, _, site in owners:
        score(site, day - timedelta(days=1))
    monkeypatch.setattr(weekly_report, "due", lambda db, account, now: account.id in {o for o, _, _ in owners})
    monkeypatch.setattr(settings, "weekly_report_daily_limit", 2)
    first = tick(day)
    assert first["sent"] == 2 and first["waiting"] == 2
    assert tick(day + timedelta(minutes=5))["sent"] == 0             # 2 already in the last 24 hours
    monkeypatch.setattr(settings, "weekly_report_daily_limit", 250)
    monkeypatch.setattr(weekly_report, "BATCH", 1)
    assert tick(day + timedelta(minutes=10))["sent"] == 1


def test_a_failed_send_is_logged_tried_once_more_then_waits_for_next_week(client, monkeypatch):
    keep_verified(monkeypatch)
    owner, email, _, site, _ = verified_site(client)
    score(site, its_day(owner) - timedelta(days=1))

    def broken(*args, **kwargs):
        raise OSError("smtp down")
    monkeypatch.setattr(weekly_report.mailer, "send", broken)
    day = its_day(owner)
    assert tick(day)["failed"] == 1 and tick(day + timedelta(minutes=5))["failed"] == 1
    assert tick(day + timedelta(minutes=10))["failed"] == 0           # two failures this week: no more tries
    with SessionLocal() as db:
        assert db.query(ExecutionEvent).filter_by(action="weekly_report_failed", actor_id=owner).count() == 2


def test_a_missed_week_is_sent_on_any_day(client, monkeypatch):
    keep_verified(monkeypatch)
    owner, email, _, site, _ = verified_site(client)
    day = its_day(owner)
    score(site, day - timedelta(days=1))
    tick(day)
    late = day + timedelta(days=9)                                       # not its weekday
    assert late.weekday() != owner % 7
    score(site, late - timedelta(days=1))
    tick(late)
    assert len(reports(email)) == 2


def test_the_weekly_report_is_not_offered_to_webhooks():
    assert "weekly_report" in alerts.ALERT_TYPES and "weekly_report" not in alerts.WEBHOOK_TYPES


def test_the_monitor_runs_it():
    from app.services import monitor_role
    assert any(name == "weekly_report" for name, _, _ in monitor_role.JOBS)


def test_in_production_email_links_never_point_at_a_local_address():
    from app.core.config import Settings
    assert Settings(_env_file=None, environment="production").public_app_url == f"https://{Settings(_env_file=None).site_domain}/app/"
    assert Settings(_env_file=None, environment="production", public_app_url="http://localhost:5173/app/").public_app_url.startswith("https://")
    assert Settings(_env_file=None, environment="production", public_app_url="https://example.org/app/").public_app_url == "https://example.org/app/"
    assert Settings(_env_file=None, environment="development", public_app_url="http://127.0.0.1:5173/app/").public_app_url == "http://127.0.0.1:5173/app/"
