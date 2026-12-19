"""Beta: during the beta an account on the Free plan scans with Pro limits; nothing is stored, Deep scan stays off, and when the date passes the account's own plan applies."""
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from app.core.config import settings
from app.services import plans

NOW = datetime(2027, 2, 1, 12, 0, tzinfo=UTC)


def account(plan="free"):
    return SimpleNamespace(plan=plan)


@pytest.fixture
def beta(monkeypatch):
    monkeypatch.setattr(settings, "beta_pro_until", "2027-03-31")


def test_without_a_beta_date_every_account_has_its_own_plan(monkeypatch):
    for value in ("", "   ", "soon", "2027-13-45", "31/03/2027", "2027-03"):
        monkeypatch.setattr(settings, "beta_pro_until", value)
        assert plans.beta_until() is None and not plans.beta_active(NOW)
        assert plans.for_account(account("free"), NOW) == plans.get("free")


def test_a_free_account_gets_pro_scanning_limits_until_the_end_of_the_last_day(beta):
    free, pro = plans.get("free"), plans.get("pro")
    trial = plans.for_account(account("free"), NOW)
    for key in ("automatic_scan", "manual_scans_per_day", "manual_scans_per", "scan_interval_hours", "rechecks_per_day", "pdf_report"):
        assert trial[key] == pro[key], key
    assert trial["name"] == "free" and trial["label"] == plans.BETA_LABEL and trial["beta"]["until"].startswith("2027-04-01T00:00:00")
    assert trial["beta"]["own_plan"] == "Free"
    assert plans.beta_active(datetime(2027, 3, 31, 23, 59, 59, tzinfo=UTC)) and not plans.beta_active(datetime(2027, 4, 1, 0, 0, 0, tzinfo=UTC))
    assert plans.for_account(account("free"), datetime(2027, 4, 1, 0, 0, 1, tzinfo=UTC)) == free


def test_the_trial_never_turns_on_deep_scan_and_never_changes_what_is_stored(beta):
    trial = plans.for_account(account("free"), NOW)
    assert plans.get("pro")["deep_scan"] is True and trial["deep_scan"] is False and trial["deep_scans_per_day"] == 0
    assert trial["max_websites"] == plans.get("free")["max_websites"] and trial["history_days"] == plans.get("free")["history_days"]
    assert trial["price"] == plans.get("free")["price"]
    assert plans.get("pro")["full_port_scan"] is True and trial["full_port_scan"] is False


def test_paid_plans_are_never_changed_by_the_beta(beta):
    for name in ("pro", "business"):
        assert plans.for_account(account(name), NOW) == plans.get(name)


def test_billing_decisions_still_use_the_real_plan(beta):
    assert plans.get("free")["label"] == "Free" and "beta" not in plans.get("free")


def test_the_plan_api_shows_the_trial_and_the_end_date(beta, monkeypatch):
    from fastapi.testclient import TestClient

    from account_helpers import account_headers
    from app.main import app
    with TestClient(app) as client:
        _, _, headers = account_headers(client)
        body = client.get("/api/v1/auth/me/plan", headers=headers).json()
    assert body["label"] == plans.BETA_LABEL and body["beta"]["until"].startswith("2027-04-01") and body["deep_scan"] is False


def test_the_plan_api_has_no_beta_when_it_is_off(monkeypatch):
    from fastapi.testclient import TestClient

    from account_helpers import account_headers
    from app.main import app
    monkeypatch.setattr(settings, "beta_pro_until", "")
    with TestClient(app) as client:
        _, _, headers = account_headers(client)
        body = client.get("/api/v1/auth/me/plan", headers=headers).json()
    assert body["label"] == "Free" and "beta" not in body


def test_every_place_that_reads_an_accounts_plan_uses_the_resolver():
    import pathlib
    offenders = []
    for path in pathlib.Path(__file__).resolve().parents[1].glob("app/**/*.py"):
        if path.name in ("plans.py", "billing.py"):
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if "plans.get(" in line and (".plan)" in line):
                offenders.append(f"{path.name}:{number}")
    assert offenders == []


def test_scan_limits_and_the_schedule_follow_the_trial_and_go_back_when_it_ends(beta, monkeypatch):
    from app.services import scheduling
    acct = SimpleNamespace(plan="free")
    monkeypatch.setattr(plans, "utc_now", lambda: NOW)
    assert scheduling.interval_seconds(acct) == 24 * 3600
    assert int(plans.for_account(acct)["manual_scans_per_day"]) == 5
    monkeypatch.setattr(plans, "utc_now", lambda: datetime(2027, 4, 2, tzinfo=UTC))
    assert scheduling.interval_seconds(acct) == 168 * 3600
    assert int(plans.for_account(acct)["manual_scans_per_day"]) == 1
