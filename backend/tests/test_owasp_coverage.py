"""The OWASP Top 10 coverage page: statuses come from what the website's scans really did, never from what the product could do."""
from datetime import timedelta
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.core.time import utc_now
from app.db.session import SessionLocal
from app.main import app
from app.models.scan import Scan
from app.services import owasp_coverage
from account_helpers import account_headers
from test_scan_now import add_verified


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def add_scan(site_id, owner_id, *, scan_type="standard", status="completed", zap=None, minutes_ago=5):
    steps = {"ports": {"state": "ok"}, "configuration": {"state": "ok"}, **({"zap": zap} if zap else {})}
    with SessionLocal() as db:
        when = utc_now() - timedelta(minutes=minutes_ago)
        db.add(Scan(id=str(uuid4()), website_id=site_id, owner_id=owner_id, scan_type=scan_type, trigger="manual", status=status,
                    requested_at=when, ended_at=when, result={"steps": steps}))
        db.commit()


def page(client, headers, site):
    response = client.get(f"/api/v1/websites/{site}/owasp", headers=headers)
    assert response.status_code == 200
    return {c["id"]: c for c in response.json()["categories"]}, response.json()


def test_the_list_is_the_ten_categories_of_the_2025_edition():
    data = owasp_coverage.load()
    assert data["edition"] == "OWASP Top 10:2025" and [c["id"] for c in data["categories"]] == [f"A{n:02d}" for n in range(1, 11)]


def test_before_any_scan_nothing_is_called_checked(client):
    user_id, _, headers = account_headers(client, plan="pro")
    site = add_verified(client, headers)
    rows, body = page(client, headers, site)
    assert {r["status"] for r in rows.values()} == {"not_checked"} and body["last_scan"] is None


def test_a_standard_scan_gives_partly_checked_and_injection_stays_unchecked(client):
    user_id, _, headers = account_headers(client, plan="pro")
    site = add_verified(client, headers)
    add_scan(site, user_id)
    rows, body = page(client, headers, site)
    assert rows["A02"]["status"] == "partly" and rows["A04"]["status"] == "partly"
    assert rows["A05"]["status"] == "not_checked" and any("Deep scan (coming soon) will test" in n for n in rows["A05"]["notes"]) and not any("Run a Deep scan" in n for n in rows["A05"]["notes"])
    assert rows["A06"]["status"] == rows["A09"]["status"] == rows["A10"]["status"] == "not_checked"
    assert "checked" not in {r["status"] for r in rows.values()}         # no outside scan can honestly say "all of it"


def test_a_finished_deep_scan_makes_injection_partly_checked(client):
    user_id, _, headers = account_headers(client, plan="pro")
    site = add_verified(client, headers)
    add_scan(site, user_id)
    add_scan(site, user_id, scan_type="deep", zap={"state": "ok", "mode": "deep", "pages": 12}, minutes_ago=1)
    rows, body = page(client, headers, site)
    assert rows["A05"]["status"] == "partly" and "SQL injection" in rows["A05"]["checked"] and body["last_deep_scan"]
    assert "Anything behind a login" in rows["A05"]["not_checked"]


def test_a_deep_scan_that_did_not_finish_is_not_counted(client):
    user_id, _, headers = account_headers(client, plan="pro")
    site = add_verified(client, headers)
    add_scan(site, user_id)
    add_scan(site, user_id, scan_type="deep", status="incomplete", zap={"state": "could_not_check", "mode": "deep", "reason": "attack_time_limit"}, minutes_ago=1)
    rows, body = page(client, headers, site)
    assert rows["A05"]["status"] == "not_checked" and body["deep_scan_unfinished"] is True
    assert any("did not finish" in n for n in rows["A05"]["notes"])


def test_page_by_page_checks_count_only_when_that_step_finished(client):
    user_id, _, headers = account_headers(client, plan="pro")
    site = add_verified(client, headers)
    add_scan(site, user_id, zap={"state": "ok", "pages": 4})
    rows, _ = page(client, headers, site)
    assert rows["A08"]["status"] == "partly"
    other_user, _, other_headers = account_headers(client, plan="pro")
    other_site = add_verified(client, other_headers, domain="example.org")
    add_scan(other_site, other_user, zap={"state": "could_not_check", "reason": "budget"})
    rows, _ = page(client, other_headers, other_site)
    assert rows["A08"]["status"] == "not_checked"


def test_another_users_website_is_not_visible(client):
    user_id, _, headers = account_headers(client, plan="pro")
    site = add_verified(client, headers)
    _, _, other = account_headers(client, plan="pro")
    assert client.get(f"/api/v1/websites/{site}/owasp", headers=other).status_code in (403, 404)


def test_the_wording_asks_for_a_deep_scan_only_when_the_deep_scan_can_be_run(client, monkeypatch):
    from app.core.config import settings
    for name in ("zap_enabled", "zap_active_enabled", "deep_scan_enabled"):
        monkeypatch.setattr(settings, name, True)
    user_id, _, headers = account_headers(client, plan="pro")
    site = add_verified(client, headers)
    add_scan(site, user_id)
    rows, _ = page(client, headers, site)
    assert any("Run a Deep scan to test" in n for n in rows["A05"]["notes"]) and not any("coming soon" in n for n in rows["A05"]["notes"])
