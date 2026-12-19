"""Badge and public page: off by default, owner-only switch, shown only for a verified website whose latest full scan finished completely
with grade B or better within 30 days; nothing else is ever public; accepted risks still count; removal and deletion take it away."""
import re
import uuid
from datetime import timedelta

import pytest
from sqlalchemy import select

from app.core.time import utc_now
from app.db.session import SessionLocal
from app.models.admin import Admin
from app.models.badge import WebsiteBadge
from app.models.jobs import ExecutionEvent
from app.models.scan import FindingState, Scan, ScanFinding
from app.models.website import Website
from app.services import badges
from test_monitor import client, verified_site  # noqa: F401  (client is a fixture)

STEPS = {"page": {"state": "ok"}, "ports": {"state": "ok"}, "configuration": {"state": "ok"}}


@pytest.fixture(autouse=True)
def fresh_cache():
    badges._cache.clear()
    badges._seen.clear()
    yield
    badges._cache.clear()
    badges._seen.clear()


def scan(site, owner, *, days_ago=1, status="completed", findings=(), steps=STEPS, scan_type="standard"):
    when = utc_now() - timedelta(days=days_ago)
    with SessionLocal() as db:
        row = Scan(id=str(uuid.uuid4()), website_id=site, owner_id=owner, scan_type=scan_type, trigger="manual", status=status,
                   requested_at=when, started_at=when, ended_at=when, result={"steps": steps, "score_model": 3})
        db.add(row)
        db.flush()
        for n, (severity, check) in enumerate(findings):
            db.add(ScanFinding(scan_id=row.id, kind="config", check_id=check, title=f"Problem {n}", location=f"/x{n}", severity=severity,
                               confidence="confirmed", fingerprint=f"{check}:{n}", group="owner"))
        db.commit()
        return row.id


def switch(client, headers, site, on=True):
    return client.post(f"/api/v1/websites/{site}/badge", headers=headers, json={"enabled": on})


def slug_of(view):
    return view["page"].rsplit("/", 1)[1]


def public(client, slug):
    return client.get(f"/api/v1/badge/{slug}.svg"), client.get(f"/badge/{slug}")


def shown(image):
    return "Scanned by" in image.text


def good_site(client):
    owner, _, headers, site, domain = verified_site(client)
    scan(site, owner)
    view = switch(client, headers, site).json()
    return owner, headers, site, domain, view


def test_off_by_default_and_nothing_public_before_it_is_switched_on(client):
    owner, _, headers, site, _ = verified_site(client)
    scan(site, owner)
    view = client.get(f"/api/v1/websites/{site}/badge", headers=headers).json()
    assert view["enabled"] is False and view["showing"] is False and view["reason"] == "off" and "image" not in view


def test_a_good_complete_recent_scan_shows_grade_and_date_only(client):
    _, headers, site, domain, view = good_site(client)
    assert view["showing"] is True and view["grade"] == "A" and view["reason"] is None
    assert domain not in view["image"] and re.fullmatch(r"[A-Za-z0-9_-]{16}", slug_of(view))
    image, page = public(client, slug_of(view))
    assert image.status_code == 200 and image.headers["content-type"].startswith("image/svg+xml") and shown(image)
    assert "Grade A" in image.text and domain not in image.text
    assert page.status_code == 200 and domain in page.text and ">A<" in page.text and "not a guarantee" in page.text
    for text in (image.text, page.text):
        assert "Problem" not in text and "/x0" not in text and "@" not in text


def test_public_answers_can_be_embedded_and_cached_but_run_nothing(client):
    _, _, _, _, view = good_site(client)
    image, page = public(client, slug_of(view))
    assert image.headers["cross-origin-resource-policy"] == "cross-origin"
    assert image.headers["cache-control"] == "public, max-age=600" and page.headers["cache-control"] == "public, max-age=600"
    assert "script" not in page.headers["content-security-policy"] and "default-src 'none'" in page.headers["content-security-policy"]
    assert "<script" not in page.text and "<script" not in image.text


@pytest.mark.parametrize("problem, reason", [
    ({"status": "incomplete"}, "incomplete"),
    ({"steps": {"page": {"state": "could_not_check"}, "ports": {"state": "ok"}}}, "not_scored"),
    ({"days_ago": 31}, "too_old"),
    ({"findings": [("critical", "cve-1")]}, "low_grade"),
])
def test_no_badge_for_incomplete_unscored_old_or_low_grade(client, problem, reason):
    owner, _, headers, site, _ = verified_site(client)
    scan(site, owner, **problem)
    view = switch(client, headers, site).json()
    assert view["showing"] is False and view["reason"] == reason and view["message"]
    image, page = public(client, slug_of(view))
    assert image.status_code == 200 and not shown(image) and image.text.startswith("<svg") and 'width="1"' in image.text
    assert page.status_code == 404 and "No current result" in page.text


def test_grade_b_is_enough_and_c_is_not(client):
    owner, _, headers, site, _ = verified_site(client)
    scan(site, owner, findings=[("medium", "hdr-a")])
    assert switch(client, headers, site).json()["grade"] in ("A", "B")
    owner, _, headers, site, _ = verified_site(client)
    scan(site, owner, findings=[("high", "h1"), ("high", "h2"), ("high", "h3")])
    view = switch(client, headers, site).json()
    assert view["showing"] is False and view["reason"] == "low_grade"


def test_a_newer_incomplete_scan_hides_an_older_good_one_and_a_running_or_recheck_does_not_count(client):
    owner, headers, site, _, view = good_site(client)
    scan(site, owner, days_ago=0.5, scan_type="recheck", status="completed", findings=[("critical", "x")])
    assert client.get(f"/api/v1/websites/{site}/badge", headers=headers).json()["showing"] is True
    scan(site, owner, days_ago=0.2, status="incomplete")
    badges._cache.clear()
    after = client.get(f"/api/v1/websites/{site}/badge", headers=headers).json()
    assert after["showing"] is False and after["reason"] == "incomplete"
    assert not shown(public(client, slug_of(view))[0])


def test_an_accepted_risk_still_counts_for_the_badge(client):
    owner, _, headers, site, _ = verified_site(client)
    scan_id = scan(site, owner, findings=[("critical", "cve-9")])
    with SessionLocal() as db:
        fp = db.scalar(select(ScanFinding.fingerprint).where(ScanFinding.scan_id == scan_id))
        now = utc_now()
        db.add(FindingState(website_id=site, fingerprint=fp, check_id="cve-9", title="Problem 0", location="/x0", severity="critical", status="accepted",
                            first_seen_at=now, last_seen_at=now, accepted_reason="We know about it", accepted_at=now, accepted_days=90,
                            accepted_until=now + timedelta(days=90)))
        db.commit()
    view = switch(client, headers, site).json()
    assert view["showing"] is False and view["reason"] == "low_grade"


@pytest.mark.parametrize("change", ["lost", "unverified", "disabled", "deletion"])
def test_lost_verification_or_an_inactive_account_hides_it(client, change):
    owner, headers, site, _, view = good_site(client)
    with SessionLocal() as db:
        if change in ("lost", "unverified"):
            db.get(Website, site).verification_status = change
        elif change == "disabled":
            db.get(Admin, owner).is_active = False
        else:
            db.get(Admin, owner).deletion_requested_at = utc_now()
        db.commit()
    badges._cache.clear()
    image, page = public(client, slug_of(view))
    assert not shown(image) and page.status_code == 404


def test_switching_off_takes_effect_at_once_on_this_server_and_is_audited(client):
    owner, headers, site, _, view = good_site(client)
    assert shown(public(client, slug_of(view))[0])          # now cached on the server
    off = switch(client, headers, site, on=False).json()
    assert off["enabled"] is False and off["reason"] == "off" and slug_of(off) == slug_of(view)
    assert not shown(public(client, slug_of(view))[0])
    with SessionLocal() as db:
        actions = list(db.scalars(select(ExecutionEvent.action).where(ExecutionEvent.resource_id == site, ExecutionEvent.action.like("badge_%"))))
    assert actions == ["badge_switched_on", "badge_switched_off"]


def test_a_new_address_retires_the_old_one(client):
    owner, headers, site, _, view = good_site(client)
    old = slug_of(view)
    assert shown(public(client, old)[0])
    new = client.post(f"/api/v1/websites/{site}/badge/new-address", headers=headers).json()
    assert slug_of(new) != old and shown(public(client, slug_of(new))[0])
    image, page = public(client, old)
    assert not shown(image) and page.status_code == 404


def test_only_the_owner_can_see_or_switch_it(client):
    _, headers, site, _, _ = good_site(client)
    _, _, other, _, _ = verified_site(client)
    assert client.get(f"/api/v1/websites/{site}/badge", headers=other).status_code == 404
    assert switch(client, other, site).status_code == 404
    assert client.post(f"/api/v1/websites/{site}/badge/new-address", headers=other).status_code == 404
    assert client.get(f"/api/v1/websites/{site}/badge").status_code == 401


def test_switching_needs_the_csrf_token(client):
    _, headers, site, _, _ = good_site(client)
    without = {k: v for k, v in headers.items() if k.lower() != "x-csrf-token"}
    assert switch(client, without, site).status_code == 403


@pytest.mark.parametrize("slug", ["short", "a" * 40, "..%2f..%2fetc", "abc def ghi jkl mno", "<script>alert(1)</script>xx"])
def test_odd_or_unknown_addresses_show_nothing(client, slug):
    image = client.get(f"/api/v1/badge/{slug}.svg")
    page = client.get(f"/badge/{slug}")
    assert image.status_code in (200, 404) and "Scanned by" not in image.text
    assert page.status_code == 404 and "<script>alert" not in page.text
    assert not shown(client.get(f"/api/v1/badge/{badges.new_slug()}.svg"))


def test_removing_the_website_deletes_the_badge(client):
    _, headers, site, domain, view = good_site(client)
    removed = client.post(f"/api/v1/websites/{site}/remove", headers=headers, json={"confirm_domain": domain})
    assert removed.status_code == 200, removed.text
    with SessionLocal() as db:
        assert db.scalar(select(WebsiteBadge).where(WebsiteBadge.website_id == site)) is None
    assert not shown(public(client, slug_of(view))[0])


def test_the_text_in_the_page_is_escaped():
    state = {"showing": True, "grade": "A", "scanned_at": utc_now().isoformat()}
    page = badges.page(state, "<img src=x onerror=alert(1)>.example.com")
    assert "<img src=x" not in page and "&lt;img" in page


def test_embed_code_points_at_our_own_address(client):
    _, _, _, _, view = good_site(client)
    assert view["embed"].startswith(f'<a href="{view["page"]}"><img src="{view["image"]}"')
    assert view["image"].startswith("http://testserver/api/v1/badge/") and view["page"].startswith("http://testserver/badge/")


def test_in_production_the_addresses_are_on_the_site_domain(monkeypatch):
    from app.core.config import settings
    monkeypatch.setattr(settings, "environment", "production")
    made = badges.urls("abcdefghijklmnop", "http://127.0.0.1:8000/")
    assert made["page"] == f"https://{settings.site_domain}/badge/abcdefghijklmnop"
    assert made["image"] == f"https://{settings.site_domain}/api/v1/badge/abcdefghijklmnop.svg"


def test_the_page_names_the_website_large_says_copies_do_not_count_and_links_home(client):
    from app.core.config import settings
    _, _, _, domain, view = good_site(client)
    page = public(client, slug_of(view))[1].text
    assert f"<small>This badge belongs to</small><strong>{domain}</strong>" in page
    assert f"valid only for {domain}" in page and "copied" in page
    assert f'href="https://{settings.site_domain}/"' in page and "home page" in page


def test_both_public_addresses_are_rate_limited_per_address(client, monkeypatch):
    _, _, _, _, view = good_site(client)
    slug = slug_of(view)
    monkeypatch.setitem(badges.PER_MINUTE, "image", 3)
    monkeypatch.setitem(badges.PER_MINUTE, "page", 2)
    images = [client.get(f"/api/v1/badge/{slug}.svg") for _ in range(4)]
    pages = [client.get(f"/badge/{slug}") for _ in range(3)]
    assert [r.status_code for r in images] == [200, 200, 200, 429] and [r.status_code for r in pages] == [200, 200, 429]
    assert images[-1].headers["retry-after"] == "60" and not shown(images[-1]) and "Too many requests" in pages[-1].text


def test_the_limit_counts_each_address_separately_and_forgets_after_a_minute():
    assert all(badges.allowed("page", "198.51.100.1", now=1000.0) for _ in range(badges.PER_MINUTE["page"]))
    assert not badges.allowed("page", "198.51.100.1", now=1000.0)
    assert badges.allowed("page", "198.51.100.2", now=1000.0)
    assert badges.allowed("page", "198.51.100.1", now=1061.0)
