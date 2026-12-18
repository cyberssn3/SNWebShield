"""Nuclei only for websites whose ownership was proven by a DNS TXT record, a file or a meta tag (owner decision 18 Dec 2026)."""
import pytest

from app.models.website import Website
from app.services import ownership, scan_notes


@pytest.fixture
def client():
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app) as test_client:
        yield test_client


def site(method, status="verified", owner_id=1, domain="example.com"):
    return Website(domain=domain, owner_id=owner_id, verification_method=method, verification_status=status)


@pytest.mark.parametrize("method, expected", [("dns", True), ("file", True), ("meta", True), ("manual", False), ("test_target", False), (None, False), ("anything", False)])
def test_only_dns_file_and_meta_count_as_a_proof_by_record(method, expected):
    assert ownership.proven_by_record(None, site(method)) is expected


def test_a_verification_that_is_not_in_force_never_counts():
    for status in ("lost", "unverified", "pending"):
        assert ownership.proven_by_record(None, site("dns", status=status)) is False


def test_a_site_covered_by_a_parent_counts_only_when_the_parent_was_proven_by_a_record(monkeypatch):
    child = site("parent", domain="shop.example.com")
    for parent_method, expected in (("dns", True), ("manual", False)):
        monkeypatch.setattr(ownership, "covering_website", lambda db, w, m=parent_method: site(m))
        assert ownership.proven_by_record(None, child) is expected
    monkeypatch.setattr(ownership, "covering_website", lambda db, w: None)
    assert ownership.proven_by_record(None, child) is False


def test_the_report_says_the_extra_checks_did_not_run_on_a_hand_verified_website():
    notes = scan_notes.build("example.com", ports_ok=True, open_ports=[443], probes=[], cdn=None,
                             steps={"nuclei": {"state": "skipped", "reason": "not_proven_by_record"}})
    note = next(n for n in notes if n["kind"] == "nuclei_manual")
    assert "verified by an administrator by hand" in note["text"] and "Nuclei" in note["text"]
    assert not any(n["kind"] == "nuclei_manual" for n in scan_notes.build("example.com", ports_ok=True, open_ports=[443], probes=[], cdn=None, steps={"nuclei": {"state": "ok"}}))


@pytest.mark.parametrize("method, expected", [("dns", True), ("manual", False)])
def test_a_scan_marks_its_context_by_how_the_website_was_verified(client, monkeypatch, method, expected):
    from app.core.time import utc_now
    from app.db.session import SessionLocal
    from app.models.scan import Scan
    from app.services import scans
    from account_helpers import account_headers
    _, _, headers = account_headers(client, plan="pro")
    site = client.post("/api/v1/websites", headers=headers, json={"domain": "example.com"}).json()
    with SessionLocal() as db:
        row = db.get(Website, site["id"])
        row.verification_status, row.verification_method = "verified", "dns"
        row.verified_at = row.verification_checked_at = utc_now()
        db.query(Scan).filter_by(website_id=row.id).delete()
        scans.request_scan(db, row, "manual")
        db.commit()
    with SessionLocal() as db:       # the queued scan is then run against a website that is verified by the method under test
        db.get(Website, site["id"]).verification_method = method
        db.commit()
    with SessionLocal() as db:
        claimed = scans.claim(db)
    seen = []

    async def detect(ctx, state, guard):
        seen.append(ctx.nuclei_allowed)
    scans.execute(*claimed, resolve=lambda d: ["127.0.0.1"], verify=lambda db, w: (True, "manual" if method == "manual" else "cached"), detect=detect)
    assert seen == [expected]
