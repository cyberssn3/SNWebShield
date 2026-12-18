"""A free-memory check before each scan: low or unreadable memory keeps the scan queued ("Server busy"), logged, never failed or called clean."""
import pytest
from sqlalchemy import select

from app.core.config import Settings, settings
from app.db.session import SessionLocal
from app.models.jobs import ExecutionEvent
from app.models.scan import Scan
from app.services import memory_guard, scans
from test_dev_unlimited_scans import scan_now
from test_monitor import client, verified_site  # noqa: F401  (client is a fixture)


@pytest.fixture
def one_queued_scan(client, monkeypatch):
    monkeypatch.setattr(settings, "environment", "development")
    monkeypatch.setattr(settings, "dev_unlimited_scans", True)
    monkeypatch.setattr(settings, "scan_max_concurrent", 3)
    with SessionLocal() as db:
        db.query(Scan).filter(Scan.status.in_(("queued", "running"))).update({Scan.status: "completed"})
        db.commit()
    _, _, headers, site, _ = verified_site(client, plan="free")
    assert scan_now(client, headers, site).status_code == 200
    memory_guard._last_logged[0] = -1e9
    return site


def events(site):
    with SessionLocal() as db:
        return list(db.scalars(select(ExecutionEvent).where(ExecutionEvent.action == "scan_deferred_low_memory", ExecutionEvent.resource_id == site)))


def test_with_enough_free_memory_the_scan_starts(one_queued_scan, monkeypatch):
    monkeypatch.setattr(settings, "scan_min_free_memory_mb", 600)
    monkeypatch.setattr(memory_guard, "available_mb", lambda: 2000)
    with SessionLocal() as db:
        assert scans.claim(db) is not None
    assert events(one_queued_scan) == []


def test_low_memory_keeps_the_scan_queued_says_server_busy_and_is_logged_once_a_minute(one_queued_scan, monkeypatch):
    monkeypatch.setattr(settings, "scan_min_free_memory_mb", 600)
    monkeypatch.setattr(memory_guard, "available_mb", lambda: 300)
    for _ in range(3):
        with SessionLocal() as db:
            assert scans.claim(db) is None
    with SessionLocal() as db:
        scan = db.scalar(select(Scan).where(Scan.website_id == one_queued_scan))
        assert scan.status == "queued" and scan.progress["message"] == "Server busy, try again shortly."
    logged = events(one_queued_scan)
    assert len(logged) == 1 and logged[0].detail["reason"] == "low_memory" and logged[0].detail["free_mb"] == 300 and logged[0].detail["limit_mb"] == 600
    monkeypatch.setattr(memory_guard, "available_mb", lambda: 900)      # memory is free again: the same scan starts
    with SessionLocal() as db:
        assert scans.claim(db) is not None


def test_memory_that_cannot_be_read_holds_the_scan_back_and_says_why(one_queued_scan, monkeypatch):
    monkeypatch.setattr(settings, "scan_min_free_memory_mb", 600)
    monkeypatch.setattr(memory_guard, "available_mb", lambda: None)
    with SessionLocal() as db:
        assert scans.claim(db) is None
    assert events(one_queued_scan)[0].detail["reason"] == "memory_unreadable" and events(one_queued_scan)[0].detail["free_mb"] is None


def test_the_check_is_off_in_development_by_default_and_512_in_production_and_zero_turns_it_off(monkeypatch):
    monkeypatch.setattr(settings, "scan_min_free_memory_mb", None)
    monkeypatch.setattr(settings, "environment", "development")
    assert memory_guard.limit_mb() == 0 and memory_guard.too_low() is None
    monkeypatch.setattr(settings, "environment", "production")
    assert memory_guard.limit_mb() == 512
    monkeypatch.setattr(memory_guard, "available_mb", lambda: 100)
    assert memory_guard.too_low()["reason"] == "low_memory"
    monkeypatch.setattr(settings, "scan_min_free_memory_mb", 0)
    assert memory_guard.too_low() is None
    monkeypatch.delenv("SCAN_MIN_FREE_MEMORY_MB", raising=False)    # a server may set it for its own test run
    assert Settings(_env_file=None).scan_min_free_memory_mb is None


def test_the_real_reading_is_a_whole_number_of_megabytes_on_this_machine():
    free = memory_guard.available_mb()
    assert isinstance(free, int) and free > 0
