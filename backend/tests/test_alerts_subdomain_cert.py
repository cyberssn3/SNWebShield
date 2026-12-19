"""New-subdomain alert (baseline first, compared with the last few scans) and certificate alerts once per stage (14 days, 3 days, ended)."""
from datetime import timedelta

from app.core.time import utc_now
from app.db.session import SessionLocal
from app.models.scan import Scan, ScanObservation
from app.services import alerts, uptime
from test_monitor import add_scan, checker_for, client, inbox, verified_site  # noqa: F401 - client is a fixture

OK = {"ports": {"state": "ok"}, "configuration": {"state": "ok"}, "subdomains": {"state": "ok"}}


def names(scan_id, *listed):
    with SessionLocal() as db:
        for name in listed:
            db.add(ScanObservation(scan_id=scan_id, kind="subdomain", key=name, status="listed", data=None))
        db.commit()


def run_after(scan_id):
    with SessionLocal() as db:
        result = alerts.after_scan(db, db.get(Scan, scan_id))
        db.commit()
        return result


def subdomain_mails(email):
    return [m for m in inbox(email) if "subdomain" in m["Subject"].lower()]


def test_the_first_scan_only_sets_the_baseline(client):
    owner, email, _, site, domain = verified_site(client)
    first = add_scan(site, owner, when=utc_now() - timedelta(days=1), steps=OK)
    names(first, f"a.{domain}", f"b.{domain}")
    assert run_after(first).get("subdomains", 0) == 0 and subdomain_mails(email) == []


def test_a_name_no_earlier_scan_listed_raises_one_alert_and_not_twice(client):
    owner, email, _, site, domain = verified_site(client)
    t0 = utc_now() - timedelta(days=3)
    first = add_scan(site, owner, when=t0, steps=OK)
    names(first, f"a.{domain}")
    second = add_scan(site, owner, when=t0 + timedelta(days=1), steps=OK)
    names(second, f"a.{domain}", f"NEW.{domain}.")
    assert run_after(second)["subdomains"] == 1
    assert run_after(second)["subdomains"] == 0
    mails = subdomain_mails(email)
    assert len(mails) == 1 and f"new.{domain}" in mails[0]["Subject"].lower()


def test_a_name_that_dropped_out_once_and_came_back_is_not_new(client):
    owner, email, _, site, domain = verified_site(client)
    t0 = utc_now() - timedelta(days=5)
    s1 = add_scan(site, owner, when=t0, steps=OK)
    names(s1, f"a.{domain}", f"b.{domain}")
    s2 = add_scan(site, owner, when=t0 + timedelta(days=1), steps=OK)
    names(s2, f"a.{domain}")
    s3 = add_scan(site, owner, when=t0 + timedelta(days=2), steps=OK)
    names(s3, f"a.{domain}", f"b.{domain}")
    assert run_after(s3)["subdomains"] == 0 and subdomain_mails(email) == []


def test_no_alert_when_the_subdomain_step_did_not_finish_now_or_before(client):
    owner, email, _, site, domain = verified_site(client)
    t0 = utc_now() - timedelta(days=3)
    first = add_scan(site, owner, when=t0, steps={**OK, "subdomains": {"state": "could_not_check"}})
    second = add_scan(site, owner, when=t0 + timedelta(days=1), steps=OK)
    names(second, f"x.{domain}")
    assert run_after(second).get("subdomains", 0) == 0        # the only earlier listing did not finish: baseline only
    third = add_scan(site, owner, when=t0 + timedelta(days=2), steps={**OK, "subdomains": {"state": "could_not_check"}})
    names(third, f"y.{domain}")
    assert "subdomains" not in run_after(third)
    assert subdomain_mails(email) == []


def test_the_email_switch_turns_the_subdomain_email_off_but_the_bell_keeps_it(client):
    owner, email, headers, site, domain = verified_site(client)
    assert client.put("/api/v1/alerts/preferences/new_subdomain", headers=headers, json={"enabled": False}).status_code == 200
    t0 = utc_now() - timedelta(days=3)
    first = add_scan(site, owner, when=t0, steps=OK)
    names(first, f"a.{domain}")
    second = add_scan(site, owner, when=t0 + timedelta(days=1), steps=OK)
    names(second, f"a.{domain}", f"z.{domain}")
    assert run_after(second)["subdomains"] == 1 and subdomain_mails(email) == []


def cert_mails(email):
    return [m for m in inbox(email) if "certificate" in m["Subject"].lower()]


def test_certificate_alerts_once_at_14_days_once_at_3_days_and_once_when_ended(client):
    owner, email, _, site, domain = verified_site(client)
    t0 = utc_now()
    ends = t0 + timedelta(days=10)
    reading = {"ok": True, "status_code": 200, "response_ms": 5, "scheme": "https", "cert": {"not_after": ends.isoformat(), "subject_cn": domain}}
    with SessionLocal() as db:
        for day in (0, 1, 2, 3, 4, 5):            # read once a day: one email for the 14-day stage, not six
            uptime.tick(db, t0 + timedelta(days=day, minutes=1), checker=checker_for([reading]))
            db.commit()
    assert len(cert_mails(email)) == 1
    with SessionLocal() as db:
        for day in (8, 9):                          # 2 and 1 days left: one more email
            uptime.tick(db, t0 + timedelta(days=day, minutes=2), checker=checker_for([reading]))
            db.commit()
    assert len(cert_mails(email)) == 2
    with SessionLocal() as db:
        for day in (11, 12):                        # ended: one more
            uptime.tick(db, t0 + timedelta(days=day, minutes=3), checker=checker_for([reading]))
            db.commit()
    mails = cert_mails(email)
    assert len(mails) == 3 and "has ended" in mails[-1]["Subject"].lower()
