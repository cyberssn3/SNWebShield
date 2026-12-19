"""Compliance view (ISO 27001, CERT-In): evidence for a few controls from the latest scan, never a verdict; another user's website is never shown."""
from datetime import timedelta

import pytest

from app.core.time import utc_now
from app.db.session import SessionLocal
from app.models.scan import ScanObservation
from app.services import compliance
from account_helpers import account_headers
from test_monitor import add_finding, add_scan, client, verified_site  # noqa: F401 - client is a fixture

ALL_OK = {name: {"state": "ok"} for name in ("ports", "configuration", "exposed", "vulnerabilities", "dns")}
CONTROL = {"id": "x", "name": "x", "checks": ["header:"], "steps": ["configuration"]}


def finding(check_id, severity="low", confidence="confirmed"):
    return {"check_id": check_id, "severity": severity, "confidence": confidence}


def test_a_control_with_findings_has_problems_with_the_worst_severity():
    result = compliance.control_status(CONTROL, ALL_OK, [finding("header:csp-missing"), finding("header:xfo-missing", "medium"), finding("port:22", "high")], {})
    assert result["status"] == "problems" and result["problems"] == 2 and result["worst"] == "medium"


def test_needs_checking_and_info_findings_do_not_count():
    result = compliance.control_status(CONTROL, ALL_OK, [finding("header:csp-missing", confidence="possible"), finding("header:x", "info")], {})
    assert result["status"] == "no_problem_seen"


def test_nothing_found_is_never_called_compliant_and_an_unfinished_step_is_not_checked():
    assert "not proof" in compliance.control_status(CONTROL, ALL_OK, [], {})["detail"]
    assert compliance.control_status(CONTROL, {"configuration": {"state": "could_not_check"}}, [], {})["status"] == "not_checked"
    assert compliance.control_status(CONTROL, {}, [], {})["status"] == "not_checked"
    partly = compliance.control_status(CONTROL, {"configuration": {"state": "stopped"}}, [finding("header:csp-missing")], {})
    assert partly["status"] == "problems" and "may be more" in partly["detail"]


def test_email_records_missing_unreadable_and_present():
    control = {"id": "5.14", "name": "x", "dns": ["spf", "dkim", "dmarc"], "steps": ["dns"]}
    assert compliance.control_status(control, ALL_OK, [], {"spf": "present", "dkim": "present", "dmarc": "missing"})["status"] == "problems"
    assert compliance.control_status(control, ALL_OK, [], {"spf": "present", "dkim": "could_not_check", "dmarc": "present"})["status"] == "not_checked"
    assert compliance.control_status(control, ALL_OK, [], {"spf": "present", "dkim": "present", "dmarc": "present"})["status"] == "no_problem_seen"


def test_controls_an_outside_scan_cannot_see_are_listed_as_not_covered():
    data = compliance.load()
    for framework in compliance.FRAMEWORKS:
        controls = data["frameworks"][framework]["controls"]
        assert any(not (c.get("checks") or c.get("steps") or c.get("dns")) for c in controls), framework
        assert len({c["id"] for c in controls}) == len(controls)
    assert compliance.control_status({"id": "5.1", "name": "Policies"}, ALL_OK, [finding("header:x")], {})["status"] == "not_covered"


def test_no_word_in_the_data_or_answers_claims_compliance():
    text = (compliance.DATA.read_text(encoding="utf-8") + str(compliance.control_status(CONTROL, ALL_OK, [], {}))).lower()
    for word in ("compliant", "certified", "passed", "audit-ready", "fully secure"):
        assert word not in text.replace("not a compliance certificate", "").replace("not an audit", ""), word


def test_the_api_builds_from_the_latest_scan_and_only_for_the_owner(client):
    owner, _, headers, site, _ = verified_site(client)
    scan = add_scan(site, owner, when=utc_now() - timedelta(hours=1), steps=ALL_OK)
    add_finding(scan, severity="high", check_id="port:23", title="Telnet")
    with SessionLocal() as db:
        for key, state in (("spf", "present"), ("dkim", "present"), ("dmarc", "missing")):
            db.add(ScanObservation(scan_id=scan, kind="dns", key=key, status=state, data={}))
        db.commit()
    iso = client.get(f"/api/v1/websites/{site}/compliance/iso27001", headers=headers)
    assert iso.status_code == 200
    rows = {r["id"]: r for r in iso.json()["controls"]}
    assert rows["8.20"]["status"] == "problems" and rows["8.20"]["worst"] == "high"
    assert rows["5.14"]["status"] == "problems" and "DMARC" in rows["5.14"]["detail"]
    assert rows["8.12"]["status"] == "no_problem_seen" and rows["5.1"]["status"] == "not_covered"
    assert "not a compliance certificate" in iso.json()["disclaimer"]
    assert iso.json()["available"] == ["iso27001"]
    assert client.get(f"/api/v1/websites/{site}/compliance/certin", headers=headers).status_code == 404
    assert client.get(f"/api/v1/websites/{site}/compliance/soc2", headers=headers).status_code == 404
    _, _, stranger = account_headers(client)
    assert client.get(f"/api/v1/websites/{site}/compliance/iso27001", headers=stranger).status_code in (403, 404)
    assert client.get(f"/api/v1/websites/{site}/compliance/iso27001").status_code in (401, 403)


def test_a_website_without_a_finished_scan_shows_not_checked_not_clean(client):
    owner, _, headers, site, _ = verified_site(client)
    rows = client.get(f"/api/v1/websites/{site}/compliance/iso27001", headers=headers).json()["controls"]
    assert {r["status"] for r in rows} == {"not_checked", "not_covered"}


def test_cert_in_is_hidden_until_the_setting_turns_it_on(client, monkeypatch):
    from app.core.config import settings
    assert settings.compliance_certin_enabled is False
    owner, _, headers, site, _ = verified_site(client)
    assert client.get(f"/api/v1/websites/{site}/compliance/certin", headers=headers).status_code == 404
    monkeypatch.setattr(settings, "compliance_certin_enabled", True)
    response = client.get(f"/api/v1/websites/{site}/compliance/certin", headers=headers)
    assert response.status_code == 200 and response.json()["available"] == ["iso27001", "certin"]
    assert response.json()["controls"][0]["status"] == "not_covered"


# The official Annex A titles of the controls we list, kept here only to prove that none of them is shown to customers.
OFFICIAL_TITLES = {"information transfer", "management of technical vulnerabilities", "configuration management", "data leakage prevention",
                   "networks security", "security of network services", "use of cryptography", "application security requirements", "secure coding",
                   "policies for information security", "access control", "information security incident management planning and preparation",
                   "information security awareness, education and training", "secure authentication", "information backup", "logging",
                   "monitoring activities"}


def test_iso_controls_show_numbers_and_our_own_short_names_never_the_standard_text():
    spec = compliance.load()["frameworks"]["iso27001"]
    assert len(spec["controls"]) == len(OFFICIAL_TITLES)
    for control in spec["controls"]:
        assert control["name"].strip().lower() not in OFFICIAL_TITLES, control["id"]
        assert len(control["name"]) <= 40
    assert "our own" in spec["source_note"] and "not the wording of the standard" in spec["source_note"]
