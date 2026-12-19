"""The compliance view: ISO/IEC 27001:2022 (Annex A) and CERT-In, from what the website's latest finished scan really saw.

For each control: "problems found" (open confirmed findings that belong to it), "no problem seen in what we checked" (its steps finished and nothing was
found), "not checked" (a step it needs did not finish, or no scan yet), or "not covered by an outside scan" (most controls: policies, logging, backups,
incident reporting). Never "compliant", "passed" or "certified": an outside scan cannot say that, and every answer carries the disclaimer.
The OWASP Top 10 has its own tab (owasp_coverage.py).
"""
import json
from pathlib import Path

from sqlalchemy import select

from app.models.scan import Scan, ScanFinding, ScanObservation

DATA = Path(__file__).resolve().parent.parent / "data" / "compliance_map.json"
FRAMEWORKS = ("iso27001", "certin")


def available() -> list:
    """The frameworks shown to customers. CERT-In stays hidden (COMPLIANCE_CERTIN_ENABLED=false) until its wording is reviewed."""
    from app.core.config import get_settings
    return [f for f in FRAMEWORKS if f != "certin" or get_settings().compliance_certin_enabled]
SEVERITIES = ("critical", "high", "medium", "low", "info")
FINISHED = ("completed", "incomplete")


def load() -> dict:
    return json.loads(DATA.read_text(encoding="utf-8"))


def _latest(db, website_id: int):
    return db.scalar(select(Scan).where(Scan.website_id == website_id, Scan.status.in_(FINISHED), Scan.scan_type != "recheck")
                     .order_by(Scan.requested_at.desc()).limit(1))


def control_status(control: dict, steps: dict, findings: list, dns: dict) -> dict:
    """Pure: the answer for one control from the scan's steps, its findings and its email-record observations."""
    checks, needed, records = control.get("checks") or [], control.get("steps") or [], control.get("dns") or []
    if not (checks or needed or records):
        return {"status": "not_covered", "problems": 0, "worst": None, "detail": "An outside scan cannot see this. It depends on how you work, not on what your website shows."}
    missing_steps = [s for s in needed if (steps.get(s) or {}).get("state") != "ok"]
    hits = [f for f in findings if f["confidence"] == "confirmed" and f["severity"] != "info" and any(f["check_id"].startswith(p) for p in checks)]
    missing_records = [k for k in records if dns.get(k) == "missing"]
    unread_records = [k for k in records if dns.get(k) not in ("present", "missing")]
    problems = len(hits) + len(missing_records)
    if problems:
        worst = min((f["severity"] for f in hits), key=SEVERITIES.index, default="medium")
        parts = []
        if hits:
            parts.append(f"{len(hits)} open finding{'s' if len(hits) != 1 else ''}")
        if missing_records:
            parts.append("missing: " + ", ".join(k.upper() for k in missing_records))
        detail = "; ".join(parts) + "."
        if missing_steps or unread_records:
            detail += " Some of its checks did not finish, so there may be more."
        return {"status": "problems", "problems": problems, "worst": worst, "detail": detail}
    if missing_steps or unread_records:
        return {"status": "not_checked", "problems": 0, "worst": None, "detail": "A check this control needs did not finish on the last scan, so we cannot say anything about it."}
    return {"status": "no_problem_seen", "problems": 0, "worst": None, "detail": "No problem seen in what we checked. This is not proof that the control is in place."}


def build(db, website_id: int, framework: str) -> dict:
    if framework not in available():
        raise ValueError("unknown_framework")
    data = load()
    spec = data["frameworks"][framework]
    scan = _latest(db, website_id)
    rows = []
    if scan is None:
        for control in spec["controls"]:
            covered = bool(control.get("checks") or control.get("steps") or control.get("dns"))
            rows.append({"id": control["id"], "name": control["name"], "what": control.get("what"),
                         "status": "not_checked" if covered else "not_covered", "problems": 0, "worst": None,
                         "detail": "No scan has finished for this website yet." if covered else control_status(control, {}, [], {})["detail"]})
    else:
        steps = (scan.result or {}).get("steps") or {}
        findings = [{"check_id": f.check_id, "severity": f.severity, "confidence": f.confidence}
                    for f in db.scalars(select(ScanFinding).where(ScanFinding.scan_id == scan.id))]
        dns = {o.key: o.status for o in db.scalars(select(ScanObservation).where(ScanObservation.scan_id == scan.id, ScanObservation.kind == "dns"))}
        for control in spec["controls"]:
            rows.append({"id": control["id"], "name": control["name"], "what": control.get("what"), **control_status(control, steps, findings, dns)})
    counts = {s: sum(1 for r in rows if r["status"] == s) for s in ("problems", "no_problem_seen", "not_checked", "not_covered")}
    return {"framework": framework, "name": spec["name"], "source_note": spec["source_note"], "disclaimer": data["disclaimer"], "controls": rows,
            "counts": counts, "available": available(), "last_scan": (scan.ended_at or scan.requested_at).date().isoformat() if scan else None,
            "incomplete": bool(scan and scan.status == "incomplete")}
