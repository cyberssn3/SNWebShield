"""The OWASP Top 10 coverage page: for each category, was it checked, partly checked or not checked ON THIS WEBSITE, and why.

Worked out from what the website's latest finished scans really did (never from what the product could do in theory):
* the always-on checks count when a standard-or-better scan finished (a scan that ended "incomplete" says so);
* the page-by-page checks (ZAP) count only when that step finished ok;
* the attack rules of a Deep scan count only when a Deep scan's step finished ok. A Deep scan cut short by its time limit is
  "partly checked", and a website that never had one shows "not checked: run a Deep scan".
A category is shown as "checked" only when nothing in it is left unchecked (its `never` list is empty). No outside scan can say that,
so today no category gets it: "partly checked" is the best honest answer, and the page says so.
"""
import json
from pathlib import Path

from sqlalchemy import select

from app.models.scan import Scan

DATA = Path(__file__).resolve().parent.parent / "data" / "owasp_top10.json"
FINISHED = ("completed", "incomplete")


def load() -> dict:
    return json.loads(DATA.read_text(encoding="utf-8"))


def _latest(db, website_id: int, deep: bool):
    where = [Scan.website_id == website_id, Scan.status.in_(FINISHED)]
    where.append(Scan.scan_type == "deep" if deep else Scan.scan_type != "recheck")
    return db.scalar(select(Scan).where(*where).order_by(Scan.requested_at.desc()).limit(1))


def _day(scan) -> str | None:
    when = scan.ended_at or scan.requested_at if scan else None
    return when.date().isoformat() if when else None


def build(db, website_id: int, deep_available: bool = True) -> dict:
    data = load()
    latest, deep = _latest(db, website_id, False), _latest(db, website_id, True)
    zap_step = ((latest.result or {}).get("steps") or {}).get("zap") if latest else None
    zap_ok = bool(zap_step and zap_step.get("state") == "ok" and zap_step.get("mode") != "deep")
    deep_step = ((deep.result or {}).get("steps") or {}).get("zap") if deep else None
    deep_ok = bool(deep_step and deep_step.get("state") == "ok" and deep_step.get("mode") == "deep")
    deep_cut = bool(deep and not deep_ok)
    rows = []
    for category in data["categories"]:
        checked, notes = [], []
        if latest:
            checked += category["always"]
            if category.get("zap") and zap_ok:
                checked += category["zap"]
            elif category.get("zap"):
                notes.append("Page-by-page checks did not run on the last scan: " + ", ".join(category["zap"]).lower() + ".")
            if latest.status == "incomplete" and category["always"]:
                notes.append("The last scan was incomplete, so some of these checks may not have run.")
        if category["deep"]:
            if deep_ok:
                checked += category["deep"]
            elif deep_cut:
                notes.append(f"The Deep scan of {_day(deep)} did not finish, so its attack tests cannot be counted.")
            elif not deep_available:
                notes.append("Deep scan (coming soon) will test: " + ", ".join(category["deep"]).lower() + ".")
            else:
                notes.append("Run a Deep scan to test: " + ", ".join(category["deep"]).lower() + ".")
        if not latest and not deep:
            status = "not_checked"
            notes = ["No scan has finished for this website yet."]
        elif not checked:
            status = "not_checked"
        elif category["never"]:
            status = "partly"
        else:
            status = "checked"
        rows.append({"id": category["id"], "name": category["name"], "status": status, "checked": checked, "not_checked": category["never"],
                     "notes": notes})
    return {"edition": data["edition"], "categories": rows, "last_scan": _day(latest), "last_deep_scan": _day(deep) if deep_ok else None,
            "deep_scan_unfinished": deep_cut,
            "note": "\"Checked\" would mean nothing in the category is left out. No scan from the outside can say that, so the best answer here is \"partly checked\"."}
