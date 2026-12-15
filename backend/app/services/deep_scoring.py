"""Scores a Deep scan against a target whose vulnerabilities are known (the local proof targets). Pure functions: no network, no ZAP.

Two kinds of ground truth, both under data/ground_truth/:
* "entries": a hand-made list of known weaknesses ({class, path, param?, detectable_by_zap}). An alert is a TRUE POSITIVE when its class and
  path match an entry; an entry with no matching alert is a MISS (listed apart when ZAP cannot reach it at all: client-side only, needs a
  login, needs a file upload); an alert that matches nothing is "not in the ground truth": reported, never counted as a false positive by
  itself, because a hand-made list is never complete (it must be reviewed by a person).
* "tests": a complete list where EVERY test case is labelled vulnerable or not (OWASP Benchmark). Then each case is exact:
  a flagged vulnerable case is a TRUE POSITIVE, a flagged safe case a FALSE POSITIVE, an unflagged vulnerable case a MISS (false negative),
  an unflagged safe case a true negative.
"""
import re
from urllib.parse import urlsplit

from app.services import zap_deep


def alert_class(alert: dict) -> str | None:
    """The class of an alert, from the attack-rule allow-list (None for a passive rule or an unknown one)."""
    return zap_deep.rule_class(str(alert.get("rule") or alert.get("pluginId") or ""))


def _path(alert: dict) -> str:
    return urlsplit(str(alert.get("path") or alert.get("url") or "")).path or "/"


def score_entries(alerts: list[dict], entries: list[dict]) -> dict:
    classes: dict = {}

    def row(name):
        return classes.setdefault(name, {"true_positives": [], "misses": [], "out_of_reach": [], "not_in_ground_truth": []})

    matched_alerts = set()
    for entry in entries:
        hits = [i for i, a in enumerate(alerts) if alert_class(a) == entry["class"] and re.fullmatch(entry["path"], _path(a))]
        matched_alerts.update(hits)
        reached = row(entry["class"])
        if hits:
            reached["true_positives"].append(entry["id"])
        elif entry.get("detectable_by_zap", True):
            reached["misses"].append(entry["id"])
        else:
            reached["out_of_reach"].append({"id": entry["id"], "why": entry.get("why", "")})
    for i, a in enumerate(alerts):
        kind = alert_class(a)
        if kind and i not in matched_alerts:
            row(kind)["not_in_ground_truth"].append({"rule": a.get("rule"), "name": a.get("name"), "path": _path(a), "param": a.get("param")})
    return classes


def score_tests(alerts: list[dict], tests: dict) -> dict:
    """tests: {"BenchmarkTest00001": {"class": "sql_injection", "vulnerable": true}, ...}. Exact counts per class."""
    flagged: dict = {}
    for a in alerts:
        kind = alert_class(a)
        match = re.search(r"(BenchmarkTest\d{5})", str(a.get("path") or a.get("url") or ""))
        if kind and match:
            flagged.setdefault(match.group(1), set()).add(kind)
    out: dict = {}
    for name, truth in tests.items():
        cell = out.setdefault(truth["class"], {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "false_positive_cases": [], "missed_cases": []})
        hit = truth["class"] in flagged.get(name, set())
        if truth["vulnerable"] and hit:
            cell["tp"] += 1
        elif truth["vulnerable"]:
            cell["fn"] += 1
            cell["missed_cases"].append(name)
        elif hit:
            cell["fp"] += 1
            cell["false_positive_cases"].append(name)
        else:
            cell["tn"] += 1
    for cell in out.values():
        cell["true_positive_rate"] = round(cell["tp"] / (cell["tp"] + cell["fn"]), 3) if cell["tp"] + cell["fn"] else None
        cell["false_positive_rate"] = round(cell["fp"] / (cell["fp"] + cell["tn"]), 3) if cell["fp"] + cell["tn"] else None
        cell["false_positive_cases"] = cell["false_positive_cases"][:25]
        cell["missed_cases"] = cell["missed_cases"][:25]
    return out
