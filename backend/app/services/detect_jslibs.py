"""JavaScript library versions read from the CONTENT of the website's own scripts (their licence banners and version constants).

The file name often hides the version ("app.min.js" with jQuery inside) or lies about it (a copied file renamed). The banner at the top of a library says which
version it really is. Reads only text the scan already fetched from the same website (see detect_secrets.check_scripts); sends nothing anywhere. The vulnerability
lookup for these names is the one that already exists (OSV, through `cpe_map.json`): no new data source.

Rules: a version counts only from a comment banner of the library itself (three-part number, next to the library's name), never from a plugin saying "needs jQuery
1.7". If one script shows several versions of a library, the LOWEST is reported (the worst case), with the others in the evidence. Text is untrusted: it is matched
against fixed patterns only.
"""
import re

HEAD = 6000      # banners sit at the top of a file
V = r"(\d{1,3}\.\d{1,3}\.\d{1,3})"

# (display name, category, regex run on the whole text, regex run on the head only)
PATTERNS = (
    ("jQuery", "JavaScript library", re.compile(r"/\*!?\s*jQuery(?: JavaScript Library)? v" + V + r"\b"), re.compile(r"jQuery JavaScript Library v" + V + r"\b")),
    ("jQuery", "JavaScript library", re.compile(r"\bjquery:\s*[\"']" + V + r"[\"']"), None),
    ("Bootstrap", "UI framework", re.compile(r"Bootstrap(?:\.js)? v" + V + r" \(https?://(?:getbootstrap\.com|github\.com/twbs)"), None),
    ("Lodash", "JavaScript library", re.compile(r"@license\s+(?:Lodash|lodash)\s+" + V), re.compile(r"lodash(?:\.js)?\s+(?:\(Custom Build\)\s+)?v?" + V)),
    ("Moment.js", "JavaScript library", None, re.compile(r"//! moment\.js\s*\n//! version : " + V)),
    ("Angular", "JavaScript framework", re.compile(r"AngularJS v" + V + r"\b"), None),
    ("Vue", "JavaScript framework", re.compile(r"Vue\.js v" + V + r"\b"), None),
    ("React", "JavaScript framework", re.compile(r"@license React v" + V + r"\b"), None),
    ("Handlebars", "JavaScript library", re.compile(r"Handlebars v" + V + r"\b"), None),
    ("DOMPurify", "JavaScript library", re.compile(r"DOMPurify " + V + r"\s*\|"), None),
    ("Axios", "JavaScript library", re.compile(r"/\*!?\s*Axios v" + V + r"\b"), None),
    ("Underscore", "JavaScript library", re.compile(r"Underscore\.js " + V + r"\b"), None),
)


def _key(version: str) -> tuple:
    return tuple(int(p) for p in version.split("."))


def banners(text: str) -> dict[str, tuple[str, str, list[str]]]:
    """{name: (lowest version, category, other versions)} for the libraries named in this script text."""
    found: dict[str, tuple[str, list[str]]] = {}
    categories: dict[str, str] = {}
    if not text:
        return {}
    head = text[:HEAD]
    for name, category, anywhere, at_top in PATTERNS:
        versions = []
        if anywhere is not None:
            versions += [m.group(1) for m in anywhere.finditer(text)]
        if at_top is not None:
            versions += [m.group(1) for m in at_top.finditer(head)]
        if versions:
            categories[name] = category
            versions = sorted(set(versions + (found[name][1] if name in found else [])), key=_key)
            found[name] = (versions[0], versions)
    return {name: (versions[0], categories[name], versions[1:6]) for name, (_, versions) in found.items()}


def technologies_from(path: str, text: str, port: int | None) -> list[dict]:
    """Technology rows (same shape as detect_tech) for one script."""
    rows = []
    for name, (version, category, others) in banners(text).items():
        evidence = f"{path}: version banner" + (f" (also {', '.join(others)})" if others else "")
        rows.append({"name": name, "category": category, "version": version, "source": "script", "evidence": evidence[:300], "port": port})
    return rows


def merge(current: list[dict], found: list[dict]) -> list[dict]:
    """Put versions read from script content into the technology list. A library with no version gets one; when two versions of the same library are seen (a file name
    says one thing, a banner another, or two scripts differ) the LOWEST is kept, because the worst case is the safe one to report. Its evidence says where it came from."""
    by_name = {item["name"]: dict(item) for item in current}
    for item in found:
        old = by_name.get(item["name"])
        if old is None:
            by_name[item["name"]] = dict(item)
        elif not old.get("version"):
            by_name[item["name"]] = {**old, "version": item["version"], "source": item["source"], "evidence": item["evidence"], "port": item.get("port", old.get("port"))}
        elif _key(item["version"]) < _key(old["version"]):
            by_name[item["name"]] = {**old, "version": item["version"], "source": item["source"], "evidence": item["evidence"]}
    return sorted(by_name.values(), key=lambda x: x["name"].lower())
