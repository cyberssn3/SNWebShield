"""Dev tool: turn the OWASP Benchmark's own files into data/ground_truth/benchmark-active.json for `app.cli.deep_study benchmark`.

    python tools/make_benchmark_truth.py <Benchmark source folder> [per_category]

* Reads only two things from the folder: `expectedresults-1.2.csv` (the project's own label for every test case: vulnerable or not) and the test
  pages under src/main/webapp (to learn each form's method, address and field names).
* Keeps the six categories a web attack scanner can see: cmdi, ldapi, pathtraver, sqli, xpathi, xss. (crypto, hash, securecookie, trustbound and
  weakrand are code-level checks that no outside scan can observe.)
* per_category > 0 keeps a fixed sample of that many test cases per category (the first N by a stable hash of the name), so the proof
  finishes in hours, not days; 0 keeps all of them. The sample is stated in the file and in the report.
* Also reads `data/benchmark-crawler-http.xml` (the project's own list of HOW each test case is reached: form field, URL parameter, cookie or header, with
  the made-up sample value) and writes it as `seed_requests_all` plus a `vectors` list per case. The tuning study uses it to attack cookies and headers.
* Writes only labels and form shapes (made-up values), never any key or password.
"""
import csv
import hashlib
import json
import re
import sys
from pathlib import Path

CLASS = {"cmdi": "command_injection", "ldapi": "ldap_injection", "pathtraver": "path_traversal", "sqli": "sql_injection",
         "xpathi": "injection_other", "xss": "xss"}
OUT = Path(__file__).resolve().parents[2] / "data" / "ground_truth" / "benchmark-active.json"


def form_of(html: str, name: str) -> dict | None:
    form = re.search(r"<form[^>]*action=\"([^\"]+)\"[^>]*method=\"(\w+)\"", html, re.I) or re.search(r"<form[^>]*method=\"(\w+)\"[^>]*action=\"([^\"]+)\"", html, re.I)
    if not form:
        return None
    action, method = (form.group(1), form.group(2)) if "/" in form.group(1) else (form.group(2), form.group(1))
    fields = re.findall(r"<(?:input|textarea|select)[^>]*\bname=\"([^\"]+)\"", html, re.I)
    return {"method": method.upper(), "action": action, "fields": [f for f in fields if not f.endswith("Area")]}


def crawler_vectors(folder: Path) -> dict:
    """{test name: {"path", "kinds", "params", "cookies", "headers"}} from the project's own crawler description."""
    xml = (folder / "data" / "benchmark-crawler-http.xml").read_text(encoding="utf-8")
    found = {}
    for m in re.finditer(r'<benchmarkTest URL="https?://[^/]+(/benchmark/[^"]+/(BenchmarkTest\d+))"[^>]*>(.*?)</benchmarkTest>', xml, re.S):
        path, name, body = m.groups()
        item = {"path": path, "params": [], "query": [], "cookies": [], "headers": []}
        for kind, key in (("formparam", "params"), ("getparam", "query"), ("cookie", "cookies"), ("header", "headers")):
            item[key] = [[a, b] for a, b in re.findall(rf'<{kind} name="([^"]*)" value="([^"]*)"', body)]
        item["kinds"] = [k for k, key in (("form", "params"), ("url", "query"), ("cookie", "cookies"), ("header", "headers")) if item[key]]
        found[name] = item
    return found


def main(folder: Path, per_category: int) -> None:
    rows = [r for r in csv.reader(l for l in (folder / "expectedresults-1.2.csv").read_text(encoding="utf-8").splitlines() if not l.startswith("#"))]
    pages = {p.stem: p for p in (folder / "src" / "main" / "webapp").glob("*/BenchmarkTest*.html")}
    tests = {}
    for name, category, vulnerable, cwe in ((r[0], r[1], r[2], r[3]) for r in rows):
        if category not in CLASS or name not in pages:
            continue
        form = form_of(pages[name].read_text(encoding="utf-8", errors="replace"), name)
        if form:
            tests[name] = {"class": CLASS[category], "category": category, "vulnerable": vulnerable == "true", "cwe": int(cwe), "form": form}
    if per_category:
        keep = {}
        for category in CLASS:
            names = sorted((n for n, t in tests.items() if t["category"] == category), key=lambda n: hashlib.sha256(n.encode()).hexdigest())
            vuln = [n for n in names if tests[n]["vulnerable"]][: (per_category + 1) // 2]
            safe = [n for n in names if not tests[n]["vulnerable"]][: per_category // 2]
            keep.update({n: tests[n] for n in vuln + safe})
        tests = keep
    truth = {"target": "OWASP Benchmark v1.2 (local, https://127.0.0.1:8443/benchmark)", "source": "BenchmarkJava commit 6fa3c606634d3c3d7127c76782afcb5b01147713",
             "method": "The project's own expectedresults-1.2.csv: every test case is labelled vulnerable or not. Per class: true positive rate (vulnerable cases flagged), "
                       "false positive rate (safe cases flagged) and their difference (the Benchmark score).",
             "sample": f"{per_category} cases per category, half vulnerable and half safe, chosen by a stable hash of the name" if per_category else "all cases",
             "tests": {n: {k: t[k] for k in ("class", "category", "vulnerable", "cwe")} for n, t in sorted(tests.items())},
             "seed_requests": [], "forms": {n: t["form"] for n, t in sorted(tests.items())}}
    for name, t in sorted(tests.items()):
        form = t["form"]
        values = "&".join(f"{f}=test" for f in form["fields"])
        if form["method"] == "GET":
            truth["seed_requests"].append({"method": "GET", "path": form["action"] + ("?" + values if values else "")})
        else:
            truth["seed_requests"].append({"method": "POST", "path": form["action"], "body": values, "content_type": "application/x-www-form-urlencoded"})
    vectors = crawler_vectors(folder)
    truth["vectors"] = {n: vectors[n]["kinds"] for n in sorted(tests) if n in vectors}
    truth["seed_requests_all"] = []
    for name in sorted(tests):
        v = vectors.get(name)
        if not v:
            continue
        seed = {"method": "POST" if v["params"] else "GET", "path": v["path"] + ("?" + "&".join(f"{a}={b}" for a, b in v["query"]) if v["query"] else "")}
        if v["params"]:
            seed.update(body="&".join(f"{a}={b}" for a, b in v["params"]), content_type="application/x-www-form-urlencoded")
        if v["cookies"]:
            seed["cookies"] = v["cookies"]
        if v["headers"]:
            seed["headers"] = v["headers"]
        truth["seed_requests_all"].append(seed)
    OUT.write_text(json.dumps(truth, indent=0, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{len(tests)} test cases written to {OUT}")


if __name__ == "__main__":
    main(Path(sys.argv[1]), int(sys.argv[2]) if len(sys.argv) > 2 else 0)
