# Deep web app scan: proof on local practice targets

Everything here ran on this computer, against practice applications on **127.0.0.1 only**, with the dev-only tool
`python -m app.cli.deep_study <juice|benchmark|dvwa>` (refused in production, audited, pinned ZAP, passing self-test).
Nothing was tested on snitsolutions.in, sncyberacademy.com or any real site.

## What the self-test proves (run before every study, and by the product before a Deep scan)
`python -m app.services.zap_selftest` with `ZAP_ACTIVE_ENABLED=true` adds the check **active**: a real attack run, with the exact
policy (24 rules, low strength), against a loopback canary page that has a form and a parameter. Result on 15 Dec 2026:
24 attack rules, 245 requests reached the canary (POST sent), every one of the 245 proxy entries was an allowed request to the
canary's own host, **zero outside or refused connections, zero hits on the foreign canary**, OAST service "none", not cut short.
The final `callbacks` check repeats it over the whole session: hosts allowed = `localhost` only.

## Add-ons (the final list)
Pinned in `engines.lock.json`, file by file in `app/data/zap/MANIFEST.json`, taken only from the pinned ZAP 2.17.1 zip
(sha256 `128968bed4af...7100e`, verified):

| Add-on | Why | Network |
|---|---|---|
| commonlib 1.44.0, network 0.33.0, database 0.9.0 | ZAP's base libraries, proxy chain, local storage | none of its own |
| spider 0.20.0, formhandler 6.8.0 | the crawl | only through the egress proxy |
| pscan 0.6.0, pscanrules 79 | passive rules | none |
| alertFilters 29 | alert handling | none |
| callhome 0.23.0 | ZAP 2.17.1 will not start without it; switched off (`-silent`, telemetry off), blocked by the firewall and the proxy | none (blocked) |
| **ascanrules 84** (new) | the attack rules of the Deep scan | only through the egress proxy |
| **oast 0.26.0** (new) | ascanrules will not load without it | **no service and no callback listener configured**: read back before every attack (`oast_callback_configured` stops the scan); no outside host can be reached anyway |

Not installed: custompayloads (optional), selenium/AJAX spider, scripting, fuzzer, reports, hud and every other marketplace add-on.

## What the Deep scan does not cover (listed honestly)
SSRF, Log4Shell, Spring4Shell and Text4Shell (they need an outside callback server); cloud-metadata; buffer overflow, format string,
integer overflow and billion-laughs (can crash the application); the remote-code-execution probes Shell Shock, CVE-2012-1823 and
React2Shell; client-side (DOM) cross-site scripting; anything behind a login; insecure design and logging. See `active_rules.json`
(`not_covered`) and the OWASP Top 10 tab.

## OWASP Juice Shop 20.5.0 (15 Dec 2026)
Ground truth: `data/ground_truth/juice-shop-active.json` (5 known weaknesses, each tried once by hand). Report:
`docs/accuracy/2026-12-15-deep-juice.json`. **Lab only:** because Juice Shop is a single-page app and ZAP's classic crawler cannot see
its API addresses, the study tool hands ZAP five known addresses (`seed_requests`, made-up values, same proxy). A product scan never
does this, so on a real single-page application the Deep scan will find less than shown here.

Result: state `ok`, 706 requests (505 GET, 220 POST, nothing else), all to `localhost` at 127.0.0.1, 0 refused, 310 seconds, 12 pages read.

| Class | True positives | Misses | Out of reach | Not in the ground truth |
|---|---|---|---|---|
| SQL injection | 2 (search `q`, login `email`) | 0 | 0 | 0 |
| Open redirect | 0 | 1 (`/redirect?to=`) | 0 | 0 |
| Path traversal | 0 | 1 (`/ftp/` null-byte) | 0 | 0 |
| Cross-site scripting | 0 | 0 | 1 (DOM only) | 0 |
| **False positives** | | | | **0 attack alerts outside the list** |

Notes: the open redirect was seen by a *passive* rule (10028, "Off-site Redirect") on the seeded request, but the attack rule for
redirects (20019) did not confirm it, so it is counted as a miss for the attack. The ftp null-byte bypass needs a specific
`%2500` payload that the low-strength path-traversal rule does not send.

## OWASP Benchmark (commit 6fa3c606, 15 Dec 2026)
Report: `docs/accuracy/2026-12-15-deep-benchmark.json`, state `ok`, 52 minutes. Lab only: built locally, listening on 127.0.0.1
(Tomcat 8443, HSQLDB 9001, LDAP 10389), reached through the same egress proxy. The study attacks a sample of 40 labelled test cases
per category (20 truly vulnerable, 20 safe; XPath has 15 vulnerable), picked by a stable hash from the project's `expectedresults-1.2.csv`
(`backend/tools/make_benchmark_truth.py`). ZAP sent 114,634 requests; the proxy refused 0 and contacted only `localhost` (127.0.0.1).

| Category | True positives | Misses | False positives | Safe cases (true negatives) | TPR | FPR | Benchmark score (TPR - FPR) |
|---|---|---|---|---|---|---|---|
| SQL injection | 8 | 12 | 0 | 20 | 40% | 0% | 40% |
| Cross-site scripting | 10 | 10 | 0 | 20 | 50% | 0% | 50% |
| Command injection | 7 | 13 | 0 | 20 | 35% | 0% | 35% |
| Path traversal | 2 | 18 | 0 | 20 | 10% | 0% | 10% |
| XPath injection | 0 | 15 | 0 | 20 | 0% | 0% | 0% |
| LDAP injection | 0 | 20 | 0 | 20 | 0% | 0% | 0% |

How to read it honestly:
- **No false alarms in 120 safe cases**, but the attack finds only part of what is there. A Deep scan result is "found", never "all clear".
- Only the form-field way in is tried (not headers or cookies), so the true-positive rate is a **lower bound** on what a human tester would find.
- LDAP injection: this ZAP build has no rule for it (0% by construction). XPath injection: no rule in the allowed list matched.
- Samples are small (20 per category): rates carry roughly +/- 20 points of uncertainty.
- The proxy counts only plain-HTTP requests (3,170); HTTPS is an opaque tunnel, so the request total (114,634) is read from ZAP.
- A first run was not counted: the request history exceeded the 5,000-entry safety limit and the scan was (correctly) reported
  `could_not_check: requests_not_counted`. Deep scans now read ZAP's message counter instead. Its alerts matched the second run.
## DVWA
Skipped for now (owner decision, 15 Dec 2026).
