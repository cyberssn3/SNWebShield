# Deep scan tuning study (started 16 Dec 2026)

Goal (owner, 15 Dec 2026): raise detection while keeping 0 false positives. Lab only: OWASP Benchmark v1.2 on 127.0.0.1, the same 235-case
sample as `DEEP_STUDY.md`, the same pinned ZAP 2.17.1, the same egress proxy. Nothing here was tried on any real site.
Tool: `python -m app.cli.deep_study benchmark --vectors forms|all --reach default|all --strength LOW|MEDIUM|HIGH --threshold LOW|MEDIUM|HIGH --tag word`
(development only; the options are a fixed list; they are lab-only overrides, empty in the product).

## Why the first scores were low: how each Benchmark case is reached
The project's own `benchmark-crawler-http.xml` says how every case takes its input. Of the 115 vulnerable cases in our sample
(6 categories x 20, XPath 15), counted from that file and from the test source code:

| Way in | Vulnerable cases | Found in the first run |
|---|---|---|
| Form field value | 33 | 17 |
| URL parameter value | 25 | 10 |
| Header | 26 | 0 |
| Cookie | 14 | 0 |
| Parameter **name** (the value is a fixed marker, the name reaches the code) | 17 | 0 |

The first run seeded form fields only, with a made-up value, so header and cookie cases were never sent with their header or cookie, and the
"name" cases never got their marker. Only the 58 form and URL value cases were reachable, so that run's true-positive rate could not exceed
50% (it reached 27 of 115, about 23%). The tuning runs below seed every way in and, separately, widen ZAP's reach.

## XPath injection: 0 of 15 although rule 90021 is installed. Why.
Three reasons, in order of weight:
1. **The rule only looks for error text.** ZAP's XPath rule (90021) sends three strings (`"'`, `<!--`, `]]>`) and reports only when the answer contains one of
   29 known XPath-engine error messages (for example "XPathException", "org.apache.xpath.XPath", "Expected token ']'") that the normal answer does not contain.
   It has no true/false comparison and no timing. (Rule source read by a helper; the 29 strings are quoted from it.)
2. **The Benchmark pages never show such text.** Probe on the lab (127.0.0.1, `BenchmarkTest01316`, a case ZAP can reach): the value `2222` returns one
   employee, `' or '1'='1` returns a different one, a single `'` returns HTTP 500 with only "Error parsing XPath input: '&#x27;'". The rule's three
   payloads give "Error parsing XPath input" or an empty result. None of the 29 strings appears (checked: 0 matches for four of them in the real answer). So the injection is real, and a
   human sees it, but this rule cannot.
3. **Some cases cannot be reached by changing a value.** In `BenchmarkTest00607` the *parameter name* is what reaches the XPath query (the servlet looks for the
   parameter whose value equals "BenchmarkTest00607" and uses its name). A scanner that changes values cannot test that. 2 of the 15 XPath cases work this way,
   2 only through cookies and 5 only through headers.
No add-on fixes this: the rule is already in the released `ascanrules` add-on, and no ZAP rule we know of does a true/false XPath comparison. A real site that
shows a raw XPath error would be caught. **Conclusion: XPath at 0% is a property of this test set and of the rule's design, not a setting.**

## Path traversal at 10%: mostly not detectable by response reading
ZAP's path traversal rule reports only when the answer shows a file's content (for example `[drivers]`/`root:x`). Of the 20 vulnerable cases:
- **12 only check whether the file exists** (`new File(param).exists()`), and print "File ... exists / doesn't exist yet". Example live probe,
  `BenchmarkTest00619` (URL parameter): the answer to `C:\Windows\win.ini` and to `C:\nope\none.txt` differs only in the last word of one line
  ("...created. And file already exists." / "...But file doesn't exist yet."): no content, so a content-reading rule cannot flag it.
- **4 only write a file** (`FileOutputStream`). Example live probe, `BenchmarkTest00785`: the answer is an empty page with HTTP 200 whatever the value is.
- **4 read a file with `FileInputStream`** and print it. Those are the cases a response-reading rule can find: 2 of those 4 were found; the other two are
  reachable only by a cookie (`00062`) or a header (`00264`), which the first run did not send.
So in this sample the ceiling for response reading is about 20% (4 of 20); the first run's 10% is 2 of those 4. Finding the other 16 needs a
different technique (comparing "exists / doesn't exist" lines), which no allowed rule does.

## Runs so far (Benchmark lab on 127.0.0.1, 235 cases: 115 vulnerable, 120 safe)

| Run | Setting | State | Found / 115 | False positives | Valid for comparison? |
|---|---|---|---|---|---|
| first run (15 Dec) | forms only, ZAP default reach | ok | 27 (23%) | 0 | yes (older, fewer ways in) |
| **A2** (16 Dec) | all ways in seeded, ZAP default reach, cap 60,000 | ok, 2,501 s, 101,877 requests | **33 (29%)** | 0 | yes |
| B (16 Dec) | reach all, strength LOW, threshold MEDIUM, cap 60,000 | "ok" but **the cap was reached** (60,000 allowed, 61,853 refused) | 30 (26%) | 0 | **no: cut short by the connection cap** |
| B2 (17 Dec, 1st) | same as B, lab cap 400,000 | could not check: `api_unreachable` after 46,708 requests | partial | 0 | **invalid: laptop slept** (hibernation at 09:35 UTC during the run; ZAP lost its connection) |
| B2 (17 Dec, 2nd) | same, lab cap 400,000, 2 GB heap | stopped by me, no report | none | none | **invalid: laptop slept** (standby 15:35-17:00 UTC; one rule showed 5,317 s against a 300 s limit) |
| C (16 Dec) | strength MEDIUM | never ran (self-test) / later stopped | none | none | not a result |
| B3, C3, D3, E3 (17 Dec, 17:05-17:22 UTC) | product cap 60,000, 2 GB heap, B3 low/medium, C3 strength MEDIUM, D3 strength HIGH, E3 threshold LOW | each **stopped cleanly by the free-memory guard** after 4-5 minutes (free RAM 951, 887, 886, 875 MB against the 1,024 MB limit; free RAM at the start of the runs was 3,025, 1,344, 1,286 and 1,551 MB of 16,068 MB) | partial (2,274 / 1,047 / 284 / 1,248 proxied requests) | 0 | **invalid: not enough free RAM on the laptop** (reports kept as `...-stopped-low-memory.json`; the guard did its job and the laptop did not freeze) |

Lessons: (1) widening the reach does reach cookies and headers (B: cookie 4/14, header 6/26, form 20/50, URL 0/25 against 0 for cookie and header in A2),
but at the old cap the attack ran out of connections first; (2) a run the computer sleeps through is not comparable (rules are cut by their time limit after
waking), so every report now records `machine.clock_jumps_s` and a `completeness` word ("complete", "incomplete (cap reached)", "invalid: the computer
slept or froze during the run"); (3) the study runs from here use the **product cap of 60,000** (B3, C3, D3, E3) so every setting is compared at the budget
a customer scan really gets; runs with an unlimited cap are optional later, on the launch server.

(Results of B3 = strength LOW / threshold MEDIUM, C3 = strength MEDIUM, D3 = strength HIGH, E3 = threshold LOW follow when they finish.)

## Provisional default for the Deep scan (owner decision, 18 Dec 2026; the customer switch stays OFF)

| Setting | Value | Why |
|---|---|---|
| Attack strength | MEDIUM | the study's A2 and B runs used LOW; the reduced study compares MEDIUM and HIGH |
| Alert threshold | MEDIUM | zero false positives so far at MEDIUM |
| Reach | **47** = ZAP's default 35 (query string 1 + form body 2 + plain body 32) plus cookies 4 and headers 8, with headers on every request; URL path (16) left out | Bits named from ZAP 2.17.1's own `ScannerParam` class. A2 showed ZAP's default does not attack cookies or headers (0/14 and 0/26); a wider reach reached them in run B (cookie 4/14, header 6/26; B used 31 = 1+2+4+8+16, which has the URL path but not the plain body). 47 itself has not been run yet; the reduced study runs it |
| Connection cap | 60,000 (unchanged) | the real customer budget |

Every value is read back from ZAP and must match, or the scan stops. These are **provisional**: the reduced study (cross-site scripting, SQL injection
and command injection rules only; strength MEDIUM, ZAP's normal order against the round-based order; cap 60,000) decides whether they stay.

**URL path (16) excluded; 0/25 in a partial run; to be re-tested later on the VPS.** (Owner decision, 18 Dec 2026: keep reach 47 for the product and for the reduced study.)
The A2 gain in command injection (7/20 to 13/20) came from seeding every way in (`vectors=all`), not from URL path: A2 used ZAP's default reach 35, which has no URL path bit.
