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

(Sections for each run follow once the runs finish: A2 = all ways in seeded, ZAP's default reach; B = plus reach all; C = strength MEDIUM;
D = strength HIGH; E = threshold LOW.)
