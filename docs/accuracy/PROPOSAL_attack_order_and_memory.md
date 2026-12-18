# Proposal: attack order for the 60,000-connection budget, and ZAP memory (proposal only, nothing built)

Written 18 Dec 2026 from what the study logs show. Nothing here is switched on. Each idea says what it would change in detection, and what has to be measured first.

## 1. What the logs show about the budget

ZAP runs its attack rules one after the other, each rule over every page and every input. In the kept ZAP log of a strength-MEDIUM run (reach widened, about 20 rules
started), almost every rule hit our 5-minute limit per rule and had sent about **10,000 requests** by then:

| Rule (in the order ZAP ran it) | Time | Requests | Alerts |
|---|---|---|---|
| Path traversal | 305 s | 10,556 | 0 |
| Remote file inclusion | 302 s | 10,390 | 0 |
| External redirect | 301 s | 10,340 | 0 |
| Server-side include | 301 s | 10,251 | 0 |
| Cross-site scripting (reflected) | 300 s | 10,320 | 10 |
| Persistent XSS (3 parts) | 165 s | 5,521 | 0 |
| SQL injection (error based) | 307 s | 10,510 | 7 |
| SQL injection, five timing variants | ~300 s each | ~10,500 each | 0 |
| Code injection | 304 s | 10,772 | 0 |
| Command injection | 301 s | 10,091 | 10 |
| XPath injection | 300 s | 9,956 | 0 |
| Template injection (2) and command injection (timing) | ~300 s each | ~10,000 each | 0 |

Three facts follow:
1. **At about 10,000 requests per rule, a budget of 60,000 pays for roughly six rules.** The rules that run first (path traversal, file inclusion,
   redirect, server-side include) are the ones that found the least on the Benchmark (path traversal 10%, the others 0 in our cases). The rules that find
   the most (SQL injection, command injection) run later. With the real cap they may never run, or run cut short.
2. The 5-minute limit per rule, not the work, ends most rules: they stop while still sending requests, so a rule is not "finished" on a bigger site either.
3. Timing-based rules (five SQL variants, command injection timing) spend their 5 minutes mostly waiting for answers and found nothing here.

(The numbers come from the kept ZAP log of the interrupted C2 run; the new reports also record requests per rule and per category. A scan with the
real cap reports "could not check (connection_cap_reached)" with what it found, so the cut is never silent.)

## 2. Proposal: attack the likeliest inputs first, in rounds

Instead of "rule 1 on every input, then rule 2 on every input", spread the budget so that every important rule gets a share before any rule gets all of it.

1. **Round 1, the best rules on every input.** Cross-site scripting (reflected), SQL injection (error based) and command injection, each limited to a quarter of
   the budget. These are the rules with proven finds on the Benchmark and the classes people care about most.
2. **Round 2, the same rules on the rest of the inputs** and the cheap detectors (path traversal, file inclusion, redirect), each with a small share.
3. **Round 3, slow timing rules**, only if budget is left.
4. **Order inputs by likelihood** inside a round: form fields and query values that look like identifiers, search boxes, file names and URLs first;
   inputs seen on many pages (a menu or footer value) once, not once per page; cookies and headers last (the Benchmark found only 4 of 14 and 6 of 26).

How it could be built with what we already have (no new package): ZAP lets a scan be started with a policy, so a Deep scan would start **several short
scans in turn**, each with its own policy (only the rules of that round) and its own time limit, instead of one scan with all 24 rules. The per-rule time
limit (`MAX_RULE_MINUTES`) is already ours to set; the connection budget would be split per round and recorded in the evidence ("round 1 used 14,800
connections"). Every round's policy is read back exactly like today's, and a round that cannot be confirmed stops the scan.

**Effect on detection:** none for the rules that would have run anyway; more finds for the rules that today may be starved. **To measure before building:**
run the reduced study (XSS, SQL injection and command injection only) at the real cap, once with one scan (today) and once in rounds, and compare found
cases, false positives (must stay 0) and connections used. The result decides whether rounds are worth the extra code.

## 3. Memory: what the data says, and what could be tuned

**What was measured.** The working set of ZAP's process, sampled every 5 minutes during the second B2 attempt, was 304 to 364 MB with a 2 GB heap
setting. Free RAM fell because of the lab, the browser and everything else on the laptop, not because ZAP grew. The first B2 failure (`api_unreachable`) was
the laptop sleeping, not memory. **So no memory change is needed on this evidence.**

**What ZAP offers** (names read from ZAP 2.17.1's own class files; none is set today except the first):

| Setting | What it does | Possible effect on detection |
|---|---|---|
| `database.recoverylog=false` (already set) | no recovery log on disk | none |
| `scanner.persistTemporaryMessages` | whether the attack requests ZAP makes are stored in its database | none on finds; stored requests are only evidence for the report. To confirm: its default and whether our result collection needs them |
| `scanner.maxAlertsPerRule` | stops one rule from raising endless alerts | could hide the 11th and later alert of one rule: more alerts of the same kind add little |
| `scanner.maxResults` | how many results the scanner lists in memory | none on finds |
| `database.request.bodysize` / `database.response.bodysize` | how much of each body is kept | a smaller response size could cut the part of a page where an error message or reflected text sits, so it could **reduce** finds: not recommended without a test |

**Proposal:** change nothing now. Record ZAP's peak working set in every study run (the study already samples it) and in the evidence of a real Deep scan, and
revisit only if a run gets near the heap limit. The one setting worth testing first, if memory ever matters, is `persistTemporaryMessages`, because it should
not change what is found.
