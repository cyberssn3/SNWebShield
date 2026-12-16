# Proposal (NOT installed): ZAP add-on ascanrulesAlpha v59 for LDAP injection (rule 40015)

Status: **for the owner's approval. Nothing is downloaded, pinned or installed.** Written 16 Dec 2026.
Any new add-on or version needs the owner's approval again (owner decision, 15 Dec 2026).

## Why
LDAP injection scored 0 of 20 on the OWASP Benchmark sample because this ZAP build has no LDAP rule in the add-ons we pin
(`ascanrules` 84). The LDAP rule, **40015**, lives in the separate *alpha* add-on `ascanrulesAlpha`. (An earlier note in this study that
"40015 does not exist" was wrong: it exists, in alpha.)

## What the add-on is
- ascanrulesAlpha **59**, released 2 Dec 2026, status alpha, minimum ZAP 2.17.0 (our pinned ZAP is 2.17.1). Source: ZAP's own
  zap-extensions repository and marketplace page.
- It holds four rules: LDAP Injection (40015), SQL Injection - SQLite time based (40024), Web Cache Deception (40039, needs a login:
  not usable by us) and Suspicious Input Transformation (100044, a script rule). **We would switch on only 40015.** The other three stay off in
  our attack-rule allow-list (`active_rules.json`), exactly as other add-on rules we do not list are off today.

## Connection behaviour (what it can reach)
Read from the rule's source and build file by a helper that fetched them; **not yet confirmed by me against the real file**:

| Question | Answer |
|---|---|
| Sends requests to any host other than the scanned target? | No. Every request is a copy of the original request with one existing parameter value changed. |
| Uses the OAST / callback add-on, DNS look-ups or a listener of its own? | No. No OAST code, no DNS, no socket. |
| Needs add-ons we do not have? | No. Manifest dependency: `commonlib` only (we have it). The optional script extension needs `scripts` and `graaljs`, which we would not install, so those rules stay unused. |
| Bundles third-party libraries? | None declared. |
| Changes data on the target? | It adds no state-changing request of its own. It keeps the original request's method (POST stays POST), like every other attack rule we run. |
| Requests per parameter | 6 + 2 at LOW strength, 6 + 4 at MEDIUM, 6 + 8 at HIGH (about 8 to 14). |
| Stops on error pages | It skips a parameter whose original answer is a 4xx or 5xx. |

How it decides: (1) error-based: a list of LDAP error-message patterns must appear in the attack answer and not in the normal or the control
answer; (2) boolean: it compares the page text similarity of the original value, two random values and an "always true" value (`)(objectClass=*`);
it only reports when the true-value answer looks like the original and the random answers do not. Both are our kind of "possible, needs checking"
evidence, never proof. The exact list of error patterns lives in a properties file I have not read.

## What we would do after approval (all lab-only first)
1. Download ascanrulesAlpha 59 from the ZAP marketplace release (one outside download from zaproxy / GitHub, by the dev-only lock tool, with
   its sha256 and every file recorded in `engines.lock.json` and `MANIFEST.json`, like the other add-ons). The add-on file is verified, never run
   before its hash matches.
2. Add 40015 to `active_rules.json` (class `ldap_injection`) with plain wording in `rules.json`.
3. Re-run the self-test (it must show 25 rules, 0 outside connections, no callback server) and run the Benchmark LDAP sample (40 cases) plus the
   false-positive check on the 20 safe cases. It is kept only if it finds something real with 0 false positives.
4. The OWASP Top 10 page would move "LDAP injection" from "not covered" to "partly".

## Risks and limits
- Alpha status: ZAP says it may produce false positives (its changelog mentions a past fix for exactly that). The Benchmark safe cases measure this.
- Boolean checks depend on stable pages: on pages that change with every request (ads, timestamps, counters) it will not fire.
- Needs "OWASP Benchmark": its LDAP tests use an embedded directory; real sites that use LDAP behind a login are not reached by our scan anyway
  (no logged-in scanning yet).
- Cost: one more pinned file set to keep current (rule 3 above), with a re-approval for every version change.

## Not proposed
- **XPath injection**: needs no add-on. The rule we already have (90021) only looks for 29 known error-message texts and has no true/false
  comparison. The Benchmark XPath pages answer with a generic "Error parsing XPath input" and never show the XPath engine's text, so the rule cannot fire
  on them (proven in `DEEP_TUNING.md`). A real site that shows a raw XPath error would be caught.
- The beta rules for server-side request forgery, Text4shell and out-of-band XSS need the OAST callback service and stay excluded.
