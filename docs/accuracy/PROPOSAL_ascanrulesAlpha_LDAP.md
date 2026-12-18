# Proposal (NOT installed): ZAP add-on ascanrulesAlpha v59 for LDAP injection (rule 40015)

Status: **for the owner's approval. Downloaded to a separate folder for checking only; nothing is pinned, installed or enabled.** Written 16 Dec 2026.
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
First read from the rule's source by a helper, then **checked by me against the real downloaded file** (see "Checked against the real file" below):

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
evidence, never proof. The error patterns are in `LdapErrors.properties` (read, see below).

## Checked against the real file (16 Dec 2026)
File: `ascanrulesAlpha-alpha-59.zap`, 400,311 bytes, from `https://github.com/zaproxy/zap-extensions/releases/download/ascanrulesAlpha-v59/ascanrulesAlpha-alpha-59.zap`
(address taken from ZAP's own release index `ZapVersions-2.17.xml` in zaproxy/zap-admin).
**SHA-256: `b2114b9f5361ebde0c0295ae42fffffd20f9b9f9c0a17dbc51e08c1792433c94`** (equal to the hash in that index; both come from GitHub, so this proves the file
is the one ZAP published, not an independent second source).
Kept in `C:\Users\nalav\SNWebShield-Private\downloads\ascanrules-alpha-v59\` (the file, the index, and `extracted\`). Extracted with Python's zip reader (paths checked so none escapes the folder);
nothing was run; the class files were only disassembled (`javap`, no execution).

| Claim | Result |
|---|---|
| Contents | 581 entries: 4 rule classes + 1 extension class + 1 scripts-extension class, `LdapErrors.properties`, translated help/message files, one script `SuspiciousInputTransformation.js`, an empty bill of materials (`bom.json`: no bundled libraries) |
| Rules it registers | `LdapInjectionScanRule` (40015), `SqlInjectionSqLiteTimingScanRule` (40024), `WebCacheDeceptionScanRule` (40039) + the script rule (100044) |
| Dependencies (manifest `ZapAddOn.xml`) | **`commonlib` >= 1.40.0 and < 2.0.0 only** (we have 1.44.0). Its script extension needs `graaljs` and `scripts`, which we do not install: that extension would stay unloaded and the one script file would sit unused. Not-before ZAP 2.17.0. |
| LDAP rule: where requests go | Only `sendAndReceive(HttpMessage)` of the scanner itself, 7 call sites, on copies of the scanned request. No `java.net` class other than catching `UnknownHostException`; no socket, DNS, process, file, reflection or class loading; no OAST or callback code. The only URL text in the class is `https://example.com/` inside `getExampleAlerts()` (documentation samples, never sent). |
| Other classes | The SQLite rule: 7 hits, all exception classes. The scripts extension writes the script file into ZAP's script folder (file paths) and is not loaded without its two add-ons. **Web Cache Deception creates its own `HttpSender`** (it requests a second URL it builds), which still goes through ZAP's own connection settings (our egress proxy); it stays off in our attack-rule list and our read-back refuses to start if it is on. |
| Numbers | Alert threshold HIGH/MEDIUM/LOW = 95 / 65 / 40 (similarity percent); strength sets the number of "always true" probes. Confirmed in the bytecode. Payload strings confirmed: error probe `|!<>=~=>=<=*(),+-"'\/`, true-expression `)(objectClass=*`. |
| Error patterns | 4 directory servers: Active Directory (hex codes like `0x80005000L`), OpenLDAP (`Operations error`, `Protocol error`, `Time limit exceeded`, ...), 389 Directory Server, Apache Directory Service. Some are everyday phrases (`Operations error`, `out of memory`, `Authentication error`): a hit needs the phrase in the attack answer and **not** in the normal answer or the random-text control answer, which limits but does not remove false alarms. The safe-case check in the Benchmark measures this. |

What this does not prove: the add-on's behaviour inside ZAP's own code, and that a later version behaves the same (each new version needs a new check and approval).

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
