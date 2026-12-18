# Cyberssn roadmap

What comes after v1.0, and the **rule changes each later phase would need**. Nothing in section 2 is applied: `CLAUDE.md` is unchanged, and
each wording below is a proposal that only takes effect after the owner agrees to it, at the start of that phase.

## 1. Planned phases

| Phase | What | Needs a rule change? |
|---|---|---|
| v1.1 | **Deep web app scan** (ZAP attack rules: SQL injection, XSS, command injection, XXE, path traversal, redirects). Opt-in, Pro and Business, consent for every scan. Built on `feat/deep-scan`; proven only on local test targets (Juice Shop, OWASP Benchmark, DVWA on 127.0.0.1). Switched off by default (`ZAP_ACTIVE_ENABLED`, and `DEEP_SCAN_ENABLED` for customers until the legal review is done and AWS's network-scanning guidelines have been reviewed). **On the Linux server ZAP also needs a Linux Java pin in `engines.lock.json` (only a Windows one exists today; a new pinned download, owner approval needed): add it when Deep scan is planned.** | No: it stays inside "two engines, only the verified host". |
| v1.1 | **OWASP Top 10 coverage page**: for each category, "checked", "partly checked" or "not checked", and why. | No. |
| v1.2 | **Logged-in scanning** with a test account the customer provides for their own verified site. Enables session, authentication and IDOR (access-control) tests. | Yes: section 2.1. |
| v1.3 | **Pentest workspace**: SNIT staff import result files exported from Burp Suite or ZAP and turn them into findings in a report. | Yes: section 2.2. |
| later | **Internal network agent**: a program the customer installs inside their own network, which sends results out. | Yes: section 2.3. |
| later | **Boolean XPath check** (compare the answer to a "true" and a "false" injected condition, like our SQL checks), because ZAP rule 90021 only looks for error texts and cannot see XPath injection on pages that hide them. An idea only: not planned, not scheduled; it would be our own check, so it needs its own tests and false-positive study first. | No. |
| after launch | **Distro-aware matching for Red Hat, AlmaLinux and CloudLinux** (like Ubuntu): only if customer feedback shows too much version-only noise. Parked by the owner (16 Dec 2026); nothing built. Proposal kept in `docs/DISTRO_MATCHING_RHEL_PROPOSAL.md` (data sources, licences, network use). | No. |

## 2. Proposed rule changes (not applied)

Each block says where it would go in `CLAUDE.md` and gives the exact words.

### 2.1 Logged-in scanning (v1.2)

**Add** this bullet under *Non-Negotiable Security Invariants*. The existing line "Never create a login token, session, password or any other credential …"
is about Claude's own development work and stays exactly as it is:

> - Logged-in scanning is allowed ONLY with a test account that the customer provides for their own verified website, enabled by the customer for that website (opt-in per site). The credentials are encrypted at rest, shown to nobody (not even the owner, after saving), used only by the scan worker for that website, and deleted when the customer removes them or the website. Cyberssn never guesses, never brute-forces, never resets and never reuses a password, and never creates an account on a customer's website. Every use (which website, which scan, when) is audit-logged. A failed login stops the scan with "could not check"; it is never retried more than once, to avoid locking the account.

Why it is safe to allow: the customer chooses the account, so the test can only reach what that account can already reach, and ownership of the site is still verified first.

### 2.2 Pentest workspace (v1.3)

**Add** to *Runtime Constraints*, after the "Two external engines only" line:

> - Importing result FILES that SNIT staff exported from Burp Suite or ZAP into the pentest workspace is allowed. It is not running an engine: the files are parsed as untrusted data (size and format limits, no code is executed, no network request is made from their contents), only for a website whose ownership is verified, and each import is audit-logged with the staff member, the file's hash and the website. Burp Suite itself is never run by Cyberssn.

### 2.3 Internal network agent (later)

**Add** to *Non-Negotiable Security Invariants*:

> - An internal network agent is a program installed by the customer inside their own network, linked to one verified account with a revocable key. Cyberssn's own servers still never contact private, loopback, link-local, multicast or cloud-metadata addresses. The agent makes its own checks and sends results out over an authenticated outbound connection; it receives no commands that name an address the customer did not list in the agent's own settings. Agent results are untrusted data like any other, and an agent that stops reporting is shown as "could not check", never "safe".

## 3. Not planned

* Running Burp Suite, Nmap, Metasploit or any engine other than Nuclei and ZAP.
* Scanning internal networks from Cyberssn's servers.
* Any test on `snitsolutions.in` or `sncyberacademy.com` with attack rules.

## 4. Launch server

**Decided (owner, 18 Dec 2026): AWS EC2, Ubuntu LTS (the launch server runs 26.04, Python 3.14; the full backend suite passed on it: 2,714 passed, 24 skipped, 19 Dec 2026).** No Hostinger VPS. The deployment kit is in `deploy/` and the steps are in `deploy/DEPLOY.md`.

* The local Windows stack stays the development setup.
* **Deep scan stays OFF** (`DEEP_SCAN_ENABLED=false`, and the ZAP engine off) on the server until the legal review is done and AWS's network-scanning guidelines have been reviewed. This replaces the earlier "Hostinger written permission" condition.
* The owner does every AWS console step and never shares keys or passwords; none are requested. Deployment steps may be pasted with every secret removed.

Fill in when known: `Elastic IP: ___` · `Date launched: ___`.

At deployment on the Linux server, verify: the TLS weak-cipher check (it cannot run on this Windows OpenSSL), the OS firewall rules for the engines (Windows rules exist today; Linux needs its own, see `docs/RUNBOOK.md`), and the self-tests of both engines.
