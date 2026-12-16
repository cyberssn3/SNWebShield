# Proposal (NOT built): distro-aware matching for Red Hat, AlmaLinux and CloudLinux

Status: **parked by the owner (16 Dec 2026): after launch, only if customer feedback shows too much version-only noise. Nothing is downloaded, built or enabled.** Written 16 Dec 2026.
Trigger: the 16 Dec scan of vsinfra.org (a CloudLinux shared host). It listed 38 OpenSSH CVEs and 7 PHP CVEs as "may apply" that vendors may
already have fixed without changing the version number ("backporting"), exactly the problem `docs/DISTRO_MATCHING.md` solves for Ubuntu.

## What we have today (Ubuntu)
Ubuntu's own data decides whether a CVE is fixed in the server's release (bulk file, downloaded by the monitor role once a day, in memory, only when changed;
a per-CVE fallback that sends only the CVE id). No data older than 14 days is used; no data means nothing is called fixed. Nothing here is fetched at scan time except the
capped per-CVE fallback.

## The hard part: banners do not say which distribution it is
Ubuntu puts its name and package revision in banners (`OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13`). Red Hat family servers do not:
- `SSH-2.0-OpenSSH_8.0` and `Server: Apache`, `X-Powered-By: PHP/7.4.33` say neither the distribution nor the package release.
- Hints exist but are indirect: OpenSSH 8.0 is the version shipped with RHEL 8 and its rebuilds; the MariaDB banner of the vsinfra host carries a CloudLinux marker; the
  reverse name is `*.secureserver.net` (GoDaddy). These are guesses. A guess may only ever **lower our certainty with a label** ("probably fixed by your operating system
  vendor; ask your host"), never drop a finding and never say "not affected" (CLAUDE.md fail-safe rule). Only a banner that proves the package release could say more.
- On cPanel/CloudLinux hosts PHP is usually not the distribution's package at all (it comes from the host's own PHP builds), so Red Hat's data would not cover it.
Expected value therefore: modest and mostly for OpenSSH, Apache, MariaDB/MySQL on identifiable RHEL-family servers. It should be sized against that before it is built.

## Candidate data sources (facts found by web search on 16 Dec 2026; snippets only, not the full legal pages: **check each page before relying on it**)
| Source | What it offers | Licence (what I found) | Network use |
|---|---|---|---|
| **Red Hat Security Data** (`access.redhat.com/security/data`, moved to `security.access.redhat.com/data`) | CSAF/VEX documents per CVE and per advisory, OVAL v2 streams for RHEL, a CVE JSON API | The Security Data page and the CSAF/VEX documents say **CC BY 4.0** (attribution to Red Hat and a link). OVAL's licence is not stated explicitly in what I saw. | Bulk or per-CVE downloads by the monitor role, like Ubuntu. No customer data sent. |
| **AlmaLinux** (`errata.almalinux.org`, `security.almalinux.org/oval/`) | Errata JSON (`errata.full.json` for 8, 9 and 10) and OVAL streams (8, 9) | **Not found.** | Same pattern. A user report (unverified) says the JSON feed has had coverage gaps. |
| **CloudLinux** | I found **no official CloudLinux feed**. TuxCare (CloudLinux's sister company) publishes OVAL and CSAF for its extended-support products at `security.tuxcare.com` (CloudLinux 7 ELS, Ubuntu 18.04 ELS and others). | **Not found.** | Same pattern; whether it covers current CloudLinux 8/9 is unconfirmed. |

Recommendation if approved later: **start with Red Hat only** (one source, a stated open licence, covers RHEL and its rebuilds AlmaLinux and Rocky by version family),
build it as a second data source behind the same "fail safe" rules as Ubuntu, and treat AlmaLinux and CloudLinux feeds as separate, later approvals after their licences are read.

## Network use and safety (same rules as Ubuntu, nothing new)
- Downloads by the monitor role only, conditional (ETag), streamed in memory, size/time-limited, never extracted to disk; a broken download changes nothing.
- No customer data, domain or IP ever sent. Nothing fetched at scan time except an optional capped per-CVE fallback that sends only a CVE id.
- Needs: `THIRD_PARTY.md` entry with licence and attribution text, an admin "data not stale" panel entry, a refresh test, and tests for each verdict.
- No new Python package expected (standard library JSON and XML). Any new package would be asked first.

## Decisions needed from the owner (later)
1. Is the expected value (see "The hard part") worth building now?
2. Approve Red Hat's CSAF/VEX (CC BY 4.0) as the first source? Which of OVAL or CSAF/VEX?
3. Read and approve the AlmaLinux and TuxCare/CloudLinux licences before either is considered.
