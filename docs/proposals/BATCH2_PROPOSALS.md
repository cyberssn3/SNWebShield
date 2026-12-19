# Batch 2 proposals (items 3, 4, 5, 7)

Written 19 Dec 2026 for the owner. Nothing here is built yet. Each item says what it does, how it stays safe, whether it needs a
database change (migration), and the decisions I need from you.

---

## 3. Lookalike domain monitoring

**What it does.** For each verified website we make a list of names that look like it (for `cyberssn.com`: `cyberrssn.com`,
`cybersn.com`, `cyberssn.co`, `cyber-ssn.com`, `cyberssm.com`, `cyberssn-login.com` …) and check in DNS whether any of them exists.
A name that newly exists is shown on the website's page and can trigger an alert "Someone registered a name that looks like yours".

**How the names are made** (our own code, no outside service, no new package):
- one letter left out, doubled, swapped with its neighbour, replaced by a key next to it on the keyboard, or by a look-alike letter (rn/m, 0/o, 1/l)
- a hyphen added, the dot moved (`cyberssncom.com`), common words added (`-login`, `-secure`, `-support`, `-pay`)
- the same name under about 20 other endings (`.co`, `.net`, `.org`, `.in`, `.io`, `.app` …)
- at most 300 names per website

**What we check.** DNS only, through this server's own resolver: does the name exist (A or AAAA record), and can it receive email
(MX record, a sign of phishing). We never open the lookalike website or send anything to it. About 300 to 600 DNS questions per website
per run, sent slowly (5 per second).

**Fail safe.** A name whose DNS did not answer is "could not check", never "not registered".

**Needs a migration:** yes, one table `lookalike_domains` (website, name, first seen, last seen, has website, has email).

**Decisions for you:**
1. How often: weekly for every plan, or weekly on Free and daily on Pro and Business?
2. Include international look-alike letters (for example a Cyrillic "а" instead of a Latin "a")? They are a real phishing trick but double the list.
3. Alert on every new name, or only on names that can receive email?

---

## 4. Team members (owner / admin / viewer)

**What it does.** The account holder (owner) invites people by email. Each person gets one role:

| Role | Can see websites and reports | Can add, verify, scan websites | Can change alerts and webhooks | Billing, members, delete account |
|---|---|---|---|---|
| Viewer | yes | no | no | no |
| Admin | yes | yes | yes | no |
| Owner | yes | yes | yes | yes |

**How it works.** The invitation is an email link (same kind as the password reset link, works once, expires in 7 days). The invited
person signs in with their own account and password; we never share a password. Scans, limits and the plan stay with the owner's account.

**Safety.** Every page and API call that today checks "this website belongs to you" changes to "you are a member of the team that owns
it, with a role that allows this action". That is the most security-sensitive change in this batch, so it gets the full set of boundary
tests: each role against each action, a removed member, a member of another team, an expired or reused invitation. Every invitation,
role change and removal is written to the audit log. The owner role cannot be removed or given away by an admin.

**Needs a migration:** yes, tables `team_members` and `team_invitations`.

**Decisions for you:**
1. How many members per plan (my suggestion: Free 0, Pro 2, Business 10)?
2. May one person belong to several teams (for example an agency looking after several clients)?
3. Who gets the alert emails: only the owner, or every admin too (each can switch them off)?

---

## 5. Customer API and API keys

**What it does.** A customer creates an API key in Settings and uses it from their own scripts, for example to list websites, read the
latest scan result and findings, and start a scan.

**The key.** Shown once at creation (`csn_<8-character id>_<secret>`). We store only a hash of it (keyed SHA-256), never the key itself,
so even a copy of our database cannot be used to call the API. The 8-character id is what the customer sees in the list and in logs.

**Limits on every key:**
- **scopes:** each key gets only what was chosen when it was made: `read` (websites, scans, findings) and/or `scan` (start a scan). No key can change the account, billing, members or passwords.
- **revocable:** "Revoke" works at once; keys can also expire (default 1 year).
- **rate limited:** per key and per account (my suggestion: 60 requests a minute, and the normal daily scan limits still apply).
- **audit-logged:** key created, used (first use each day, and every scan it starts), revoked. The key itself is never logged.
- **same rules as the app:** only the account's own verified websites; a scan through the API goes through exactly the same ownership
  re-check, limits and safety rules as the Scan now button.

**Needs a migration:** yes, table `api_keys`.

**Decisions for you:**
1. Which plans get the API (my suggestion: Business only, or Pro read-only and Business read and scan)?
2. Keys that never expire allowed, or a maximum of 1 year?
3. Any outside tool you already want it to work with (for example a CI pipeline), so I shape the first version for that?

---

## 7. Badge and public summary page

**What it does.** The owner can switch on a small badge for their website and a public page that shows only: the website name, the
grade, and the date of the scan. No findings, no ports, no technologies.

**When it shows.** Only when ALL of these are true; otherwise the badge shows nothing at all (no "failed" badge, nothing to embarrass anyone):
- ownership is still verified
- the latest full scan finished completely (not "incomplete", not stopped)
- the grade is at or above a minimum (my suggestion: B or better)
- that scan is recent (my suggestion: at most 30 days old)

The owner can switch it off at any time, and it is off by default.

**Wording.** "Secured by Cyberssn" sounds like a guarantee, which an outside scan cannot give and which your lawyer may not like. My
suggestion: **"Scanned by Cyberssn · Grade A · 19 Dec 2026"**, with the public page saying what the grade covers and what it does not.

**How it is served.** The badge image and the page come from an address with a random id (not guessable from the website name), are
cached for an hour, and contain no account information.

**Needs a migration:** yes, one small table `website_badges` (website, random id, on/off, created).

**Decisions for you:**
1. The wording: "Scanned by" (my suggestion) or "Secured by"? Please also ask your lawyer.
2. Minimum grade and maximum age (my suggestion: B or better, 30 days)?
3. Which plans (my suggestion: all plans, as free advertising for Cyberssn)?

---

## Order I suggest

Build 7 (badge) first: smallest, visible to customers, little security risk. Then 5 (API), then 3 (lookalikes), then 4 (team
members, the biggest and most sensitive change).
