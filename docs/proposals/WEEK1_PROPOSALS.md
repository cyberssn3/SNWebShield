# Week 0-1 proposals (19 Dec 2026): nothing here is built yet

Each item says what it does, what it needs from you, what could go wrong, and how big it is. Items 6 and 9 touch rules in CLAUDE.md or the legal text, so they need an explicit yes.

## 6. Logged-in scanning

**What the customer gets:** scan the part of their site that sits behind a login (dashboard, account pages), where most real weaknesses are.

**The rule it changes:** today CLAUDE.md, the "What we checked" box and the Terms say "we never log in or try passwords". This feature is the first time we would. That is a security-rule change and a legal-text change, so it needs your yes first.

**Design (smallest safe version):**
- Only on websites whose ownership is verified, and only by the owner's own account. Re-check ownership before every logged-in scan, as for every scan.
- The customer gives us ONE of: a session cookie (name and value) for a test account, or a login URL plus the username and password of a **test account they made for us**. We say clearly: use a test account, never an admin or a real customer.
- Secrets are encrypted at rest with a new key (the same way the 2FA and webhook keys work), shown never again after saving (only "saved, last 4 characters hidden"), never written to logs, evidence, reports or error messages, and deleted when the customer removes them or the website. Needs a new table: **a migration**.
- Used only against the verified host and the pinned IP, through the same pacing and egress rules. The cookie is never sent to any other host (redirects to another host drop it).
- What a logged-in scan does: the existing passive checks (headers, cookies, exposed paths, library versions, secrets in scripts) on the pages we can reach with that session. **No form submission, no password guessing, no attack requests, no Deep scan.**
- Fail safe: if the session stops working (login page again, 401/403), the scan says "could not check the logged-in part", never "clean".
- Audit log: who saved, used and deleted the credentials, and every logged-in scan.

**Needs from you:** yes to the rule and Terms change; a decision on whether to allow the password login or the session cookie only (cookie only is much simpler and safer: we never see the password). **My recommendation: cookie only first.**
**Size:** about 3 days with tests, plus the migration and the legal text.

## 7. Weekly email report and PDF

**What:** every week, one email per account: grade per website, what is new, what got fixed, what is still open, with the PDF report attached or linked. Uses the mail setup that already works (support@cyberssn.com over SMTP) and the existing PDF/report code.
**Design:** a switch per account in Settings (default **on** for verified accounts, one-click unsubscribe link in every email, no tracking pixels). Sent by the existing monitor role on a fixed weekday. Skips accounts with no verified website. The email shows only a summary and a link; the PDF is generated for the account and linked behind login, not attached, so a forwarded email does not leak findings. A failed send is logged and retried once, never silent.
**Needs:** a small per-account setting, so **a migration**; your OK on default-on (laws on marketing email differ from a security report the customer asked for; I would call it a service email, with the unsubscribe).
**Size:** about 1.5 days.

## 8. Alerts: new subdomain, certificate expiring in 14 days

**What:** two new alert types in the existing alerts system (email plus the bell). The alert system, preferences and webhooks exist; this adds the two checks and their text.
**Design:** a new subdomain is one that appears in the subdomain list after the first scan (the first scan only sets the baseline, so a new customer is not flooded). The certificate alert fires once at 14 days and again at 3 days, uses the certificate already read by the scan (no extra connection), and says "could not read the certificate" instead of staying quiet when it cannot.
**Needs:** nothing new if I store the baseline in the existing observations table; a migration only if you also want per-subdomain "ignore" buttons (I would leave that for later).
**Size:** about 1 day.

## 9. Compliance view: OWASP Top 10, ISO 27001, CERT-In

**What:** a page that maps what we found (and what we did not check) onto the three frameworks. OWASP Top 10 mapping already exists (`owasp_coverage.py`); ISO 27001 (Annex A) and CERT-In (the 2022 directions and guidelines) are new.
**Important and honest limit:** an outside scan can show evidence for only a few controls (for example transport encryption, patching, exposed services, security headers). It can not show whether a company is compliant. The page must say that on every screen: "This shows what our scan saw for these controls. It is not a compliance certificate and not an audit." Every control we cannot see from outside is listed as "not covered by an outside scan", never as passed.
**Needs from you:** the legal review should read the wording; I would not call anything "compliant", "certified" or "ready". I need to write the control list from the public standards text; ISO 27001 itself is a paid standard, so I would map to the publicly known Annex A control names only, and flag anything uncertain for you.
**Size:** about 2 days. Do it after item 6 or 7.

## Order I suggest
7 and 8 first (no rule changes, high value, small), then 9, then 6 once you have decided on the rule.
