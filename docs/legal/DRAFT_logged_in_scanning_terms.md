# DRAFT for legal review: Logged-in scanning (session cookie)

Status: draft written by the engineering team on 19 Dec 2026. Not in force. The feature stays switched off for customers until a lawyer approves this text.
Placeholders in [square brackets] need a decision.

## Proposed new section in the Terms of Service: "Scanning pages behind your login"

1. **What it is.** If you choose, you can let us check pages of your website that are only visible after logging in. You do this by giving us a session cookie: a piece of text your browser stores after you log in. We do not ask for, receive or store any password, and we never log in to your website ourselves.

2. **Only your own website.** You may use this only on a website whose ownership you have verified with us, and only with a session that you are entitled to use. You must not give us a session cookie of another person, of a real customer of yours, or of an account you are not authorised to use.

3. **Use a test account.** We strongly advise you to create a separate test account for this, with the lowest permissions that still show the pages you want checked, and never to use an administrator account. You are responsible for choosing the account and for what that account is allowed to do.

4. **What we do with the session.** During the scan we only read pages (HTTP GET requests). We do not submit forms, change settings, make purchases, delete anything or try passwords. We do not open links that look like logging out, deleting, changing settings or account details, passwords, or payments, using a fixed list of such addresses. We cannot guarantee that every page of your website is free of side effects when it is merely visited. If visiting a page on your website changes data, that is outside our control, which is a further reason to use a test account.

5. **How we protect the session.** The session cookie is encrypted while it is stored, is sent only to your verified website, is never shown again after you save it, and is never written to logs, reports or evidence. It is deleted when the scan ends, whether the scan finished, failed, was stopped or timed out. We recommend that you log the test account out (or end the session) after the scan, so that the cookie stops working everywhere.

6. **Results.** The scan reports what it could see with that session. If the session stopped working during the scan, the report says that the logged-in part could not be checked. A report is never a guarantee that the pages behind your login are secure.

7. **Liability.** [Lawyer: align with the existing limitation-of-liability clause; consider an explicit statement that the customer is responsible for the test account's permissions and for side effects of GET requests on their own application.]

## Proposed change to the Acceptable Use Policy

Add: "You must not give us a session, cookie or token that belongs to anyone else, or that you are not authorised to use, or use logged-in scanning on a website you do not own."

## Proposed change to the Privacy Policy

Add to "What we collect": "If you use logged-in scanning: the session cookie you give us, stored encrypted and deleted when the scan ends. Pages we read with it may contain personal data of the test account; we keep only the findings, not the page contents." [Lawyer: check whether this needs a data-processing statement under the DPDP Act 2023.]

## Changes to the product wording (for information)

The "What we checked" box today says: "We never log in, send forms or try passwords, so anything behind a login is not checked." For a logged-in scan it would say: "You gave us a session cookie for a test account. With it we only read pages; we never send forms or try passwords, and we never logged in ourselves. Pages that the session could not reach are not checked."
