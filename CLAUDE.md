# Cyberssn Engineering & Security Rules
**Product:** Cyberssn (cyberssn.com, by SNIT). Folders, repository, database and other internal names still say SNWebShield on purpose: `docs/INTERNAL_NAMES.md`.
**Product Motto:** MONITORS. DETECTS. VALIDATES. PROTECTS.
**Local Repo:** `C:\SNWebShield-Local` (Windows / PowerShell) | **GitHub:** `https://github.com/cyberssn3/SNWebShield`
**Product spec:** `docs/SNWEBSHIELD_SPEC.md` — its section 1 rules apply to every task; work one phase at a time.

## Non-Negotiable Security Invariants
- Domain ownership verification (DNS TXT, file or meta tag) is the only approval step. The one exception is for development only: with `ENVIRONMENT=development` an administrator may verify a website by hand for 24 hours (owner name, how they consented and a real reason of at least 5 words are required, the expiry is shown, and it is audit-logged). With `ENVIRONMENT=production` manual verification is refused (button hidden, API refuses, earlier manual verifications count as ended). Never scan a website unless the account that owns it has verified ownership; re-check ownership before every scan (24-hour cache) and pause scans when verification is lost.
- Start the first scan automatically only when ownership verification succeeds; never scan on registration alone. Immediately before execution, re-check the owner, the verification and the resolved IP.
- Prevent SSRF, DNS rebinding (resolve once per scan and pin that IP), unsafe HTTP redirects, and command injection. Never contact private, loopback, link-local, multicast, cloud-metadata or this server's own addresses.
- Treat all target HTTP responses, headers, and scanner outputs as untrusted data.
- Fail safe: a check that fails or times out is reported as "could not check" or "incomplete", never "safe" or "clean".
- Logged-in scanning (session cookie only) stays OFF for customers (`LOGGED_IN_SCAN_ENABLED=false`) until the lawyer approves the Terms text (`docs/legal/DRAFT_logged_in_scanning_terms.md`). When on: only on websites whose ownership is verified, started by the owning account; the customer pastes a session cookie (we advise a test account, never an admin or a real customer); we never ask for or store a password and never log in ourselves. The cookie is encrypted at rest, never printed, logged or put in evidence or reports, sent only to the verified host and the pinned IP (dropped on any redirect to another host), and deleted when the scan ends (finished, failed, stopped or timed out). GET requests only; never open URLs that look like logout, delete, settings, account, password, payment or similar (fixed exclusion list, tested). A session that stops working is reported as "could not check the logged-in part", never clean. (Owner decision, 19 Dec 2026.)
- Never print, log, or request passwords, `.env` contents, JWT secrets, tokens, or SSH private keys.
- Never create a login token, session, password or any other credential (even short-lived, even to take screenshots or test the running app) without asking the user first and getting a yes. Never mint one with an ad-hoc script that calls product code. If the user approves, use only a dev-only tool inside the repo that refuses to run when `ENVIRONMENT=production`, never prints the credential, and writes an audit event.
- Maintain complete audit logs for authentication, ownership checks, scans (user, website, IP, type, start, end, result), admin actions and remediation actions.

## Runtime Constraints
- Production: AWS EC2 (Ubuntu 24.04 or 26.04 LTS; the launch server runs 26.04 with Python 3.14). Development: Windows laptop. Do not deploy the full stack to Azure.
- Scans run in Python inside the existing worker (standard library plus packages already in the project). Do not add Nmap, Docker or VM execution; ask before adding any new package.
- Two external engines only: Nuclei and ZAP. Each is pinned (file-by-file hashes, plus a pinned Java for ZAP), runs only through the per-scan egress proxy to the verified host and pinned IP, is blocked by the OS firewall for direct access, is killed by the scan guard, and stays off unless its self-test passes. No other external scanner. Pins live in `backend/app/data/engines.lock.json`; both engines are started by the scan worker without a shell, and Nuclei uses only the vendored, validated templates. No Docker or VM is allowed.
- Nuclei runs only on websites whose ownership is proven by a DNS TXT record, a file or a meta tag (a website covered by a verified parent counts only if the parent was proven that way). A website an administrator verified by hand gets the standard scan without Nuclei, and its report says so. A scan whose verification method is unknown or missing runs without Nuclei. (Owner decision, 18 Dec 2026.)
- Deep scan (ZAP attack rules) stays OFF for customers (`DEEP_SCAN_ENABLED=false`) until the legal review is done and AWS's network-scanning guidelines have been reviewed. The launch server is AWS EC2 (Ubuntu 24.04 or 26.04 LTS; the launch server runs 26.04 with Python 3.14); see `deploy/DEPLOY.md`. (Owner decision, 18 Dec 2026.)
- The legacy Azure VM (`azureuser@57.159.27.58`) is not used by new code. Never expose Docker TCP port `2375`, create paid Azure resources, or delete existing VM containers, images, volumes or data without explicit approval.

## Development & Quality Workflow
- Reuse existing models, migrations, APIs, workers, and frontend components; never rebuild working features.
- Back up local database files before running schema migrations; preserve all existing data.
- For every phase: add migrations, backend unit/API tests, security boundary tests (verified, unverified and lost ownership; another user's websites; private/reserved IPs; worker timeout/cancellation), frontend tests, and verify the frontend production build.
- Commit verified phases locally on a feature branch; never push to GitHub or merge to `main` without explicit instruction.
- Update `docs/AUDIT_MATRIX.md` and `README.md` after every phase.
