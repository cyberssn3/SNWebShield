# Deploying Cyberssn on AWS EC2 (Ubuntu 24.04 or 26.04 LTS; the launch server runs 26.04 with Python 3.14)

**Status: written, not yet run on a real server. Server: AWS EC2 Sydney (`ap-southeast-2`), `c7i-flex.large` (2 vCPU, 4 GB), Elastic IP `52.65.117.137`.** Nothing here has been tested on Linux. The first run on the instance is the test; stop at the first step that does not give the result written here and tell Claude what you saw (never paste `.env` contents, keys or passwords).

**Launch server decision (owner, 18 Dec 2026): AWS EC2.** **Deep scan stays OFF** (`DEEP_SCAN_ENABLED=false`, ZAP off) until the legal review is done and AWS's network-scanning guidelines have been reviewed (`ROADMAP.md` section 4, `CLAUDE.md`).

## 1. What you choose in the AWS console

| Item | Choice |
|---|---|
| Region | **Asia Pacific (Sydney), `ap-southeast-2`** (fixed for this account). |
| Image (AMI) | **Ubuntu Server 24.04 LTS or 26.04 LTS, 64-bit x86 (amd64)**; not Arm/Graviton (the engine pins in `backend/app/data/engines.lock.json` are `linux_amd64`). **24.04** has Python 3.12, which the project and its tests were built on. **26.04** has only **Python 3.14**, which has never been tried: **owner decision (18 Dec 2026): this server stays on Ubuntu 26.04.1 LTS.** `setup.sh` picks Python 3.12 if apt has it, else 3.14, and `test-on-server.sh` must pass on the server before anything else is switched on. Nginx 26.04 has 1.28 (the `http2 on;` line needs 1.25.1 or newer; 24.04 has 1.24 and would refuse it). |
| Instance type | **`c7i-flex.large` (2 vCPU, 4 GB RAM)** (fixed for this account). This is **small**: see "Running on 4 GB" below. A bigger machine (2 vCPU / 8 GB, such as `t3.large`) is needed before ZAP or more than one scan at a time. |
| Disk | 40 GB gp3, **encrypted**. The database, evidence, engines and backups live on it. |
| Elastic IP | **Yes, one: `52.65.117.137`.** Allocate it and attach it to the instance. This is the scanner's public address (`SERVER_PUBLIC_IPS`, the /scanner/ page, customers' firewall allow-lists). Never use the changing public IP. |
| Security group (inbound) | **22 (SSH) only from your own IP, `/32`**. 80 and 443 from anywhere (`0.0.0.0/0` and `::/0`). Nothing else. Outbound: allow all (the scanner needs it). |
| Instance metadata | **IMDSv2 required** (`HttpTokens = required`) and **hop limit 1**. The app never needs it; the egress rules also block it from the service user. |
| Key pair | The one you create for SSH, kept on your computer. Never share it. |
| IAM role | **None.** The server needs no AWS permissions. |
| Backups off the machine | EBS snapshot schedule (Data Lifecycle Manager), daily, 14 kept. The database copies in `/var/backups/cyberssn` are on the same disk and do not replace this. |

DNS: an `A` record for `cyberssn.com` pointing to the Elastic IP `52.65.117.137`, at wherever the domain's DNS is hosted. Leave the existing mail records (SPF, DKIM, DMARC) alone.

### Running on 4 GB (what the kit does for this machine)

- **Swap:** `setup.sh` adds a 4 GB swap file (`/swapfile`, in `/etc/fstab`) and sets `vm.swappiness=10`, so memory spikes (the web build, a scan) use disk instead of being killed. Swap is a safety net, not extra speed.
- **One scan at a time:** `SCAN_MAX_CONCURRENT=1` in the `.env` template; the supervisor starts one scan worker.
- **Nuclei Quick set only:** normal scans use the QUICK template set (exposures, misconfiguration, a few sensitive panels, a capped list of recent CVEs). The big set belongs to the Deep scan, which is off.
- **ZAP off:** `ZAP_ENABLED=false`, `ZAP_ACTIVE_ENABLED=false`, `DEEP_SCAN_ENABLED=false`.
- **Free-memory check before each scan:** `SCAN_MIN_FREE_MEMORY_MB=600`. If less than 600 MB is available, the next queued scan is **not started and not failed**: it stays queued and its status says "Server busy, try again shortly." It starts on a later pass when memory is free. Every refusal is logged (event `scan_deferred_low_memory`, at most once a minute, with the free and the needed MB). If the memory cannot be read, the scan is held back too. Without the setting: 512 MB in production, off in development.
- **Look at memory yourself:** `free -m` and `swapon --show`. If swap is often more than half used, the machine is too small for the load.

## 2. Who does what

| Step | You | Claude |
|---|---|---|
| Create the instance, Elastic IP, security group, snapshots, DNS (all AWS console and DNS steps) | yes | never: Claude does not handle AWS keys or consoles |
| Copy `deploy/ec2/` to the server and run the scripts below | yes (you type the commands) | writes and fixes the scripts; tells you the exact command |
| Create the deploy key and the `.env` secrets | **yes, on the server, nobody else sees them** | never sees them; the template has placeholders only |
| Create the admin account (password) | yes | no |
| Read errors you paste (secrets removed) and fix the scripts | | yes |
| Review: legal, AWS scanning guidelines, switching Deep scan on | yes (decision) | prepares the facts |

## 3. Steps

### Connecting from Windows (PowerShell)

```powershell
ssh -i "C:\path\to\your-key.pem" ubuntu@52.65.117.137
```

The first time it asks "Are you sure you want to continue connecting?": type `yes`. If you see **"WARNING: UNPROTECTED PRIVATE KEY FILE"** or "Permissions for ... are too open", Windows lets other accounts read the key. Fix it (this only changes who may read the file on your computer):

```powershell
$key = "C:\path\to\your-key.pem"
icacls $key /inheritance:r
icacls $key /grant:r "$($env:USERNAME):(R)"
```

Then run the `ssh` command again. Keep the `.pem` on your computer only: never send it to anyone, never put it in the repository, never paste its contents.

Run the steps below on the instance after you are connected.

1. **Get the kit onto the server.** From your computer (in the repository folder): `scp -i "C:\path\to\your-key.pem" -r deploy\ec2 ubuntu@52.65.117.137:~/ec2` (the repository is private, so the first copy comes from your computer).
2. **Base setup:** `sudo bash ~/ec2/setup.sh`. It creates the user `cyberssn`, folders, the firewall (ufw 22/80/443), fail2ban, SSH hardening (keys only, no root login), Python 3.12, Node 22, Nginx, certbot and nftables. Safe to run again. It holds no secrets.
3. **Deploy key (read-only access to the private repository):** `sudo -u cyberssn ssh-keygen -t ed25519 -N "" -f /var/lib/cyberssn/.ssh/id_ed25519`. Show the **public** half with `sudo cat /var/lib/cyberssn/.ssh/id_ed25519.pub`, and add it on GitHub: repository `cyberssn3/SNWebShield` → Settings → Deploy keys → Add (leave "Allow write access" **off**). The private half never leaves the server.
4. **First install, in this order** (the key tools need the Python environment, and the install needs the keys):
   1. `sudo bash ~/ec2/first-install.sh` clones the code, then **stops on purpose** and prints how to create `.env`.
   2. Build the Python environment (this is also the first real test of Python 3.14 with our pinned packages):
      `sudo -u cyberssn env HOME=/var/lib/cyberssn python3.14 -m venv /opt/cyberssn/backend/.venv` then `sudo -u cyberssn env HOME=/var/lib/cyberssn /opt/cyberssn/backend/.venv/bin/python -m pip install -r /opt/cyberssn/backend/requirements.txt` (use `python3.12` on Ubuntu 24.04).
   3. Create `.env` from the template: `sudo -u cyberssn cp /opt/cyberssn/deploy/ec2/.env.production.example /opt/cyberssn/backend/.env && sudo -u cyberssn chmod 600 /opt/cyberssn/backend/.env`.
   4. The three secrets, **never shown on screen**: a random `JWT_SECRET_KEY` is written by `sudo -u cyberssn env HOME=/var/lib/cyberssn bash -c 'k=$(/opt/cyberssn/backend/.venv/bin/python -c "import secrets;print(secrets.token_urlsafe(48))"); sed -i "s|^JWT_SECRET_KEY=CHANGE_ME$|JWT_SECRET_KEY=$k|" /opt/cyberssn/backend/.env'`; then, from `/opt/cyberssn/backend`, `sudo -u cyberssn env HOME=/var/lib/cyberssn .venv/bin/python -m app.cli.create_mfa_key` and `... -m app.cli.create_webhook_key` write the other two. Back the MFA and webhook keys up apart from the database (`docs/RUNBOOK.md`). Check without showing them: `sudo grep -c CHANGE_ME /opt/cyberssn/backend/.env` (only the optional commented lines may remain; the command counts lines, it prints no value).
   5. Run `sudo bash ~/ec2/first-install.sh` again: it builds the web app, upgrades the database, installs the service and prints the API's health answer.
4b. **Prove Python 3.14 on this server (26.04 only; also fine on 24.04).** `sudo bash /opt/cyberssn/deploy/ec2/test-on-server.sh` starts the project's whole test suite in the background (the tests use their own temporary database and never touch your data, `.env` or the internet; it can take 20 to 40 minutes on this small machine and keeps going if you disconnect). Look at it with `tail -n 5 /var/lib/cyberssn/server-tests.log`. It must end with all tests passed (a few skipped is normal). Send Claude the last lines; if tests fail on Python 3.14, Claude fixes them before the server is used. Until it passes, do not switch Nuclei or any scanning on.
5a. **If an older install is on the server** (an Nginx site from it answering for the domain, a `snwebshield` service, `/opt/snwebshield`): stop and disable its service (`sudo systemctl stop snwebshield && sudo systemctl disable snwebshield`), back up its database and settings, then move its Nginx site out of the way: `sudo mv /etc/nginx/sites-enabled/snwebshield /var/backups/<its backup folder>/nginx-site-snwebshield.conf`. `enable-https.sh` refuses to run while another site answers for the domain. Its certificate is kept and reused.
5. **HTTPS:** once the `A` record points at the Elastic IP: `sudo bash /opt/cyberssn/deploy/ec2/enable-https.sh cyberssn.com <your email>`. Then open `https://cyberssn.com/` (landing page), `/app/` (the app), `/scanner/` (About our scanner).
6. **Admin account:** `cd /opt/cyberssn/backend && sudo -u cyberssn HOME=/var/lib/cyberssn .venv/bin/python -m app.cli.create_admin` (it asks for the password; you type it).
7. **Set the scanner address:** put the Elastic IP in `SERVER_PUBLIC_IPS` in `.env`, then `sudo bash /opt/cyberssn/deploy/ec2/update.sh` (rebuilds the public pages with it).

Daily after that: `sudo bash /opt/cyberssn/deploy/ec2/update.sh` updates to the latest `main` with the same safety as `scripts/update-run.ps1` (stop, verified database backup, update, upgrade, start, health check, automatic way back). `backup.sh` runs daily by itself (`cyberssn-backup.timer`).

## 4. Engines (Nuclei, ZAP) on Linux: not switched on yet

- **Nuclei** has a Linux pin. To use it: install the pinned binary, run `sudo bash /opt/cyberssn/deploy/ec2/egress.sh` (the Linux egress rules), then `sudo bash /opt/cyberssn/deploy/ec2/verify-egress.sh`: it tests that the engine really cannot reach anything but this computer. Only then set `NUCLEI_ENABLED=true`. The engine's own self-test still decides whether it runs.
- **How the app knows the block is real (owner-approved, 18 Dec 2026):** the app's Linux firewall check cannot read nftables (the service user has no network-admin rights and must not get any). So `verify-egress.sh`, run by root every 30 seconds, tests that the engine's direct access really fails, compares the live rules with the ones `egress.sh` loaded, and writes `/run/cyberssn/egress-state`. The app (`nuclei_selftest.judge_egress_state`) trusts the file only if it is **owned by root, not writable by anyone else or by the service user, under 90 seconds old, and holds a ruleset hash**. A missing, old, unreadable, wrong-owner or badly formed file counts as "rule missing": the engine stays OFF.
- **ZAP stays OFF on Linux:** its own Java has only a Windows pin. A Linux pin is added only when Deep scan is planned (`ROADMAP.md`).
- Both engines stay behind the per-scan egress proxy, whatever the OS.

### Launch-day test of the engine egress check (we run it together on the instance)

Needs Nuclei installed (pinned) and `egress.sh` applied. "Self-test" below means (as the service user, from `/opt/cyberssn/backend`):
`sudo -u cyberssn HOME=/var/lib/cyberssn .venv/bin/python -m app.services.nuclei_selftest` (its `firewall` line is the one that matters). A real scan also re-reads the firewall part every time, so a refused Nuclei shows up as "could not check", never as clean.

| # | Do | Expect |
|---|---|---|
| 1 | `sudo bash /opt/cyberssn/deploy/ec2/verify-egress.sh; cat /run/cyberssn/egress-state` | a line `nuclei ok <seconds> active`, a `ruleset_sha256` line, the file owned by root (`ls -l /run/cyberssn`). `sudo -u cyberssn touch /run/cyberssn/x` must say **Permission denied**. The self-test's `firewall` check is **ok** and Nuclei shows as available. |
| 2 | Remove the rule: `sudo nft delete table inet cyberssn_egress` | Within 90 seconds (the verifier runs every 30) the file says `nuclei fail <seconds> rule_missing` (or `ruleset_changed`). The self-test's `firewall` check **fails** and Nuclei is refused. |
| 3 | Put the rule back (`sudo bash /opt/cyberssn/deploy/ec2/egress.sh`), confirm step 1 again, then stop the verifier: `sudo systemctl stop cyberssn-egress-verify.timer` and wait **100 seconds** | The file's time stamp is now more than 90 seconds old. The self-test's `firewall` check **fails** (old file) and Nuclei is refused, although the rule itself is still in place. |
| 4 | Restore everything: `sudo bash /opt/cyberssn/deploy/ec2/egress.sh && sudo systemctl start cyberssn-egress-verify.timer && sudo bash /opt/cyberssn/deploy/ec2/verify-egress.sh` | `nuclei ok ... active` again, the self-test's `firewall` check is **ok**, Nuclei available. |

If any step does not behave as written, stop and send me the output (no `.env` contents): the check is meant to fail closed, so a surprise in the "ok" direction is the serious one.

## 5. Not yet done (later)

- A full script/style Content-Security-Policy (needs a browser test: the landing page has small inline scripts). Today Nginx sends `frame-ancestors`, `base-uri`, `form-action`, `object-src`, HSTS and the other headers.
- The TLS weak-cipher check could not run on the Windows OpenSSL: run it on the server (`docs/RUNBOOK.md`).
- Legal review and AWS network-scanning guidelines before any Deep scan or customer scanning at scale.

### Updating the Nginx site (only when a release says so)
`update.sh` does not change Nginx. When a release changes `nginx-cyberssn.conf` (for example the badge page at `/badge/`, 19 Dec 2026), run after `update.sh`:

    sudo bash /opt/cyberssn/deploy/ec2/nginx-update.sh

It needs the certificate (from `enable-https.sh`), keeps the old site file in `/root/`, and if the new file fails `nginx -t` it puts the old one back
without reloading, so the site keeps running as before.

## 6. Files in `deploy/ec2/`

`setup.sh` · `first-install.sh` · `update.sh` · `nginx-update.sh` · `backup.sh` · `enable-https.sh` · `egress.sh` · `verify-egress.sh` · `cyberssn.service` · `cyberssn-backup.service` / `.timer` · `cyberssn-egress-verify.service` / `.timer` · `nginx-http.conf` · `nginx-cyberssn.conf` · `.env.production.example`

## 7. Email records for cyberssn.com (Hostinger mail): your checklist

Mail for `support@cyberssn.com` lives at Hostinger. These records must exist **in the place where the domain's DNS is hosted** (hPanel → Domains → DNS / Nameservers shows where). **Copy the exact values from hPanel (Emails → your domain → DNS records / "Connect domain")**: the values below are the ones Hostinger's help pages give today ([manual setup](https://www.hostinger.com/support/8671319-set-up-a-domain-for-hostinger-email-manually/), [SPF](https://www.hostinger.com/support/1583673-what-is-the-spf-record-for-hostinger-email/), [DMARC](https://www.hostinger.com/support/8412851-how-to-add-a-dmarc-record-for-hostinger-email/)), but your panel is the source of truth. Changing the `A` record for the website must **not** remove any of them.

| ☐ | Type | Host | Value | Notes |
|---|---|---|---|---|
| ☐ | MX | `@` | `mx1.hostinger.com`, priority **5** | incoming mail |
| ☐ | MX | `@` | `mx2.hostinger.com`, priority **10** | backup |
| ☐ | TXT (SPF) | `@` | `v=spf1 include:_spf.mail.hostinger.com ~all` | **one** SPF record only: if another exists, merge the `include:` parts into it |
| ☐ | CNAME (DKIM) | `hostingermail-a._domainkey` | `hostingermail-a.dkim.mail.hostinger.com` | a CNAME, never a TXT. Enter only the short host name if your DNS adds the domain itself |
| ☐ | CNAME (DKIM) | `hostingermail-b._domainkey` | `hostingermail-b.dkim.mail.hostinger.com` | |
| ☐ | CNAME (DKIM) | `hostingermail-c._domainkey` | `hostingermail-c.dkim.mail.hostinger.com` | |
| ☐ | TXT (DMARC) | `_dmarc` | `v=DMARC1; p=none; rua=mailto:support@cyberssn.com` | start with `p=none` (only reports); move to `quarantine` after a few weeks of clean reports |
| ☐ | A | `@` | the Elastic IP | the website (step 5 above) |
| ☐ | Remove | `@` / `www` | any old Hostinger website-builder or parking `A`/`CNAME` | otherwise the site and the old page compete |

The app sends its emails through the same mailbox over SMTP (port 465, `NOTIFICATION_CHANNEL=smtp` and the `SMTP_` lines in `.env`; AWS slows outbound port 25, so use 465). Because it sends **as** `support@cyberssn.com` through Hostinger's servers, the SPF record above is enough: **no** AWS address goes in it.

### How to check them (PowerShell on your computer; nothing is changed)

```powershell
Resolve-DnsName cyberssn.com -Type MX                                    # expect mx1 (5) and mx2 (10) .hostinger.com
Resolve-DnsName cyberssn.com -Type TXT                                   # expect exactly ONE v=spf1 ... line
Resolve-DnsName hostingermail-a._domainkey.cyberssn.com -Type CNAME      # same for -b and -c
Resolve-DnsName _dmarc.cyberssn.com -Type TXT                            # expect v=DMARC1; p=none; ...
Resolve-DnsName cyberssn.com -Type A                                     # expect the Elastic IP
```

New records can take minutes to a few hours to show. Then the real test: send a mail from `support@cyberssn.com` to a Gmail address, open it, **Show original**, and look for `SPF: PASS`, `DKIM: PASS` and `DMARC: PASS`. Send one back and check it arrives. Do the same after the app sends its first alert email.
