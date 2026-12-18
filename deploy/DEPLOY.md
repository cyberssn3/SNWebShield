# Deploying Cyberssn on AWS EC2 (Ubuntu 24.04)

**Status: written, not yet run on a real server.** Nothing here has been tested on Linux. The first run on the instance is the test; stop at the first step that does not give the result written here and tell Claude what you saw (never paste `.env` contents, keys or passwords).

**Launch server decision (owner, 18 Dec 2026): AWS EC2.** **Deep scan stays OFF** (`DEEP_SCAN_ENABLED=false`, ZAP off) until the legal review is done and AWS's network-scanning guidelines have been reviewed (`ROADMAP.md` section 4, `CLAUDE.md`).

## 1. What you choose in the AWS console

| Item | Choice |
|---|---|
| Image (AMI) | **Ubuntu Server 24.04 LTS, 64-bit x86 (amd64)**. Not Arm/Graviton: the engine pins in `backend/app/data/engines.lock.json` are `linux_amd64`. |
| Instance type | **At least 2 vCPU and 8 GB RAM**: `t3.large` (2 vCPU / 8 GB) is the smallest that fits; `m6i.large` if the load is steady. ZAP, when it is ever switched on, needs the memory. |
| Disk | 40 GB gp3, **encrypted**. The database, evidence, engines and backups live on it. |
| Elastic IP | **Yes, one.** Allocate it and attach it to the instance. This is the scanner's public address (`SERVER_PUBLIC_IPS`, the /scanner/ page, customers' firewall allow-lists). Never use the changing public IP. |
| Security group (inbound) | **22 (SSH) only from your own IP, `/32`**. 80 and 443 from anywhere (`0.0.0.0/0` and `::/0`). Nothing else. Outbound: allow all (the scanner needs it). |
| Instance metadata | **IMDSv2 required** (`HttpTokens = required`) and **hop limit 1**. The app never needs it; the egress rules also block it from the service user. |
| Key pair | The one you create for SSH, kept on your computer. Never share it. |
| IAM role | **None.** The server needs no AWS permissions. |
| Backups off the machine | EBS snapshot schedule (Data Lifecycle Manager), daily, 14 kept. The database copies in `/var/backups/cyberssn` are on the same disk and do not replace this. |

DNS: an `A` record for `cyberssn.com` pointing to the Elastic IP, at wherever the domain's DNS is hosted. Leave the existing mail records (SPF, DKIM, DMARC) alone.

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

Run these on the instance after `ssh -i <your key> ubuntu@<Elastic IP>`.

1. **Get the kit onto the server.** From your computer: `scp -i <key> -r deploy/ec2 ubuntu@<Elastic IP>:~/ec2` (the repository is private, so the first copy comes from your computer).
2. **Base setup:** `sudo bash ~/ec2/setup.sh`. It creates the user `cyberssn`, folders, the firewall (ufw 22/80/443), fail2ban, SSH hardening (keys only, no root login), Python 3.12, Node 22, Nginx, certbot and nftables. Safe to run again. It holds no secrets.
3. **Deploy key (read-only access to the private repository):** `sudo -u cyberssn ssh-keygen -t ed25519 -N "" -f /var/lib/cyberssn/.ssh/id_ed25519`. Show the **public** half with `sudo cat /var/lib/cyberssn/.ssh/id_ed25519.pub`, and add it on GitHub: repository `cyberssn3/SNWebShield` → Settings → Deploy keys → Add (leave "Allow write access" **off**). The private half never leaves the server.
4. **First install:** `sudo bash ~/ec2/first-install.sh`. The first run clones the code and stops with the exact commands to create `backend/.env` from `.env.production.example`. Type the secrets there (the template's comments say how to create each key). Run the script again: it builds the app, upgrades the database, installs the service and starts it, and prints the API's health answer.
5. **HTTPS:** once the `A` record points at the Elastic IP: `sudo bash /opt/cyberssn/deploy/ec2/enable-https.sh cyberssn.com <your email>`. Then open `https://cyberssn.com/` (landing page), `/app/` (the app), `/scanner/` (About our scanner).
6. **Admin account:** `cd /opt/cyberssn/backend && sudo -u cyberssn HOME=/var/lib/cyberssn .venv/bin/python -m app.cli.create_admin` (it asks for the password; you type it).
7. **Set the scanner address:** put the Elastic IP in `SERVER_PUBLIC_IPS` in `.env`, then `sudo bash /opt/cyberssn/deploy/ec2/update.sh` (rebuilds the public pages with it).

Daily after that: `sudo bash /opt/cyberssn/deploy/ec2/update.sh` updates to the latest `main` with the same safety as `scripts/update-run.ps1` (stop, verified database backup, update, upgrade, start, health check, automatic way back). `backup.sh` runs daily by itself (`cyberssn-backup.timer`).

## 4. Engines (Nuclei, ZAP) on Linux: not switched on yet

- **Nuclei** has a Linux pin. To use it: install the pinned binary, run `sudo bash /opt/cyberssn/deploy/ec2/egress.sh` (the Linux egress rules), then `sudo bash /opt/cyberssn/deploy/ec2/verify-egress.sh`: it tests that the engine really cannot reach anything but this computer. Only then set `NUCLEI_ENABLED=true`. The engine's own self-test still decides whether it runs.
- **Open point 1, needs the owner's decision (security rule):** the app's Linux firewall check (`nuclei_selftest.firewall_rule_state`) runs `nft list ruleset` as the service user, who has no network-admin rights and must not get any. It cannot read the rules, so the engine would stay OFF. The kit therefore has a root-owned verifier (`verify-egress.sh`, every 30 seconds) that tests the block for real and writes `/run/cyberssn/egress-state`. Making the app's check read that file (and treat a missing or old file as "rule missing") is a small code change to the security check. It is **not made** until you approve it.
- **Open point 2:** ZAP's own Java has only a Windows pin. ZAP stays OFF on Linux until a Linux Java pin is added (a new pinned download: needs your approval).
- Both engines stay behind the per-scan egress proxy, whatever the OS.

## 5. Not yet done (later)

- A full script/style Content-Security-Policy (needs a browser test: the landing page has small inline scripts). Today Nginx sends `frame-ancestors`, `base-uri`, `form-action`, `object-src`, HSTS and the other headers.
- The TLS weak-cipher check could not run on the Windows OpenSSL: run it on the server (`docs/RUNBOOK.md`).
- Legal review and AWS network-scanning guidelines before any Deep scan or customer scanning at scale.

## 6. Files in `deploy/ec2/`

`setup.sh` · `first-install.sh` · `update.sh` · `backup.sh` · `enable-https.sh` · `egress.sh` · `verify-egress.sh` · `cyberssn.service` · `cyberssn-backup.service` / `.timer` · `cyberssn-egress-verify.service` / `.timer` · `nginx-http.conf` · `nginx-cyberssn.conf` · `.env.production.example`
