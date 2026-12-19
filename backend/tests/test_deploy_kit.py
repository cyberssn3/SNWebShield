"""Static checks of the AWS EC2 deployment kit (deploy/). Nothing here runs on Linux: the scripts are only read, and checked with `bash -n` when bash exists."""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from app.core.config import Settings
from app.services import nuclei_selftest, zap_selftest

KIT = Path(__file__).resolve().parents[2] / "deploy" / "ec2"


def text(name: str) -> str:
    return (KIT / name).read_text(encoding="utf-8")


def test_the_production_template_has_deep_scan_billing_and_the_engines_off_and_only_placeholders():
    lines = [l for l in text(".env.production.example").splitlines() if re.match(r"^[A-Z_]+=", l)]
    values = {l.split("=", 1)[0]: l.split("=", 1)[1] for l in lines}
    assert values["ENVIRONMENT"] == "production"
    for off in ("DEEP_SCAN_ENABLED", "BILLING_ENABLED", "ZAP_ENABLED", "ZAP_ACTIVE_ENABLED", "NUCLEI_ENABLED"):
        assert values[off] == "false", off
    assert values["JWT_SECRET_KEY"] == "CHANGE_ME"
    for secret in ("MFA_ENCRYPTION_KEY", "WEBHOOK_ENCRYPTION_KEY"):
        assert values[secret] == "", secret          # the key tools refuse to replace a value that is already there, so these start empty
    assert "\r" not in text(".env.production.example")
    assert not re.search(r"(rzp_|AKIA[0-9A-Z]{12}|BEGIN [A-Z ]*PRIVATE KEY|password\s*=\s*(?!CHANGE_ME)\S)", text(".env.production.example"), re.I)


def test_every_setting_in_the_production_template_is_a_real_setting():
    names = {n.upper() for n in Settings.model_fields}
    for line in text(".env.production.example").splitlines():
        found = re.match(r"^#?\s*([A-Z][A-Z_]+)=", line)
        if found and found.group(1) != "ENVIRONMENT":
            assert found.group(1) in names, found.group(1)


def test_the_service_runs_the_supervisor_as_the_service_user_and_keeps_the_set_group_id_bit_working():
    unit = text("cyberssn.service")
    assert "User=cyberssn" in unit and "-m app.cli.supervisor" in unit
    assert not re.search(r"^NoNewPrivileges=true", unit, re.M)       # it would switch off the group the engine egress rules rely on
    assert "ProtectSystem=strict" in unit and "CapabilityBoundingSet=\n" in unit


def test_the_egress_rules_carry_the_names_the_app_looks_for_and_only_allow_loopback_for_the_engines():
    rules = text("egress.sh")
    assert nuclei_selftest.LINUX_MARKER in rules and zap_selftest.LINUX_MARKER in rules
    for engine in ("nuclei", "zap"):
        assert f'meta skgid cyberssn-{engine} oifname "lo" accept' in rules
        assert f'meta skgid cyberssn-{engine} reject comment "snwebshield-{engine}-egress"' in rules
    assert "169.254.169.254" in rules


def test_the_verifier_reports_a_missing_engine_or_rule_as_a_failure_never_as_ok():
    script = text("verify-egress.sh")
    for reason in ("not_installed", "rule_missing", "direct_access_not_blocked", "file_not_root_owned_setgid", "no_group"):
        assert f'result="fail {reason}"' in script, reason
    assert script.count('result="ok active"') == 1      # the default is overwritten by every failing branch


def test_nginx_sends_security_headers_passes_one_forwarded_address_and_serves_the_three_areas():
    conf = text("nginx-cyberssn.conf")
    for header in ("Strict-Transport-Security", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Content-Security-Policy", "Permissions-Policy"):
        assert header in conf, header
    assert "proxy_set_header X-Forwarded-For $remote_addr;" in conf and "proxy_add_x_forwarded_for" not in conf     # a visitor cannot forge it
    assert "location /api/" in conf and "location /app/" in conf and "proxy_pass http://127.0.0.1:8000;" in conf
    assert "TLSv1.2 TLSv1.3" in conf and "ssl_protocols TLSv1 " not in conf


def test_the_update_script_backs_up_before_changing_anything_and_has_a_way_back():
    script = text("update.sh")
    assert script.index("db_guard.py\" backup") < script.index("checkout \"$TARGET\"")
    assert "db_guard.py\" restore" in script and "UPDATE FAILED AND SO DID THE WAY BACK" in script
    assert "-ge 2097152" in script and "status --porcelain" in script       # 2 GB free, no hand-edited files


def test_the_kit_fits_a_4_gb_server_one_scan_a_swap_file_a_memory_check_and_no_zap():
    env = text(".env.production.example")
    assert "SCAN_MAX_CONCURRENT=1" in env and re.search(r"^SCAN_MIN_FREE_MEMORY_MB=[1-9]\d+$", env, re.M) and "SERVER_PUBLIC_IPS=52.65.117.137" in env
    setup = text("setup.sh")
    assert "fallocate -l 4G" in setup and "vm.swappiness=10" in setup and "/etc/fstab" in setup and 'grep -q "^${SWAPFILE} " /etc/fstab ||' in setup
    assert "swapon --show=NAME --noheadings | grep -qx" in setup          # a second run does not add a second swap file


def test_setup_accepts_ubuntu_24_04_and_26_04_and_picks_python_3_12_else_3_14_and_first_install_uses_that_choice():
    setup = text("setup.sh")
    assert '"24.04"' in setup and '"26.04"' in setup and "for candidate in 3.12 3.14" in setup and "/etc/cyberssn/python" in setup
    assert "python3-systemd" in setup and "backend = systemd" in setup          # fail2ban reads the journal on these releases
    assert all(k in text("first-install.sh") for k in ("JWT_SECRET_KEY", "MFA_ENCRYPTION_KEY", "WEBHOOK_ENCRYPTION_KEY"))      # refuses to install with a secret missing
    assert "python3.12 -m venv" not in text("first-install.sh") and "/etc/cyberssn/python" in text("first-install.sh")
    runner = text("test-on-server.sh")
    assert "SCAN_MIN_FREE_MEMORY_MB=0" in runner and "SCAN_MAX_CONCURRENT=3" in runner and "-p no:cacheprovider" in runner and "nohup" in runner


def test_first_install_clones_into_the_folder_setup_made_for_the_service_user_and_does_not_remove_it():
    assert 'install -d -o "${APP_USER}" -g "${APP_USER}" -m 0755 "${APP_DIR}"' in text("setup.sh")      # /opt is root's: only this folder is the service user's
    assert "rmdir" not in text("first-install.sh")                                                    # removing it would make the clone fail with "permission denied"


def test_https_setup_keeps_an_existing_certificate_moves_its_renewal_to_webroot_refuses_a_competing_site_and_tests_renewal():
    script = text("enable-https.sh")
    assert "certbot reconfigure" in script and "--authenticator webroot" in script and "--installer None" in script
    assert "Another Nginx site answers for" in script and script.index("Another Nginx site answers for") < script.index("ln -sf")
    assert "certbot renew --dry-run" in script and 'certbot certonly --webroot -w /var/www/certbot -d "$DOMAIN" -d "www.$DOMAIN"' in script
    assert "www.__DOMAIN__" in text("nginx-http.conf") and "return 301 https://__DOMAIN__$request_uri;" in text("nginx-cyberssn.conf")


def test_every_nginx_location_that_sets_headers_sets_all_of_them():
    conf = text("nginx-cyberssn.conf")      # a header set inside a location replaces the ones set above it, so each page location repeats the full list
    for name in ("location /app/", "location / {"):
        block = conf[conf.index(name):]
        block = block[:block.index("try_files")]
        for header in ("Strict-Transport-Security", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Content-Security-Policy", "Permissions-Policy", "Cross-Origin-Opener-Policy"):
            assert header in block, (name, header)


def test_the_scripts_use_unix_line_endings_so_they_can_be_copied_to_the_server_as_they_are():
    for path in list(KIT.glob("*.sh")) + list(KIT.glob("*.service")) + list(KIT.glob("*.timer")) + list(KIT.glob("*.conf")):
        assert b"\r" not in path.read_bytes(), path.name


def test_setup_opens_only_22_80_443_and_holds_no_secret():
    script = text("setup.sh")
    assert re.findall(r"ufw allow (\d+)/tcp", script) == ["22", "80", "443"]
    assert "ufw default deny incoming" in script and "PasswordAuthentication no" in script and "PermitRootLogin no" in script
    for name in ("setup.sh", "first-install.sh", "update.sh", "nginx-update.sh", "backup.sh", "enable-https.sh", "egress.sh", "verify-egress.sh", ".env.production.example", "DEPLOY.md"):
        body = (KIT / name).read_text(encoding="utf-8") if name != "DEPLOY.md" else (KIT.parent / name).read_text(encoding="utf-8")
        assert not re.search(r"(AKIA[0-9A-Z]{12}|BEGIN [A-Z ]*PRIVATE KEY|ghp_[A-Za-z0-9]{20})", body), name


def _working_bash() -> bool:      # on Windows, "bash" can be the Windows Subsystem for Linux stub, which is not a usable shell
    try:
        return bool(shutil.which("bash")) and subprocess.run(["bash", "-c", "echo ok"], capture_output=True, timeout=20).stdout.strip() == b"ok"
    except (OSError, subprocess.SubprocessError):
        return False


@pytest.mark.skipif(not _working_bash(), reason="needs a working bash")
@pytest.mark.parametrize("name", ["setup.sh", "first-install.sh", "update.sh", "backup.sh", "enable-https.sh", "egress.sh", "verify-egress.sh", "test-on-server.sh", "nginx-update.sh"])
def test_every_script_is_valid_bash(name):
    assert subprocess.run(["bash", "-n", str(KIT / name)], capture_output=True, timeout=30).returncode == 0


def test_the_public_badge_page_and_image_go_to_the_api_with_their_own_tighter_limit():
    conf = text("nginx-cyberssn.conf")
    assert "limit_req_zone $binary_remote_addr zone=cyberssn_badge:10m rate=5r/s;" in conf
    for name in ("location /badge/ {", "location /api/v1/badge/ {"):
        block = conf[conf.index(name):]
        block = block[:block.index("\n    }")]
        assert "limit_req zone=cyberssn_badge" in block and "limit_req_status 429;" in block, name
        assert "proxy_pass http://127.0.0.1:8000;" in block and "proxy_set_header X-Forwarded-For $remote_addr;" in block, name
        assert "add_header" not in block, name       # no header set here, so the server's full list applies
    page = conf[conf.index("location /badge/ {"):]
    assert "limit_except GET { deny all; }" in page[:page.index("proxy_pass")]


def test_the_nginx_update_script_needs_the_certificate_keeps_the_old_file_and_puts_it_back_on_a_failed_test():
    script = text("nginx-update.sh")
    assert "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" in script and 'cp -p "$SITE" "$SAVED"' in script
    good, bad = script.index("if nginx -t"), script.index("\nelse")
    assert "systemctl reload nginx" in script[good:bad] and 'cp -p "$SAVED" "$SITE"' in script[bad:] and "reload" not in script[bad:].split("fi")[0].replace("NOT reloaded", "")

