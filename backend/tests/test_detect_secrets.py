"""Secrets in public scripts and more exposed files: found by pattern, never stored, never from other websites, never "clean" when not read."""
import asyncio
from types import SimpleNamespace

import pytest

from app.services import detect_exposed, detect_secrets, engine_config, recheck
from app.services.detect_exposed import Response

# Values are put together here so that this file itself contains nothing that looks like a real key.
REAL = {
    "js-secret-aws-secret": 'var cfg={aws_secret_access_key:"' + "wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "q3d5Wk9aB2" + '"}',
    "js-secret-aws-access-key-id": 'id="' + "AKIA" + "Q3D5WK9AB2CXY7ZE" + '"',
    "js-secret-stripe-secret": 'k="' + "sk_" + "live_" + "q3d5Wk9aB2cXy7ZeR1tUvW8n" + '"',
    "js-secret-github-token": 't="' + "ghp_" + "q3d5Wk9aB2cXy7ZeR1tUvW8nQ4mLp6Hs2dFg" + '"',
    "js-secret-slack-token": 't="' + "xoxb-" + "938475610293-q3d5Wk9aB2cXy7ZeR1tU" + '"',
    "js-secret-slack-webhook": "https://hooks." + "slack.com/services/" + "T01ABCDEF/B02ABCDEF/q3d5Wk9aB2cXy7ZeR1tUvW8n",
    "js-secret-private-key": "-----BEGIN " + "RSA PRIVATE KEY-----\\n" + "MIIEowIBAAKCAQEAq3d5Wk9aB2cXy7ZeR1tUvW8nQ4mLp6Hs2dFgJ7kLzXc9Vb3Nm1Qw5Er7Ty9Ui" + "\\n-----END",
    "js-secret-sendgrid-key": "SG." + "q3d5Wk9aB2cXy7ZeR1tUvW" + "." + "q3d5Wk9aB2cXy7ZeR1tUvW8nQ4mLp6Hs2dFgJ7kLzXc",
    "js-secret-mailgun-key": 'mailgunKey:"' + "key-" + "9f3a7c1e5b2d8046fa91c37e5d20b8a4" + '"',
    "js-secret-telegram-bot-token": 'bot="' + "938475610" + ":AA" + "q3d5Wk9aB2cXy7ZeR1tUvW8nQ4mLp6HsA" + '"',
    "js-secret-npm-token": 't="' + "npm_" + "q3d5Wk9aB2cXy7ZeR1tUvW8nQ4mLp6Hs2dFg" + '"',
    "js-secret-shopify-token": 't="' + "shpat_" + "9f3a7c1e5b2d8046fa91c37e5d20b8a4" + '"',
    "js-secret-openai-key": 'k="' + "sk-proj-" + "q3d5Wk9aB2cXy7ZeR1tUvW8nQ4mLp6Hs2dFgJ7kLzXc9Vb3Nm1Qw" + '"',
    "js-secret-anthropic-key": 'k="' + "sk-ant-" + "api03-q3d5Wk9aB2cXy7ZeR1tUvW8nQ4mLp6Hs2dFg" + '"',
    "js-secret-database-url": 'u="' + "postgres://" + "appuser:Zq8vR2mLx@db.internal-host.net" + '"',
    "js-secret-google-api-key": 'key:"' + "AIza" + "SyQ3d5Wk9aB2cXy7ZeR1tUvW8nQ4mLp6Hs2" + '"',
}


@pytest.mark.parametrize("signature", sorted(REAL))
def test_each_kind_of_secret_is_found_and_the_value_is_never_returned(signature):
    found = detect_secrets.scan_text("var a=1;" + REAL[signature] + ";var b=2;")
    assert signature in found, found
    assert all(len(d) == 10 for d in found[signature])
    value_part = REAL[signature][-14:]
    assert value_part not in repr(found)


def test_every_pattern_has_a_rule_with_a_severity_title_and_fix():
    assert set(detect_secrets.RULES) == {detect_secrets.SIGNATURE_PREFIX + p[0] for p in detect_secrets.PATTERNS}
    for severity, title, why, how in detect_secrets.RULES.values():
        assert severity in ("critical", "high", "medium", "low") and title and why and how


def test_documentation_placeholders_and_repeated_characters_are_ignored():
    text = ('"AKIAIOSFODNN7' + 'EXAMPLE" ' + 'postgres://user:password@localhost/app ' + 'mysql://root:secret@127.0.0.1/db ' +
            'k="' + 'sk_' + 'live_' + 'x' * 24 + '" ' + 'k="YOUR_KEY_HERE" token="' + "ghp_" + "a" * 36 + '"')
    assert detect_secrets.scan_text(text) == {}


def test_a_private_key_header_without_a_key_body_is_not_a_finding():
    assert detect_secrets.scan_text("-----BEGIN " + "RSA PRIVATE KEY-----") == {}
    assert detect_secrets.scan_text("if(a.indexOf('-----BEGIN " + "PRIVATE KEY-----')>-1){}") == {}


def test_the_same_secret_twice_is_one_fingerprint_and_empty_text_finds_nothing():
    text = REAL["js-secret-github-token"] + REAL["js-secret-github-token"]
    assert len(detect_secrets.scan_text(text)["js-secret-github-token"]) == 1
    assert detect_secrets.scan_text("") == {} and detect_secrets.scan_text(None) == {}


# --- which scripts are read ---------------------------------------------------------------------------------------------------------------

def test_only_scripts_of_the_same_website_are_read():
    html = ('<script src="/static/app.js"></script><script src="js/main.js?v=3"></script><script src="https://example.com/a.js"></script>'
            '<script src="//www.example.com/b.js"></script><script src="https://cdn.other.net/x.js"></script><script src="https://example.com.evil.net/y.js"></script>'
            '<script src="https://user@example.com/z.js"></script><script src="data:text/javascript,alert(1)"></script><script src="javascript:alert(1)"></script>'
            '<script src="/static/app.js"></script><script>inline()</script>')
    paths, other = detect_secrets.script_paths([html], "example.com")
    assert paths == ["/static/app.js", "/js/main.js?v=3", "/a.js", "/b.js"]
    assert other == 5


def test_odd_addresses_are_refused_not_fetched():
    for bad in ("", " ", "/a b.js", "/a\r\nb.js", "/a\\b.js", "x" * 400, "ftp://example.com/a.js", "blob:abc", "//"):
        assert detect_secrets.same_site_path(bad, "example.com") is None, bad


def fetcher(files, calls=None):
    async def fetch(path):
        if calls is not None:
            calls.append(path)
        item = files.get(path)
        return None if item is None else (item if isinstance(item, Response) else Response(200, {}, item.encode()))
    return fetch


def run(coro):
    return asyncio.run(coro)


def test_a_secret_in_a_script_and_in_the_page_is_reported_with_the_path_and_no_value():
    html = '<script src="/app.js"></script><script>' + REAL["js-secret-stripe-secret"] + "</script>"
    calls = []
    result = run(detect_secrets.check_scripts(fetcher({"/app.js": "x=1;" + REAL["js-secret-github-token"]}, calls), [html], "example.com"))
    keys = {(o["key"], o["data"]["signature"]) for o in result.observations}
    assert keys == {("/", "js-secret-stripe-secret"), ("/app.js", "js-secret-github-token")}
    assert calls == ["/app.js"] and result.checked == 1 and result.not_read == []
    for observation in result.observations:
        assert "sk_live" not in repr(observation) and "ghp_" not in repr(observation) and observation["data"]["count"] == 1


def test_a_script_on_another_website_is_never_requested():
    calls = []
    result = run(detect_secrets.check_scripts(fetcher({}, calls), ['<script src="https://cdn.other.net/x.js"></script>'], "example.com"))
    assert calls == [] and result.other_sites == 1 and result.observations == [] and result.not_read == []


def test_a_script_we_could_not_read_is_listed_as_not_read_never_as_clean():
    html = '<script src="/a.js"></script><script src="/b.js"></script><script src="/c.js"></script>'
    files = {"/a.js": Response(403, {}, b"forbidden"), "/b.js": Response(503, {}, b"down"), "/c.js": Response(404, {}, b"no")}
    result = run(detect_secrets.check_scripts(fetcher(files), [html], "example.com"))
    assert result.checked == 0 and sorted(result.not_read) == ["/a.js", "/b.js", "/c.js"] and result.observations == []
    assert run(detect_secrets.check_scripts(fetcher({}), [html], "example.com")).not_read == ["/a.js", "/b.js", "/c.js"]


def test_more_scripts_than_the_limit_are_said_not_skipped_silently():
    html = "".join(f'<script src="/s{i}.js"></script>' for i in range(detect_secrets.MAX_SCRIPTS + 3))
    calls = []
    result = run(detect_secrets.check_scripts(fetcher({f"/s{i}.js": "1" for i in range(30)}, calls), [html], "example.com"))
    assert len(calls) == detect_secrets.MAX_SCRIPTS and len(result.not_read) == 3


def test_the_scan_guard_stops_a_script_read():
    from app.services.scan_guard import ScanStopped

    class Guard:
        def check(self):
            raise ScanStopped("website_removed")
    with pytest.raises(ScanStopped):
        run(detect_secrets.check_scripts(fetcher({"/a.js": "1"}), ['<script src="/a.js"></script>'], "example.com", guard=Guard()))


def test_a_finding_explains_it_and_never_carries_the_value():
    rows = [{"key": "/app.js", "status": "exposed", "data": {"kind": "exposed_file", "signature": "js-secret-github-token", "http_status": 200, "count": 2, "fingerprints": ["abc"]}},
            {"key": "/", "status": "exposed", "data": {"kind": "exposed_file", "signature": "js-secret-google-api-key", "http_status": 200, "count": 1}}]
    found = engine_config.exposed_findings("example.com", rows)
    assert [f.severity for f in found] == ["critical", "low"]
    assert found[0].check_id == "exposed:js-secret-github-token:/app.js" and found[0].confidence == "confirmed"
    assert "2 found in /app.js" in found[0].evidence and "not stored" in found[0].evidence and "page itself" in found[1].evidence


# --- more exposed files -----------------------------------------------------------------------------------------------------------------------

def matcher(path):
    return next(m for p, _, _, m in detect_exposed.CHECKS if p == path)


def resp(body, status=200, content_type="application/octet-stream"):
    return Response(status, {"content-type": [content_type]}, body if isinstance(body, bytes) else body.encode())


def test_new_exposed_files_are_confirmed_by_their_contents_not_by_a_200():
    assert matcher("/.git/config")(resp("[core]\n\trepositoryformatversion = 0\n"), None)
    assert matcher("/.svn/wc.db")(resp(b"SQLite format 3\x00rest"), None)
    assert matcher("/.htpasswd")(resp("admin:$apr1$abc$def\n"), None)
    assert matcher("/config.php.bak")(resp("<?php\n$db_password = 'hunter22xyz';\n"), None)
    assert matcher("/dump.sql")(resp("-- MySQL dump 10.13\nCREATE TABLE `t` (id int);"), None)
    assert matcher("/backup.tar.gz")(resp(b"\x1f\x8b\x08\x00data"), None)
    assert matcher("/.aws/credentials")(resp("[default]\naws_access_key_id = X\n"), None)
    assert matcher("/.npmrc")(resp("//registry.npmjs.org/:_authToken=abc"), None)
    assert matcher("/id_rsa")(resp("-----BEGIN " + "OPENSSH PRIVATE KEY-----\nabc"), None)
    assert matcher("/.env.local")(resp("A=1\nB=2\n", content_type="text/plain"), None)


def test_a_site_that_answers_200_to_everything_does_not_trigger_the_new_file_checks():
    page = resp("<html><title>Not found</title><body>Sorry</body></html>", content_type="text/html")
    for path, _, _, check in detect_exposed.CHECKS:
        if path in ("/", "/uploads/", "/images/", "/backup/", "/backups/", "/files/"):
            continue
        if check.__name__ in ("_login_form", "_dir_listing"):
            continue
        assert not check(page, {"status": 200, "hash": "x", "has_password": False}), path
    assert not matcher("/.git/config")(resp("[core]", status=404), None)
    assert not matcher("/dump.sql")(resp("<html>CREATE TABLE</html>", content_type="text/html"), None)


def test_every_exposed_signature_has_a_rule():
    from app.data.severity_rules import EXPOSED_RULES
    assert {sig for _, _, sig, _ in detect_exposed.CHECKS} <= set(EXPOSED_RULES)


# --- recheck ----------------------------------------------------------------------------------------------------------------------------------

def state_for(fetch_result, pages=()):
    async def fetch(path):
        return fetch_result
    pacer = SimpleNamespace(wrap=lambda f: f, tripped=False)
    probes = [SimpleNamespace(web=SimpleNamespace(status=200, body=b)) for b in pages]
    return SimpleNamespace(pacer=pacer, probes=probes, recheck=None), fetch


def outcome(monkeypatch, fetch_result, path="/app.js", signature="js-secret-github-token", pages=()):
    state, fetch = state_for(fetch_result, pages)
    monkeypatch.setattr(detect_exposed, "make_fetcher", lambda *a, **k: fetch)
    run(recheck._recheck_script_secret(None, state, ("1.2.3.4", 443, True, "example.com"), signature, path, None))
    return state.recheck["outcome"]


def test_recheck_present_absent_and_could_not_check(monkeypatch):
    secret = "x=1;" + REAL["js-secret-github-token"]
    assert outcome(monkeypatch, Response(200, {}, secret.encode())) == "present"
    assert outcome(monkeypatch, Response(200, {}, b"x=1;")) == "absent"
    assert outcome(monkeypatch, Response(404, {}, b"")) == "absent"
    assert outcome(monkeypatch, None) == "could_not_check"
    assert outcome(monkeypatch, Response(403, {}, b"no")) == "could_not_check"
    assert outcome(monkeypatch, Response(503, {}, b"down")) == "could_not_check"
    assert outcome(monkeypatch, Response(200, {}, b"a" * detect_secrets.SCRIPT_LIMIT)) == "could_not_check"
    assert outcome(monkeypatch, None, path="/", pages=()) == "could_not_check"
    assert outcome(monkeypatch, None, path="/", pages=("<p>clean</p>",)) == "absent"
    assert outcome(monkeypatch, None, path="/", pages=("<script>" + REAL["js-secret-github-token"] + "</script>",)) == "present"


@pytest.fixture
def client():
    from fastapi.testclient import TestClient

    from app.main import app
    with TestClient(app) as test_client:
        yield test_client


# --- a whole scan -------------------------------------------------------------------------------------------------------------------------

def test_a_whole_scan_finds_a_key_in_the_sites_script_and_never_stores_it(client, monkeypatch):
    from netfixtures import BackgroundServer, http_handler
    from test_identify_pipeline import fake_databases
    from test_robustness_report import scan_site

    fake_databases(monkeypatch)
    key = REAL["js-secret-stripe-secret"]
    page = (200, {"Content-Type": "text/html"}, b'<html><script src="/app.js"></script><script src="https://cdn.other.net/x.js"></script></html>')
    script = (200, {"Content-Type": "application/javascript"}, ("var a=1;" + key).encode())
    with BackgroundServer(http_handler({"/": page, "/app.js": script})) as web_server:
        status, body, *_ = scan_site(client, monkeypatch, [web_server.port])
        seen = [r for r in web_server.requests]
    assert status == "completed"
    secret = [f for f in body["findings"] if f["check_id"] == "exposed:js-secret-stripe-secret:/app.js"]
    assert len(secret) == 1 and secret[0]["severity"] == "critical" and secret[0]["confidence"] == "confirmed"
    assert "sk_" + "live_" not in repr(body)
    assert body["scan"]["result"]["steps"]["exposed"]["scripts_read"] == 1 and body["scan"]["result"]["steps"]["exposed"]["scripts_other_sites"] == 1
    assert not any(b"cdn.other.net" in r.split(b"\r\n")[0] for r in seen)
