"""Logged-in scanning (session cookie only): the cookie is encrypted, never logged, deleted when the scan ends or by the crash-safety sweep;
GET only, never a logout/delete/settings/payment-like URL, never another host; a session that does not work is never "clean"."""
import asyncio
import uuid
from datetime import timedelta

import pytest
from pydantic import SecretStr
from sqlalchemy import select

from app.core.config import settings
from app.core.time import utc_now
from app.db.session import SessionLocal
from app.models.scan import Scan, ScanLoginCookie
from app.services import logged_in
from app.services.detect_exposed import Response
from test_monitor import add_scan, client, verified_site  # noqa: F401 - client is a fixture

COOKIE = "sessionid=AbC123-very-secret-value_xyz"
SECRET = "AbC123-very-secret-value_xyz"


# ---- the exclusion list ----

@pytest.mark.parametrize("path", [
    "/logout", "/user/logout", "/log-out", "/signout", "/sign_out?next=/", "/account/delete", "/posts/12/delete", "/item/5/remove",
    "/settings", "/user/settings/email", "/my-account", "/account", "/profile/edit", "/password", "/change-password", "/reset?u=1",
    "/billing", "/checkout", "/cart/add?id=3", "/payment/methods", "/orders/9/cancel", "/subscription", "/invoice/77.pdf",
    "/admin", "/wp-admin/", "/wp-admin/post.php", "/2fa/disable", "/api-keys", "/unsubscribe?t=x", "/page?action=edit", "/x?do=save",
    "/x?_method=DELETE", "/team/invite", "/data/export", "/users/4/ban", "/LOGOUT", "/Account/Settings",
])
def test_urls_that_could_change_something_are_never_opened(path):
    assert logged_in.excluded(path), path


@pytest.mark.parametrize("path", ["/", "/dashboard", "/reports/2026", "/projects?page=2", "/accounting-news", "/help/faq", "/docs/getting-started",
                                  "/settlement-terms-blog", "/news?sort=new"])
def test_ordinary_pages_are_allowed(path):
    assert not logged_in.excluded(path), path


def test_links_keep_only_same_host_pages_and_drop_excluded_files_and_other_hosts():
    page = """<a href="/dashboard">d</a><a href='reports/1'>r</a><a href=/logout>out</a><a href="https://example.org/x">other</a>
    <a href="https://shop.example.com/a">sub</a><a href="//evil.test/p">proto</a><a href="/files/a.pdf">pdf</a><a href="mailto:a@b">m</a>
    <a href="/dashboard#top">same</a><a href="/user/5/delete">del</a><a href="https://u:p@shop.example.com/x">creds</a>
    <a href="/search?q=a&amp;page=2">q</a><a href="javascript:alert(1)">js</a>"""
    assert logged_in.links(page, "/app/home", "shop.example.com") == ["/dashboard", "/app/reports/1", "/a", "/search?q=a&page=2"]
    assert logged_in.count_excluded(page, "/", "shop.example.com") == 2


# ---- the cookie: parsing, encryption, never repeated ----

def test_one_cookie_is_accepted_as_name_value():
    assert logged_in.parse_cookie(COOKIE) == ("sessionid", SECRET)
    assert logged_in.parse_cookie("Cookie: sid=abc") == ("sid", "abc")
    assert logged_in.parse_cookie('  token="q1w2"  ') == ("token", "q1w2")


@pytest.mark.parametrize("text", ["", "novalue", "a=b; c=d", "a=b\r\nX-Evil: 1", "bad name=x", "a=has space", "a=" + "x" * 5000, "=x", "a=b,c"])
def test_anything_else_is_refused_and_the_error_never_repeats_it(text):
    with pytest.raises(logged_in.CookieError) as error:
        logged_in.parse_cookie(text)
    if len(text) > 4:
        assert text.strip() not in str(error.value)


def test_the_cookie_is_stored_only_encrypted():
    sealed = logged_in.encrypt("sessionid", SECRET)
    assert SECRET not in sealed and "sessionid" not in sealed
    assert logged_in.decrypt(sealed) == ("sessionid", SECRET)


def test_without_the_key_the_feature_is_off_even_when_the_setting_is_on(monkeypatch):
    monkeypatch.setattr(settings, "logged_in_scan_enabled", True)
    assert logged_in.enabled()
    monkeypatch.setattr(settings, "login_cookie_encryption_key", SecretStr(""))
    assert not logged_in.enabled()
    with pytest.raises(logged_in.KeyProblem):
        logged_in.encrypt("a", "b")


def test_the_feature_is_off_by_default():
    assert settings.logged_in_scan_enabled is False
    assert not logged_in.enabled()


# ---- storage, deletion and the crash-safety sweep ----

def _scan_with_cookie(client, status="queued", age_seconds=0):
    owner, _, _, site, _ = verified_site(client)
    when = utc_now() - timedelta(seconds=age_seconds)
    scan_id = add_scan(site, owner, when=when, status=status)
    with SessionLocal() as db:
        scan = db.get(Scan, scan_id)
        logged_in.save(db, scan, owner, "sessionid", SECRET)
        db.flush()
        db.query(ScanLoginCookie).filter_by(scan_id=scan_id).update({"created_at": when})
        db.commit()
    return scan_id


def test_forget_deletes_the_row_and_load_then_finds_nothing(client):
    scan_id = _scan_with_cookie(client)
    with SessionLocal() as db:
        assert logged_in.load(db, scan_id) == ("sessionid", SECRET)
        row = db.scalar(select(ScanLoginCookie).where(ScanLoginCookie.scan_id == scan_id))
        assert SECRET not in row.sealed
        assert logged_in.forget(db, scan_id) == 1
        db.commit()
        assert logged_in.load(db, scan_id) is None and logged_in.forget(db, scan_id) == 0


def test_the_sweep_deletes_rows_older_than_the_longest_scan_and_rows_of_ended_scans(client):
    fresh = _scan_with_cookie(client, status="queued", age_seconds=60)
    old = _scan_with_cookie(client, status="running", age_seconds=logged_in.keep_seconds() + 5)
    ended = _scan_with_cookie(client, status="completed", age_seconds=60)
    stopped = _scan_with_cookie(client, status="incomplete", age_seconds=60)
    with SessionLocal() as db:
        removed = logged_in.sweep(db)
        assert removed >= 3
        left = set(db.scalars(select(ScanLoginCookie.scan_id)))
    assert fresh in left and not {old, ended, stopped} & left


def test_the_sweep_runs_in_the_monitor():
    from app.services import monitor_role
    names = {name for name, *_ in monitor_role.JOBS}
    assert "login_cookie_sweep" in names
    seconds = next(s for name, s, *_ in monitor_role.JOBS if name == "login_cookie_sweep")
    assert seconds <= 300


def test_keep_seconds_covers_the_longest_scan_plus_a_margin():
    assert logged_in.keep_seconds() == max(settings.scan_time_limit_seconds, settings.scan_full_time_limit_seconds) + logged_in.MARGIN_SECONDS


# ---- the session check and the visit ----

def page(status=200, body="<html>hi</html>", **headers):
    return Response(status, {"content-type": "text/html", **headers}, body.encode())


def test_a_session_that_does_not_work_is_never_clean():
    assert logged_in.session_problem(None) == "no_answer"
    assert logged_in.session_problem(page(401)) == "refused"
    assert logged_in.session_problem(page(403)) == "refused"
    assert logged_in.session_problem(page(302, location="/login?next=/")) == "sent_to_login"
    assert logged_in.session_problem(page(302, location="https://other.example/")) == "redirected"
    assert logged_in.session_problem(page(200, '<form><input type="password" name="p"></form>')) == "login_page"
    assert logged_in.session_problem(page(500)) == "error_page"
    assert logged_in.session_problem(page(200, "<a href='/x'>x</a>")) is None
    public = "<html>Welcome <b>visitor</b> 12:01 nonce=ab12cd34ef</html>"
    assert logged_in.session_problem(page(200, "<html>Welcome <b>visitor</b> 12:07 nonce=ff99aa00bb</html>"), logged_out=public) == "same_as_logged_out"
    assert logged_in.session_problem(page(200, "<a href='/login'>Log in</a>"), domain="a.example") == "looks_logged_out"
    assert logged_in.session_problem(page(200, "<a href='/login'>x</a><a href='/logout'>out</a>"), domain="a.example") is None


def run(coro):
    return asyncio.run(coro)


def test_visit_reads_same_host_pages_breadth_first_and_never_asks_for_an_excluded_one():
    site = {"/": page(body='<a href="/a">a</a><a href="/logout">o</a><a href="/b">b</a>'),
            "/a": page(body='<a href="/c">c</a><a href="/settings">s</a>'), "/b": page(body="b"), "/c": page(body="c")}
    asked = []

    async def fetch(path):
        asked.append(path)
        return site.get(path, page(404))
    result = run(logged_in.visit(fetch, "shop.example.com"))
    assert list(result.pages) == ["/", "/a", "/b", "/c"]
    assert asked == ["/", "/a", "/b", "/c"]
    assert result.problem is None and result.stopped_session is None


def test_visit_stops_at_the_page_limit():
    async def fetch(path):
        n = int(path.strip("/") or 0)
        return page(body=f'<a href="/{n + 1}">next</a><a href="/{n + 2}">n2</a>')
    result = run(logged_in.visit(fetch, "shop.example.com", max_pages=5))
    assert len(result.pages) == 5


def test_visit_reports_a_dead_session_on_the_start_page_and_reads_nothing_more():
    asked = []

    async def fetch(path):
        asked.append(path)
        return page(302, location="/login")
    result = run(logged_in.visit(fetch, "shop.example.com"))
    assert result.problem == "sent_to_login" and result.pages == {} and asked == ["/"]


def test_visit_stops_when_the_session_ends_part_way():
    site = {"/": page(body='<a href="/a">a</a><a href="/b">b</a>'), "/a": page(401), "/b": page(body="b")}

    async def fetch(path):
        return site[path]
    result = run(logged_in.visit(fetch, "shop.example.com"))
    assert result.stopped_session == "refused" and list(result.pages) == ["/"]


def test_an_excluded_start_page_is_refused():
    async def fetch(path):
        raise AssertionError("must not be asked")
    assert run(logged_in.visit(fetch, "shop.example.com", "/logout")).problem == "start_excluded"


def test_the_fetcher_itself_refuses_excluded_and_unsafe_paths_without_connecting(monkeypatch):
    async def no_connection(*args, **kwargs):
        raise AssertionError("must not connect")
    monkeypatch.setattr(logged_in.netio, "open_connection", no_connection)
    fetch = logged_in.make_fetcher("93.184.216.34", 443, True, "shop.example.com", "sessionid", SECRET, timeout=1)
    for path in ("/logout", "/a/delete", "//evil.test/", "/a b", "/x\r\nHost: evil", "http://evil.test/"):
        assert run(fetch(path)) is None


def test_the_fetcher_sends_one_get_with_the_cookie_to_the_pinned_ip_and_host_only(monkeypatch):
    sent, opened = [], []

    class Writer:
        def write(self, data):
            sent.append(data)

        async def drain(self):
            return None

    async def open_connection(ip, port, *, tls, server_name, timeout):
        opened.append((ip, port, tls, server_name))
        return object(), Writer()

    async def read_until_end(reader, limit, timeout):
        return b"HTTP/1.1 302 Found\r\nLocation: https://evil.test/steal\r\nContent-Length: 0\r\n\r\n"

    async def close(writer):
        return None
    monkeypatch.setattr(logged_in.netio, "open_connection", open_connection)
    monkeypatch.setattr(logged_in.netio, "read_until_end", read_until_end)
    monkeypatch.setattr(logged_in.netio, "close", close)
    fetch = logged_in.make_fetcher("93.184.216.34", 443, True, "shop.example.com", "sessionid", SECRET, timeout=1)
    response = run(fetch("/dashboard"))
    assert response.status == 302                       # returned as it is: a redirect is never followed
    assert opened == [("93.184.216.34", 443, True, "shop.example.com")]
    request = sent[0].decode()
    assert request.startswith("GET /dashboard HTTP/1.0\r\nHost: shop.example.com\r\n")
    assert f"Cookie: sessionid={SECRET}\r\n" in request and request.count("Cookie:") == 1
    assert "POST" not in request and "evil.test" not in request


def test_stored_paths_never_keep_the_query_string():
    assert logged_in.stored_path("/reports?token=abc123&x=1#frag") == "/reports"


# ---- end to end: the API, the worker and a local website that knows the session ----

import json as _json  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.models.jobs import ExecutionEvent  # noqa: E402
from app.models.scan import ScanFinding  # noqa: E402
from app.models.website import Website  # noqa: E402
from app.services import detect_dns, detect_runner, detect_subdomains, scans  # noqa: E402
from account_helpers import account_headers  # noqa: E402
from netfixtures import BackgroundServer  # noqa: E402

W = "/api/v1/websites"
GOOD = "sid=GoodSession-1234567890abcdef"
AWS_KEY = "AKIA" + "Q3D5WK9AB2CXY7ZE"
PUBLIC = b"<html><body>Welcome. <a href='/login'>Log in</a></body></html>"
LOGGED = {
    "/": b"<html><body><a href='/dashboard'>Dashboard</a> <a href='/logout'>Log out</a> <a href='/settings'>Settings</a> "
         b"<a href='/account/delete'>Delete</a> <a href='https://other.example/'>x</a><script src='/app.js'></script></body></html>",
    "/dashboard": b"<html><body>Your reports <a href='/reports?id=7&sort=new'>r</a> <a href='/view?id=1&token=abc'>t</a></body></html>",
    "/reports": b"<html><body>Report</body></html>",
    "/app.js": ("/*! jQuery v3.4.1 */ var key='" + AWS_KEY + "';").encode(),
}


def site_handler(session_works=True):
    """A website that shows member pages only with the right session cookie. Records every request it gets."""
    async def handler(reader, writer, server):
        head = await reader.readuntil(b"\r\n\r\n")
        server.requests.append(head)
        method, target, _ = head.split(b"\r\n", 1)[0].decode("latin-1").split(" ", 2)
        path = target.split("?")[0]
        logged = session_works and f"Cookie: {GOOD}".encode() in head
        if logged and path in LOGGED:
            status, body, ctype = 200, LOGGED[path], "application/javascript" if path.endswith(".js") else "text/html"
        elif path == "/" and not logged:
            status, body, ctype = 200, PUBLIC, "text/html"
        elif path in ("/dashboard", "/reports"):
            status, body, ctype = 302, b"", "text/html"
        else:
            status, body, ctype = 404, b"not found", "text/html"
        extra = "Location: /login\r\n" if status == 302 else ""
        raw = f"HTTP/1.0 {status} X\r\nContent-Type: {ctype}\r\n{extra}\r\n".encode()
        writer.write(raw if method == "HEAD" else raw + body)
        await writer.drain()
        writer.close()
    return handler


@pytest.fixture
def api():
    from app.main import app
    with TestClient(app) as test_client:
        yield test_client


def quiet_outside(monkeypatch):
    async def lookup(name, rdtype):
        return []
    monkeypatch.setattr(detect_dns, "lookup", lookup)
    monkeypatch.setattr(detect_subdomains, "fetch", lambda domain: "[]")


def ask(api, monkeypatch, *, cookie=GOOD, enabled=True, scan_type="standard"):
    monkeypatch.setattr(settings, "logged_in_scan_enabled", enabled)
    owner, _, headers = account_headers(api, plan="pro")
    site = api.post(W, headers=headers, json={"domain": f"members-{uuid.uuid4().hex[:8]}.example.com"}).json()
    with SessionLocal() as db:
        row = db.get(Website, site["id"])
        row.verification_status, row.verification_method = "verified", "dns"
        row.verified_at = row.verification_checked_at = utc_now()
        db.query(Scan).filter_by(website_id=row.id).delete()
        db.commit()
    body = {"scan_type": scan_type, **({"session_cookie": cookie} if cookie is not None else {})}
    return owner, headers, site, api.post(f"{W}/{site['id']}/scan", headers=headers, json=body)


def run_claimed(port):
    with SessionLocal() as db:
        claimed = scans.claim(db)

    async def detect(ctx, state, guard):
        ctx.ports = (port,)
        await detect_runner.run(ctx, state, guard)
    return scans.execute(*claimed, resolve=lambda d: ["127.0.0.1"], verify=lambda db, w: (True, "cached"), detect=detect)


def everything_stored(scan_id) -> str:
    with SessionLocal() as db:
        scan = db.get(Scan, scan_id)
        rows = [scan.result, scan.message, scan.progress]
        rows += [(f.check_id, f.title, f.evidence, f.location) for f in db.scalars(select(ScanFinding).where(ScanFinding.scan_id == scan_id))]
        rows += [e.detail for e in db.scalars(select(ExecutionEvent))]
    return _json.dumps(rows, default=str)


def test_when_switched_off_a_cookie_is_refused_and_nothing_is_stored(api, monkeypatch):
    _, _, _, response = ask(api, monkeypatch, enabled=False)
    assert response.status_code == 404
    assert "GoodSession" not in response.text
    with SessionLocal() as db:
        assert db.scalar(select(ScanLoginCookie.id)) is None or all(
            "GoodSession" not in r.sealed for r in db.scalars(select(ScanLoginCookie)))


def test_only_a_standard_scan_can_be_logged_in_and_a_bad_cookie_is_refused_without_echo(api, monkeypatch):
    assert ask(api, monkeypatch, scan_type="full")[3].status_code == 422
    response = ask(api, monkeypatch, cookie="sid=a; other=b-SECRETPART")[3]
    assert response.status_code == 422 and "SECRETPART" not in response.text


def test_another_users_website_cannot_get_a_logged_in_scan(api, monkeypatch):
    _, _, site, _ = ask(api, monkeypatch, cookie=None)
    _, _, stranger = account_headers(api)
    response = api.post(f"{W}/{site['id']}/scan", headers=stranger, json={"session_cookie": GOOD})
    assert response.status_code in (403, 404) and "GoodSession" not in response.text


def test_an_unverified_website_cannot_get_a_logged_in_scan(api, monkeypatch):
    monkeypatch.setattr(settings, "logged_in_scan_enabled", True)
    _, _, headers = account_headers(api, plan="pro")
    site = api.post(W, headers=headers, json={"domain": f"unverified-{uuid.uuid4().hex[:8]}.example.com"}).json()
    response = api.post(f"{W}/{site['id']}/scan", headers=headers, json={"session_cookie": GOOD})
    assert response.status_code == 409
    with SessionLocal() as db:
        assert not any(r.website_id == site["id"] for r in db.scalars(select(ScanLoginCookie)))


def test_a_logged_in_scan_reads_member_pages_get_only_never_excluded_and_deletes_the_cookie(api, monkeypatch):
    quiet_outside(monkeypatch)
    _, headers, site, response = ask(api, monkeypatch)
    assert response.status_code == 200 and response.json()["logged_in"] is True and "GoodSession" not in response.text
    scan_id = response.json()["scan"]["id"]
    with SessionLocal() as db:
        row = db.scalar(select(ScanLoginCookie).where(ScanLoginCookie.scan_id == scan_id))
        assert row is not None and "GoodSession" not in row.sealed
    with BackgroundServer(site_handler()) as web:
        run_claimed(web.port)
        requests = [r.decode("latin-1") for r in web.requests]
    with SessionLocal() as db:
        assert db.scalar(select(ScanLoginCookie).where(ScanLoginCookie.scan_id == scan_id)) is None      # deleted
        scan = db.get(Scan, scan_id)
        step = scan.result["steps"]["logged_in"]
        findings = list(db.scalars(select(ScanFinding).where(ScanFinding.scan_id == scan_id)))
    assert step["state"] == "ok" and step["pages_read"] == 3 and step["links_not_opened"] >= 3, step
    with_cookie = [r for r in requests if "Cookie:" in r]
    assert with_cookie and all(r.startswith("GET ") for r in with_cookie)
    opened = {r.split(" ")[1] for r in with_cookie}
    assert opened == {"/", "/dashboard", "/reports?id=7&sort=new", "/app.js"}, opened
    assert not any(p in r.split("\r\n")[0] for r in with_cookie for p in ("/logout", "/settings", "/delete"))
    assert [f.check_id for f in findings if f.check_id.startswith("logged-in:")] == ["logged-in:js-secret-aws-access-key-id:/app.js"]
    stored = everything_stored(scan_id)
    assert "GoodSession" not in stored and AWS_KEY not in stored and "sort=new" not in stored
    page = api.get(f"{W}/{site['id']}/scans/{scan_id}", headers=headers).text
    assert "GoodSession" not in page and AWS_KEY not in page


def test_a_session_that_does_not_work_is_could_not_check_never_clean_and_the_cookie_is_deleted(api, monkeypatch):
    quiet_outside(monkeypatch)
    _, _, _, response = ask(api, monkeypatch)
    scan_id = response.json()["scan"]["id"]
    with BackgroundServer(site_handler(session_works=False)) as web:
        status = run_claimed(web.port)
    with SessionLocal() as db:
        scan = db.get(Scan, scan_id)
        assert db.scalar(select(ScanLoginCookie).where(ScanLoginCookie.scan_id == scan_id)) is None
    assert status == "incomplete" and scan.status == "incomplete"
    assert scan.result["steps"]["logged_in"]["state"] == "could_not_check"
    assert "logged-in pages" in scan.message.lower()


def test_switched_off_after_the_request_the_scan_does_not_use_the_cookie_and_deletes_it(api, monkeypatch):
    quiet_outside(monkeypatch)
    _, _, _, response = ask(api, monkeypatch)
    scan_id = response.json()["scan"]["id"]
    monkeypatch.setattr(settings, "logged_in_scan_enabled", False)
    with BackgroundServer(site_handler()) as web:
        run_claimed(web.port)
        assert not any(b"Cookie:" in r for r in web.requests)
    with SessionLocal() as db:
        scan = db.get(Scan, scan_id)
        assert db.scalar(select(ScanLoginCookie).where(ScanLoginCookie.scan_id == scan_id)) is None
    assert scan.result["steps"]["logged_in"] == {"state": "could_not_check", "reason": "feature_off", "pages_read": 0}


def test_a_logged_in_scan_whose_cookie_was_swept_while_queued_says_could_not_check(api, monkeypatch):
    quiet_outside(monkeypatch)
    _, _, _, response = ask(api, monkeypatch)
    scan_id = response.json()["scan"]["id"]
    with SessionLocal() as db:
        db.query(ScanLoginCookie).filter_by(scan_id=scan_id).update({"created_at": utc_now() - timedelta(seconds=logged_in.keep_seconds() + 1)})
        db.commit()
        assert logged_in.sweep(db) >= 1
    with BackgroundServer(site_handler()) as web:
        status = run_claimed(web.port)
        assert not any(b"Cookie:" in r for r in web.requests)
    with SessionLocal() as db:
        scan = db.get(Scan, scan_id)
    assert status == "incomplete"
    assert scan.result["steps"]["logged_in"] == {"state": "could_not_check", "reason": "cookie_gone", "pages_read": 0}


def test_a_scan_ended_by_a_dead_worker_or_a_removed_website_loses_its_cookie(api, monkeypatch):
    _, headers, site, response = ask(api, monkeypatch)
    scan_id = response.json()["scan"]["id"]
    with SessionLocal() as db:
        db.query(Scan).filter_by(id=scan_id).update({"status": "running", "lease_until": utc_now() - timedelta(seconds=5), "claim_token": "t"})
        db.commit()
        assert scans.recover_expired(db) == 1
        assert db.scalar(select(ScanLoginCookie).where(ScanLoginCookie.scan_id == scan_id)) is None
    _, headers, site, response = ask(api, monkeypatch)
    queued = response.json()["scan"]["id"]
    assert api.post(f"{W}/{site['id']}/remove", headers=headers, json={"confirm_domain": site["domain"]}).status_code == 200
    with SessionLocal() as db:
        assert db.scalar(select(ScanLoginCookie).where(ScanLoginCookie.scan_id == queued)) is None


def test_a_logged_in_finding_is_never_rechecked_or_marked_fixed_by_a_scan_without_the_session():
    from app.services import finding_states
    check_id = "logged-in:js-secret-aws-access-key-id:/app.js"
    assert not finding_states.recheckable(check_id)
    assert not finding_states.step_finished_ok({"ports": {"state": "ok"}, "page": {"state": "ok"}, "configuration": {"state": "ok"}}, check_id)
    assert finding_states.step_finished_ok({"ports": {"state": "ok"}, "page": {"state": "ok"}, "logged_in": {"state": "ok"}}, check_id)
    assert not finding_states.step_finished_ok({"ports": {"state": "ok"}, "page": {"state": "ok"}, "logged_in": {"state": "could_not_check", "partial": True}}, check_id)


def test_the_cookie_is_never_in_the_data_export(api, monkeypatch):
    from app.services import data_export
    assert "scan_login_cookies" not in data_export.EXPORTED and "scan_login_cookies" in data_export.LEFT_OUT
