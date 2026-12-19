"""Logged-in scanning with a session cookie the owner pastes. OFF for customers (LOGGED_IN_SCAN_ENABLED=false) until the lawyer approves the Terms.

The rules (CLAUDE.md, owner decision 19 Dec 2026):
* Only on a website whose ownership is verified, started by the owning account, and only for a standard scan.
* We never ask for or store a password and never log in ourselves: the owner pastes ONE cookie (name=value) from a test account.
* The cookie is encrypted at rest (LOGIN_COOKIE_ENCRYPTION_KEY), never printed, logged or put in evidence, reports or audit details. It is
  sent only to the verified host on the scan's pinned IP; a redirect is never followed, so it can never reach another host.
* It is deleted when the scan ends (finished, failed, stopped or timed out); the monitor also deletes any row older than the longest scan
  may run plus a margin, so a crash can never leave one behind.
* GET requests only, and URLs that look like logout, delete, settings, account, password, payment and the like are never opened.
* A session that does not work (login page, 401/403, redirect to a login) is "could not check the logged-in part", never clean.
"""
import asyncio
import html
import re
from dataclasses import dataclass, field
from datetime import timedelta
from urllib.parse import urljoin, urlsplit

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import delete, select

from app.core.config import settings
from app.core.time import as_utc, utc_now
from app.services import netio
from app.services.detect_exposed import Response
from app.services.detect_versions import USER_AGENT, parse_http_response

MAX_PAGES = 20            # logged-in pages read per scan (GET only)
PAGE_LIMIT = 512 * 1024   # bytes read of one page
MAX_COOKIE = 4096
MARGIN_SECONDS = 600      # on top of the longest a scan may run, before a leftover cookie row is deleted anyway

# Never opened while logged in, anywhere in the path or the query. Words are matched as whole parts of the URL (between / . - _ ? & = and
# the ends), so "/accounting-news" is not "account", but "/my-account", "/user/settings" and "?action=delete" are excluded.
EXCLUDED_WORDS = (
    "logout", "log-out", "log_out", "signout", "sign-out", "sign_out", "logoff", "log-off", "exit", "end-session", "endsession",
    "delete", "remove", "destroy", "drop", "erase", "purge", "trash", "deactivate", "disable", "cancel", "close-account", "terminate",
    "unsubscribe", "revoke", "ban", "block", "suspend", "kill", "reset", "wipe",
    "settings", "setting", "preferences", "prefs", "config", "configuration", "account", "accounts", "my-account", "myaccount", "profile",
    "password", "passwd", "pwd", "change-password", "credentials", "2fa", "mfa", "otp", "totp", "security", "api-keys", "apikeys", "tokens", "token",
    "billing", "payment", "payments", "pay", "checkout", "cart", "basket", "order", "orders", "purchase", "buy", "subscribe", "subscription",
    "invoice", "invoices", "card", "cards", "wallet", "transfer", "withdraw", "refund", "donate",
    "approve", "confirm", "activate", "invite", "send", "post", "publish", "submit", "update", "upgrade", "install", "uninstall",
    "import", "export", "upload", "download", "backup", "restore", "admin", "wp-admin", "administrator", "impersonate", "switch-user", "sudo",
)
_WORDS = "|".join(re.escape(w) for w in sorted(EXCLUDED_WORDS, key=len, reverse=True))
EXCLUDED = re.compile(rf"(?:^|[/.?&=_;-])(?:{_WORDS})(?=$|[/.?&=_;-])", re.I)
# a query parameter that names an action is never followed, whatever its value
ACTION_PARAM = re.compile(r"(?:^|[?&;])(?:action|do|cmd|command|op|operation|method|task|mode|act|_method)=", re.I)
NOT_PAGES = re.compile(r"\.(?:png|jpe?g|gif|webp|svg|ico|css|js|mjs|map|woff2?|ttf|eot|pdf|zip|gz|tar|rar|7z|mp4|mp3|webm|avi|mov|xml|json|txt|csv|xlsx?|docx?)$", re.I)
HREF = re.compile(r"""<a\b[^>]*?\bhref\s*=\s*(?:"([^"]{1,600})"|'([^']{1,600})'|([^\s>"']{1,600}))""", re.I)
COOKIE_NAME = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}$")
COOKIE_VALUE = re.compile(r"^[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]{1,4000}$")      # RFC 6265 cookie-octets: no space, quote, comma, semicolon, backslash
LOGIN_PATH = re.compile(r"(?:^|/)(?:log[-_]?in|sign[-_]?in|sso|auth|wp-login(?:\.php)?|session/new)(?:$|[/.?])", re.I)
PASSWORD_FIELD = re.compile(r"""<input[^>]+type\s*=\s*["']?password""", re.I)
LOGOUT_WORDS = re.compile(r"(?:^|[/.?&=_;-])(?:logout|log-out|log_out|signout|sign-out|sign_out|logoff|log-off)(?=$|[/.?&=_;-])", re.I)
VOLATILE = re.compile(r"[0-9a-fA-F]{8,}|\d+")      # tokens, nonces, times and counters differ on every load: ignored when comparing pages

KEY_MISSING = "Logged-in scanning is not available on this server: the administrator has to create its encryption key."


class CookieError(ValueError):
    """A plain message for the owner who pasted the cookie. Never contains the cookie."""


class KeyProblem(RuntimeError):
    pass


def enabled() -> bool:
    """On only when the setting allows it AND the encryption key works."""
    return bool(settings.logged_in_scan_enabled) and key_ready()


def _fernet() -> Fernet:
    try:
        return Fernet(settings.login_cookie_encryption_key.get_secret_value().encode("ascii"))
    except (ValueError, UnicodeEncodeError) as error:
        raise KeyProblem(KEY_MISSING) from error


def key_ready() -> bool:
    try:
        _fernet()
        return True
    except KeyProblem:
        return False


def parse_cookie(text: str) -> tuple[str, str]:
    """'name=value' (one cookie, as copied from the browser) -> (name, value). The error never repeats what was pasted."""
    text = (text or "").strip()
    if text.lower().startswith("cookie:"):
        text = text[7:].strip()
    if not text or len(text) > MAX_COOKIE:
        raise CookieError("Paste one cookie as name=value (at most 4,096 characters).")
    if ";" in text or "\n" in text or "\r" in text:
        raise CookieError("Paste only ONE cookie, the session cookie, as name=value: no semicolons, no line breaks.")
    name, sep, value = text.partition("=")
    name, value = name.strip(), value.strip()
    if value.startswith('"') and value.endswith('"') and len(value) >= 2:
        value = value[1:-1]
    if not sep or not COOKIE_NAME.match(name) or not COOKIE_VALUE.match(value):
        raise CookieError("This does not look like a cookie. Paste it as name=value, exactly as your browser shows it.")
    return name, value


def encrypt(name: str, value: str) -> str:
    return _fernet().encrypt(f"{name}={value}".encode("utf-8")).decode("ascii")


def decrypt(stored: str) -> tuple[str, str]:
    try:
        name, _, value = _fernet().decrypt(stored.encode("ascii")).decode("utf-8").partition("=")
    except InvalidToken as error:
        raise KeyProblem("The session cookie cannot be read: the server's encryption key changed.") from error
    return name, value


# ---- storage: one row per scan, deleted when the scan ends ----

def save(db, scan, account_id: int, name: str, value: str) -> None:
    from app.models.scan import ScanLoginCookie
    db.execute(delete(ScanLoginCookie).where(ScanLoginCookie.scan_id == scan.id))
    db.add(ScanLoginCookie(scan_id=scan.id, website_id=scan.website_id, account_id=account_id, sealed=encrypt(name, value), created_at=utc_now()))


def load(db, scan_id: str) -> tuple[str, str] | None:
    """The cookie for this scan, or None (none given, already deleted, or the key changed)."""
    from app.models.scan import ScanLoginCookie
    row = db.scalar(select(ScanLoginCookie).where(ScanLoginCookie.scan_id == scan_id))
    if row is None:
        return None
    try:
        return decrypt(row.sealed)
    except KeyProblem:
        return None


def was_requested(db, scan_id: str, website_id: int) -> bool:
    """Whether the owner asked for a logged-in scan, from the audit log: true even after the sweep deleted the cookie of a scan that waited too long,
    so such a scan says "could not check the logged-in part" instead of quietly running without it."""
    from app.models.jobs import ExecutionEvent
    events = db.scalars(select(ExecutionEvent.detail).where(ExecutionEvent.action == "logged_in_scan_requested", ExecutionEvent.resource_id == website_id))
    return any((detail or {}).get("scan_id") == scan_id for detail in events)


def has_cookie(db, scan_id: str) -> bool:
    from app.models.scan import ScanLoginCookie
    return db.scalar(select(ScanLoginCookie.id).where(ScanLoginCookie.scan_id == scan_id)) is not None


def forget(db, scan_id: str) -> int:
    """Delete this scan's cookie. Called whenever a scan ends, however it ends. Returns rows deleted (0 or 1)."""
    from app.models.scan import ScanLoginCookie
    return db.execute(delete(ScanLoginCookie).where(ScanLoginCookie.scan_id == scan_id)).rowcount or 0


def keep_seconds() -> int:
    """The longest a cookie row may exist: the longest a logged-in (standard) or full scan may run, plus a margin for the queue."""
    return max(settings.scan_time_limit_seconds, settings.scan_full_time_limit_seconds) + MARGIN_SECONDS


def sweep(db, now=None) -> int:
    """Crash safety (monitor job): delete every cookie row older than keep_seconds(), and every row whose scan has ended or is gone."""
    from app.models.scan import ACTIVE_SCAN_STATES, Scan, ScanLoginCookie
    now = now or utc_now()
    cutoff = now - timedelta(seconds=keep_seconds())
    removed = 0
    for row in list(db.scalars(select(ScanLoginCookie))):
        scan = db.get(Scan, row.scan_id)
        if as_utc(row.created_at) <= cutoff or scan is None or scan.status not in ACTIVE_SCAN_STATES:
            db.delete(row)
            removed += 1
    if removed:
        from app.services import job_engine
        job_engine.event(db, "login_cookie_swept", detail={"deleted": removed})
    db.commit()
    return removed


# ---- which URLs may be opened while logged in ----

def excluded(path: str) -> bool:
    """True for any URL that could change something or end the session: never opened while logged in."""
    return bool(EXCLUDED.search(path) or ACTION_PARAM.search(path))


def safe_path(path: str) -> bool:
    return bool(path) and path.startswith("/") and not path.startswith("//") and len(path) <= 600 and not any(c in path for c in "\r\n \t\\") \
        and all(0x21 <= ord(c) <= 0x7e for c in path)


def links(page_html: str, current_path: str, domain: str) -> list[str]:
    """Same-host links (path + query) on a logged-in page, in page order, without fragments, excluded URLs or files."""
    found: list[str] = []
    base = f"https://{domain}{current_path}"
    for match in HREF.finditer(page_html or ""):
        raw = html.unescape(next(g for g in match.groups() if g is not None)).strip()
        if not raw or raw.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
            continue
        try:
            parts = urlsplit(urljoin(base, raw))
        except ValueError:
            continue
        if parts.scheme not in ("http", "https") or (parts.hostname or "").lower() != domain.lower() or parts.username or parts.password:
            continue
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        if not safe_path(path) or excluded(path) or NOT_PAGES.search(parts.path or ""):
            continue
        if path not in found:
            found.append(path)
    return found


def make_fetcher(ip: str, port: int, tls: bool, domain: str, name: str, value: str, *, timeout: float, read_limit: int = PAGE_LIMIT):
    """`fetch(path) -> Response | None`: ONE GET with the session cookie, to the pinned IP and the verified host only. Redirects are
    returned as they are and never followed. Excluded or unsafe paths are refused here as well, so no caller can open one."""
    if any(c in domain for c in "\r\n ") or not COOKIE_NAME.match(name) or not COOKIE_VALUE.match(value):
        raise ValueError("invalid host or cookie")

    async def fetch(path: str):
        if not safe_path(path) or excluded(path):
            return None
        try:
            reader, writer = await netio.open_connection(ip, port, tls=tls, server_name=domain, timeout=min(timeout, 1.5))
        except (asyncio.TimeoutError, OSError):
            return None
        try:
            writer.write((f"GET {path} HTTP/1.0\r\nHost: {domain}\r\nUser-Agent: {USER_AGENT}\r\nAccept: text/html,*/*;q=0.5\r\n"
                          f"Cookie: {name}={value}\r\nConnection: close\r\n\r\n").encode("ascii"))
            await asyncio.wait_for(writer.drain(), timeout)
            data = await netio.read_until_end(reader, read_limit + 8192, timeout)
        except (asyncio.TimeoutError, OSError):
            return None
        finally:
            await netio.close(writer)
        parsed = parse_http_response(data)
        if parsed is None:
            return None
        status, headers, body = parsed
        return Response(status, headers, body[:read_limit])
    return fetch


def _header(response, name: str) -> str:
    value = (response.headers or {}).get(name, "")
    return value[0] if isinstance(value, list) and value else value if isinstance(value, str) else ""


def _same_page(a: str, b: str) -> bool:
    return VOLATILE.sub("", a or "").split() == VOLATILE.sub("", b or "").split()


def looks_logged_out(page_html: str, path: str, domain: str) -> bool:
    """A link to a login page and none to log out: what a visitor who is not logged in sees."""
    hrefs = []
    for match in HREF.finditer(page_html or ""):
        raw = html.unescape(next(g for g in match.groups() if g is not None)).strip()
        try:
            hrefs.append(urlsplit(urljoin(f"https://{domain}{path}", raw)).path or "/")
        except ValueError:
            continue
    return any(LOGIN_PATH.search(h) for h in hrefs) and not any(LOGOUT_WORDS.search(h) for h in hrefs)


def session_problem(response, *, logged_out: str | None = None, path: str = "/", domain: str = "") -> str | None:
    """Why a logged-in answer shows the session is not working, or None. Never trusts the page to say it is logged in.
    `logged_out`: the same page as a visitor without the session sees it; the start page must differ from it."""
    if response is None:
        return "no_answer"
    if response.status in (401, 403):
        return "refused"
    if response.status in (301, 302, 303, 307, 308):
        target = urlsplit(_header(response, "location"))
        return "sent_to_login" if LOGIN_PATH.search(target.path or "") else "redirected"
    if response.status >= 400:
        return "error_page"
    text = response.body.decode("utf-8", "replace") if isinstance(response.body, (bytes, bytearray)) else str(response.body or "")
    if PASSWORD_FIELD.search(text):
        return "login_page"
    if logged_out is not None and _same_page(text, logged_out):
        return "same_as_logged_out"
    if domain and looks_logged_out(text, path, domain):
        return "looks_logged_out"
    return None


@dataclass
class Visit:
    pages: dict = field(default_factory=dict)     # path -> html, only pages that answered 200 with HTML
    problem: str | None = None                    # set when the session did not work on the start page
    skipped_excluded: int = 0
    not_read: list = field(default_factory=list)  # paths that gave no answer or an error
    stopped_session: str | None = None            # the session stopped working part way (a later page looked logged out)


async def visit(fetch, domain: str, start: str = "/", *, guard=None, max_pages: int = MAX_PAGES, logged_out: str | None = None) -> Visit:
    """Read up to `max_pages` logged-in pages, breadth first from `start`, same host only. Stops at once if the session stops working."""
    result = Visit()
    if not safe_path(start) or excluded(start):
        result.problem = "start_excluded"
        return result
    queue, seen = [start], {start}
    while queue and len(result.pages) < max_pages:
        if guard is not None:
            guard.check()
        path = queue.pop(0)
        response = await fetch(path)
        first = not result.pages
        problem = session_problem(response, logged_out=logged_out if first else None, path=path.split("?")[0], domain=domain if first else "")
        if problem is not None:
            if not result.pages:
                result.problem = problem
                return result
            if problem in ("refused", "sent_to_login", "login_page"):
                result.stopped_session = problem
                return result
            result.not_read.append(path)
            continue
        content_type = _header(response, "content-type").lower()
        if content_type and "html" not in content_type:
            continue
        body = response.body.decode("utf-8", "replace")
        result.pages[path] = body
        for link in links(body, path.split("?")[0], domain):
            if link not in seen:
                seen.add(link)
                queue.append(link)
    return result


def count_excluded(page_html: str, current_path: str, domain: str) -> int:
    """How many same-host links on a page were left alone because they look like they change something (shown to the owner)."""
    total = 0
    for match in HREF.finditer(page_html or ""):
        raw = html.unescape(next(g for g in match.groups() if g is not None)).strip()
        try:
            parts = urlsplit(urljoin(f"https://{domain}{current_path}", raw))
        except ValueError:
            continue
        if (parts.hostname or "").lower() == domain.lower():
            path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
            total += excluded(path)
    return total


def stored_path(path: str) -> str:
    """What may be stored or shown about a logged-in URL: the path only. A query string can hold a token, so it is never kept."""
    return netio.clean_text(path.split("?")[0].split("#")[0], 300)


SESSION_PROBLEMS = {
    "no_answer": "the website did not answer the logged-in request",
    "refused": "the website refused the session (401 or 403): the cookie may have expired or been logged out",
    "sent_to_login": "the website sent us to its login page: the cookie may have expired or been logged out",
    "redirected": "the website redirected the logged-in request, and redirects are never followed with your cookie",
    "error_page": "the website answered the logged-in request with an error",
    "login_page": "the website showed a login form instead of the logged-in page: the cookie may have expired",
    "same_as_logged_out": "the page looked exactly as it does without the session: the cookie may have expired or be the wrong one",
    "looks_logged_out": "the page showed a link to log in and none to log out: the cookie may have expired or be the wrong one",
    "start_excluded": "the start page looks like a page that changes something, so it was not opened",
    "cookie_gone": "the cookie was no longer available when the scan started (it waited longer than allowed, or the key changed)",
    "feature_off": "logged-in scanning is switched off on this server",
    "not_standard": "logged-in scanning is only part of a standard scan",
}


def findings(domain: str, rows: list[dict]):
    """Secrets found on pages or in scripts seen only when logged in. The value is never stored or shown, only its kind and where."""
    from app.services import detect_secrets
    from app.services.finding import Finding
    found = []
    for row in rows:
        signature = (row.get("data") or {}).get("signature")
        rule = detect_secrets.RULES.get(signature)
        if rule is None:
            continue
        severity, title, why, how = rule
        where = row["key"]
        found.append(Finding(kind="exposure", check_id=f"logged-in:{signature}:{where}", title=f"{title} (seen when logged in)",
                             location=f"{domain}{where}", severity=severity, confidence="confirmed", why=why, how_to_fix=how,
                             you_should_have="No secrets in what the browser receives, also behind the login.",
                             evidence=f"{(row.get('data') or {}).get('count', 1)} found in {where}, seen only with the session you gave us. The value itself was not stored or shown.",
                             caveat="Found during a logged-in scan. A scan without your session cannot see this page, so only another logged-in scan can show it is fixed.",
                             sources=["snwebshield"]))
    return found
