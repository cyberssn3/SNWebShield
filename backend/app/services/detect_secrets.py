"""Secrets in the website's own public scripts: API keys, tokens and passwords that were put into JavaScript (or an inline script) that anyone can read.

What is read: the page's HTML (inline scripts) and the scripts the page loads from the SAME website, at most MAX_SCRIPTS of them, at most SCRIPT_LIMIT bytes each, over
the same pinned connection and pacing as every other request of the scan. Scripts on other websites are never fetched (we only contact the verified website).

What is kept: only the kind of secret, the script's address, how many were found, and a short one-way fingerprint so a recheck can tell "the same one". The value itself
(or any part of it) is never stored, logged or shown. A script we could not read is listed as not looked at, never as clean.
Pattern list only: no outside service, nothing is sent anywhere. A value that looks like a documentation placeholder is ignored.
"""
import asyncio
import hashlib
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser

from app.services import pacer as pacing

SCRIPT_LIMIT = 1024 * 1024      # read at most 1 MB of one script
MAX_SCRIPTS = 12
MAX_PATH = 300
MAX_PER_SIGNATURE = 3           # fingerprints kept per script and kind
SIGNATURE_PREFIX = "js-secret-"

HOW_SECRET = ("Treat it as stolen: revoke or rotate it with the service that issued it now, then remove it from the code. Keep secrets on your server and call "
              "the service from there, never from the browser. Cleaning the file is not enough, because anyone may already have copied the value.")
HOW_RESTRICT = "In the provider's console, restrict this key to your website's address and to only the services you use, so a copied key is useless elsewhere."

# (signature suffix, severity, regex, title, why, how). Regexes are for text, not for the whole file at once: they are bounded (no nested open-ended repeats).
PATTERNS = (
    ("aws-secret", "critical", re.compile(r"""(?i)aws.{0,30}secret.{0,30}['"][A-Za-z0-9/+=]{40}['"]"""),
     "An Amazon Web Services secret key is in a public script", "With it, anyone can use your AWS account, which can mean data theft or a large bill.", HOW_SECRET),
    ("aws-access-key-id", "medium", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
     "An Amazon Web Services access key ID is in a public script", "On its own it cannot be used, but it identifies a key; check that its secret half is not published too, and that the key is limited.", HOW_SECRET),
    ("stripe-secret", "critical", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b"),
     "A live Stripe secret key is in a public script", "Anyone can move money, read customers and refund payments with it.", HOW_SECRET),
    ("github-token", "critical", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b"),
     "A GitHub access token is in a public script", "It gives access to the repositories of the account that made it, often including private code.", HOW_SECRET),
    ("slack-token", "high", re.compile(r"\bxox[abprs]-[0-9A-Za-z-]{20,}\b"),
     "A Slack token is in a public script", "It can read or post in your workspace.", HOW_SECRET),
    ("slack-webhook", "medium", re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{20,}"),
     "A Slack webhook address is in a public script", "Anyone can post messages into your Slack channel.", HOW_SECRET),
    ("private-key", "critical", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[A-Za-z0-9+/=\\\s]{80,}?-----END"),
     "A private key is in a public script", "A private key proves identity; anyone holding it can impersonate you or read what was encrypted for you.", HOW_SECRET),
    ("sendgrid-key", "critical", re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"),
     "A SendGrid API key is in a public script", "Anyone can send email as you, which is used for phishing.", HOW_SECRET),
    ("mailgun-key", "high", re.compile(r"""(?i)mailgun[^'"\n]{0,40}['"]key-[0-9a-f]{32}['"]"""),
     "A Mailgun API key is in a public script", "Anyone can send email as you.", HOW_SECRET),
    ("telegram-bot-token", "high", re.compile(r"\b[0-9]{8,10}:AA[0-9A-Za-z_-]{33}\b"),
     "A Telegram bot token is in a public script", "Anyone can control your bot.", HOW_SECRET),
    ("npm-token", "high", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
     "An npm access token is in a public script", "It can publish packages under your name.", HOW_SECRET),
    ("shopify-token", "critical", re.compile(r"\bshp(?:at|ca|pa|ss)_[a-f0-9]{32}\b"),
     "A Shopify admin token is in a public script", "It gives access to your shop's data and settings.", HOW_SECRET),
    ("openai-key", "critical", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}\b|\bsk-proj-[A-Za-z0-9_-]{40,}\b"),
     "An OpenAI API key is in a public script", "Anyone can run requests on your account and bill you for them.", HOW_SECRET),
    ("anthropic-key", "critical", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{30,}\b"),
     "An Anthropic API key is in a public script", "Anyone can run requests on your account and bill you for them.", HOW_SECRET),
    ("database-url", "critical", re.compile(r"""\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?)://[^\s:/@'"<>\\]{1,64}:[^\s@'"<>/\\]{3,100}@[A-Za-z0-9._-]{3,100}"""),
     "A database address with its password is in a public script", "It contains the user name and password of a database.", HOW_SECRET),
    ("google-api-key", "low", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
     "A Google API key is in a public script", "Google keys for maps and similar browser services are made to be visible, but an unrestricted one can be used by anyone and billed to you.", HOW_RESTRICT),
)
RULES = {SIGNATURE_PREFIX + suffix: (severity, title, why, how) for suffix, severity, _, title, why, how in PATTERNS}
PLACEHOLDER = re.compile(r"example|sample|dummy|placeholder|your[_-]?(?:key|token|secret|password)|xxxx|\*{4}|<[^>]+>|0000000|1234567|changeme|password@|:pass@|:secret@", re.I)
LOCAL_HOST = re.compile(r"@(?:localhost|127\.0\.0\.1|0\.0\.0\.0|example\.|host$|hostname$|db$)", re.I)


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:10]


def _is_placeholder(value: str, signature: str) -> bool:
    if PLACEHOLDER.search(value):
        return True
    if signature == "database-url" and LOCAL_HOST.search(value):
        return True
    body = re.sub(r"[^A-Za-z0-9]", "", value)
    return len(set(body)) < max(5, len(body) * 0.25)      # a few characters repeated over and over is not a real key


def scan_text(text: str) -> dict[str, list[str]]:
    """{signature: [fingerprints]} for the secrets in this text. The values themselves are not returned."""
    found: dict[str, list[str]] = {}
    if not text:
        return found
    for suffix, _, regex, *_rest in PATTERNS:
        for match in regex.finditer(text):
            value = match.group(0)
            if _is_placeholder(value, suffix):
                continue
            digest = fingerprint(value)
            bucket = found.setdefault(SIGNATURE_PREFIX + suffix, [])
            if digest not in bucket:
                bucket.append(digest)
    return found


class _ScriptTags(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.sources: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            src = dict(attrs).get("src")
            if src:
                self.sources.append(src.strip())


def same_site_path(src: str, domain: str) -> str | None:
    """The path to fetch for a script address, or None when it is on another website (never fetched) or not a plain address."""
    src = src.strip()
    if not src or len(src) > MAX_PATH or any(c in src for c in "\r\n \t\x00\\"):
        return None
    if src.startswith("//"):
        src = "https:" + src
    lowered = src.lower()
    if lowered.startswith(("http://", "https://")):
        rest = src.split("://", 1)[1]
        host = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].lower()
        base = domain.lower().rstrip(".")
        if "@" in host or host.split(":")[0] not in (base, "www." + base, base.removeprefix("www.")):
            return None
        src = "/" + rest.split("/", 1)[1] if "/" in rest else "/"
    elif ":" in src.split("/", 1)[0]:
        return None          # data:, javascript:, blob: ...
    elif not src.startswith("/"):
        src = "/" + src       # relative to the page; we only read the site's top pages
    path = src.split("#", 1)[0]
    return path if path.startswith("/") and not path.startswith("//") else None


def script_paths(pages_html, domain: str) -> tuple[list[str], int]:
    """(same-site script paths in page order without repeats, how many scripts were on other websites)."""
    paths, other = [], 0
    for html in pages_html:
        parser = _ScriptTags()
        try:
            parser.feed(html[:512 * 1024])
        except Exception:            # noqa: BLE001 - a broken page must never stop the scan
            pass
        for src in parser.sources:
            path = same_site_path(src, domain)
            if path is None:
                other += 1
            elif path not in paths:
                paths.append(path)
    return paths, other


@dataclass
class ScriptResult:
    observations: list = field(default_factory=list)
    checked: int = 0
    not_read: list = field(default_factory=list)    # scripts we did not get to read (refused, limited, no answer, error)
    other_sites: int = 0                              # scripts on other websites: never fetched
    over_limit: int = 0                               # scripts bigger than SCRIPT_LIMIT: read in part only
    paths: list = field(default_factory=list)


def _observation(path: str, signature: str, digests: list[str], status: int) -> dict:
    return {"key": path, "status": "exposed",
            "data": {"kind": "exposed_file", "signature": signature, "http_status": status, "count": len(digests), "fingerprints": digests[:MAX_PER_SIGNATURE]}}


async def check_scripts(fetch, pages_html, domain: str, *, guard=None, concurrency: int = 3, only_paths=None, on_text=None) -> ScriptResult:
    """Read the page's inline scripts and its same-site scripts for secrets. `fetch` is the scan's own (pinned, paced) fetcher made with read_limit=SCRIPT_LIMIT."""
    result = ScriptResult()
    pages_html = [h for h in pages_html if h]
    paths, result.other_sites = script_paths(pages_html, domain)
    result.paths = paths[:MAX_SCRIPTS]
    if len(paths) > MAX_SCRIPTS:
        result.not_read.extend(paths[MAX_SCRIPTS:])      # more scripts than we read in one scan: said, not hidden
    if only_paths is None or "/" in only_paths:
        for signature, digests in scan_text("\n".join(pages_html)).items():
            result.observations.append(_observation("/", signature, digests, 200))
    limit = asyncio.Semaphore(concurrency)

    async def one(path: str) -> None:
        async with limit:
            if guard is not None:
                guard.check()
            response = await fetch(path)
            kind = None if response is None else pacing.classify(response.status, response.headers, response.body)
            if response is None or kind != pacing.OK or response.status != 200:
                result.not_read.append(path)
                return
            result.checked += 1
            if len(response.body) >= SCRIPT_LIMIT:
                result.over_limit += 1
            text = response.body.decode("utf-8", "replace")
            if on_text is not None:
                on_text(path, text)      # the library-version reader uses the same text: each script is fetched once
            for signature, digests in scan_text(text).items():
                result.observations.append(_observation(path, signature, digests, response.status))

    wanted = [p for p in result.paths if only_paths is None or p in only_paths]
    tasks = [asyncio.create_task(one(path)) for path in wanted]
    try:
        await asyncio.gather(*tasks)
    except BaseException:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise
    return result
