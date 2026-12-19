"""Subdomain takeover: a subdomain of the verified website whose DNS alias (CNAME) still points to a hosting service where nothing is
claimed any more. Anyone who opens an account there can then serve pages on the owner's subdomain.

Only the subdomains already listed for this scan (public certificate records) are looked at, and only the outside view:
* one CNAME lookup per subdomain (this machine's resolvers, like the other DNS checks);
* when the alias points to a known service (app/data/takeover_fingerprints.json):
  - a service whose sign is "the target name does not exist" gets one more DNS lookup of the target;
  - a service whose sign is a page gets ONE GET of the subdomain's front page, to a public address resolved once and pinned
    (ip_policy), body limited, redirects never followed.
We never try to claim anything. A lookup or request that fails is "could not check" for that subdomain, never "safe".
"""
import asyncio
import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from app.core.config import settings
from app.services import detect_dns, detect_versions, ip_policy, netio
from app.services.finding import Finding

DATA = Path(__file__).resolve().parent.parent / "data" / "takeover_fingerprints.json"
MAX_NAMES = 150          # subdomains whose alias is looked up in one scan
BODY_LIMIT = 64 * 1024


@lru_cache(maxsize=1)
def services() -> list[dict]:
    return json.loads(DATA.read_text(encoding="utf-8"))["services"]


def service_for(target: str) -> dict | None:
    """The known service a CNAME target belongs to, or None."""
    target = target.lower().rstrip(".")
    for service in services():
        if service.get("pattern") and re.search(service["pattern"], target):
            return service
        for suffix in service["suffixes"]:
            if target.endswith(suffix) or target == suffix.lstrip("."):
                return service
    return None


def body_matches(service: dict, body: str) -> str | None:
    for sign in service.get("body") or []:
        if sign in (body or "")[:BODY_LIMIT]:
            return sign
    return None


async def cname_of(name: str) -> str | None:
    """The CNAME target of `name`, None when it has none. Raises when DNS does not answer."""
    records = await detect_dns.lookup(name, "CNAME")
    return records[0].rstrip(".").lower() if records else None


async def name_exists(name: str) -> bool:
    """False only for a clean 'no such name' (NXDOMAIN) answer. Raises when DNS does not answer."""
    return await detect_dns.name_exists(name)


async def fetch_front_page(host: str):
    """One GET of / on the subdomain: HTTPS first, then HTTP. To a public address only (resolved once, pinned). None when nothing answered."""
    try:
        addresses = await asyncio.to_thread(ip_policy.resolve_public, host)
    except ip_policy.Blocked:
        return None
    ip = addresses[0]
    if ":" in ip:
        return None
    for port, tls in ((443, True), (80, False)):
        page = await detect_versions.fetch_page(ip, port, host, tls, "/")
        if page is not None and page.status:
            return page
    return None


@dataclass
class TakeoverResult:
    findings: list = field(default_factory=list)
    observations: list = field(default_factory=list)
    checked: int = 0
    aliases: int = 0          # subdomains whose alias points to a known service
    failed: list = field(default_factory=list)   # names that could not be checked
    over_limit: int = 0


def _finding(domain: str, name: str, target: str, service: dict, confidence: str, evidence: str) -> Finding:
    return Finding(
        kind="exposure", check_id=f"takeover:{name}", title=f"{name} may be taken over: it points to an unclaimed {service['name']} address",
        location=name, severity="high", confidence=confidence,
        you_have=f"{name} is an alias (CNAME) of {target}", you_should_have="Every alias points to something you still own, or is removed.",
        why=(f"{name} still points to {service['name']}, but nothing seems to be set up there any more. Anyone who opens an account at "
             f"{service['name']} could claim that address and show their own pages, collect logins or read cookies on your subdomain."),
        how_to_fix=(f"If you no longer use {name}, delete its CNAME record at your DNS provider. If you still use it, set it up again "
                    f"at {service['name']} so the address is yours. Never leave an alias pointing to a deleted app, bucket or site."),
        evidence=evidence, caveat=None if confidence == "confirmed" else "The sign we saw can also appear for other reasons. Please check it.",
        sources=["snwebshield"], details={"service": service["name"], "target": target})


async def check(domain: str, names: list[str], *, guard=None, concurrency: int = 4) -> TakeoverResult:
    result = TakeoverResult()
    wanted = [n for n in names if n != domain][:MAX_NAMES]
    result.over_limit = max(0, len(names) - len(wanted) - (1 if domain in names else 0))
    limit = asyncio.Semaphore(concurrency)

    async def one(name: str) -> None:
        async with limit:
            if guard is not None:
                guard.check()
            try:
                target = await cname_of(name)
            except asyncio.CancelledError:
                raise
            except Exception:      # noqa: BLE001 - no answer: this subdomain was not checked
                result.failed.append(name)
                return
            result.checked += 1
            if not target:
                return
            service = service_for(target)
            if service is None:
                return
            result.aliases += 1
            row = {"key": name, "status": "checked", "data": {"target": netio.clean_text(target, 200), "service": service["name"]}}
            if service.get("nxdomain"):
                try:
                    exists = await name_exists(target)
                except asyncio.CancelledError:
                    raise
                except Exception:   # noqa: BLE001
                    result.failed.append(name)
                    row["status"] = "could_not_check"
                    result.observations.append(row)
                    return
                if not exists:
                    row["status"] = "dangling"
                    result.findings.append(_finding(domain, name, target, service, service["confidence"],
                                                    f"{name} is an alias of {target}, and {target} does not exist in DNS (checked twice)."))
            if service.get("body") and row["status"] == "checked":
                if guard is not None:
                    guard.check()
                page = await fetch_front_page(name)
                if page is None:
                    row["status"] = "could_not_check"
                    result.failed.append(name)
                else:
                    sign = body_matches(service, page.body)
                    if sign:
                        row["status"] = "dangling"
                        result.findings.append(_finding(domain, name, target, service, service["confidence"],
                                                        f"{name} is an alias of {target}, and its page shows {service['name']}'s "
                                                        f"'not claimed' message: \"{netio.clean_text(sign, 120)}\""))
            result.observations.append(row)

    tasks = [asyncio.create_task(one(n)) for n in wanted]
    try:
        await asyncio.gather(*tasks)
    except BaseException:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise
    return result
