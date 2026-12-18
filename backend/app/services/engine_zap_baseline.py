"""The ZAP baseline engine: spider plus PASSIVE rules only. No attack requests, no form submission.
(A scan of type "deep" - the opt-in Deep web app scan - runs the same engine with the attack rules added: see zap_deep.py.)

It refuses to run unless the pinned ZAP and Java verify and the self-test passed (zap_selftest.py), runs one ZAP at a time,
reaches only the scan's verified host at its pinned IP through a per-scan egress proxy (GET/HEAD for plain HTTP), and is
killed with its process tree when the scan guard stops the scan. Not running, or not finishing, is never "safe": the step is
`skipped` or `could_not_check`, and its findings are only ever called fixed after a step that finished `ok`. A crawl that only
ran out of time is `ok` but marked `partial`: its findings count, and nothing is called fixed because of it.
"""
import asyncio
import json
import math
import re
import time
from pathlib import Path

from app.core.config import settings
from app.services import egress_proxy, engine_nuclei, engines, netio, zap_deep, zap_findings, zap_lock, zap_runner, zap_selftest
from app.services.zap_slot import ZapSlot

NEVER_SCAN = ("scanme.nmap.org",)          # its owners permit port scanning only
# Addresses the spider never requests: following such a link can sign someone out, delete, pay or change something.
DEFAULT_EXCLUDED = ("logout", "log-out", "logoff", "signout", "sign-out", "delete", "remove", "destroy", "unsubscribe",
                    "checkout", "payment", "reset-password", "password-reset")
SAFETY_MARGIN_SECONDS = 60                  # ZAP must be finished well before the scan's own time limit
MIN_BUDGET_SECONDS = 90
MAX_ALERTS = 2000
MAX_STATUS_LOOKUPS = 150
HISTORY_PAGE = 20                           # messages per request: each carries its whole page, so the answers are large
HISTORY_ANSWER_BYTES = 32 * 1024 * 1024     # above the egress proxy's per-connection cap, so one message always fits
MAX_HISTORY = 5000


def host_regex(domain: str) -> str:
    return rf"^https?://{re.escape(domain)}(:\d+)?(/.*)?$"


# A Deep scan also keeps away from anything that looks like an administrator action, a purge or a closing of the account.
DEEP_EXCLUDED = DEFAULT_EXCLUDED + ("admin", "purge", "wipe", "uninstall", "terminate", "cancel-account", "close-account", "drop")


def excluded_regex(domain: str, words=DEFAULT_EXCLUDED) -> str:
    return rf"(?i)^https?://{re.escape(domain)}(:\d+)?/.*({'|'.join(re.escape(w) for w in words)}).*$"


def budget_seconds(guard, wanted: float) -> float:
    """The time ZAP may use: its own limit, or less when the scan's time limit is closer."""
    deadline, clock = getattr(guard, "deadline", None), getattr(guard, "_clock", None)
    if deadline is None or clock is None:
        return wanted
    return min(wanted, deadline - clock() - SAFETY_MARGIN_SECONDS)


async def configure(api: zap_runner.ZapApi, domain: str, spider_minutes: int, deep: bool = False) -> None:
    """Scope, exclusions, spider settings and the request rate. Form settings are read back before crawling:
    OFF for the passive baseline; ON only for a Deep scan (the attack rules need the forms the spider finds)."""
    words = DEEP_EXCLUDED if deep else DEFAULT_EXCLUDED
    await api.acall("context", "action", "newContext", contextName="scan")
    await api.acall("context", "action", "includeInContext", contextName="scan", regex=host_regex(domain))
    await api.acall("context", "action", "excludeFromContext", contextName="scan", regex=excluded_regex(domain, words))
    await api.acall("spider", "action", "excludeFromScan", regex=excluded_regex(domain, words))
    await api.acall("pscan", "action", "setScanOnlyInScope", onlyInScope="true")
    await api.acall("pscan", "action", "setMaxAlertsPerRule", maxAlerts=settings.zap_max_alerts_per_rule)
    forms = "true" if deep else "false"
    for name, value in (("setOptionPostForm", ("Boolean", forms)), ("setOptionProcessForm", ("Boolean", forms)),
                        ("setOptionThreadCount", ("Integer", 2)), ("setOptionMaxDepth", ("Integer", 5)),
                        ("setOptionMaxChildren", ("Integer", settings.zap_spider_max_children)),
                        ("setOptionMaxDuration", ("Integer", spider_minutes))):
        await api.acall("spider", "action", name, **{value[0]: value[1]})
    await api.acall("network", "action", "addRateLimitRule", description="snwebshield", enabled="true", matchRegex="true",
                    matchString=".*",
                    requestsPerSecond=settings.zap_deep_requests_per_second if deep else settings.zap_requests_per_second, groupBy="rule")
    for view in ("optionPostForm", "optionProcessForm"):
        answer = await api.acall("spider", "view", view)
        if [str(v).lower() for v in answer.values()] != [forms]:
            raise zap_runner.ZapError("form_setting_not_applied" if deep else "form_submission_not_off")


async def crawl(api: zap_runner.ZapApi, targets: list[str], guard, deadline: float, spider_seconds: float) -> dict:
    """Spider each target, then let the passive rules finish. Says whether anything was cut short."""
    urls, cut = set(), []
    for target in targets:
        started = time.monotonic()
        limit = min(deadline, started + spider_seconds)
        scan_id = (await api.acall("spider", "action", "scan", url=target + "/", contextName="scan", recurse="true",
                                   maxChildren=settings.zap_spider_max_children)).get("scan")
        while str((await api.acall("spider", "view", "status", scanId=scan_id)).get("status")) != "100":
            if guard is not None:
                guard.check()
            if time.monotonic() >= limit:
                await api.acall("spider", "action", "stop", scanId=scan_id)
                cut.append("crawl_time_limit")
                break
            await asyncio.sleep(1)
        if time.monotonic() - started >= spider_seconds - 3:      # ZAP's own maxDuration also reports 100 when it cuts off
            cut.append("crawl_time_limit")
        found = (await api.acall("spider", "view", "results", scanId=scan_id)).get("results")
        urls.update(str(u) for u in (found if isinstance(found, list) else []))
    while int((await api.acall("pscan", "view", "recordsToScan")).get("recordsToScan", 0)) > 0:
        if guard is not None:
            guard.check()
        if time.monotonic() >= deadline:
            cut.append("passive_rules_time_limit")
            break
        await asyncio.sleep(1)
    return {"urls": len(urls), "cut": sorted(set(cut))}


def page_address(message: dict) -> str | None:
    """The address, when this message is a page that was really read: a GET answered 2xx with HTML."""
    request = str(message.get("requestHeader") or "").split("\r\n", 1)[0].split(" ")
    response = str(message.get("responseHeader") or "")
    if len(request) < 2 or request[0] != "GET" or not re.match(r"HTTP/[\d.]+ 2\d\d", response):
        return None
    if not re.search(r"(?im)^content-type:\s*(text/html|application/xhtml\+xml)", response):
        return None
    return request[1].split("#", 1)[0]


async def request_methods(api: zap_runner.ZapApi, guard=None, pages: set | None = None) -> dict:
    """{"GET": n, ...} for every request in ZAP's own history (this run's private session: http and https alike).

    Read a few messages at a time because each one includes its page; a still-too-large answer halves the page size."""
    counts: dict = {}
    start, size = 0, HISTORY_PAGE
    while start < MAX_HISTORY:
        if guard is not None:
            guard.check()
        try:
            messages = (await api.acall("core", "view", "messages", start=start, count=size, max_bytes=HISTORY_ANSWER_BYTES)).get("messages")
        except zap_runner.ZapError as error:
            if error.code == "api_answer_too_large" and size > 1:
                size //= 2
                continue
            raise
        if not isinstance(messages, list) or not messages:
            return counts
        for message in messages:
            method = netio.clean_text(str(message.get("requestHeader") or "").split(" ", 1)[0], 12) or "?"
            counts[method] = counts.get(method, 0) + 1
            address = page_address(message)
            if pages is not None and address:
                pages.add(address)
        start += len(messages)
    raise zap_runner.ZapError("history_too_long")          # not all of it was read: never claim "GET only"


async def collect(api: zap_runner.ZapApi, domain: str, rules: dict) -> dict:
    """Alerts for our targets, turned into findings. The status of the representative response is looked up per finding."""
    page = (await api.acall("alert", "view", "alerts", start=0, count=MAX_ALERTS)).get("alerts")   # http and https; filtered to our host below
    alerts = page if isinstance(page, list) else []
    groups, dropped = zap_findings.group_alerts(alerts, domain, rules)
    findings, lookups = [], 0
    for key, instances in groups.items():
        status = None
        if not (rules.get(key[0]) or {}).get("ignore"):
            for index, alert in enumerate(instances[:3]):       # prefer an instance seen on a page that answered normally
                if lookups >= MAX_STATUS_LOOKUPS:
                    break
                lookups += 1
                found = await response_status(api, alert.get("messageId"))
                if index == 0:
                    status = found
                if str(found).startswith("2"):
                    status = found
                    instances = [alert] + [a for a in instances if a is not alert]
                    break
        finding = zap_findings.to_finding(key, instances, domain, rules, status)
        if finding is not None:
            findings.append(finding)
    unmapped = sorted({f.details["zap_rule"] for f in findings if f.details.get("unmapped")})
    return {"findings": findings, "alerts": len(alerts), "dropped": dropped, "unmapped_rules": unmapped}


async def response_status(api: zap_runner.ZapApi, message_id) -> int | None:
    if not str(message_id or "").isdigit():
        return None
    try:
        message = (await api.acall("core", "view", "message", id=message_id)).get("message") or {}
    except zap_runner.ZapError:
        return None
    match = re.match(r"HTTP/[\d.]+ (\d{3})", str(message.get("responseHeader") or ""))
    return int(match.group(1)) if match else None


class ZapBaselineEngine(engines.Engine):
    name = "zap"
    parallel = True
    waits_when_slow = "nuclei"
    label = "Checking your pages one by one"
    title = "Page-by-page web checks (ZAP)"
    proxy_factory = staticmethod(egress_proxy.EgressProxy)      # tests replace this to reach a loopback fixture

    async def narrow(self, api, ctx) -> None:
        """Lab hook, called right after the scope is set up and before anything is crawled. A product scan never narrows its scope here."""
        return None

    async def seed(self, api, ctx) -> int:
        """Addresses to hand ZAP before the attack rules run. A product scan never seeds anything (it only attacks what its crawl found);
        the dev-only study tool does, for practice targets whose pages the classic crawler cannot see."""
        return 0

    async def collect(self, api, domain: str, rules: dict) -> dict:
        return await collect(api, domain, rules)                # the dev-only study tool also keeps the raw alerts

    async def run(self, ctx, state, guard) -> engines.EngineResult:
        if not settings.zap_enabled:
            return engines.EngineResult("skipped", [], {"reason": "disabled"})
        domain = ctx.domain
        if domain in NEVER_SCAN or domain in settings.approved_test_targets or settings.test_target_disabled(domain):
            return engines.EngineResult("skipped", [], {"reason": "test_target"})
        if getattr(ctx, "scan_type", "") == "deep" and not settings.zap_active_enabled:
            return engines.EngineResult("skipped", [], {"reason": "deep_not_switched_on"})      # never a quiet fall-back to the passive scan
        targets = engine_nuclei.web_targets(domain, state.probes)
        if not targets:
            return engines.EngineResult("not_applicable", [], {"reason": "no_web_server_on_80_or_443"})
        try:
            await asyncio.to_thread(zap_lock.verified_install)
        except zap_lock.LockError as error:
            if error.code in ("java_not_installed", "zap_not_installed"):
                return engines.EngineResult("skipped", [], {"reason": "not_installed"})
            return engines.EngineResult("could_not_check", [], {"reason": error.code})
        slot = ZapSlot()
        wait = min(settings.zap_slot_wait_seconds, max(0, budget_seconds(guard, 10_000) - MIN_BUDGET_SECONDS))
        if not await slot.acquire(wait, guard):
            return engines.EngineResult("could_not_check", [], {"reason": "zap_busy"})
        try:
            check = await engine_nuclei.wait_for_selftest(guard, ensure=zap_selftest.ensure)
            if check["failed"] == ["selftest_running"]:
                return engines.EngineResult("skipped", [], {"reason": "selftest_starting"})
            if not check["ok"]:
                return engines.EngineResult("could_not_check", [], {"reason": "selftest_failed", "selftest": check["failed"]})
            return await self._scan(ctx, targets, guard, check)
        finally:
            slot.release()

    @staticmethod
    def _keep_log(detail: dict, zap, ctx) -> dict:
        """A scan that did not end "ok" keeps the end of ZAP's own log next to its other evidence (size-limited, credential lines removed), so the cause can
        be found afterwards. A scan that ended "ok" keeps nothing: ZAP's private folder is deleted as before."""
        text = getattr(zap, "log_tail", "") if zap is not None else ""
        if not text:
            return detail
        try:
            path = Path(settings.zap_log_dir) / f"{ctx.scan_id}.zap.log"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(zap_runner.redact_log(text), encoding="utf-8")
            detail["zap_log"] = str(path)
        except OSError:
            detail["zap_log_error"] = "could_not_write"
        return detail

    async def _scan(self, ctx, targets: list[str], guard, check: dict) -> engines.EngineResult:
        deep = getattr(ctx, "scan_type", "") == "deep"
        attack_seconds = settings.zap_deep_minutes * 60 if deep else 0
        budget = budget_seconds(guard, settings.zap_spider_minutes * 60 + attack_seconds + settings.zap_passive_seconds + settings.zap_start_seconds)
        if budget < MIN_BUDGET_SECONDS:
            return engines.EngineResult("could_not_check", [], {"reason": "budget"})
        started = time.monotonic()
        deadline = started + budget
        log_path = Path(settings.zap_log_dir) / f"{ctx.scan_id}.jsonl"
        proxy = self.proxy_factory(host=ctx.domain, ip=ctx.ip, scan_id=ctx.scan_id, log_path=log_path,
                                   **({"methods": egress_proxy.DEEP_METHODS, "max_connections": egress_proxy.DEEP_MAX_CONNECTIONS} if deep else {}))
        await proxy.start()
        detail: dict = {"mode": "deep" if deep else "baseline", "targets": targets, "proxy_log": str(log_path), "selftest_at": check.get("at")}
        zap = None
        try:
            uncounted, pages = None, set()
            try:
                async with zap_runner.ZapDaemon(proxy.url, guard) as zap:
                    detail["zap_version"] = zap.version
                    await zap_selftest.verify_running(zap.api, zap.version, check)      # the ZAP that runs now is the one that passed the self-test
                    spider_seconds = min(settings.zap_spider_minutes * 60,
                                         max(30, deadline - time.monotonic() - settings.zap_passive_seconds - attack_seconds)) / len(targets)
                    # ZAP's own limit is in whole minutes: rounded UP, so that our timer is the one that cuts and the cut is never missed
                    await configure(zap.api, ctx.domain, max(1, math.ceil(spider_seconds / 60)), deep=deep)
                    await self.narrow(zap.api, ctx)
                    crawled = await crawl(zap.api, targets, guard, deadline, spider_seconds)
                    if deep:
                        detail["seeded_requests"] = await self.seed(zap.api, ctx)
                        policy = await zap_deep.configure_active(zap.api, math.ceil((deadline - time.monotonic()) / 60) + 1)
                        detail["attack_policy"] = policy
                        attacked = await zap_deep.attack(zap.api, targets, guard, deadline - settings.zap_passive_seconds, policy["policy"])
                        crawled["cut"] = sorted(set(crawled["cut"]) | set(attacked["cut"]))
                        detail["targets_attacked"] = attacked["targets_attacked"]
                    found = await self.collect(zap.api, ctx.domain, zap_findings.load_rules())
                    if deep:
                        # A Deep scan sends tens of thousands of requests: reading each one back to count methods is not possible. What it may send is
                        # enforced by the egress proxy (plain-HTTP methods) and by the attack-rule list; the total is read from ZAP and recorded.
                        methods = {}
                        detail["requests_total"] = int((await zap.api.acall("core", "view", "numberOfMessages")).get("numberOfMessages", 0))
                        pages = set(range(crawled["urls"]))
                    else:
                        try:
                            methods = await request_methods(zap.api, guard, pages)
                        except zap_runner.ZapError as error:      # the findings are kept; the run is just not trusted as complete
                            methods, uncounted = {}, error.code
            except zap_runner.ZapError as error:
                detail.update(reason=error.code, proxy=proxy.summary())
                return engines.EngineResult("could_not_check", [], self._keep_log(detail, zap, ctx))
        finally:
            await proxy.stop()
        summary = proxy.summary()
        detail.update(requests_by_method=methods, urls=crawled["urls"], alerts=found["alerts"], findings=len(found["findings"]), dropped_results=found["dropped"],
                      unmapped_rules=found["unmapped_rules"], requests=summary["allowed"], proxy=summary,
                      seconds=round(time.monotonic() - started, 1))
        if not uncounted:
            detail["pages"] = len(pages)
        refused = summary["refused_reasons"]
        reason = None
        if uncounted:
            reason = "requests_not_counted"
            detail["count_error"] = uncounted
        elif set(methods) - ({"GET", "HEAD", "POST", "OPTIONS", "PUT", "DELETE", "PATCH", "TRACE"} if deep else {"GET", "HEAD"}):
            reason = "unexpected_request_method"          # the passive baseline must never send anything else
        elif not summary["allowed"] or not crawled["urls"]:
            reason = "no_answer"
        elif refused.get("too_many_connections"):
            reason = "connection_cap_reached" if deep else "crawl_connection_limit"      # a Deep scan that used up its connections is incomplete; what it found is still kept
        elif refused.get("upstream_unreachable"):
            reason = "site_stopped_answering"
        elif deep and "attack_time_limit" in crawled["cut"]:
            reason = "attack_time_limit"                  # some pages were never attacked: the result is incomplete, never "clean"
        elif crawled["cut"] == ["crawl_time_limit"] and pages:
            detail["partial"] = "crawl_time_limit"        # what was read was fully examined; the rest was never visited
        elif crawled["cut"]:
            reason = crawled["cut"][0]
        if reason:
            detail["reason"] = reason
            return engines.EngineResult("could_not_check", found["findings"], self._keep_log(detail, zap, ctx))
        return engines.EngineResult("ok", found["findings"], detail)
