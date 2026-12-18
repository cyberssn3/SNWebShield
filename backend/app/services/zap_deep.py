"""The attack half of the Deep web app scan: ZAP's ACTIVE rules, limited to the allow-list in app/data/zap/active_rules.json.

Runs inside the same ZAP session as the crawl (engine_zap_baseline), so it has the same guarantees: only the verified host at
its pinned IP through the egress proxy, one ZAP at a time, killed by the scan guard. What is added here:
* a scan policy with ONLY the listed rules on, read back from ZAP before anything is sent (a rule list that did not apply
  means the scan stops: it never runs ZAP's default, much wider, policy);
* a low attack strength, one thread per host, a delay between requests, and a time limit per rule and for the whole run;
* attacks only on pages inside the scan's context (our host), never on the pages the exclusion list names.
"""
import asyncio
import json
import time
from pathlib import Path

from app.core.config import settings
from app.services import zap_runner

RULES_PATH = Path(__file__).resolve().parent.parent / "data" / "zap" / "active_rules.json"
MAX_RULE_MINUTES = 5
DELAY_MS = 150
THREADS_PER_HOST = 1       # the dev-only study tool may raise these two for a practice target on this computer; a product scan never does
POLICY_OVERRIDE: dict = {}  # LAB ONLY (the tuning study): {"attack_strength": ..., "alert_threshold": ...}. Empty in the product: the policy file decides.
INJECTABLE: dict = {}       # LAB ONLY: {"targets": int, "headers_all": bool} for the attack's reach. Empty in the product: ZAP's own defaults, which are read back and recorded.
STRENGTHS = ("LOW", "MEDIUM", "HIGH", "INSANE")
THRESHOLDS = ("LOW", "MEDIUM", "HIGH")


def load_active(path: Path = RULES_PATH) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def rule_ids(active: dict | None = None) -> list[str]:
    return sorted((active or load_active())["rules"], key=int)


def rule_class(plugin_id: str) -> str | None:
    rule = load_active()["rules"].get(str(plugin_id))
    return rule["class"] if rule else None


async def verify_no_callback_server(api: zap_runner.ZapApi) -> dict:
    """The oast add-on is installed only because the attack-rule add-on needs it. It must have NO service switched on for active scans and its
    local callback listener must be off, so an attack rule can never send a payload that tells a server outside to call back."""
    service = (await api.acall("oast", "view", "getActiveScanService")).get("getActiveScanService")
    callback = (await api.acall("oast", "view", "getCallbackOptions")).get("port")
    if str(service or "") != "" or str(callback) != "0":
        raise zap_runner.ZapError("oast_callback_configured")
    return {"active_scan_service": "none", "callback_port": 0}


async def configure_active(api: zap_runner.ZapApi, minutes: int) -> dict:
    """Create the policy, switch on exactly the allowed rules, set the limits, and read the policy back."""
    active = load_active()
    policy = active["policy"]
    name = policy["name"]
    ids = rule_ids(active)
    policy = {**policy, **POLICY_OVERRIDE}
    await api.acall("ascan", "action", "addScanPolicy", scanPolicyName=name, alertThreshold=policy["alert_threshold"],
                    attackStrength=policy["attack_strength"])
    await api.acall("ascan", "action", "disableAllScanners", scanPolicyName=name)
    await api.acall("ascan", "action", "enableScanners", ids=",".join(ids), scanPolicyName=name)
    for option, kind, value in (("setOptionThreadPerHost", "Integer", THREADS_PER_HOST), ("setOptionHostPerScan", "Integer", 1),
                                ("setOptionDelayInMs", "Integer", DELAY_MS), ("setOptionMaxRuleDurationInMins", "Integer", MAX_RULE_MINUTES),
                                ("setOptionMaxScanDurationInMins", "Integer", max(1, minutes)),
                                ("setOptionAllowAttackOnStart", "Boolean", "false")):
        await api.acall("ascan", "action", option, **{kind: value})
    if INJECTABLE:
        await api.acall("ascan", "action", "setOptionTargetParamsInjectable", Integer=INJECTABLE["targets"])
        await api.acall("ascan", "action", "setOptionScanHeadersAllRequests", Boolean="true" if INJECTABLE.get("headers_all") else "false")
    reach = await _reach(api)
    oast = await verify_no_callback_server(api)
    scanners = (await api.acall("ascan", "view", "scanners", scanPolicyName=name)).get("scanners")
    on = sorted((str(s.get("id")) for s in (scanners if isinstance(scanners, list) else []) if str(s.get("enabled")).lower() == "true"), key=int)
    if on != ids:
        raise zap_runner.ZapError("attack_rules_not_applied")
    return {"policy": name, "rules": ids, "strength": policy["attack_strength"], "threshold": policy["alert_threshold"], "oast": oast, "reach": reach}


async def _reach(api: zap_runner.ZapApi) -> dict:
    """What the attack reaches (bit 1 query, 2 form body, 4 URL path, 8 headers, 16 cookies, ...), read back from ZAP and recorded. Never stops the scan."""
    reach = {}
    for key, view in (("targets", "optionTargetParamsInjectable"), ("headers_all", "optionScanHeadersAllRequests")):
        try:
            reach[key] = (await api.acall("ascan", "view", view)).get(view)
        except zap_runner.ZapError:
            reach[key] = None
    return reach


async def attack(api: zap_runner.ZapApi, targets: list[str], guard, deadline: float, policy: str) -> dict:
    """Run the attack rules against each target (inside the context only). Says whether the time ran out first."""
    context = await api.acall("context", "view", "context", contextName="scan")
    context_id = str((context.get("context") or {}).get("id") or "")
    if not context_id.isdigit():
        raise zap_runner.ZapError("context_missing")
    cut, ran = [], 0
    for target in targets:
        if time.monotonic() >= deadline:
            cut.append("attack_time_limit")
            break
        scan_id = (await api.acall("ascan", "action", "scan", url=target + "/", recurse="true", inScopeOnly="true",
                                   scanPolicyName=policy, contextId=context_id)).get("scan")
        if not str(scan_id).isdigit():
            raise zap_runner.ZapError("attack_not_started")
        ran += 1
        while True:
            status = str((await api.acall("ascan", "view", "status", scanId=scan_id)).get("status"))
            if status == "100":
                break
            if guard is not None:
                guard.check()
            if time.monotonic() >= deadline:
                await api.acall("ascan", "action", "stop", scanId=scan_id)
                cut.append("attack_time_limit")
                break
            await asyncio.sleep(2)
    return {"targets_attacked": ran, "cut": sorted(set(cut))}
