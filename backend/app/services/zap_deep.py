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
INJECTABLE: dict = {}       # LAB ONLY: {"targets": int, "headers_all": bool} replaces PRODUCT_REACH for a study run. Empty in the product.
# PROVISIONAL default reach (owner decision 18 Dec 2026). Every bit is named in ZAP 2.17.1's own source (org.parosproxy.paros.core.scanner.ScannerParam):
#   1 TARGET_QUERYSTRING  2 TARGET_POSTDATA (form body)  4 TARGET_COOKIE  8 TARGET_HTTPHEADERS  16 TARGET_URLPATH  32 TARGET_PLAINBODY (a body that is not a form)
# ZAP's own default is 35 (1 + 2 + 32). We add cookies (4) and headers (8) = 47, with headers on every request. URL-path attacks (16) are left out: they
# multiply requests for little gain. The value ZAP reports back must equal this exactly, or the scan stops.
REACH_BITS = {"query string": 1, "form body": 2, "cookies": 4, "headers": 8, "URL path": 16, "plain body": 32}
PRODUCT_REACH = {"targets": 1 | 2 | 4 | 8 | 32, "headers_all": True}
RULES_ONLY: set = set()    # LAB ONLY (the tuning study): attack-rule classes to keep, e.g. {"xss", "sql_injection"}. Empty in the product: every allowed rule.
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
    service_answer = await api.acall("oast", "view", "getActiveScanService")
    callback = (await api.acall("oast", "view", "getCallbackOptions")).get("port")
    if "getActiveScanService" not in service_answer or service_answer["getActiveScanService"] != "" or str(callback) != "0":
        raise zap_runner.ZapError("oast_callback_configured")      # the service key must be present AND empty: a missing answer is not "none"
    return {"active_scan_service": "none", "callback_port": 0}


async def configure_active(api: zap_runner.ZapApi, minutes: int) -> dict:
    """Create the policy, switch on exactly the allowed rules, set the limits, and read the policy back."""
    active = load_active()
    policy = active["policy"]
    name = policy["name"]
    ids = [i for i in rule_ids(active) if not RULES_ONLY or rule_class(i) in RULES_ONLY]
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
    wanted = INJECTABLE or PRODUCT_REACH
    await api.acall("ascan", "action", "setOptionTargetParamsInjectable", Integer=wanted["targets"])
    await api.acall("ascan", "action", "setOptionScanHeadersAllRequests", Boolean="true" if wanted.get("headers_all") else "false")
    reach = await _reach(api, wanted)
    oast = await verify_no_callback_server(api)
    for rule in ids:        # strength and threshold are set on every rule itself, so ZAP's answer is a value, never "DEFAULT"
        await api.acall("ascan", "action", "setScannerAttackStrength", id=rule, attackStrength=policy["attack_strength"], scanPolicyName=name)
        await api.acall("ascan", "action", "setScannerAlertThreshold", id=rule, alertThreshold=policy["alert_threshold"], scanPolicyName=name)
    scanners = (await api.acall("ascan", "view", "scanners", scanPolicyName=name)).get("scanners")
    scanners = scanners if isinstance(scanners, list) else []
    on = sorted((str(s.get("id")) for s in scanners if str(s.get("enabled")).lower() == "true"), key=int)
    if on != ids:
        raise zap_runner.ZapError("attack_rules_not_applied")
    for s in scanners:      # a missing, unreadable or different value stops the scan
        if str(s.get("enabled")).lower() == "true" and (str(s.get("attackStrength")).upper() != policy["attack_strength"]
                                                         or str(s.get("alertThreshold")).upper() != policy["alert_threshold"]):
            raise zap_runner.ZapError("attack_policy_not_applied")
    return {"policy": name, "rules": ids, "strength": policy["attack_strength"], "threshold": policy["alert_threshold"], "oast": oast, "reach": reach}


async def _reach(api: zap_runner.ZapApi, wanted: dict) -> dict:
    """What the attack reaches (bit 1 query, 2 form body, 4 cookies, 8 headers, ...), read back from ZAP. A value that is missing, unreadable or
    different from what was set stops the scan: it never attacks with a reach nobody checked."""
    try:
        targets = (await api.acall("ascan", "view", "optionTargetParamsInjectable")).get("TargetParamsInjectable")
        headers = (await api.acall("ascan", "view", "optionScanHeadersAllRequests")).get("ScanHeadersAllRequests")
    except zap_runner.ZapError:
        raise zap_runner.ZapError("attack_reach_unreadable")
    if str(targets) != str(wanted["targets"]) or str(headers).lower() != ("true" if wanted.get("headers_all") else "false"):
        raise zap_runner.ZapError("attack_reach_not_applied")
    return {"targets": int(targets), "headers_all": str(headers).lower() == "true"}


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
