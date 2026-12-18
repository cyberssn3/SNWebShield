"""Deep web app scan proof on a LOCAL practice target. Development only.

    python -m app.cli.deep_study juice        (OWASP Juice Shop on 127.0.0.1:3000)
    python -m app.cli.deep_study benchmark    (OWASP Benchmark on 127.0.0.1:8080)
    python -m app.cli.deep_study dvwa         (DVWA on 127.0.0.1:4280)

* The three targets are fixed in this file, each on 127.0.0.1 and nowhere else. The only argument is one of those three names.
  No setting or environment variable changes a target. Nothing is ever pointed at snitsolutions.in, sncyberacademy.com or any other
  real site.
* It refuses to run in production, refuses when what answers on the port is not the expected practice application, and refuses when it
  cannot write its audit entry.
* ZAP runs exactly as in a Deep scan: pinned files, passing self-test (firewall rule included), one ZAP at a time, only through the
  egress proxy, the same attack-rule allow-list, the same limits. This tool's proxy connects to 127.0.0.1 only.
* The production code that refuses loopback addresses is not changed: nothing here is reachable from the API or the scan worker.
* The report (docs/accuracy/<date>-deep-<target>.json) lists every attack-rule alert and the score against the target's ground truth:
  per class, the true positives, misses and false positives. Alert text is redacted like product evidence.
"""
import asyncio
import time
import json
import re
import sys
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

from app.cli import zap_study
from app.core import environment
from app.core.config import settings
from app.db.session import SessionLocal
from app.services import job_engine
from app.services import deep_scoring, egress_proxy, engine_zap_baseline, zap_deep, zap_lock, zap_selftest
from app.services.detect_versions import probe_open_port
from app.services.zap_slot import ZapSlot

HOST, IP = "localhost", "127.0.0.1"
TARGETS = {
    "juice": {"truth": "juice-shop", "port": 3000, "marker": "OWASP Juice Shop", "title": "OWASP Juice Shop (local)", "scheme": "http"},
    "benchmark": {"port": 8443, "marker": "OWASP Benchmark", "title": "OWASP Benchmark (local)", "scheme": "https", "base": "/benchmark",
                  "lab": {"requests_per_second": 60, "minutes": 300, "threads": 6, "delay_ms": 0}},
    "dvwa": {"port": 4280, "marker": "Damn Vulnerable Web Application", "title": "DVWA (local)"},
}
GROUND_TRUTH_DIR = Path(__file__).resolve().parents[3] / "data" / "ground_truth"
REPORT_DIR = zap_study.REPORT_DIR


def proxy_factory_for(port: int):
    def factory(*, host: str, ip: str, scan_id: str, log_path=None, methods=egress_proxy.PASSIVE_METHODS, max_connections=None):
        if (host, ip) != (HOST, IP):
            raise zap_study.Refused("the study proxy only serves the local practice target")
        return egress_proxy.EgressProxy(host=HOST, ip=IP, scan_id=scan_id, log_path=log_path, methods=methods, max_connections=max_connections,
                                        allow_ip=lambda address: address == IP, port_map={80: port, 443: port})
    return factory


def raw_request(seed: dict, scheme: str = "http") -> str:
    """One seed as a plain HTTP request to the practice target. Seeds are fixed lists in our own ground-truth file, with made-up values only."""
    body = seed.get("body") or ""
    lines = [f"{seed['method']} {scheme}://{HOST}{seed['path']} HTTP/1.1", f"Host: {HOST}"]
    lines += [f"{name}: {value}" for name, value in seed.get("headers") or []]
    if seed.get("cookies"):
        lines.append("Cookie: " + "; ".join(f"{name}={value}" for name, value in seed["cookies"]))
    if body:
        lines += [f"Content-Type: {seed.get('content_type', 'application/json')}", f"Content-Length: {len(body.encode())}"]
    return "\r\n".join(lines) + "\r\n\r\n" + body


def outside_sample_regex(names: list[str]) -> str:
    """Matches every Benchmark test page that is NOT one of the sampled cases (they are neither crawled nor attacked in the lab)."""
    return rf"^https?://[^/]+/benchmark/.*BenchmarkTest(?!(?:{'|'.join(n[-5:] for n in sorted(names))})(?:\D|$))\d{{5}}.*$"


def make_engine(port: int, seeds: list | None = None, scheme: str = "http", only_tests: list[str] | None = None):
    class DeepStudyEngine(zap_study.StudyEngine):
        proxy_factory = staticmethod(proxy_factory_for(port))

        async def narrow(self, api, ctx) -> None:
            """LAB ONLY: keep the crawl and the attack on the sampled test cases, so the run finishes in hours instead of days."""
            if only_tests:
                regex = outside_sample_regex(only_tests)
                await api.acall("context", "action", "excludeFromContext", contextName="scan", regex=regex)
                await api.acall("spider", "action", "excludeFromScan", regex=regex)
                await api.acall("ascan", "action", "excludeFromScan", regex=regex)

        async def seed(self, api, ctx) -> int:
            """LAB ONLY: the practice app's known addresses and API paths, because its classic crawl cannot see them. Sent through the same proxy."""
            done = 0
            for item in seeds or []:
                await api.acall("core", "action", "sendRequest", request=raw_request(item, scheme), followRedirects="false")
                done += 1
            return done
    return DeepStudyEngine()


def _read_start_page(target: dict) -> str:
    import ssl
    import urllib.request
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    try:
        with urllib.request.urlopen(f"{target['scheme']}://{IP}:{target['port']}{target['base']}/Index.html", context=context, timeout=20) as answer:
            return answer.read(200_000).decode("utf-8", "replace")
    except OSError:
        return ""


async def identify(name: str):
    target = TARGETS[name]
    if target.get("base"):      # an application under a path: read its own start page (127.0.0.1 only; its self-made certificate cannot be verified)
        body = await asyncio.to_thread(_read_start_page, target)
        if target["marker"] not in body:
            raise zap_study.Refused(f"what answers on {IP}:{target['port']} is not {target['title']} (is it running?)")
        return None
    probe = await probe_open_port(IP, target["port"], HOST, timeout=30)      # (TLS is detected from the answer)
    if not probe.web or target["marker"] not in probe.web.body:
        raise zap_study.Refused(f"what answers on {IP}:{target['port']} is not {target['title']} (is it running?)")
    return probe


def load_truth(name: str) -> dict | None:
    path = GROUND_TRUTH_DIR / f"{TARGETS[name].get('truth', name)}-active.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def score(alerts: list[dict], truth: dict | None) -> dict:
    attack_alerts = [a for a in alerts if deep_scoring.alert_class(a)]
    if not truth:
        return {"note": "no ground truth file for this target", "attack_alerts": len(attack_alerts)}
    if "tests" in truth:
        return {"kind": "every test case labelled", "classes": deep_scoring.score_tests(alerts, truth["tests"])}
    return {"kind": "hand-made list of known weaknesses", "classes": deep_scoring.score_entries(alerts, truth["entries"])}


def audit(name: str, action: str, detail: dict) -> None:
    """An audit entry that cannot be written stops the run (the caller does not catch this)."""
    with SessionLocal() as db:
        job_engine.event(db, action, detail={"target": f"{IP}:{TARGETS[name]['port']}", "target_name": name, **detail})
        db.commit()


DEFAULT_OPTIONS = {"vectors": "forms", "strength": None, "threshold": None, "reach": "default", "cap": "product", "heap": None, "rules": "all", "order": "normal", "tag": ""}
CORE3 = {"xss", "sql_injection", "command_injection"}
LAB_MAX_CONNECTIONS = 400_000      # LAB ONLY (127.0.0.1): the product keeps egress_proxy.DEEP_MAX_CONNECTIONS (60,000)
ALL_REACH = {"targets": 31, "headers_all": True}      # query, form body, cookies, headers, URL path (the five input kinds ZAP can attack)


def parse_options(args: list[str]) -> dict | None:
    """Only these fixed options, each with a fixed set of values. Anything else: None (refused)."""
    options, i = dict(DEFAULT_OPTIONS), 0
    allowed = {"--vectors": ("forms", "all"), "--strength": zap_deep.STRENGTHS, "--threshold": zap_deep.THRESHOLDS, "--reach": ("default", "all"), "--cap": ("product", "lab"), "--heap": ("2048", "3072"), "--rules": ("all", "core3"), "--order": ("normal", "rounds")}
    while i < len(args):
        key = args[i]
        if i + 1 >= len(args):
            return None
        value = args[i + 1]
        if key in allowed and value in allowed[key]:
            options[key[2:]] = value
        elif key == "--tag" and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,39}", value):
            options["tag"] = value
        else:
            return None
        i += 2
    return options


async def study(name: str, report_dir: Path = REPORT_DIR, options: dict | None = None) -> Path:
    """Runs the study with some settings changed for THIS process only, and puts every one of them back afterwards."""
    options = {**DEFAULT_OPTIONS, **(options or {})}
    saved = (settings.zap_active_enabled, settings.zap_deep_requests_per_second, settings.zap_deep_minutes, zap_deep.THREADS_PER_HOST, zap_deep.DELAY_MS,
             dict(zap_deep.POLICY_OVERRIDE), dict(zap_deep.INJECTABLE), egress_proxy.DEEP_MAX_CONNECTIONS, zap_deep.attack, settings.zap_heap_mb)
    try:
        MACHINE.clear()
        MACHINE.update(ram_total_mb=ram_mb()[0], ram_free_mb_at_start=ram_mb()[1], ram_free_mb_lowest=ram_mb()[1], heap_mb=int(options["heap"]) if options["heap"] else settings.zap_heap_mb, stopped_for=None)
        if options["heap"]:
            settings.zap_heap_mb = int(options["heap"])      # this process only; the product keeps its own setting
        if options["cap"] == "lab":
            egress_proxy.DEEP_MAX_CONNECTIONS = LAB_MAX_CONNECTIONS
        zap_deep.attack = _attack_with_counts(_attack_in_rounds(saved[8]) if options["order"] == "rounds" else saved[8])
        zap_deep.POLICY_OVERRIDE.clear()
        if options["strength"]:
            zap_deep.POLICY_OVERRIDE["attack_strength"] = options["strength"]
        if options["threshold"]:
            zap_deep.POLICY_OVERRIDE["alert_threshold"] = options["threshold"]
        zap_deep.RULES_ONLY.clear()
        zap_deep.INJECTABLE.clear()      # the wider reach is switched on only AFTER the self-test (its 3-minute attack check is sized for the default reach)
        return await _study(name, report_dir, options)
    finally:
        (settings.zap_active_enabled, settings.zap_deep_requests_per_second, settings.zap_deep_minutes,
         zap_deep.THREADS_PER_HOST, zap_deep.DELAY_MS) = saved[:5]
        zap_deep.POLICY_OVERRIDE.clear()
        zap_deep.POLICY_OVERRIDE.update(saved[5])
        zap_deep.INJECTABLE.clear()
        zap_deep.INJECTABLE.update(saved[6])
        zap_deep.RULES_ONLY.clear()
        egress_proxy.DEEP_MAX_CONNECTIONS, zap_deep.attack, settings.zap_heap_mb = saved[7], saved[8], saved[9]
        PLUGIN_REQUESTS.clear()
        ROUNDS_LOG.clear()


MACHINE: dict = {}              # heap and RAM facts for the report (study only)
CLOCK_JUMP_SECONDS = 60       # the watch loop runs every 5 s: a longer gap means the computer slept or froze, so timings and rule time limits of that run are unreliable
MIN_FREE_RAM_MB = 1024         # below this the run is stopped cleanly so the computer does not freeze


def ram_mb() -> tuple[int, int]:
    """(total, free) physical memory in MB, from Windows itself (no extra package)."""
    import ctypes
    if sys.platform != "win32":     # Linux: read /proc/meminfo (the study is built for Windows, but its tests must also run on the server)
        values = {}
        with open("/proc/meminfo", encoding="ascii") as handle:
            for line in handle:
                name, _, rest = line.partition(":")
                values[name] = int(rest.split()[0]) // 1024
        return values.get("MemTotal", 0), values.get("MemAvailable", 0)

    class Status(ctypes.Structure):
        _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong), ("total", ctypes.c_ulonglong), ("free", ctypes.c_ulonglong),
                    ("page_total", ctypes.c_ulonglong), ("page_free", ctypes.c_ulonglong), ("virt_total", ctypes.c_ulonglong),
                    ("virt_free", ctypes.c_ulonglong), ("ext", ctypes.c_ulonglong)]
    status = Status()
    status.length = ctypes.sizeof(Status)
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status))
    return int(status.total // 2**20), int(status.free // 2**20)


PLUGIN_REQUESTS: dict = {}      # rule id -> requests ZAP says that rule sent (read from ZAP's own scan progress; study only)


def plugin_requests(progress: dict) -> dict:
    """{rule id: requests} out of ZAP's scanProgress answer; anything unreadable gives {}."""
    out: dict = {}
    try:
        for host in (progress.get("scanProgress") or [None, {}])[1].get("HostProcess") or []:
            for plugin in host.get("Plugin") or []:
                out[str(plugin.get("id"))] = out.get(str(plugin.get("id")), 0) + int(plugin.get("reqCount") or 0)
    except (AttributeError, IndexError, TypeError, ValueError):
        return {}
    return out


def _attack_with_counts(real):
    """Study only: runs the real attack and, beside it, reads ZAP's per-rule request counts so the report can say requests per category."""
    async def wrapper(api, targets, guard, deadline, policy):
        async def watch():
            try:
                while True:
                    await asyncio.sleep(5)
                    ids = (await api.acall("ascan", "view", "scans")).get("scans") or []
                    for entry in ids:
                        got = plugin_requests(await api.acall("ascan", "view", "scanProgress", scanId=str(entry.get("id"))))
                        for rule, count in got.items():
                            PLUGIN_REQUESTS[rule] = max(PLUGIN_REQUESTS.get(rule, 0), count)
            except asyncio.CancelledError:
                raise
            except Exception:       # counting is only a measurement: it never stops or changes the attack
                return
        task = asyncio.create_task(watch())
        attack = asyncio.ensure_future(real(api, targets, guard, deadline, policy))
        try:
            last = time.time()
            while not attack.done():
                await asyncio.wait({attack}, timeout=5)
                now = time.time()
                if now - last > CLOCK_JUMP_SECONDS:
                    MACHINE.setdefault("clock_jumps_s", []).append(int(now - last))
                last = now
                free = ram_mb()[1]
                MACHINE["ram_free_mb_lowest"] = min(MACHINE.get("ram_free_mb_lowest", free), free)
                if not attack.done() and free < MIN_FREE_RAM_MB:      # stop cleanly: ZAP is told to stop, the reason is recorded, the result is "could not check"
                    MACHINE["stopped_for"] = f"low_memory (free {free} MB, limit {MIN_FREE_RAM_MB} MB)"
                    attack.cancel()
                    try:
                        await api.acall("ascan", "action", "stopAllScans")
                    except Exception:
                        pass
                    return {"targets_attacked": 1, "cut": ["low_memory"]}
            return attack.result()
        finally:
            task.cancel()
            if not attack.done():
                attack.cancel()
    return wrapper


def completeness(state: str, detail: dict, cap: int) -> str:
    """One plain word for the report: did the run finish what it set out to do, so settings can be compared at the same budget?"""
    proxy = detail.get("proxy") or {}
    if MACHINE.get("clock_jumps_s"):
        return "invalid: the computer slept or froze during the run"
    if MACHINE.get("stopped_for"):
        return f"incomplete ({MACHINE['stopped_for']})"
    if (proxy.get("allowed") or 0) >= cap:
        return "incomplete (cap reached)"
    return "complete" if state == "ok" else f"incomplete ({detail.get('reason')})"


def by_way_in(score_classes: dict, truth: dict | None) -> dict:
    """found/vulnerable per way in (form, url, header, cookie), from the labelled truth and the missed lists."""
    if not truth or "tests" not in truth:
        return {}
    missed = {c: set(v.get("missed_cases", [])) for c, v in score_classes.items()}
    out: dict = {}
    for name, test in truth["tests"].items():
        if not test.get("vulnerable"):
            continue
        for way in (truth.get("vectors", {}).get(name) or ["unknown"]):
            row = out.setdefault(way, [0, 0])
            row[1] += 1
            row[0] += 0 if name in missed.get(test["class"], set()) else 1
    return {way: f"{f}/{n}" for way, (f, n) in sorted(out.items())}


def requests_by_class() -> dict:
    out: dict = {}
    for rule, count in PLUGIN_REQUESTS.items():
        key = zap_deep.rule_class(rule) or "other"
        out[key] = out.get(key, 0) + count
    return dict(sorted(out.items()))


async def _study(name: str, report_dir: Path, options: dict) -> Path:
    target = TARGETS[name]
    await identify(name)
    settings.zap_active_enabled = True      # this process only: the self-test must include its active-scan check (it is never saved anywhere)
    zap_lock.verified_install()
    slot = ZapSlot()
    if not await slot.acquire(0, None):
        raise zap_study.Refused("another ZAP run is going on")
    try:
        check = await zap_selftest.ensure()
        if not check["ok"]:
            raise zap_study.Refused(f"the ZAP self-test failed: {check['failed']}")
        if options["reach"] == "all":
            zap_deep.INJECTABLE.update(ALL_REACH)
        if options["rules"] == "core3":      # the reduced study: only cross-site scripting, SQL injection and command injection rules attack
            zap_deep.RULES_ONLY.update(CORE3)
        scan_id = f"deepstudy-{uuid4().hex[:12]}"
        audit(name, "deep_study_started", {"study_id": scan_id, "port": target["port"], "attack_rules": zap_deep.rule_ids()})
        truth = load_truth(name)
        seeds = (truth or {}).get("seed_requests_all" if options["vectors"] == "all" else "seed_requests")
        engine = make_engine(target["port"], seeds, target["scheme"],
                             list(((truth or {}).get("tests") or {}).keys()) if target.get("base") else None)
        lab = target.get("lab")
        if lab:      # a practice target on this computer may be attacked faster than a customer's site ever would be
            settings.zap_deep_requests_per_second = lab["requests_per_second"]
            settings.zap_deep_minutes = lab["minutes"]
            zap_deep.THREADS_PER_HOST, zap_deep.DELAY_MS = lab["threads"], lab["delay_ms"]
        try:
            ctx = SimpleNamespace(domain=HOST, ip=IP, scan_id=scan_id, scan_type="deep")
            result = await engine._scan(ctx, [f"{target['scheme']}://{HOST}{target.get('base', '')}"], None, check)
        except BaseException as error:
            audit(name, "deep_study_finished", {"study_id": scan_id, "result": "error", "error": type(error).__name__})
            raise
        audit(name, "deep_study_finished", {"study_id": scan_id, "result": result.state, "reason": result.detail.get("reason"),
                                            "requests": result.detail.get("requests"), "methods": result.detail.get("requests_by_method")})
    finally:
        slot.release()
    report = {"target": target["title"], "study_id": scan_id, "run_at": datetime.now(UTC).isoformat(timespec="seconds"),
              "state": result.state, "detail": {k: v for k, v in result.detail.items() if k != "proxy_log"},
              "alerts_by_rule": _count_rules(engine.raw), "score": score(engine.raw, truth), "lab_seeding": bool((truth or {}).get("seed_requests")), "options": {**options, "max_connections": egress_proxy.DEEP_MAX_CONNECTIONS}, "machine": dict(MACHINE), "completeness": completeness(result.state, result.detail, egress_proxy.DEEP_MAX_CONNECTIONS), "by_way_in": by_way_in((score(engine.raw, truth) or {}).get("classes", {}), truth),
              "requests_by_rule": dict(PLUGIN_REQUESTS), "rounds": list(ROUNDS_LOG), "requests_by_class": requests_by_class(), "alerts": engine.raw}
    report_dir.mkdir(parents=True, exist_ok=True)
    path = report_dir / f"{datetime.now(UTC).date().isoformat()}-deep-{name}{'-' + options['tag'] if options['tag'] else ''}.json"
    path.write_text(json.dumps(report, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def _count_rules(alerts: list[dict]) -> dict:
    counts: dict = {}
    for a in alerts:
        key = f"{a.get('rule')} {a.get('name')}"
        counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: -kv[1]))


def main(argv=None) -> int:
    if environment.refuse_in_production("deep_study"):
        return 3
    args = sys.argv[1:] if argv is None else list(argv)
    options = parse_options(args[1:]) if args else None
    if not args or args[0] not in TARGETS or options is None:
        print(f"deep_study takes one target name, one of: {', '.join(TARGETS)} (the targets are fixed), then only these options: "
              "--vectors forms|all, --strength LOW|MEDIUM|HIGH|INSANE, --threshold LOW|MEDIUM|HIGH, --reach default|all, --cap product|lab, --heap 2048|3072, --rules all|core3, --order normal|rounds, --tag <word>.")
        return 2
    try:
        path = asyncio.run(study(args[0], REPORT_DIR, options))
    except (zap_study.Refused, zap_lock.LockError) as error:
        print(f"Not run: {error}")
        return 1
    print(f"Report written to {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())


# The round-based order (STUDY ONLY, the product is unchanged): the best rule of each class first, then the rest, so a small budget is not all spent on the first rules ZAP happens to run.
ROUNDS = (
    ("round 1: the main rule of each class", ("40012", "40018", "90020")),                       # reflected cross-site scripting, SQL injection, OS command injection
    ("round 2: stored cross-site scripting and command injection (timing)", ("40014", "40016", "40017", "90037")),
    ("round 3: database-specific SQL injection", ("40019", "40020", "40021", "40022", "40027")),
)
ROUNDS_LOG: list = []      # per round: the rules, requests ZAP says they sent, and how it ended (study only)


def split_rounds(enabled: list[str]) -> list[tuple[str, list[str]]]:
    """The rounds with only the rules that are switched on in the policy; any enabled rule not named above goes last, so nothing is dropped."""
    named = {r for _, ids in ROUNDS for r in ids}
    out = [(name, [r for r in ids if r in enabled]) for name, ids in ROUNDS]
    rest = [r for r in enabled if r not in named]
    if rest:
        out.append(("last round: all other enabled rules", rest))
    return [(n, ids) for n, ids in out if ids]


def _attack_in_rounds(real):
    """Study only: runs the real attack once per round, with only that round's rules switched on in the policy. Each round is a short scan."""
    async def wrapper(api, targets, guard, deadline, policy):
        scanners = (await api.acall("ascan", "view", "scanners", scanPolicyName=policy)).get("scanners") or []
        enabled = [str(x.get("id")) for x in scanners if str(x.get("enabled")).lower() == "true"]
        ran, cut = 0, set()
        for name, ids in split_rounds(enabled):
            await api.acall("ascan", "action", "disableAllScanners", scanPolicyName=policy)
            await api.acall("ascan", "action", "enableScanners", ids=",".join(ids), scanPolicyName=policy)
            result = await real(api, targets, guard, deadline, policy)
            ran = max(ran, result["targets_attacked"])
            cut |= set(result["cut"])
            ROUNDS_LOG.append({"round": name, "rules": ids, "requests": {r: PLUGIN_REQUESTS.get(r, 0) for r in ids}, "cut": result["cut"]})
            if cut:      # the time ran out or the run was stopped: later rounds would not get a fair share either
                break
        return {"targets_attacked": ran, "cut": sorted(cut)}
    return wrapper
