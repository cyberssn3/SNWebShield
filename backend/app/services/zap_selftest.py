"""The ZAP self-test. ZAP may run only while this test is passing; any failed check keeps the engine OFF.

Checks (each recorded by name; a failure of ANY check fails the whole test, and nothing is assumed to pass):
  install     both trees (ZAP with ONLY the allowed add-ons, and its pinned Java) equal the committed manifest file by file
  java        the pinned java.exe reports the pinned Temurin version
  start       the REAL ZAP starts as a daemon on 127.0.0.1, reports the pinned version, and refuses an API call without the key
  settings    update and add-on checks are off, the installed add-ons are exactly the allow-list, and ZAP's upstream proxy is the
              egress proxy with no exclusions
  proxy       ZAP reaches an allowed loopback canary through the egress proxy and CANNOT reach a second canary: the proxy refuses an
              IP-literal host and a non-allowed port, and that canary receives no request at all
  exclusions  ZAP's spider, given a page that links to /keep and /logout with /logout excluded, fetches /keep and never /logout
  firewall    the Windows rule that blocks the pinned java.exe's own direct network access exists and is active. Remove it and this fails
  limits      the ZAP process is inside a job object with kill-on-close and the configured memory cap (read back from Windows)
  kill        stopping ZAP ends its process within seconds and deletes its private folder
  active      (only when the Deep scan is switched on) a REAL attack run against the loopback canary with the exact attack policy: the policy is read
              back, no OAST service or callback listener is on, the canary is attacked with forms (POST) and parameters, and the egress proxy saw
              NOTHING but allowed requests to the canary's own host: zero outside connections and zero refused attempts during the attack
  callbacks   during the whole test the egress proxy saw no host other than the allowed canary's (no update, news or OAST calls)
The canaries listen on loopback only, so the test never contacts anything outside this computer.
"""
import asyncio
import json
import subprocess
import sys
import threading
import time
from pathlib import Path

from app.core.config import settings
from app.services import egress_proxy, nuclei_selftest, zap_deep, zap_lock, zap_runner

RULE_NAME = "SNWebShield-ZAP-dev-block"
LINUX_MARKER = "snwebshield-zap-egress"
_cache: dict = {"ok": False, "at": None, "failed": ["not_run"], "checks": {}}

PAGE = (b"<html><head><title>selftest</title></head><body>"
        b"<a href=\"/keep\">keep</a> <a href=\"/logout\">logout</a> <a href=\"/item?id=1\">item</a>"
        b"<form method=\"post\" action=\"/submit\"><input name=\"q\" value=\"x\"></form> SELFTEST-OK</body></html>")


class PathCanary:
    """A loopback HTTP server that records the path of every request. `/` serves a page with two links."""

    def __init__(self, body: bytes = PAGE):
        self.body, self.paths, self.methods, self.port, self._server = body, [], [], 0, None
        self._tasks: set = set()

    @property
    def hits(self) -> int:
        return len(self.paths)

    async def start(self):
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]

    async def _handle(self, reader, writer):
        self._tasks.add(asyncio.current_task())
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
            parts = head.split(b"\r\n", 1)[0].split(b" ")
            self.paths.append(parts[1].decode("latin-1")[:200] if len(parts) > 1 else "?")
            self.methods.append(parts[0].decode("latin-1")[:12])
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n"
                         % len(self.body) + self.body)
            await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def stop(self):
        if self._server:
            self._server.close()
            for task in list(self._tasks):
                task.cancel()
            await asyncio.gather(*self._tasks, return_exceptions=True)
            try:
                await asyncio.wait_for(self._server.wait_closed(), 3)
            except asyncio.TimeoutError:
                pass


def firewall_rule_state(java: Path) -> tuple[bool, str]:
    return nuclei_selftest.firewall_rule_state(java, RULE_NAME, LINUX_MARKER)


def java_version_ok(java: Path, pinned: str) -> tuple[bool, str]:
    """`java -version` of the pinned runtime (no network). The pinned version must appear in its answer."""
    try:
        out = subprocess.run([str(java), "-version"], capture_output=True, text=True, timeout=30, check=False,
                             env=zap_runner.minimal_env(Path(java).parent))
    except (OSError, subprocess.SubprocessError):
        return False, "java_did_not_run"
    text = (out.stderr or "") + (out.stdout or "")
    return pinned in text, ("version " + pinned) if pinned in text else "version NOT confirmed"


async def _spider(api: zap_runner.ZapApi, url: str, context: str, seconds: float = 60) -> str:
    started = await api.acall("spider", "action", "scan", url=url, contextName=context, maxChildren=5, recurse="true", subtreeOnly="")
    scan_id = started.get("scan")
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        status = (await api.acall("spider", "view", "status", scanId=scan_id)).get("status")
        if str(status) == "100":
            return "finished"
        await asyncio.sleep(0.5)
    await api.acall("spider", "action", "stop", scanId=scan_id)
    return "timed_out"


MIN_ATTACK_REQUESTS = 100      # a pass needs a real attack (the product policy sends 900+ to the canary); an attack that did almost nothing proves nothing


def attack_passed(*, outside, foreign_hit, cut, targets, attack_requests, posted, oast_service) -> bool:
    """The active check passes only on containment AND a real attack: enough requests, and a POST (form body) sent."""
    return (not outside and not foreign_hit and set(cut) <= {"attack_time_limit"} and targets == 1
            and attack_requests >= MIN_ATTACK_REQUESTS and bool(posted) and oast_service == "none")


async def active_check(api: zap_runner.ZapApi, canary: PathCanary, proxy: egress_proxy.EgressProxy, foreign: PathCanary, guard=None) -> tuple[bool, str]:
    """A real attack on the loopback canary; everything the proxy sees during it must be an allowed request to the canary's own host.
    The attack uses the PRODUCT policy and reach, which send far more requests than the canary needs, so it is cut after 150 seconds on purpose: what
    is proven is containment (every request allowed, to the canary only, nothing foreign hit, POST sent, no outside callback), not that it finishes."""
    entries_before, hits_before, paths_before = len(proxy.entries), foreign.hits, len(canary.paths)
    try:
        await api.acall("context", "action", "newContext", contextName="scan")
        await api.acall("context", "action", "includeInContext", contextName="scan", regex=r"^http://localhost/.*")
        for name in ("setOptionPostForm", "setOptionProcessForm"):
            await api.acall("spider", "action", name, Boolean="true")
        policy = await zap_deep.configure_active(api, 3)
        await _spider(api, "http://localhost/", "scan", 30)
        attacked = await zap_deep.attack(api, ["http://localhost"], guard, time.monotonic() + 150, policy["policy"])
    except zap_runner.ZapError as error:
        return False, error.code
    new = proxy.entries[entries_before:]
    outside = [e for e in new if e["decision"] != "allowed" or e["host"] != "localhost" or (e["ip"] not in (None, "127.0.0.1"))]
    attack_requests = len(canary.paths) - paths_before
    posted = "POST" in canary.methods[paths_before:]
    ok = attack_passed(outside=outside, foreign_hit=foreign.hits != hits_before, cut=attacked["cut"], targets=attacked["targets_attacked"],
                       attack_requests=attack_requests, posted=posted, oast_service=policy["oast"]["active_scan_service"])
    return ok, (f"{len(policy['rules'])} attack rules, {attack_requests} requests reached the canary (POST sent={posted}), "
                f"proxy entries during the attack={len(new)}, outside or refused={len(outside)}, foreign canary hits={foreign.hits - hits_before}, "
                f"OAST service={policy['oast']['active_scan_service']}, cut={attacked['cut']}")


async def run_all(guard=None) -> dict:
    checks: dict = {}
    failed: list[str] = []
    clock = [time.monotonic()]

    def record(name, ok, detail=""):
        now = time.monotonic()
        checks[name] = {"ok": bool(ok), "detail": detail, "seconds": round(now - clock[0], 1)}
        clock[0] = now
        if not ok:
            failed.append(name)

    try:
        paths = zap_lock.verified_install()
        record("install", True, "every ZAP and Java file matches the manifest; add-ons = allow-list")
    except zap_lock.LockError as error:
        record("install", False, error.code)
        return _finish(checks, failed)

    java_ok, java_detail = await asyncio.to_thread(java_version_ok, paths.java, zap_lock.load_java()["version"])
    record("java", java_ok, java_detail)

    rule_ok, rule_detail = firewall_rule_state(paths.java)
    record("firewall", rule_ok, rule_detail)

    allowed, foreign = PathCanary(), PathCanary(b"LEAKED")
    await allowed.start()
    await foreign.start()
    proxy = egress_proxy.EgressProxy(host="localhost", ip="127.0.0.1", scan_id="zap-selftest", allow_ip=lambda ip: True,
                                     port_map={80: allowed.port},
                                     methods=egress_proxy.DEEP_METHODS if settings.zap_active_enabled else egress_proxy.PASSIVE_METHODS)
    await proxy.start()
    daemon = zap_runner.ZapDaemon(proxy.url, guard, paths=paths)
    pid = None
    try:
        try:
            await daemon.start()
        except zap_runner.ZapError as error:
            record("start", False, f"{error.code}; ZAP output: {daemon.output_tail[-300:]}")
            return _finish(checks, failed)
        pid = daemon.process.pid
        pinned = zap_lock.load_zap()["version"]
        try:
            daemon.api.call("core", "view", "version", key=False)
            keyless_refused = False
        except zap_runner.ZapError:
            keyless_refused = True
        record("start", daemon.version == pinned and keyless_refused,
               f"version {daemon.version}, call without key refused={keyless_refused}")

        api = daemon.api
        try:
            installed = sorted({a.get("id") for a in (await api.acall("autoupdate", "view", "installedAddons")).get("installedAddons", [])})
            check_updates = (await api.acall("autoupdate", "view", "optionCheckOnStart")).get("CheckOnStart")
            addon_updates = (await api.acall("autoupdate", "view", "optionCheckAddonUpdates")).get("CheckAddonUpdates")
            install_updates = (await api.acall("autoupdate", "view", "optionInstallAddonUpdates")).get("InstallAddonUpdates")
            allowed_ids = sorted(zap_lock.load_zap()["addons"])
            updates_off = all(str(v).lower() == "false" for v in (check_updates, addon_updates, install_updates))
            record("settings", installed == allowed_ids and updates_off,
                   f"add-ons={installed}, update checks off={updates_off} (upstream proxy verified at start)")
        except zap_runner.ZapError as error:
            record("settings", False, error.code)

        try:
            await api.acall("core", "action", "accessUrl", url="http://localhost/selftest-ok", followRedirects="false", timeout=40)
            reached = "/selftest-ok" in allowed.paths
        except zap_runner.ZapError as error:
            reached = False
        for url in (f"http://127.0.0.1:{foreign.port}/leak-ip", f"http://localhost:{foreign.port}/leak-port"):
            try:
                await api.acall("core", "action", "accessUrl", url=url, followRedirects="false", timeout=40)
            except zap_runner.ZapError:
                pass
        summary = proxy.summary()
        record("proxy", reached and foreign.hits == 0 and summary["ips_contacted"] in ([], ["127.0.0.1"]),
               f"allowed canary reached={reached}, foreign canary hits={foreign.hits}, refused={summary['refused_reasons']}")

        try:
            await api.acall("context", "action", "newContext", contextName="selftest")
            await api.acall("context", "action", "includeInContext", contextName="selftest", regex=r"^http://localhost/.*")
            await api.acall("context", "action", "excludeFromContext", contextName="selftest", regex=r"^http://localhost/logout.*")
            await api.acall("spider", "action", "excludeFromScan", regex=r"^http://localhost/logout.*")
            state = await _spider(api, "http://localhost/", "selftest")
            kept, excluded = "/keep" in allowed.paths, any(p.startswith("/logout") for p in allowed.paths)
            record("exclusions", state == "finished" and kept and not excluded,
                   f"spider {state}, /keep fetched={kept}, /logout fetched={excluded}")
        except zap_runner.ZapError as error:
            record("exclusions", False, error.code)

        if settings.zap_active_enabled:
            ok, detail = await active_check(api, allowed, proxy, foreign, guard)
            record("active", ok, detail)

        limits = daemon.limits()
        record("limits", limits.get("in_job") and limits.get("kill_on_close") and limits.get("memory_limit_mb") == settings.zap_memory_limit_mb,
               json.dumps(limits))
    finally:
        workdir = daemon.workdir
        stop_started = time.monotonic()
        await daemon.stop()
        if pid is not None:
            gone = not nuclei_selftest.pid_alive(pid)
            cleaned = workdir is None or not workdir.exists()
            record("kill", gone and cleaned, f"process gone={gone} in {time.monotonic() - stop_started:.1f}s, private folder deleted={cleaned}")
        await proxy.stop()
        summary = proxy.summary()
        hosts = set(summary["hosts_allowed"])
        refused_hosts = {e["host"] for e in proxy.entries if e["decision"] == "refused"}
        if pid is not None:
            record("callbacks", hosts <= {"localhost"} and refused_hosts <= {"localhost", "127.0.0.1"},
                   f"hosts allowed={sorted(hosts)}, hosts refused={sorted(refused_hosts)}, allowed={summary['allowed']}, refused={summary['refused']}")
        await allowed.stop()
        await foreign.stop()
    return _finish(checks, failed)


def fingerprint() -> str:
    """What a passing self-test was a test OF: the pinned engine files and add-ons (the lock), the attack rules and policy, the reach, and the
    active-check switch. If any of it changes, an earlier pass no longer counts."""
    import hashlib
    parts = {"zap": zap_lock.load_zap(), "java": zap_lock.load_java(), "rules": zap_deep.RULES_PATH.read_bytes().hex(),
             "reach": zap_deep.INJECTABLE or zap_deep.PRODUCT_REACH, "active": bool(settings.zap_active_enabled)}
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode()).hexdigest()


def _finish(checks, failed) -> dict:
    try:
        marker = fingerprint()
    except Exception:       # a fingerprint that cannot be made is never a pass
        marker, failed = None, failed + ["fingerprint"]
    result = {"ok": not failed, "failed": failed, "checks": checks, "at": time.time(), "fingerprint": marker}
    _cache.clear()
    _cache.update(result)
    return result


_running = threading.Lock()


async def ensure(guard=None) -> dict:
    """The cached passing result if it is recent (and the firewall rule is still active), else a fresh run. A failure is never
    reused as a pass; a scan that finds a self-test already running does not wait for it (ZAP stays off for that scan)."""
    age = time.time() - (_cache.get("at") or 0)
    try:
        same = _cache.get("fingerprint") is not None and _cache.get("fingerprint") == fingerprint()
    except Exception:
        same = False
    if _cache.get("ok") and same and age < settings.zap_selftest_valid_minutes * 60 and ("active" in (_cache.get("checks") or {})) == settings.zap_active_enabled:
        try:
            rule_ok, _ = firewall_rule_state(zap_lock.java_path())
        except zap_lock.LockError:
            rule_ok = False
        if rule_ok:
            return _cache
    if not _running.acquire(blocking=False):
        return {"ok": False, "failed": ["selftest_running"], "checks": {}, "at": time.time()}
    try:
        return await run_all(guard)
    finally:
        _running.release()


async def verify_running(api: zap_runner.ZapApi, version: str | None, check: dict) -> None:
    """At the start of every scan: the ZAP that is running must be the pinned version, with exactly the allowed add-ons (what the self-test
    proved). Anything missing, unreadable or different forgets the cached pass and stops the scan."""
    try:
        installed = sorted({a.get("id") for a in (await api.acall("autoupdate", "view", "installedAddons")).get("installedAddons", [])})
        wanted = sorted(zap_lock.load_zap()["addons"])
        expected_version = zap_lock.load_zap()["version"]
    except (zap_runner.ZapError, KeyError, zap_lock.LockError):
        reset()
        raise zap_runner.ZapError("zap_changed_since_selftest")
    if not version or version != expected_version or installed != wanted:
        reset()
        raise zap_runner.ZapError("zap_changed_since_selftest")


def reset() -> None:
    _cache.clear()
    _cache.update({"ok": False, "at": None, "failed": ["not_run"], "checks": {}})


if __name__ == "__main__":
    outcome = asyncio.run(run_all())
    print(json.dumps(outcome, indent=1))
    sys.exit(0 if outcome["ok"] else 1)
