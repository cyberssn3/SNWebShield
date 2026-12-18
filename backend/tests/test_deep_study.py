"""The dev-only Deep scan proof tool: three fixed loopback targets, never in production, always audited, and a score that
separates true positives, misses and false positives per class."""
import asyncio

import pytest
from sqlalchemy import select

from app.cli import deep_study, zap_study
from app.core.config import settings
from app.models.jobs import ExecutionEvent
from app.services import deep_scoring, egress_proxy, engines


def test_refused_in_production(monkeypatch, capsys):
    monkeypatch.setattr(settings, "environment", "production")
    monkeypatch.setattr(deep_study, "study", lambda *a: pytest.fail("it must not run"))
    assert deep_study.main(["juice"]) == 3
    assert "refuses to run" in capsys.readouterr().out


@pytest.mark.parametrize("args", [[], ["example.com"], ["juice", "benchmark"], ["--host", "example.com"], ["JUICE"]])
def test_only_one_of_the_three_fixed_names_is_accepted(monkeypatch, args):
    monkeypatch.setattr(deep_study, "study", lambda *a: pytest.fail("it must not run"))
    assert deep_study.main(args) == 2


def test_targets_are_fixed_and_loopback_only():
    assert deep_study.IP == "127.0.0.1" and set(deep_study.TARGETS) == {"juice", "benchmark", "dvwa"}
    for name, target in deep_study.TARGETS.items():
        proxy = deep_study.proxy_factory_for(target["port"])(host="localhost", ip="127.0.0.1", scan_id="x", methods=egress_proxy.DEEP_METHODS)
        assert proxy.port_map == {80: target["port"], 443: target["port"]}
        assert [ip for ip in ("127.0.0.1", "127.0.0.2", "10.0.0.5", "169.254.169.254", "93.184.216.34") if proxy.allow_ip(ip)] == ["127.0.0.1"]
        assert proxy._refusal("example.com", 80, allowed_port=80) == "other_host"
        assert proxy.methods == egress_proxy.DEEP_METHODS


@pytest.mark.parametrize("host,ip", [("example.com", "127.0.0.1"), ("localhost", "10.0.0.5"), ("localhost", "93.184.216.34")])
def test_proxy_serves_only_the_local_target(host, ip):
    with pytest.raises(zap_study.Refused):
        deep_study.proxy_factory_for(3000)(host=host, ip=ip, scan_id="x")


def _ready(monkeypatch, *, marker="OWASP Juice Shop", selftest_ok=True):
    from app.services.detect_versions import PortProbe, WebPage

    async def probe(ip, port, host, timeout=0):
        item = PortProbe(port=port)
        item.web = WebPage(port=port, tls=False, status=200, headers={}, cookies=[], body=f"<title>{marker}</title>")
        return item

    async def ensure(*a):
        return {"ok": selftest_ok, "failed": [] if selftest_ok else ["firewall"], "at": 0}

    class Slot:
        async def acquire(self, *a):
            return True

        def release(self):
            pass

    monkeypatch.setattr(deep_study, "probe_open_port", probe)
    monkeypatch.setattr(deep_study.zap_selftest, "ensure", ensure)
    monkeypatch.setattr(deep_study.zap_lock, "verified_install", lambda: None)
    monkeypatch.setattr(deep_study, "ZapSlot", Slot)


def test_nothing_runs_when_something_else_answers(monkeypatch, tmp_path):
    _ready(monkeypatch, marker="Another app")
    with pytest.raises(zap_study.Refused):
        asyncio.run(deep_study.study("juice", tmp_path))


def test_nothing_runs_when_the_self_test_fails(monkeypatch, tmp_path):
    _ready(monkeypatch, selftest_ok=False)
    monkeypatch.setattr(zap_study.StudyEngine, "_scan", lambda *a: pytest.fail("ZAP must not start"))
    with pytest.raises(zap_study.Refused):
        asyncio.run(deep_study.study("juice", tmp_path))


def test_nothing_runs_without_an_audit_entry(monkeypatch, tmp_path):
    _ready(monkeypatch)
    monkeypatch.setattr(deep_study, "audit", lambda *a: (_ for _ in ()).throw(OSError("database not writable")))
    monkeypatch.setattr(zap_study.StudyEngine, "_scan", lambda *a: pytest.fail("ZAP must not start"))
    with pytest.raises(OSError):
        asyncio.run(deep_study.study("juice", tmp_path))


def test_a_run_is_a_deep_scan_audited_and_reported_with_its_score(monkeypatch, tmp_path):
    _ready(monkeypatch)
    seen = {}

    async def scan(self, ctx, targets, guard, check):
        seen.update(scan_type=ctx.scan_type, domain=ctx.domain, ip=ctx.ip, targets=targets)
        self.raw = [{"rule": "40018", "name": "SQL Injection", "path": "/rest/products/search", "param": "q"}]
        return engines.EngineResult("ok", [], {"requests": 9, "requests_by_method": {"GET": 8, "POST": 1}})

    monkeypatch.setattr(zap_study.StudyEngine, "_scan", scan)
    path = asyncio.run(deep_study.study("juice", tmp_path))
    assert seen == {"scan_type": "deep", "domain": "localhost", "ip": "127.0.0.1", "targets": ["http://localhost"]}
    assert path.name.endswith("-deep-juice.json")
    with deep_study.SessionLocal() as db:
        events = db.scalars(select(ExecutionEvent).where(ExecutionEvent.action.in_(["deep_study_started", "deep_study_finished"]))).all()
    assert sorted(e.action for e in events) == ["deep_study_finished", "deep_study_started"]
    assert all(e.detail["target"] == "127.0.0.1:3000" for e in events)


# --- the score ---------------------------------------------------------------------------------------------------------

ALERT = {"rule": "40018", "name": "SQL Injection", "path": "http://localhost/rest/products/search?q=x", "param": "q"}


def test_entries_are_true_positives_misses_out_of_reach_or_not_in_the_ground_truth():
    entries = [{"id": "search", "class": "sql_injection", "path": "/rest/products/search"},
               {"id": "login", "class": "sql_injection", "path": "/rest/user/login"},
               {"id": "dom", "class": "xss", "path": "/", "detectable_by_zap": False, "why": "client-side only"}]
    other = {"rule": "40012", "name": "XSS", "path": "http://localhost/other", "param": "x"}
    passive = {"rule": "10038", "name": "No CSP", "path": "http://localhost/"}
    got = deep_scoring.score_entries([ALERT, other, passive], entries)
    assert got["sql_injection"]["true_positives"] == ["search"] and got["sql_injection"]["misses"] == ["login"]
    assert got["xss"]["out_of_reach"] == [{"id": "dom", "why": "client-side only"}]
    assert [a["path"] for a in got["xss"]["not_in_ground_truth"]] == ["/other"]
    assert "10038" not in str(got)       # a passive rule is never scored as an attack result


def test_labelled_tests_give_exact_counts_per_class():
    tests = {"BenchmarkTest00001": {"class": "sql_injection", "vulnerable": True},
             "BenchmarkTest00002": {"class": "sql_injection", "vulnerable": True},
             "BenchmarkTest00003": {"class": "sql_injection", "vulnerable": False},
             "BenchmarkTest00004": {"class": "sql_injection", "vulnerable": False}}
    alerts = [{"rule": "40018", "path": "http://localhost/benchmark/sqli-00/BenchmarkTest00001"},
              {"rule": "40018", "path": "http://localhost/benchmark/sqli-00/BenchmarkTest00003"},
              {"rule": "40012", "path": "http://localhost/benchmark/sqli-00/BenchmarkTest00002"}]       # wrong class: does not count
    cell = deep_scoring.score_tests(alerts, tests)["sql_injection"]
    assert (cell["tp"], cell["fn"], cell["fp"], cell["tn"]) == (1, 1, 1, 1)
    assert cell["true_positive_rate"] == 0.5 and cell["false_positive_rate"] == 0.5
    assert cell["missed_cases"] == ["BenchmarkTest00002"] and cell["false_positive_cases"] == ["BenchmarkTest00003"]


def test_seeding_exists_only_in_the_study_tool_and_sends_through_the_same_proxy():
    from app.services import engine_zap_baseline

    assert asyncio.run(engine_zap_baseline.ZapBaselineEngine().seed(None, None)) == 0          # a product scan seeds nothing
    sent = []

    class Api:
        async def acall(self, component, kind, name, **params):
            sent.append((component, kind, name, params["request"]))
            return {}

    engine = deep_study.make_engine(3000, [{"method": "GET", "path": "/a?b=1"}, {"method": "POST", "path": "/c", "body": "{}"}])
    assert asyncio.run(engine.seed(Api(), None)) == 2
    assert sent[0][3].startswith("GET http://localhost/a?b=1 HTTP/1.1\r\nHost: localhost\r\n")
    assert sent[1][3].endswith("Content-Length: 2\r\n\r\n{}")
    assert deep_study.make_engine(3000) is not None and asyncio.run(deep_study.make_engine(3000).seed(Api(), None)) == 0
    truth = deep_study.load_truth("juice")
    assert truth["seed_requests"] and all(s["path"].startswith("/") and "://" not in s["path"].split("?")[0] for s in truth["seed_requests"])     # addresses on the target only


def test_study_options_are_a_fixed_short_list_and_nothing_else_is_accepted(monkeypatch):
    monkeypatch.setattr(deep_study, "study", lambda *a: pytest.fail("it must not run"))
    assert deep_study.parse_options(["--vectors", "all", "--strength", "HIGH", "--threshold", "LOW", "--reach", "all", "--tag", "runB"]) == {
        "vectors": "all", "strength": "HIGH", "threshold": "LOW", "reach": "all", "cap": "product", "heap": None, "rules": "all", "order": "normal", "tag": "runB"}
    assert deep_study.parse_options([]) == deep_study.DEFAULT_OPTIONS
    for bad in (["--host", "example.com"], ["--vectors"], ["--strength", "EXTREME"], ["--tag", "../x"], ["--tag", "a b"], ["--reach", "everything"]):
        assert deep_study.parse_options(bad) is None
    assert deep_study.main(["benchmark", "--strength", "EXTREME"]) == 2


def test_the_lab_overrides_are_empty_in_the_product_and_put_back_after_a_study(monkeypatch):
    from app.services import zap_deep
    assert zap_deep.POLICY_OVERRIDE == {} and zap_deep.INJECTABLE == {}

    async def fake(name, report_dir, options):
        assert zap_deep.POLICY_OVERRIDE == {"attack_strength": "HIGH"} and zap_deep.INJECTABLE == {}   # the wider reach is added only after the self-test
        raise RuntimeError("stop")
    monkeypatch.setattr(deep_study, "_study", fake)
    import asyncio
    with pytest.raises(RuntimeError):
        asyncio.run(deep_study.study("benchmark", options={"strength": "HIGH", "reach": "all"}))
    assert zap_deep.POLICY_OVERRIDE == {} and zap_deep.INJECTABLE == {}


def test_a_seed_can_carry_cookies_and_headers():
    text = deep_study.raw_request({"method": "GET", "path": "/benchmark/x", "cookies": [["a", "1"], ["b", "2"]], "headers": [["Referer", "SafeText"]]}, "https")
    assert "Referer: SafeText\r\n" in text and "Cookie: a=1; b=2\r\n" in text and text.endswith("\r\n\r\n")


def test_lab_cap_is_an_option_applied_for_the_study_only_and_put_back(monkeypatch):
    assert deep_study.parse_options(["--cap", "lab"])["cap"] == "lab"
    assert deep_study.parse_options(["--cap", "999999"]) is None
    assert deep_study.DEFAULT_OPTIONS["cap"] == "product"
    before = egress_proxy.DEEP_MAX_CONNECTIONS
    assert before == 60_000

    async def fake(name, report_dir, options):
        assert egress_proxy.DEEP_MAX_CONNECTIONS == deep_study.LAB_MAX_CONNECTIONS == 400_000
        raise RuntimeError("stop")
    monkeypatch.setattr(deep_study, "_study", fake)
    with pytest.raises(RuntimeError):
        asyncio.run(deep_study.study("benchmark", options={"cap": "lab"}))
    assert egress_proxy.DEEP_MAX_CONNECTIONS == 60_000


def test_plugin_requests_reads_zaps_progress_and_gives_nothing_when_unreadable():
    progress = {"scanProgress": ["http://x", {"HostProcess": [{"Plugin": [{"id": "40018", "reqCount": "12"}, {"id": "6", "reqCount": 3}]}]}]}
    assert deep_study.plugin_requests(progress) == {"40018": 12, "6": 3}
    assert deep_study.plugin_requests({}) == {} and deep_study.plugin_requests({"scanProgress": "x"}) == {}


def test_by_way_in_counts_found_over_vulnerable():
    truth = {"tests": {"a": {"class": "xss", "vulnerable": True}, "b": {"class": "xss", "vulnerable": True},
                       "c": {"class": "xss", "vulnerable": False}}, "vectors": {"a": ["form"], "b": ["form"], "c": ["form"]}}
    assert deep_study.by_way_in({"xss": {"missed_cases": ["b"]}}, truth) == {"form": "1/2"}


def test_the_product_cap_is_60000_in_a_fresh_process_whatever_the_study_option_says():
    """The lab cap lives only in the study process's memory: a new process (as after a crash) always loads 60,000, and no file holds the value."""
    import subprocess
    import sys
    from pathlib import Path
    code = ("import sys; from app.cli import deep_study; from app.services import egress_proxy; "
            "print(egress_proxy.DEEP_MAX_CONNECTIONS, deep_study.parse_options(['--cap', 'lab'])['cap'])")
    out = subprocess.run([sys.executable, "-I", "-c", "import sys; sys.path.insert(0, '.'); " + code], capture_output=True, text=True,
                         cwd=Path(__file__).resolve().parents[1], timeout=60)
    assert out.stdout.split() == ["60000", "lab"], out.stderr
    app = Path(__file__).resolve().parents[1] / "app"
    holders = [str(f.relative_to(app)) for f in app.rglob("*") if f.is_file() and f.suffix in (".py", ".json", ".env", ".toml", ".ini")
               and "LAB_MAX_CONNECTIONS" in f.read_text(encoding="utf-8", errors="ignore")]
    assert holders == [str(Path("cli") / "deep_study.py")]      # the only place that knows the lab cap is the dev-only study tool
    assert "DEEP_MAX_CONNECTIONS = 60_000" in (app / "services" / "egress_proxy.py").read_text(encoding="utf-8")


def test_heap_option_is_a_fixed_pair_and_only_changes_this_process(monkeypatch):
    assert deep_study.parse_options(["--heap", "3072"])["heap"] == "3072"
    assert deep_study.parse_options(["--heap", "99999"]) is None
    assert settings.zap_heap_mb == 1024      # the product keeps 1 GB

    async def fake(name, report_dir, options):
        assert settings.zap_heap_mb == 2048 and deep_study.MACHINE["heap_mb"] == 2048 and deep_study.MACHINE["ram_total_mb"] > 0
        raise RuntimeError("stop")
    monkeypatch.setattr(deep_study, "_study", fake)
    with pytest.raises(RuntimeError):
        asyncio.run(deep_study.study("benchmark", options={"heap": "2048"}))
    assert settings.zap_heap_mb == 1024


def test_a_run_is_stopped_cleanly_when_free_memory_drops_below_1_gb(monkeypatch):
    calls = []

    class Api:
        async def acall(self, *args, **kw):
            calls.append(args)
            return {}

    async def long_attack(*a, **k):
        await asyncio.sleep(60)
    deep_study.MACHINE.clear()
    monkeypatch.setattr(deep_study, "ram_mb", lambda: (16000, 500))
    real_wait = asyncio.wait
    monkeypatch.setattr(asyncio, "wait", lambda fs, timeout=None: real_wait(fs, timeout=0.05))
    out = asyncio.run(deep_study._attack_with_counts(long_attack)(Api(), ["x"], None, 0, "p"))
    assert out["cut"] == ["low_memory"] and "low_memory" in deep_study.MACHINE["stopped_for"]
    assert ("ascan", "action", "stopAllScans") in calls


def test_completeness_says_cap_reached_slept_or_complete(monkeypatch):
    deep_study.MACHINE.clear()
    cap = 60_000
    assert deep_study.completeness("ok", {"proxy": {"allowed": 2000}}, cap) == "complete"
    assert deep_study.completeness("ok", {"proxy": {"allowed": 60_000, "refused": 5}}, cap) == "incomplete (cap reached)"
    assert deep_study.completeness("could_not_check", {"proxy": {"allowed": 10}, "reason": "api_unreachable"}, cap) == "incomplete (api_unreachable)"
    deep_study.MACHINE["clock_jumps_s"] = [5400]
    assert deep_study.completeness("ok", {"proxy": {"allowed": 10}}, cap).startswith("invalid")
    deep_study.MACHINE.clear()


def test_a_sleep_gap_is_recorded_as_a_clock_jump(monkeypatch):
    deep_study.MACHINE.clear()
    times = iter([0, 5400, 5405, 5410, 5415, 5420, 5425])
    monkeypatch.setattr(deep_study.time, "time", lambda: next(times))
    monkeypatch.setattr(deep_study, "ram_mb", lambda: (16000, 8000))

    class Api:
        async def acall(self, *a, **k):
            return {}

    async def attack(*a, **k):
        await asyncio.sleep(0.3)
        return {"targets_attacked": 1, "cut": []}
    real_wait = asyncio.wait
    monkeypatch.setattr(asyncio, "wait", lambda fs, timeout=None: real_wait(fs, timeout=0.1))
    asyncio.run(deep_study._attack_with_counts(attack)(Api(), ["x"], None, 0, "p"))
    assert deep_study.MACHINE["clock_jumps_s"][0] == 5400
    deep_study.MACHINE.clear()


def test_core3_keeps_only_xss_sql_and_command_injection_rules_and_is_lab_only(monkeypatch):
    from app.services import zap_deep
    assert deep_study.parse_options(["--rules", "core3"])["rules"] == "core3"
    assert deep_study.parse_options(["--rules", "everything"]) is None
    assert zap_deep.RULES_ONLY == set()      # the product attacks with every allowed rule
    monkeypatch.setattr(zap_deep, "RULES_ONLY", {"xss", "sql_injection", "command_injection"})

    class Api:
        async def acall(self, component, kind, name, **params):
            if name == "enableScanners":
                self.ids = params["ids"].split(",")
            return {}
    api = Api()
    try:
        asyncio.run(zap_deep.configure_active(api, 5))
    except Exception:
        pass      # the fake answers nothing back: only what was switched on matters here
    assert api.ids and {zap_deep.rule_class(i) for i in api.ids} == {"xss", "sql_injection", "command_injection"}


def test_the_order_option_accepts_only_normal_or_rounds():
    assert deep_study.parse_options(["--order", "rounds"])["order"] == "rounds"
    assert deep_study.parse_options([])["order"] == "normal"
    assert deep_study.parse_options(["--order", "random"]) is None


def test_rounds_put_the_main_rule_of_each_class_first_and_drop_nothing():
    enabled = ["40012", "40014", "40016", "40017", "40018", "40019", "40020", "40021", "40022", "40027", "90020", "90037", "99999"]
    rounds = deep_study.split_rounds(enabled)
    assert rounds[0][1] == ["40012", "40018", "90020"]
    assert [r for _, ids in rounds for r in ids].count("99999") == 1 and sorted(r for _, ids in rounds for r in ids) == sorted(enabled)
    assert deep_study.split_rounds(["40018"]) == [(deep_study.ROUNDS[0][0], ["40018"])]


def test_the_round_wrapper_switches_only_each_rounds_rules_on_and_stops_after_a_cut():
    import asyncio
    calls, seen = [], []

    class Api:
        async def acall(self, kind, mode, name, **kw):
            calls.append((name, kw.get("ids")))
            if name == "scanners":
                return {"scanners": [{"id": i, "enabled": "true"} for i in ("40012", "40018", "90020", "40014", "40019")]}
            return {}

    async def real(api, targets, guard, deadline, policy):
        seen.append([c[1] for c in calls if c[0] == "enableScanners"][-1])
        return {"targets_attacked": 1, "cut": ["attack_time_limit"] if len(seen) == 2 else []}

    deep_study.ROUNDS_LOG.clear()
    out = asyncio.run(deep_study._attack_in_rounds(real)(Api(), ["http://x"], None, 0, "p"))
    assert seen == ["40012,40018,90020", "40014"] and out["cut"] == ["attack_time_limit"] and len(deep_study.ROUNDS_LOG) == 2
    deep_study.ROUNDS_LOG.clear()
