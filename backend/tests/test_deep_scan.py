"""The Deep web app scan (attack requests): who may ask for it, the consent that must be ticked for every scan, the daily limit,
the run-time re-check, the audit trail, and what the egress proxy lets through for it (and still refuses)."""
import asyncio

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.config import settings
from app.db.session import SessionLocal
from app.main import app
from app.models.jobs import ExecutionEvent
from app.models.scan import DeepScanConsent, Scan
from app.services import deep_scan, egress_proxy, plans, scans, zap_deep
from account_helpers import account_headers
from test_scan_now import add_verified, finish_scans, press, set_plan

CONSENT = deep_scan.CONSENT_VERSION


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def switched_on(monkeypatch):
    monkeypatch.setattr(settings, "zap_enabled", True)
    monkeypatch.setattr(settings, "zap_active_enabled", True)
    monkeypatch.setattr(settings, "deep_scan_enabled", True)


def test_plan_numbers_and_defaults():
    assert [(p, plans.get(p)["deep_scan"], plans.get(p)["deep_scans_per_day"]) for p in ("free", "pro", "business")] == [
        ("free", False, 0), ("pro", True, 1), ("business", True, 3)]
    assert settings.zap_enabled is False and settings.zap_active_enabled is False and settings.deep_scan_enabled is False      # off unless the owner switches it on
    assert scans.time_limit_for("deep") == settings.scan_deep_time_limit_seconds > scans.time_limit_for("full")


def test_the_consent_text_says_what_it_does_and_has_a_fixed_hash():
    assert "attack requests" in deep_scan.CONSENT_TEXT and "create or change data" in deep_scan.CONSENT_TEXT and "staging" in deep_scan.CONSENT_TEXT
    assert len(deep_scan.CONSENT_SHA256) == 64


def test_free_is_refused_and_nothing_is_queued(client, switched_on):
    _, _, headers = account_headers(client)
    site = add_verified(client, headers)
    refused = press(client, headers, site, scan_type="deep", consent_version=CONSENT)
    assert refused.status_code == 402 and refused.json()["detail"]["code"] == "plan_feature"
    with SessionLocal() as db:
        assert db.scalars(select(Scan).where(Scan.website_id == site)).all() == []
        assert db.scalars(select(DeepScanConsent)).all() == []


def test_it_is_refused_while_the_server_has_not_switched_it_on(client):
    _, _, headers = account_headers(client, plan="pro")
    site = add_verified(client, headers)
    refused = press(client, headers, site, scan_type="deep", consent_version=CONSENT)
    assert refused.status_code == 403 and refused.json()["detail"]["code"] == "deep_scan_unavailable"


@pytest.mark.parametrize("consent", [None, "", "2020-01-1", "x" * 19])
def test_without_this_scans_consent_nothing_is_queued(client, switched_on, consent):
    _, _, headers = account_headers(client, plan="pro")
    site = add_verified(client, headers)
    body = {"scan_type": "deep"} if consent is None else {"scan_type": "deep", "consent_version": consent}
    refused = press(client, headers, site, **body)
    assert refused.status_code == 422 and refused.json()["detail"]["code"] == "consent_required"
    with SessionLocal() as db:
        assert db.scalars(select(Scan).where(Scan.website_id == site)).all() == []


def test_a_ticked_consent_queues_the_scan_records_it_and_audits_it(client, switched_on):
    user_id, _, headers = account_headers(client, plan="pro")
    site = add_verified(client, headers)
    response = press(client, headers, site, scan_type="deep", consent_version=CONSENT)
    assert response.status_code == 200 and response.json()["scan"]["scan_type"] == "deep"
    scan_id = response.json()["scan"]["id"]
    with SessionLocal() as db:
        row = db.scalars(select(DeepScanConsent)).one()
        assert (row.scan_id, row.account_id, row.website_id, row.consent_version) == (scan_id, user_id, site, CONSENT)
        assert row.consent_text_sha256 == deep_scan.CONSENT_SHA256
        event = db.scalars(select(ExecutionEvent).where(ExecutionEvent.action == "deep_scan_requested")).one()
        assert event.detail["scan_id"] == scan_id and event.detail["consent_version"] == CONSENT and event.actor_id == user_id
    audit = client.get(f"/api/v1/websites/{site}/audit", headers=headers).json()
    shown = [e for e in audit["events"] if e["action"] == "deep_scan_requested"]
    assert len(shown) == 1 and shown[0]["detail"]["consent_version"] == CONSENT and shown[0]["detail"]["scan_id"] == scan_id


def test_the_daily_limit_is_per_account_and_needs_a_new_consent_each_time(client, switched_on):
    _, _, headers = account_headers(client, plan="pro")      # 1 a day
    site = add_verified(client, headers)
    assert press(client, headers, site, scan_type="deep", consent_version=CONSENT).status_code == 200
    finish_scans(site)
    second = press(client, headers, site, scan_type="deep", consent_version=CONSENT)
    assert second.status_code == 429 and second.json()["detail"]["code"] == "limit_reached" and "Deep scan" in second.json()["detail"]["message"]
    with SessionLocal() as db:
        assert len(db.scalars(select(DeepScanConsent)).all()) == 1


def test_a_deep_scan_is_never_started_on_a_test_target(client, switched_on):
    _, _, headers = account_headers(client, "admin", plan="business")
    site = client.post("/api/v1/websites", headers=headers, json={"domain": "scanme.nmap.org"}).json()["id"]
    finish_scans()
    refused = press(client, headers, site, scan_type="deep", consent_version=CONSENT)
    assert refused.status_code == 422 and "standard" in refused.json()["detail"]


def test_a_downgrade_or_switch_off_before_it_runs_refuses_it_and_resolves_nothing(client, switched_on, monkeypatch):
    user_id, _, headers = account_headers(client, plan="pro")
    site = add_verified(client, headers)
    scan_id = press(client, headers, site, scan_type="deep", consent_version=CONSENT).json()["scan"]["id"]
    set_plan(user_id, "free")
    with SessionLocal() as db:
        claimed = scans.claim(db)
    resolved = []
    status = scans.execute(*claimed, resolve=lambda d: resolved.append(d) or ["127.0.0.1"], verify=lambda db, w: (True, "cached"))
    assert status == "refused" and resolved == []
    with SessionLocal() as db:
        assert db.get(Scan, scan_id).result["code"] == "plan_feature"
        assert db.scalars(select(ExecutionEvent).where(ExecutionEvent.action == "deep_scan_refused")).one().detail["reason"] == "plan_changed"


def test_lost_ownership_refuses_a_deep_scan_before_anything_is_contacted(client, switched_on):
    _, _, headers = account_headers(client, plan="pro")
    site = add_verified(client, headers)
    press(client, headers, site, scan_type="deep", consent_version=CONSENT)
    with SessionLocal() as db:
        claimed = scans.claim(db)
    resolved = []
    status = scans.execute(*claimed, resolve=lambda d: resolved.append(d) or ["93.184.216.34"], verify=lambda db, w: (False, "verification_lost"))
    assert status == "refused" and resolved == []


def test_another_users_website_cannot_be_deep_scanned(client, switched_on):
    _, _, owner = account_headers(client, plan="pro")
    site = add_verified(client, owner)
    _, _, other = account_headers(client, plan="business")
    assert press(client, other, site, scan_type="deep", consent_version=CONSENT).status_code in (403, 404)


def test_scheduled_scans_are_never_deep():
    from app.services import scheduling
    source = open(scheduling.__file__, encoding="utf-8").read()
    assert '"deep"' not in source


# --- the egress proxy: a Deep scan may POST to the verified host and nothing else ---------------------------------------

class Canary:
    def __init__(self):
        self.requests, self.port, self._server = [], 0, None

    async def start(self):
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]

    async def _handle(self, reader, writer):
        head = await reader.readuntil(b"\r\n\r\n")
        self.requests.append(head.split(b" ", 1)[0].decode())
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        await writer.drain()
        writer.close()

    async def stop(self):
        self._server.close()


async def send(proxy_port, request: bytes) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
    writer.write(request)
    await writer.drain()
    data = await asyncio.wait_for(reader.read(65536), 5)
    writer.close()
    return data


def proxy_for(canary, **kwargs):
    return egress_proxy.EgressProxy(host="site.example", ip="127.0.0.1", scan_id="s", allow_ip=lambda ip: ip == "127.0.0.1",
                                    port_map={80: canary.port}, **kwargs)


def test_the_passive_proxy_still_refuses_post_and_the_deep_proxy_allows_only_its_methods():
    async def run():
        canary = Canary()
        await canary.start()
        results = {}
        for label, kwargs in (("passive", {}), ("deep", {"methods": egress_proxy.DEEP_METHODS})):
            proxy = proxy_for(canary, **kwargs)
            await proxy.start()
            for method in ("POST", "PUT", "DELETE"):
                answer = await send(proxy.port, f"{method} http://site.example/a HTTP/1.1\r\nHost: site.example\r\nContent-Length: 0\r\n\r\n".encode())
                results[(label, method)] = answer.startswith(b"HTTP/1.1 200")
            other = await send(proxy.port, b"POST http://other.example/a HTTP/1.1\r\nHost: other.example\r\nContent-Length: 0\r\n\r\n")
            results[(label, "other_host")] = other.startswith(b"HTTP/1.1 200")
            literal = await send(proxy.port, b"POST http://127.0.0.1/a HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n")
            results[(label, "ip_literal")] = literal.startswith(b"HTTP/1.1 200")
            await proxy.stop()
        await canary.stop()
        return results, canary.requests
    results, seen = asyncio.run(run())
    assert results == {("passive", "POST"): False, ("passive", "PUT"): False, ("passive", "DELETE"): False, ("passive", "other_host"): False, ("passive", "ip_literal"): False,
                       ("deep", "POST"): True, ("deep", "PUT"): False, ("deep", "DELETE"): False, ("deep", "other_host"): False, ("deep", "ip_literal"): False}
    assert seen == ["POST"]       # the verified host got exactly the one allowed POST; nothing else reached it


# --- the attack policy -------------------------------------------------------------------------------------------------

def test_the_attack_rule_list_has_no_outside_callback_and_no_crash_rules():
    ids = set(zap_deep.rule_ids())
    assert not ids & {"40043", "40045", "40046", "40047", "90034", "30001", "30002", "30003"}      # OAST / cloud metadata / overflow / format string
    assert {"40018", "40012", "90020", "90023", "6"} <= ids
    classes = {zap_deep.rule_class(i) for i in ids}
    assert {"sql_injection", "xss", "command_injection", "xxe", "path_traversal"} <= classes


class PolicyApi:
    """A stand-in for ZAP that remembers what it was told and answers the read-backs; `fault` breaks exactly one answer."""

    def __init__(self, enabled=None, fault=None):
        self.enabled, self.fault = enabled if enabled is not None else zap_deep.rule_ids(), fault
        self.strength, self.threshold, self.targets, self.headers = "DEFAULT", "DEFAULT", None, None

    async def acall(self, component, kind, name, **params):
        fault = self.fault
        if name == "addScanPolicy":
            self.strength, self.threshold = params["attackStrength"], params["alertThreshold"]
        elif name == "setOptionTargetParamsInjectable":
            self.targets = params["Integer"]
        elif name == "setOptionScanHeadersAllRequests":
            self.headers = params["Boolean"]
        elif name == "optionTargetParamsInjectable":
            if fault == "reach_error":
                raise zap_deep.zap_runner.ZapError("api_unreachable")
            return {} if fault == "reach_missing" else {"TargetParamsInjectable": str(self.targets + (1 if fault == "reach_wrong" else 0))}
        elif name == "optionScanHeadersAllRequests":
            return {"ScanHeadersAllRequests": "false" if fault == "headers_wrong" else self.headers}
        elif name == "getActiveScanService":
            return {} if fault == "service_missing" else {"getActiveScanService": "Interactsh" if fault == "service_on" else ""}
        elif name == "getCallbackOptions":
            return {} if fault == "callback_missing" else {"port": "0"}
        elif name == "scanners":
            if fault == "scanners_empty":
                return {}
            row = {"enabled": "true", "attackStrength": {"strength_default": "DEFAULT", "strength_wrong": "HIGH"}.get(fault, "MEDIUM"),
                   "alertThreshold": {"threshold_missing": None, "threshold_wrong": "LOW"}.get(fault, "MEDIUM")}
            if fault == "strength_missing":
                row.pop("attackStrength")
            return {"scanners": [{"id": i, **row} for i in self.enabled]}
        return {}


def test_a_policy_that_applied_passes_and_records_what_ZAP_said():
    good = asyncio.run(zap_deep.configure_active(PolicyApi(), 30))
    assert good["rules"] == zap_deep.rule_ids() and good["strength"] == "MEDIUM" and good["threshold"] == "MEDIUM"
    assert good["reach"] == {"targets": 47, "headers_all": True} == zap_deep.PRODUCT_REACH


@pytest.mark.parametrize("fault, code", [
    (None, None),
    ("reach_missing", "attack_reach_not_applied"), ("reach_wrong", "attack_reach_not_applied"), ("headers_wrong", "attack_reach_not_applied"),
    ("reach_error", "attack_reach_unreadable"),
    ("strength_missing", "attack_policy_not_applied"), ("strength_default", "attack_policy_not_applied"), ("strength_wrong", "attack_policy_not_applied"),
    ("threshold_missing", "attack_policy_not_applied"), ("threshold_wrong", "attack_policy_not_applied"),
    ("scanners_empty", "attack_rules_not_applied"),
    ("service_missing", "oast_callback_configured"), ("service_on", "oast_callback_configured"), ("callback_missing", "oast_callback_configured"),
])
def test_a_missing_unreadable_or_different_value_stops_the_scan(fault, code):
    if code is None:
        assert asyncio.run(zap_deep.configure_active(PolicyApi(fault=fault), 30))
        return
    with pytest.raises(zap_deep.zap_runner.ZapError) as caught:
        asyncio.run(zap_deep.configure_active(PolicyApi(fault=fault), 30))
    assert caught.value.code == code


def test_an_extra_rule_switched_on_stops_the_scan():
    with pytest.raises(zap_deep.zap_runner.ZapError) as caught:
        asyncio.run(zap_deep.configure_active(PolicyApi(enabled=zap_deep.rule_ids() + ["40043"]), 30))
    assert caught.value.code == "attack_rules_not_applied"


def test_the_lab_reach_override_is_what_is_set_and_read_back_in_a_study(monkeypatch):
    monkeypatch.setitem(zap_deep.INJECTABLE, "targets", 31)
    monkeypatch.setitem(zap_deep.INJECTABLE, "headers_all", True)
    assert asyncio.run(zap_deep.configure_active(PolicyApi(), 30))["reach"] == {"targets": 31, "headers_all": True}


def test_removing_a_website_with_a_queued_deep_scan_deletes_the_scan_and_its_consent_row(client, switched_on):
    _, _, headers = account_headers(client, plan="pro")
    site = add_verified(client, headers)
    assert press(client, headers, site, scan_type="deep", consent_version=CONSENT).status_code == 200
    removed = client.post(f"/api/v1/websites/{site}/remove", headers=headers, json={"confirm_domain": "example.com"})
    assert removed.status_code == 200, removed.text
    with SessionLocal() as db:
        assert db.scalars(select(Scan).where(Scan.website_id == site)).all() == []
        assert db.scalars(select(DeepScanConsent)).all() == []
        assert db.scalars(select(ExecutionEvent).where(ExecutionEvent.action == "deep_scan_requested")).all()     # the audit event stays


def test_customers_are_blocked_while_deep_scan_enabled_is_off_but_admins_may_use_it_in_development(monkeypatch):
    from types import SimpleNamespace
    admin, customer = SimpleNamespace(role="admin"), SimpleNamespace(role="user")
    monkeypatch.setattr(settings, "zap_enabled", True)
    monkeypatch.setattr(settings, "zap_active_enabled", True)
    monkeypatch.setattr(settings, "deep_scan_enabled", False)
    monkeypatch.setattr(settings, "environment", "development")
    assert deep_scan.available(customer) is False and deep_scan.available() is False
    assert deep_scan.available(admin) is True
    monkeypatch.setattr(settings, "environment", "production")
    assert deep_scan.available(admin) is False and deep_scan.available(customer) is False       # in production only the switch opens it
    monkeypatch.setattr(settings, "deep_scan_enabled", True)
    assert deep_scan.available(customer) is True
    monkeypatch.setattr(settings, "zap_active_enabled", False)
    assert deep_scan.available(customer) is False and deep_scan.available(admin) is False      # the engine switch is still needed


def test_a_paying_customer_is_refused_while_the_customer_switch_is_off(client, monkeypatch):
    monkeypatch.setattr(settings, "zap_enabled", True)
    monkeypatch.setattr(settings, "zap_active_enabled", True)
    _, _, headers = account_headers(client, plan="pro")
    site = add_verified(client, headers)
    refused = press(client, headers, site, scan_type="deep", consent_version=CONSENT)
    assert refused.status_code == 403 and refused.json()["detail"]["code"] == "deep_scan_unavailable"


def test_the_proxy_counts_every_refusal_reason_even_after_its_entry_list_is_full():
    from app.services import egress_proxy
    proxy = egress_proxy.EgressProxy(host="example.com", ip="93.184.216.34", scan_id="t")
    for _ in range(egress_proxy.MAX_LOG_ENTRIES + 50):
        proxy._log("GET", "example.com", 80, "refused", "too_many_connections")
    proxy._log("GET", "example.com", 80, "refused", "upstream_unreachable")
    summary = proxy.summary()
    assert summary["refused"] == egress_proxy.MAX_LOG_ENTRIES + 51
    assert summary["refused_reasons"] == {"too_many_connections": egress_proxy.MAX_LOG_ENTRIES + 50, "upstream_unreachable": 1}


def test_only_an_administrator_is_told_that_the_engine_is_off(monkeypatch):
    from types import SimpleNamespace
    monkeypatch.setattr(settings, "zap_enabled", False)
    monkeypatch.setattr(settings, "zap_active_enabled", False)
    plan = {"deep_scan": True, "deep_scans_per_day": 1, "label": "Pro", "name": "pro"}
    site = SimpleNamespace(domain="example.com")
    monkeypatch.setattr("app.services.scans.is_test_target", lambda w: False)
    admin, customer = SimpleNamespace(role="admin", id=1), SimpleNamespace(role="user", id=2)
    for who, expected in ((admin, True), (customer, False)):
        monkeypatch.setattr(deep_scan, "used_today", lambda *a: 0)
        assert deep_scan.status_for(None, plan, who, site, None)["engine_off"] is expected
    monkeypatch.setattr(settings, "zap_enabled", True)
    monkeypatch.setattr(settings, "zap_active_enabled", True)       # the engine is on but the customer switch is off: "coming soon", not "ZAP is off"
    monkeypatch.setattr(settings, "deep_scan_enabled", False)
    monkeypatch.setattr(settings, "environment", "production")
    assert deep_scan.status_for(None, plan, admin, site, None)["engine_off"] is False


def test_every_bit_of_the_product_reach_is_a_named_zap_setting():
    names = zap_deep.REACH_BITS
    assert zap_deep.PRODUCT_REACH["targets"] == 47 == names["query string"] + names["form body"] + names["cookies"] + names["headers"] + names["plain body"]
    assert names["URL path"] & zap_deep.PRODUCT_REACH["targets"] == 0        # left out on purpose
    assert sum(names.values()) == 63 and 47 | 16 == 63                       # no bit is unnamed
