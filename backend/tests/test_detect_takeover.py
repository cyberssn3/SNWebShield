"""Subdomain takeover: aliases to unclaimed services are found from DNS and the service's own 'not claimed' page; anything that does not
answer is 'could not check', never safe; only the listed subdomains are looked at and nothing is ever claimed."""
import asyncio
from types import SimpleNamespace

import pytest

from app.services import detect_takeover as takeover
from app.services import finding_states


def run(coro):
    return asyncio.run(coro)


@pytest.mark.parametrize("target,service", [
    ("bucket.s3.amazonaws.com", "Amazon S3"), ("b.s3-website-us-east-1.amazonaws.com", "Amazon S3"), ("app.azurewebsites.net", "Microsoft Azure"),
    ("me.github.io.", "GitHub Pages"), ("x.herokuapp.com", "Heroku"), ("s.netlify.app", "Netlify"), ("shop.myshopify.com", "Shopify"),
])
def test_known_services_are_recognised(target, service):
    assert takeover.service_for(target)["name"] == service


@pytest.mark.parametrize("target", ["lb-1.us-east-1.elb.amazonaws.com", "cdn.cloudflare.net", "example.com", "github.io.evil.test", "ghs.googlehosted.com"])
def test_other_targets_are_not_services(target):
    assert takeover.service_for(target) is None


def fake(monkeypatch, cnames, *, missing=(), pages=None, dns_down=(), page_down=()):
    asked_pages = []

    async def cname_of(name):
        if name in dns_down:
            raise OSError("no answer")
        return cnames.get(name)

    async def name_exists(name):
        if name in dns_down:
            raise OSError("no answer")
        return name not in missing

    async def fetch_front_page(host):
        asked_pages.append(host)
        if host in page_down:
            return None
        return SimpleNamespace(status=404, body=(pages or {}).get(host, "<html>hello</html>"))
    monkeypatch.setattr(takeover, "cname_of", cname_of)
    monkeypatch.setattr(takeover, "name_exists", name_exists)
    monkeypatch.setattr(takeover, "fetch_front_page", fetch_front_page)
    return asked_pages


def test_an_azure_alias_whose_target_no_longer_exists_is_confirmed(monkeypatch):
    fake(monkeypatch, {"old.example.com": "gone-app.azurewebsites.net", "www.example.com": "example.com"}, missing={"gone-app.azurewebsites.net"})
    result = run(takeover.check("example.com", ["example.com", "www.example.com", "old.example.com"]))
    assert [(f.check_id, f.confidence, f.severity) for f in result.findings] == [("takeover:old.example.com", "confirmed", "high")]
    assert "does not exist in DNS" in result.findings[0].evidence and result.checked == 2 and result.aliases == 1


def test_a_github_pages_alias_showing_the_unclaimed_page_needs_checking(monkeypatch):
    pages = fake(monkeypatch, {"docs.example.com": "someone.github.io", "blog.example.com": "other.github.io"},
                 pages={"docs.example.com": "<h1>404</h1><p>There isn't a GitHub Pages site here.</p>"})
    result = run(takeover.check("example.com", ["docs.example.com", "blog.example.com"]))
    assert [(f.check_id, f.confidence) for f in result.findings] == [("takeover:docs.example.com", "possible")]
    assert result.findings[0].caveat and sorted(pages) == ["blog.example.com", "docs.example.com"]


def test_an_alias_to_an_ordinary_host_is_never_fetched(monkeypatch):
    pages = fake(monkeypatch, {"a.example.com": "lb.example.net", "b.example.com": None})
    result = run(takeover.check("example.com", ["a.example.com", "b.example.com"]))
    assert result.findings == [] and pages == [] and result.aliases == 0 and result.checked == 2


def test_dns_or_a_page_that_does_not_answer_is_could_not_check_never_safe(monkeypatch):
    fake(monkeypatch, {"x.example.com": "x.github.io", "y.example.com": "y.azurewebsites.net"}, dns_down={"z.example.com", "y.azurewebsites.net"},
         page_down={"x.example.com"})
    result = run(takeover.check("example.com", ["x.example.com", "y.example.com", "z.example.com"]))
    assert result.findings == []
    assert sorted(result.failed) == ["x.example.com", "y.example.com", "z.example.com"]
    assert {o["key"]: o["status"] for o in result.observations} == {"x.example.com": "could_not_check", "y.example.com": "could_not_check"}


def test_only_so_many_names_are_looked_at_and_the_rest_is_said(monkeypatch):
    fake(monkeypatch, {})
    names = [f"n{i}.example.com" for i in range(takeover.MAX_NAMES + 7)]
    result = run(takeover.check("example.com", names))
    assert result.checked == takeover.MAX_NAMES and result.over_limit == 7


def test_the_page_fetch_goes_only_to_a_public_address(monkeypatch):
    from app.services import ip_policy

    def refuse(host, port=443):
        raise ip_policy.Blocked("private_address", "10.0.0.5")
    monkeypatch.setattr(takeover.ip_policy, "resolve_public", refuse)

    async def must_not_fetch(*args, **kwargs):
        raise AssertionError("never fetched")
    monkeypatch.setattr(takeover.detect_versions, "fetch_page", must_not_fetch)
    assert run(takeover.fetch_front_page("internal.example.com")) is None


def test_a_takeover_finding_is_only_closed_by_a_scan_that_checked_every_name():
    check_id = "takeover:old.example.com"
    assert not finding_states.recheckable(check_id)
    ok = {"ports": {"state": "ok"}, "page": {"state": "ok"}}
    assert finding_states.step_finished_ok({**ok, "takeover": {"state": "ok"}}, check_id)
    assert not finding_states.step_finished_ok({**ok, "takeover": {"state": "ok", "partial": True}}, check_id)
    assert not finding_states.step_finished_ok({**ok, "takeover": {"state": "skipped"}}, check_id)


def test_every_fingerprint_entry_is_well_formed():
    for service in takeover.services():
        assert service["name"] and service["confidence"] in ("confirmed", "possible")
        assert service.get("nxdomain") or service.get("body"), service["name"]
        assert service["suffixes"] or service.get("pattern"), service["name"]
        for sign in service.get("body") or []:
            assert len(sign) >= 10, (service["name"], sign)      # short, generic texts would raise false alarms
