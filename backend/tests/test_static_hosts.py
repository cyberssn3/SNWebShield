"""Static hosts (GitHub Pages, Netlify, Vercel, Cloudflare Pages): the server is the provider's, and headers stay the owner's wherever the host lets them set headers."""
from app.services import detect_tech, shared_hosting
from app.services.finding import Finding


def tech(name, source="header"):
    return {"name": name, "source": source}


def finding(check_id, you_have=None):
    return Finding(kind="x", check_id=check_id, title=check_id, location="x", severity="low", confidence="confirmed", you_have=you_have)


def test_each_static_host_is_recognised_from_its_own_response_headers_only():
    rules = detect_tech.load_rules()
    for name in ("GitHub Pages", "Netlify", "Vercel"):
        assert any(t.name == name and all(r.where == "header" for r in t.rules) for t in rules.techs), name
    assert {"GitHub Pages", "Netlify", "Vercel", "Cloudflare Pages"} <= set(shared_hosting.PLATFORMS)


def test_cloudflare_pages_is_only_believed_from_a_pages_dev_name():
    assert shared_hosting.on_platform({"shared": False, "override": "auto"}, [], "site.pages.dev")["provider"] == "Cloudflare Pages"
    assert shared_hosting.on_platform({"shared": False, "override": "auto"}, [], "example.com") == {"shared": False, "override": "auto"}
    assert shared_hosting.on_platform({"shared": False, "override": "auto"}, [], "evilpages.dev") == {"shared": False, "override": "auto"}
    assert shared_hosting.on_platform({"shared": False, "override": "own_server"}, [], "site.pages.dev")["shared"] is False


def test_on_netlify_the_server_is_the_providers_but_the_headers_stay_scored():
    hosting = shared_hosting.on_platform({"shared": False, "override": "auto"}, [tech("Netlify")])
    rows = [finding("header:csp-missing"), finding("header:hsts-missing"), finding("cookie:no-secure"), finding("port:8080"), finding("disclosure:version"),
            finding("cve:CVE-1", "nginx 1.0"), finding("cve:CVE-2", "jQuery 1.0")]
    shared_hosting.apply(rows, hosting)
    assert [r.group for r in rows] == ["findings", "findings", "findings", "host", "host", "host", "findings"]


def test_on_github_pages_headers_cannot_be_set_so_they_are_listed_with_that_reason_not_scored():
    hosting = shared_hosting.on_platform({"shared": False, "override": "auto"}, [tech("GitHub Pages")])
    rows = [finding("header:csp-missing"), finding("port:8080"), finding("exposed:env:/.env")]
    shared_hosting.apply(rows, hosting)
    assert [r.group for r in rows] == ["host", "host", "findings"]
    assert rows[0].details["hosting"]["ask"] == shared_hosting.ASK_NO_HEADERS
    assert rows[1].details["hosting"]["ask"] == shared_hosting.ASK


def test_an_exposed_secret_file_is_never_moved_to_the_provider_on_any_static_host():
    for name in ("GitHub Pages", "Netlify", "Vercel", "Cloudflare Pages"):
        hosting = shared_hosting.on_platform({"shared": False, "override": "auto"}, [tech(name)])
        rows = [finding("exposed:env:/.env"), finding("exposed:git:/.git/HEAD")]
        shared_hosting.apply(rows, hosting)
        assert all(r.group == "findings" for r in rows), name


def test_the_owner_saying_own_server_still_wins_on_a_static_host():
    hosting = shared_hosting.on_platform({"shared": False, "override": "own_server"}, [tech("Vercel")])
    rows = [finding("port:8080")]
    shared_hosting.apply(rows, hosting)
    assert rows[0].group == "findings"
