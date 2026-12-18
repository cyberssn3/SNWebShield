"""Library versions read from the content of the site's own scripts."""
import pytest

from app.services import detect_jslibs as jl
from app.services import detect_tech, identify_items

RULES = detect_tech.load_rules()


def names(text):
    return {n: v[0] for n, v in jl.banners(text).items()}


@pytest.mark.parametrize("text,expected", [
    ("/*! jQuery v1.12.4 | (c) jQuery Foundation | jquery.org/license */!function(a,b){}", {"jQuery": "1.12.4"}),
    ("/*!\n * jQuery JavaScript Library v3.4.1\n * https://jquery.com/", {"jQuery": "3.4.1"}),
    ("x={jquery:\"2.2.4\",constructor:n}", {"jQuery": "2.2.4"}),
    ("/*!\n * Bootstrap v4.0.0 (https://getbootstrap.com)\n * Copyright", {"Bootstrap": "4.0.0"}),
    ("/**\n * @license\n * Lodash <https://lodash.com/>\n */", {}),
    ("/** @license lodash 4.17.4 */", {"Lodash": "4.17.4"}),
    ("//! moment.js\n//! version : 2.18.1\n//! license : MIT", {"Moment.js": "2.18.1"}),
    ("/*\n AngularJS v1.5.8\n (c) 2010-2016 Google, Inc. http://angularjs.org", {"Angular": "1.5.8"}),
    ("/*!\n * Vue.js v2.5.0\n * (c) 2014-2017 Evan You", {"Vue": "2.5.0"}),
    ("/** @license React v16.13.1\n * react.production.min.js", {"React": "16.13.1"}),
    ("/*!\n\n handlebars v4.0.5\n\n@license", {}),
    ("/**!\n\n @license\n handlebars v4.0.5\n", {}),
    ("/*! Handlebars v4.0.5 */", {"Handlebars": "4.0.5"}),
    ("/*! @license DOMPurify 2.0.1 | (c) Cure53 and other contributors */", {"DOMPurify": "2.0.1"}),
    ("/*! Axios v0.21.0 | (c) 2020 by Matt Zabriskie */", {"Axios": "0.21.0"}),
    ("//     Underscore.js 1.8.3\n//     http://underscorejs.org", {"Underscore": "1.8.3"}),
])
def test_a_library_banner_gives_its_version(text, expected):
    assert names(text) == expected


def test_a_plugin_that_only_mentions_a_library_is_not_that_library():
    assert names("/* My plugin. Requires jQuery v1.7.2 or later */ plugin()") == {}
    assert names("// needs Bootstrap v3.3.7 to look right") == {}
    assert names("var s='jQuery v1.12.4'") == {}
    assert names("") == {} and names(None) == {}


def test_several_versions_in_one_file_report_the_lowest_and_name_the_others():
    both = names("/*! jQuery v3.6.0 | x */a;/*! jQuery v1.12.4 | y */b;")
    assert both == {"jQuery": "1.12.4"}
    row = jl.technologies_from("/bundle.js", "/*! jQuery v3.6.0 | x */a;/*! jQuery v1.12.4 | y */b;", 443)[0]
    assert row["version"] == "1.12.4" and "also 3.6.0" in row["evidence"] and row["source"] == "script" and row["port"] == 443


def test_a_version_from_the_file_fills_a_missing_one_the_lower_of_two_wins_and_the_names_the_vulnerability_step_knows_are_used():
    current = [{"name": "jQuery", "category": "JavaScript library", "version": "3.6.0", "source": "script", "evidence": "/jquery-3.6.0.min.js", "port": 443},
               {"name": "Bootstrap", "category": "UI framework", "version": None, "source": "css", "evidence": "/bootstrap.css", "port": 443}]
    found = jl.technologies_from("/app.min.js", "/*! jQuery v1.12.4 | (c) */ /*!\n * Bootstrap v4.0.0 (https://getbootstrap.com)", 443)
    merged = {t["name"]: t for t in jl.merge(current, found)}
    assert merged["jQuery"]["version"] == "1.12.4" and "version banner" in merged["jQuery"]["evidence"]
    assert merged["Bootstrap"]["version"] == "4.0.0" and merged["Bootstrap"]["category"] == "UI framework"
    for name in ("jQuery", "Bootstrap", "Lodash", "Moment.js", "Angular", "Vue", "React", "Handlebars", "DOMPurify", "Axios", "Underscore"):
        assert identify_items.entry_for(name, "1.5.0") is not None, name


def test_a_newer_banner_does_not_hide_an_older_version_already_read_from_another_script():
    first = jl.technologies_from("/a.js", "/*! jQuery v1.12.4 | x */", 443)
    second = jl.technologies_from("/b.js", "/*! jQuery v3.6.0 | x */", 443)
    assert {t["name"]: t["version"] for t in jl.merge(first, second)} == {"jQuery": "1.12.4"}
    assert {t["name"]: t["version"] for t in jl.merge(second, first)} == {"jQuery": "1.12.4"}


def test_the_new_libraries_are_also_recognised_from_a_script_address():
    def found(src):
        from app.services.detect_versions import WebPage
        page = WebPage(port=443, tls=True, status=200, headers={}, cookies=[], body=f'<script src="{src}"></script>')
        return {t["name"]: t["version"] for t in detect_tech.detect(RULES, page)}
    assert found("https://cdn.example/handlebars/4.0.5/handlebars.min.js")["Handlebars"] == "4.0.5"
    assert found("https://cdn.example/axios@0.21.0/dist/axios.min.js")["Axios"] == "0.21.0"
    assert found("/assets/underscore@1.8.3/underscore-min.js")["Underscore"] == "1.8.3"
    assert "Axios" not in found("/assets/app.js")


@pytest.fixture
def client():
    from fastapi.testclient import TestClient

    from app.main import app
    with TestClient(app) as test_client:
        yield test_client


def test_a_whole_scan_reads_the_real_version_from_the_script_and_keeps_the_scan_complete(client, monkeypatch):
    from netfixtures import BackgroundServer, http_handler
    from test_identify_pipeline import fake_databases
    from test_robustness_report import scan_site

    fake_databases(monkeypatch)
    page = (200, {"Content-Type": "text/html"}, b'<html><script src="/app.min.js"></script><script src="https://cdn.other.net/jquery-9.9.9.min.js"></script></html>')
    script = (200, {"Content-Type": "application/javascript"}, b"/*! jQuery v1.12.4 | (c) jQuery Foundation | jquery.org/license */!function(){}()")
    with BackgroundServer(http_handler({"/": page, "/app.min.js": script})) as web_server:
        status, body, *_ = scan_site(client, monkeypatch, [web_server.port])
    assert status == "completed"
    steps = body["scan"]["result"]["steps"]
    assert steps["technologies"]["from_scripts"] == 1 and steps["exposed"]["scripts_read"] == 1
    techs = {t["name"]: t for t in body["technologies"]}
    assert techs["jQuery"]["version"] == "1.12.4" and techs["jQuery"]["source"] == "script"
    assert "9.9.9" not in repr(body["technologies"])      # a script on another website is never read
