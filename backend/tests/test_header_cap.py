"""Both HSTS and CSP missing on a site whose owner can set headers: the best grade is B. On GitHub Pages the reason is shown instead and there is no cap."""
from app.core.config import settings
from app.services import scoring, shared_hosting
from app.services.finding import Finding


def f(check_id, severity="low", group=None):
    item = Finding(kind="x", check_id=check_id, title=check_id, location="x", severity=severity, confidence="confirmed")
    return item


def summary(rows):
    return scoring.summarize(rows)


def test_both_missing_caps_the_score_at_the_top_of_b_on_the_whole_and_in_web_settings():
    result = summary([f("header:hsts-missing"), f("header:csp-missing")])
    assert result["score"] == settings.grade_a_min - 1 and result["grade"] == "B"
    assert result["header_cap"] == {"applied": True, "best": settings.grade_a_min - 1}
    web = next(c for c in result["categories"] if c["key"] == "web")
    assert web["grade"] == "B"


def test_one_of_them_missing_is_not_capped():
    for rows in ([f("header:hsts-missing")], [f("header:csp-missing")], []):
        result = summary(rows)
        assert result["grade"] == "A" and result["header_cap"]["applied"] is False


def test_a_lower_score_is_never_raised_by_the_cap():
    result = summary([f("header:hsts-missing"), f("header:csp-missing"), f("port:23", "high")])
    assert result["score"] <= 74 and result["header_cap"]["applied"] is True


def test_on_github_pages_the_two_are_host_managed_so_no_cap_and_the_reason_is_kept():
    hosting = shared_hosting.on_platform({"shared": False, "override": "auto"}, [{"name": "GitHub Pages", "source": "header"}])
    rows = shared_hosting.apply([f("header:hsts-missing"), f("header:csp-missing")], hosting)
    result = summary(rows)
    assert result["grade"] == "A" and result["header_cap"]["applied"] is False and result["host"]["count"] == 2
    assert all(r.details["hosting"]["ask"] == shared_hosting.ASK_NO_HEADERS for r in rows)


def test_on_netlify_vercel_cloudflare_pages_and_an_own_server_the_cap_applies():
    for name in ("Netlify", "Vercel", "Cloudflare Pages"):
        hosting = shared_hosting.on_platform({"shared": False, "override": "auto"}, [{"name": name, "source": "header"}])
        rows = shared_hosting.apply([f("header:hsts-missing"), f("header:csp-missing")], hosting)
        assert summary(rows)["grade"] == "B", name
    assert summary([f("header:hsts-missing"), f("header:csp-missing")])["grade"] == "B"


def test_needs_checking_or_set_aside_findings_do_not_cap():
    unsure = f("header:csp-missing")
    unsure.confidence = "possible"
    assert summary([f("header:hsts-missing"), unsure])["header_cap"]["applied"] is False
    rows = [f("header:hsts-missing"), f("header:csp-missing")]
    assert scoring.summarize(rows, excluded=lambda item: item.check_id == "header:csp-missing")["header_cap"]["applied"] is False


def test_the_scoring_model_was_bumped_so_old_scans_get_the_note():
    assert scoring.MODEL == 3 and "19 Dec 2026" in scoring.MODEL_NOTE
