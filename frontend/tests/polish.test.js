import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { resultBanner, tidyPlurals, uniqueNotes } from "../src/lib/detect.js";
import { changesText, productGroups, productGroupTitle } from "../src/lib/findings.js";
import { betaNotice, categoryText, gradeCoverage, scoreExplanation } from "../src/lib/report.js";
import { coverageView } from "../src/lib/coverage.js";
import { healthLines } from "../src/lib/health.js";

const read = name => readFileSync(new URL(`../src/${name}`, import.meta.url), "utf8");

test("the score label is below the circle, never inside it", () => {
  const report = read("ReportView.jsx");
  const circle = report.match(/<div className=\{`sw-grade \$\{grade\.tone\}`\}.*?<\/div>/s)[0];
  assert.ok(!circle.includes("SCORE_LABEL"));
  assert.match(report, /className="sw-grade-caption"[^>]*>\{grade \? SCORE_LABEL/);
});

test("an area with nothing to judge says so and has no grade", () => {
  assert.deepEqual(categoryText({ status: "not_applicable", grade: null, problems: 0 }), { grade: "", text: "Not applicable" });
  assert.deepEqual(categoryText({ status: "not_checked", grade: null, problems: 0 }), { grade: "", text: "Could not check" });
  assert.deepEqual(categoryText({ status: "checked", grade: "A", problems: 0 }), { grade: "A", text: "nothing found" });
});

test("changes caused by our rules or data are counted apart from new ones", () => {
  assert.equal(changesText({ new: 0, fixed: 0, unchanged: 61, updated_rules: 3, first_checked: 34 }),
    "0 new, 0 fixed, 61 unchanged, 3 from updated rules or data, 34 checked for the first time");
});

test("the website list shows Test target once", () => {
  assert.equal(read("Console.jsx").match(/site\.test_target && v\.label !== "Test target" && <Badge/g).length, 2);
});

test("the score formula sits behind 'How is this calculated?'", () => {
  assert.match(read("ScoreDetails.jsx"), /<details className="sw-how sw-noprint"[^>]*><summary>How is this calculated\?<\/summary>/);
});

test("the same warning is shown once", () => {
  assert.equal(uniqueNotes([{ text: "Slow." }, { text: "Slow." }, { text: "Other." }]).length, 2);
  assert.match(read("ReportView.jsx"), /sw-note-line sw-print-only/);
  assert.ok(!read("DetectResults.jsx").includes("sw-problems"));
});

test("counts use real plurals, also for scans stored earlier", () => {
  const old = "Scan finished: 1 open port(s), 2 technologies, 1 exposed file(s) or page(s) found. Findings: 0 critical; 1 item(s) need your check.";
  assert.equal(tidyPlurals(old), "Scan finished: 1 open port, 2 technologies, 1 exposed file found. Findings: 0 critical; 1 item needs your check.");
  assert.equal(resultBanner({ status: "completed", message: "Scan finished: 4 open port(s)." }).text, "Scan finished: 4 open ports.");
  const lines = healthLines({ scans: 0, statuses: {}, duration_seconds: {}, stuck_queued: 1, completed_without_score: [1, 2] });
  assert.deepEqual(lines.warnings.map(w => w.split(" ").slice(0, 3).join(" ")), ["1 scan has", "2 completed scans"]);
});

test("what we checked is one line with the list under Show details; the PDF has the full list", () => {
  const view = coverageView({ checked: [{ label: "a" }], not_checked: [{ label: "b" }], not_applicable: [] });
  assert.equal(view.summary, "1 checked · 1 couldn’t check");
  const box = read("CoverageBox.jsx");
  assert.match(box, /<summary>Show details<\/summary>/);
  assert.match(box, /print && <div className="sw-print-only">\{body\}/);
  assert.ok(!/<details[^>]*open/.test(box));
});

test("audit history is at the bottom of the website page", () => {
  const page = read("Console.jsx");
  assert.ok(page.indexOf("<AuditHistory ") > page.indexOf("<ScanPanel site={site}"));
});

test("needs checking is grouped by product", () => {
  const cve = n => ({ fingerprint: `f${n}`, check_id: `cve:CVE-${n}`, you_have: "OpenSSH 6.6.1p1" });
  const other = { fingerprint: "h", check_id: "header:csp", you_have: "No policy" };
  const rows = productGroups([cve(1), other, cve(2), { fingerprint: "n", check_id: "cve:CVE-9", you_have: "nginx 1.0" }]);
  assert.deepEqual(rows.map(r => r.key), ["OpenSSH 6.6.1p1", "h", "n"]);
  assert.equal(productGroupTitle(rows[0]), "OpenSSH 6.6.1p1 – 2 items to check");
});

test("no '(s)' in anything the pages write", () => {
  for (const file of ["lib/health.js", "lib/monitor.js", "lib/report.js", "lib/findings.js", "Console.jsx", "ReportView.jsx", "FindingsPanel.jsx"])
    assert.ok(!/(scan|role|item|port|file|page|check)\(s\)/.test(read(file)), file);
});

test("a finding that is only no longer listed is never counted as fixed", () => {
  assert.equal(changesText({ new: 0, fixed: 0, unchanged: 3, no_longer_listed: 5 }), "0 new, 0 fixed, 3 unchanged, 5 no longer listed (not confirmed fixed)");
  assert.match(read("ChangesPanel.jsx"), /No longer listed, not fixed/);
});

test("the grade says which areas it covers and never counts an area we could not check", () => {
  const cats = [{ label: "Software updates", status: "checked" }, { label: "Exposed services", status: "checked" }, { label: "Web settings", status: "not_checked" }, { label: "WordPress", status: "not_applicable" }];
  const text = gradeCoverage({ score: 90, categories: cats });
  assert.match(text, /covers 2 of 3 areas/);
  assert.match(text, /We could not check: Web settings, so they are not in the grade/);
  assert.ok(!text.includes("WordPress"));
  assert.match(text, /without logging in/);
  assert.equal(gradeCoverage({ score: null, not_scored: "x", categories: cats }), "");
  assert.equal(gradeCoverage({ score: 80, categories: [] }), "");
});

test("the beta notice names the last day and what applies after it, and is empty outside the beta", () => {
  const plan = { label: "Pro trial (beta)", beta: { until: "2027-04-01T00:00:00+00:00", own_plan: "Free" } };
  assert.match(betaNotice(plan), /until 31 March 2027\. After that your Free plan applies again/);
  assert.equal(betaNotice({ label: "Free" }), "");
  assert.equal(betaNotice(null), "");
  assert.equal(betaNotice({ beta: { until: "not a date", own_plan: "Free" } }), "");
});

test("the Beta tag sits next to the name in the app and on the site", () => {
  assert.match(read("Logo.jsx"), /IS_BETA && <span className="sw-beta-tag"/);
  assert.match(read("Console.jsx"), /betaNotice\(plan\) && <div/);
});

test("the score explanation says when missing HSTS and CSP hold the grade at B", () => {
  const base = { score: 89, weights: {}, caps: {}, floors: {}, cap_step: 5 };
  assert.ok(scoreExplanation({ ...base, header_cap: { applied: true, best: 89 } }).some(l => /best grade is B \(89 at most\)/.test(l)));
  assert.ok(!scoreExplanation({ ...base, header_cap: { applied: false, best: 89 } }).some(l => /best grade is B/.test(l)));
});
