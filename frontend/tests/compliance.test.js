import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { FRAMEWORKS, shownFrameworks, complianceSummary, complianceView } from "../src/lib/compliance.js";
import { TABS } from "../src/lib/report.js";

const read = name => readFileSync(new URL(`../src/${name}`, import.meta.url), "utf8");

test("each answer has plain words and none of them claims compliance", () => {
  const labels = ["problems", "no_problem_seen", "not_checked", "not_covered", "anything else"].map(s => complianceView(s).label);
  assert.deepEqual(labels, ["Problems found", "No problem seen", "Not checked", "Not covered by an outside scan", "Not checked"]);
  for (const word of ["compliant", "passed", "certified"]) assert.ok(!labels.join(" ").toLowerCase().includes(word));
});

test("the summary says which scan and when it did not finish", () => {
  const text = complianceSummary({ last_scan: "2026-12-19", incomplete: true, counts: { problems: 2, no_problem_seen: 3, not_checked: 1, not_covered: 8 } });
  assert.match(text, /scan of 2026-12-19 \(it did not finish/);
  assert.match(text, /2 with problems, 3 with no problem seen, 1 not checked, 8 not covered/);
  assert.match(complianceSummary({ last_scan: null, counts: {} }), /No scan has finished yet/);
});

test("CERT-In gets a button only when the server lists it", () => {
  assert.deepEqual(shownFrameworks({ available: ["iso27001"] }).map(f => f.id), ["iso27001"]);
  assert.deepEqual(shownFrameworks(null).map(f => f.id), ["iso27001"]);
  assert.deepEqual(shownFrameworks({ available: ["iso27001", "certin"] }).map(f => f.id), ["iso27001", "certin"]);
  assert.match(read("ComplianceView.jsx"), /shownFrameworks\(data\)\.length > 1 &&/);
});

test("the tab exists for ISO 27001 and CERT-In and always shows the disclaimer", () => {
  assert.deepEqual(FRAMEWORKS.map(f => f.id), ["iso27001", "certin"]);
  assert.ok(TABS.some(t => t.id === "compliance"));
  assert.match(read("ComplianceView.jsx"), /data-testid="compliance-disclaimer"/);
  assert.match(read("Console.jsx"), /tab === "compliance" && <ComplianceView/);
});
