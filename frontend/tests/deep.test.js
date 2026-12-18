import test from "node:test";
import assert from "node:assert/strict";
import { DEEP_BEFORE, deepRequestBody, deepView } from "../src/lib/deep.js";
import { owaspRow, owaspSummary, owaspSummaryText } from "../src/lib/owasp.js";
import { SITE_TABS, parseHash } from "../src/lib/monitor.js";

const deep = (over = {}) => ({ allowed: true, reason: null, deep: { plan_allows: true, server_on: true, limit: 1, remaining: 1, consent: { version: "v1", text: "I agree" }, ...over } });

test("the Deep scan button is hidden when the server sent no information, and explains itself otherwise", () => {
  assert.equal(deepView(null).show, false);
  assert.deepEqual([deepView(deep()).show, deepView(deep()).enabled], [true, true]);
  const free = deepView(deep({ plan_allows: false, upgrade: true }));
  assert.deepEqual([free.enabled, free.upgrade, free.text], [false, true, "Deep scan: Pro and Business plans"]);
  const off = deepView(deep({ server_on: false, plan_allows: false, upgrade: true }));
  assert.deepEqual([off.show, off.enabled, off.upgrade, off.text], [true, false, false, "Deep scan: coming soon"]);
  const admin = deepView(deep({ server_on: false, engine_off: true }));
  assert.deepEqual([admin.enabled, admin.text], [false, "Deep scan: not switched on here (ZAP is off)"]);
  assert.match(deepView(deep({ remaining: 0 })).text, /used today's Deep scan/);
  assert.equal(deepView({ ...deep(), allowed: false, reason: "scan_running" }).enabled, false);
});

test("the consent must be ticked, and the request carries the version of the text that was shown", () => {
  const consent = { version: "2026-12-1", text: "x" };
  assert.equal(deepRequestBody(consent, false), null);
  assert.equal(deepRequestBody(null, true), null);
  assert.deepEqual(deepRequestBody(consent, true), { scanType: "deep", consentVersion: "2026-12-1" });
});

test("the dialog says what a Deep scan does, and that it never logs in", () => {
  const text = DEEP_BEFORE.join(" ");
  for (const word of ["attack requests", "create, change", "never logs in", "staging"]) assert.ok(text.includes(word), word);
});

test("the OWASP tab is reachable from a link, and the summary counts each status", () => {
  assert.ok(SITE_TABS.includes("owasp"));
  assert.equal(parseHash("#/websites/3/tab/owasp").tab, "owasp");
  const data = { categories: [{ status: "partly" }, { status: "partly" }, { status: "not_checked" }] };
  assert.deepEqual(owaspSummary(data), { checked: 0, partly: 2, notChecked: 1, total: 3 });
  assert.equal(owaspSummaryText(data), "0 checked, 2 partly checked, 1 not checked, out of 3 categories.");
  assert.equal(owaspRow({ status: "partly" }).view.label, "Partly checked");
  assert.equal(owaspRow({ status: "weird" }).view.label, "Not checked");      // anything unknown is shown as not checked, never as checked
});
