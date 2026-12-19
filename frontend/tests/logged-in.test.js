import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { LOGGED_IN_BEFORE, loggedInAvailable, loggedInRequest } from "../src/lib/loggedIn.js";
import { STEP_LABELS } from "../src/lib/detect.js";

const read = name => readFileSync(new URL(`../src/${name}`, import.meta.url), "utf8");

test("the logged-in button shows only when the server says it is available", () => {
  assert.equal(loggedInAvailable(undefined), false);
  assert.equal(loggedInAvailable({ logged_in: { available: false } }), false);
  assert.equal(loggedInAvailable({ logged_in: { available: true } }), true);
  assert.match(read("Console.jsx"), /loggedInAvailable\(scanNow\) && !readOnly &&/);
});

test("a request needs the test-account box and one name=value cookie", () => {
  assert.equal(loggedInRequest("sid=abc", false), null);
  assert.equal(loggedInRequest("", true), null);
  assert.equal(loggedInRequest("a=b; c=d", true), null);
  assert.equal(loggedInRequest("no-equals", true), null);
  assert.deepEqual(loggedInRequest(" sid=abc ", true), { scanType: "standard", sessionCookie: "sid=abc" });
});

test("the dialog hides the cookie, never stores it, and says the rules", () => {
  const dialog = read("LoggedInScanDialog.jsx");
  assert.match(dialog, /type="password"/);
  assert.match(dialog, /autoComplete="off"/);
  assert.doesNotMatch(dialog, /localStorage|sessionStorage|console\./);
  assert.ok(LOGGED_IN_BEFORE.some(l => /test account/.test(l)) && LOGGED_IN_BEFORE.some(l => /deleted when the scan ends/.test(l)));
  assert.ok(LOGGED_IN_BEFORE.some(l => /never ask for your password/.test(l)));
  assert.equal(STEP_LABELS.logged_in, "Logged-in pages");
});
