import test from "node:test";
import assert from "node:assert/strict";

import { BADGE_RULES, badgeStatus, shortDate } from "../src/lib/badge.js";

test("the badge panel says plainly whether anything is public", () => {
  assert.match(badgeStatus({ enabled: false }).text, /Nothing is public/);
  const on = badgeStatus({ enabled: true, showing: true, grade: "A", scanned_at: "2026-12-19T10:00:00+00:00" });
  assert.equal(on.tone, "good");
  assert.match(on.text, /Grade A, scanned 19 Dec 2026/);
  const hidden = badgeStatus({ enabled: true, showing: false, message: "The latest scan did not finish completely." });
  assert.equal(hidden.tone, "warn");
  assert.match(hidden.text, /showing nothing right now: The latest scan did not finish completely/);
});

test("the rules name the minimum grade, the age limit and that accepted risks count", () => {
  const text = BADGE_RULES({ min_grade: "B", max_age_days: 30, cache_minutes: 10 });
  assert.match(text, /grade B or better/);
  assert.match(text, /30 days/);
  assert.match(text, /Accepted risks still count/);
  assert.match(text, /10 minutes/);
  assert.equal(shortDate("not a date"), "");
});
