import test from "node:test";
import assert from "node:assert/strict";

import { addressProblem, deliveryText, teamsAddress, KIND_LABELS, PLACEHOLDERS } from "../src/lib/webhooks.js";

test("obvious address mistakes are caught before saving", () => {
  assert.match(addressProblem("generic", "http://a.example.com"), /https/);
  assert.match(addressProblem("slack", "https://a.example.com/x"), /Slack/);
  assert.equal(addressProblem("slack", "https://hooks.slack.com/services/a/b/c"), "");
  assert.equal(addressProblem("generic", " https://a.example.com/x "), "");
});

test("the log says what happened in plain words and never calls a failure delivered", () => {
  assert.equal(deliveryText({ status: "delivered" }), "Delivered");
  assert.equal(deliveryText({ status: "pending", attempts: 0 }), "Waiting to be sent");
  assert.match(deliveryText({ status: "pending", attempts: 2, error: "timed_out" }), /^Failed: no answer in time\. Trying again\.$/);
  assert.match(deliveryText({ status: "failed", attempts: 6, response_status: 302, error: "redirect_not_followed" }), /^Not delivered \(HTTP 302\).*redirect/);
});

test("Teams addresses must be Microsoft's own Teams webhook addresses", () => {
  assert.equal(addressProblem("teams", "https://prod-12.westeurope.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke?sig=x"), "");
  assert.equal(addressProblem("teams", "https://d1.ab.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/abc/triggers/manual/paths/invoke"), "");
  assert.equal(addressProblem("teams", "https://contoso.webhook.office.com/webhookb2/abc"), "");
  assert.match(addressProblem("teams", "https://hooks.slack.com/services/a/b/c"), /Teams workflow/);
  assert.equal(teamsAddress("https://x.logic.azure.com.evil.example/workflows/a"), false);
  assert.equal(teamsAddress("https://evillogic.azure.com/workflows/a"), false);
  assert.equal(teamsAddress("https://x.logic.azure.com/other"), false);
  assert.equal(teamsAddress("https://x.logic.azure.com:8443/workflows/a"), false);
  assert.equal(teamsAddress("not a url"), false);
  assert.equal(KIND_LABELS.teams, "Microsoft Teams");
  assert.match(PLACEHOLDERS.teams, /logic\.azure\.com\/workflows/);
});
