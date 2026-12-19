// Wording for Settings > Webhooks. The server checks every address again; this only catches obvious mistakes early.
export function addressProblem(kind, url) {
  const text = String(url || "").trim();
  if (!text.startsWith("https://")) return "The address must start with https://";
  if (/\s/.test(text)) return "The address must not contain spaces.";
  if (kind === "slack" && !text.startsWith("https://hooks.slack.com/services/")) return "A Slack webhook address starts with https://hooks.slack.com/services/";
  if (kind === "teams" && !teamsAddress(text)) return "Use the address of the Teams workflow \"Post to a channel when a webhook request is received\" (logic.azure.com/workflows/… or environment.api.powerplatform.com/…/workflows/…).";
  return "";
}

// Same rule as the server: the host must END with Microsoft's name.
export function teamsAddress(url) {
  let parts;
  try { parts = new URL(url); } catch { return false; }
  const host = parts.hostname.toLowerCase();
  if (parts.protocol !== "https:" || (parts.port && parts.port !== "443")) return false;
  if (host.endsWith(".logic.azure.com")) return parts.pathname.startsWith("/workflows/");
  if (host.endsWith(".environment.api.powerplatform.com")) return parts.pathname.includes("/workflows/");
  if (host.endsWith(".webhook.office.com")) return parts.pathname.startsWith("/webhookb2/");
  return false;
}

export const KIND_LABELS = { slack: "Slack", teams: "Microsoft Teams", generic: "Generic, signed" };

export const PLACEHOLDERS = {
  slack: "https://hooks.slack.com/services/…",
  teams: "https://….logic.azure.com/workflows/…",
  generic: "https://example.com/hooks/security",
};

const REASONS = {
  timed_out: "no answer in time", could_not_connect: "could not connect", certificate_not_valid: "its certificate is not valid",
  refused_by_receiver: "it answered with an error", redirect_not_followed: "it answered with a redirect, which we do not follow",
  private_or_reserved_address: "the name leads to a private address", cloud_metadata_address: "the name leads to a private address",
  server_own_address: "the name leads to this server", dns_lookup_failed: "the name could not be looked up",
  key_problem: "this server could not read the webhook", no_longer_wanted: "not sent: plan, website or account changed",
};

export function deliveryText(delivery) {
  if (delivery.status === "delivered") return "Delivered";
  const why = REASONS[delivery.error] || delivery.error || "";
  const code = delivery.response_status ? ` (HTTP ${delivery.response_status})` : "";
  if (delivery.status === "pending") return delivery.attempts ? `Failed${code}: ${why}. Trying again.` : "Waiting to be sent";
  return `Not delivered${code}: ${why}`;
}
