// The Deep web app scan button: what to show, from the `deep` block of the website's scan_now status. Pure functions.

// {show, enabled, text, upgrade}: the button is shown for every verified site so the feature can be found; it is only
// enabled when the plan has it, the server has it on, a Deep scan is left today and no other scan is running.
export function deepView(scanNow) {
  const deep = scanNow?.deep;
  if (!deep) return { show: false, enabled: false, text: "", upgrade: false };
  if (!deep.server_on && deep.engine_off) return { show: true, enabled: false, text: "Deep scan: not switched on here (ZAP is off)", upgrade: false };      // administrators only: the server says so only to them
  if (!deep.server_on) return { show: true, enabled: false, text: "Deep scan: coming soon", upgrade: false };      // before the plan: no upgrade offer for something that cannot be used yet
  if (!deep.plan_allows) return { show: true, enabled: false, text: "Deep scan: Pro and Business plans", upgrade: Boolean(deep.upgrade) };
  if (deep.remaining <= 0) return { show: true, enabled: false, text: `You've used today's Deep scan${deep.limit === 1 ? "" : "s"}`, upgrade: false };
  if (scanNow.reason === "scan_running") return { show: true, enabled: false, text: "A scan is already running", upgrade: false };
  if (!scanNow.allowed && scanNow.reason !== "limit_reached") return { show: true, enabled: false, text: scanNow.message || "", upgrade: false };
  return { show: true, enabled: true, text: `${deep.remaining} Deep scan${deep.remaining === 1 ? "" : "s"} left today`, upgrade: false };
}

// The consent must be ticked for EACH scan: the dialog starts unticked every time it opens, and sends the text version that was shown.
export function deepRequestBody(consent, ticked) {
  if (!ticked || !consent?.version) return null;
  return { scanType: "deep", consentVersion: consent.version };
}

export const DEEP_BEFORE = [
  "It sends attack requests to your website: SQL injection, cross-site scripting, command injection and similar tests.",
  "It may create, change or fill in data on your site (for example test entries in forms).",
  "It is slow on purpose and skips pages such as sign-out, delete, payment and admin actions.",
  "It never logs in and never tries passwords. Pages behind a login are not tested.",
  "Test on a staging copy of your site if you can.",
];
