// Logged-in scanning (session cookie only). The server turns it on (LOGGED_IN_SCAN_ENABLED); until then nothing here is shown.
export const LOGGED_IN_BEFORE = [
  "Use a test account you made for this, never an administrator or a real customer's account.",
  "Paste one cookie, the session cookie, as name=value. We never ask for your password and never log in ourselves.",
  "We only open pages (GET). We never submit forms and never open links that look like log out, delete, settings, account, password or payment.",
  "The cookie is stored encrypted for this one scan, sent only to your website, and deleted when the scan ends.",
  "If the session does not work, the logged-in part is reported as \"could not check\", never as safe.",
];

export function loggedInAvailable(scanNow) {
  return Boolean(scanNow?.logged_in?.available);
}

// What the dialog may send: only when the box is ticked and something that looks like name=value was pasted. Nothing else is kept.
export function loggedInRequest(cookie, ticked) {
  const text = String(cookie || "").trim();
  if (!ticked || !/^[^=\s;]+=[^;\r\n]+$/.test(text)) return null;
  return { scanType: "standard", sessionCookie: text };
}
