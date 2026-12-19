// The compliance tab: plain words for each answer. Never "compliant" or "passed": an outside scan cannot say that.
export const FRAMEWORKS = [{ id: "iso27001", label: "ISO 27001" }, { id: "certin", label: "CERT-In" }];

// Only the frameworks the server lists in "available" get a button (CERT-In is hidden until its wording is reviewed). Nothing listed: ISO 27001 only.
export function shownFrameworks(data) {
  const available = Array.isArray(data?.available) ? data.available : ["iso27001"];
  return FRAMEWORKS.filter(f => available.includes(f.id));
}

const VIEW = {
  problems: { label: "Problems found", tone: "bad" },
  no_problem_seen: { label: "No problem seen", tone: "ok" },
  not_checked: { label: "Not checked", tone: "warn" },
  not_covered: { label: "Not covered by an outside scan", tone: "muted" },
};

export function complianceView(status) {
  return VIEW[status] || VIEW.not_checked;
}

export function complianceSummary(data) {
  if (!data) return "";
  const c = data.counts || {};
  const scan = data.last_scan ? `From the scan of ${data.last_scan}${data.incomplete ? " (it did not finish, so there may be more)" : ""}.` : "No scan has finished yet.";
  return `${scan} ${c.problems || 0} with problems, ${c.no_problem_seen || 0} with no problem seen, ${c.not_checked || 0} not checked, ${c.not_covered || 0} not covered by an outside scan.`;
}
