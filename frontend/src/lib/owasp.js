// The OWASP Top 10 page: one row per category, with a plain status. Pure functions.
export const OWASP_STATUS = {
  checked: { label: "Checked", tone: "good" },
  partly: { label: "Partly checked", tone: "warn" },
  not_checked: { label: "Not checked", tone: "bad" },
};

export function owaspSummary(data) {
  const rows = data?.categories || [];
  const count = status => rows.filter(r => r.status === status).length;
  return { checked: count("checked"), partly: count("partly"), notChecked: count("not_checked"), total: rows.length };
}

export function owaspSummaryText(data) {
  const s = owaspSummary(data);
  if (!s.total) return "";
  return `${s.checked} checked, ${s.partly} partly checked, ${s.notChecked} not checked, out of ${s.total} categories.`;
}

export function owaspRow(row) {
  return { ...row, view: OWASP_STATUS[row.status] || { label: "Not checked", tone: "bad" } };
}
