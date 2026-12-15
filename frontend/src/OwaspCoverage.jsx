import React, { useEffect, useState } from "react";
import { ListChecks } from "lucide-react";
import { api } from "./lib/api.js";
import { owaspRow, owaspSummaryText } from "./lib/owasp.js";

// The OWASP Top 10 tab: for each category, what this website's scans really checked, what they left out, and why.
export default function OwaspCoverage({ site, refreshKey }) {
  const [data, setData] = useState(null), [error, setError] = useState("");
  useEffect(() => {
    let alive = true;
    api.owaspCoverage(site.id).then(d => alive && setData(d)).catch(e => alive && setError(e.message));
    return () => { alive = false; };
  }, [site.id, refreshKey]);
  if (error) return <div className="form-error" role="alert">{error}</div>;
  if (!data) return <div className="loading-rows"><div /><div /></div>;
  return <section className="panel sw-owasp" data-testid="owasp-tab" aria-label="OWASP Top 10 coverage">
    <h3 className="sw-cov-title"><ListChecks size={16} /> {data.edition}</h3>
    <p className="sw-cov-summary" data-testid="owasp-summary">{owaspSummaryText(data)}</p>
    <p className="sw-note">{data.note}</p>
    <ul className="sw-owasp-list">{data.categories.map(owaspRow).map(row => <li key={row.id} className={`sw-owasp-row ${row.status}`} data-testid={`owasp-${row.id}`}>
      <div className="sw-owasp-head"><b>{row.id} {row.name}</b><span className={`sw-owasp-status tone-${row.view.tone}`}>{row.view.label}</span></div>
      {row.checked.length > 0 && <p><b>Checked:</b> {row.checked.join("; ")}.</p>}
      {row.not_checked.length > 0 && <p><b>Not checked:</b> {row.not_checked.join("; ")}.</p>}
      {row.notes.map(n => <p key={n} className="sw-note">{n}</p>)}
    </li>)}</ul>
  </section>;
}
