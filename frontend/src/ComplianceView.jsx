import React, { useEffect, useState } from "react";
import { ScrollText } from "lucide-react";
import { api } from "./lib/api.js";
import { FRAMEWORKS, shownFrameworks, complianceSummary, complianceView } from "./lib/compliance.js";

// ISO 27001 (and CERT-In when the server turns it on): what the latest scan saw for each control. Evidence for a few controls, never a compliance verdict.
export default function ComplianceView({ site, refreshKey }) {
  const [framework, setFramework] = useState(FRAMEWORKS[0].id);
  const [data, setData] = useState(null), [error, setError] = useState("");
  useEffect(() => {
    let alive = true;
    setData(null); setError("");
    api.compliance(site.id, framework).then(d => alive && setData(d)).catch(e => alive && setError(e.message));
    return () => { alive = false; };
  }, [site.id, framework, refreshKey]);
  return <section className="panel sw-owasp" data-testid="compliance-tab" aria-label="Compliance view">
    {shownFrameworks(data).length > 1 && <div className="sw-billing-toggle" role="group" aria-label="Framework">{shownFrameworks(data).map(f =>
      <button key={f.id} type="button" className={framework === f.id ? "secondary-button active" : "secondary-button"} aria-pressed={framework === f.id}
        onClick={() => setFramework(f.id)}>{f.label}</button>)}</div>}
    {error && <div className="form-error" role="alert">{error}</div>}
    {!error && !data && <div className="loading-rows"><div /><div /></div>}
    {data && <>
      <h3 className="sw-cov-title"><ScrollText size={16} /> {data.name}</h3>
      <p className="sw-limit" role="note" data-testid="compliance-disclaimer"><b>{data.disclaimer}</b></p>
      <p className="sw-cov-summary" data-testid="compliance-summary">{complianceSummary(data)}</p>
      <p className="sw-note">{data.source_note}</p>
      <ul className="sw-owasp-list">{data.controls.map(row => { const view = complianceView(row.status);
        return <li key={row.id} className={`sw-owasp-row ${row.status}`} data-testid={`control-${row.id}`}>
          <div className="sw-owasp-head"><b>{row.id} {row.name}</b><span className={`sw-owasp-status tone-${view.tone}`}>{view.label}</span></div>
          {row.what && <p><b>What we look at:</b> {row.what}.</p>}
          <p className="sw-note">{row.detail}</p>
        </li>; })}</ul>
    </>}
  </section>;
}
