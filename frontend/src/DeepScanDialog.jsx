import React, { useState } from "react";
import { LoaderCircle, ShieldAlert, X } from "lucide-react";
import { DEEP_BEFORE, deepRequestBody } from "./lib/deep.js";

// The consent for ONE Deep scan. Opens unticked every time; the version of the text that is shown is what the server records.
export default function DeepScanDialog({ site, consent, onClose, onStart }) {
  const [ticked, setTicked] = useState(false), [busy, setBusy] = useState(false), [error, setError] = useState("");
  const submit = async event => {
    event.preventDefault();
    const body = deepRequestBody(consent, ticked);
    if (!body) return;
    setBusy(true); setError("");
    try { await onStart(body); onClose(); }
    catch (err) { setError(err.message); setBusy(false); }
  };
  return <div className="modal-backdrop" onMouseDown={event => { if (event.target === event.currentTarget && !busy) onClose(); }}>
    <form className="modal-card sw-deep" role="dialog" aria-modal="true" aria-labelledby="sw-deep-title" onSubmit={submit} data-testid="deep-dialog">
      <div className="modal-heading"><div><h2 id="sw-deep-title">Run a Deep scan on {site.domain}?</h2>
        <p>The standard scan only looks. This one tries to break in, the way an attacker would.</p></div>
        <button type="button" className="icon-button" onClick={onClose} disabled={busy} aria-label="Close"><X size={19} /></button></div>
      <div className="modal-form">
        <ul className="sw-remove-list">{DEEP_BEFORE.map(line => <li key={line}>{line}</li>)}</ul>
        <label className="sw-check" data-testid="deep-consent"><input type="checkbox" checked={ticked} onChange={e => setTicked(e.target.checked)} /> {consent?.text}</label>
        {error && <div className="form-error" role="alert"><ShieldAlert size={15} />{error}</div>}
        <div className="modal-actions">
          <button type="button" className="secondary-button" onClick={onClose} disabled={busy}>Cancel</button>
          <button className="primary-button" disabled={!ticked || busy} data-testid="deep-start">{busy && <LoaderCircle className="spin" size={14} />}Start Deep scan</button>
        </div>
      </div>
    </form>
  </div>;
}
