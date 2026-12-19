import React, { useState } from "react";
import { LoaderCircle, ShieldAlert, X } from "lucide-react";
import { LOGGED_IN_BEFORE, loggedInRequest } from "./lib/loggedIn.js";

// ONE logged-in scan. The cookie lives only in this dialog's state and is cleared when it closes; the field never shows it.
export default function LoggedInScanDialog({ site, onClose, onStart }) {
  const [cookie, setCookie] = useState(""), [ticked, setTicked] = useState(false), [busy, setBusy] = useState(false), [error, setError] = useState("");
  const close = () => { setCookie(""); onClose(); };
  const submit = async event => {
    event.preventDefault();
    const body = loggedInRequest(cookie, ticked);
    if (!body) { setError("Paste one cookie as name=value and tick the box."); return; }
    setBusy(true); setError("");
    try { await onStart(body); setCookie(""); onClose(); }
    catch (err) { setError(err.message); setBusy(false); }
  };
  return <div className="modal-backdrop" onMouseDown={event => { if (event.target === event.currentTarget && !busy) close(); }}>
    <form className="modal-card sw-deep" role="dialog" aria-modal="true" aria-labelledby="sw-login-title" onSubmit={submit} data-testid="logged-in-dialog" autoComplete="off">
      <div className="modal-heading"><div><h2 id="sw-login-title">Scan {site.domain} while logged in</h2>
        <p>A standard scan that also looks at pages only members see.</p></div>
        <button type="button" className="icon-button" onClick={close} disabled={busy} aria-label="Close"><X size={19} /></button></div>
      <div className="modal-form">
        <ul className="sw-remove-list">{LOGGED_IN_BEFORE.map(line => <li key={line}>{line}</li>)}</ul>
        <label>Session cookie (name=value)
          <input type="password" value={cookie} onChange={e => setCookie(e.target.value)} autoComplete="off" spellCheck={false} data-testid="logged-in-cookie" /></label>
        <label className="sw-check" data-testid="logged-in-test-account"><input type="checkbox" checked={ticked} onChange={e => setTicked(e.target.checked)} /> This cookie belongs to a test account, not an administrator or a real customer.</label>
        {error && <div className="form-error" role="alert"><ShieldAlert size={15} />{error}</div>}
        <div className="modal-actions">
          <button type="button" className="secondary-button" onClick={close} disabled={busy}>Cancel</button>
          <button className="primary-button" disabled={!ticked || !cookie || busy} data-testid="logged-in-start">{busy && <LoaderCircle className="spin" size={14} />}Start logged-in scan</button>
        </div>
      </div>
    </form>
  </div>;
}
