import React, { useEffect, useState } from "react";
import { BadgeCheck, LoaderCircle, ShieldAlert } from "lucide-react";
import { api } from "./lib/api.js";
import { BADGE_RULES, badgeStatus } from "./lib/badge.js";

// The website's "Scanned by" badge: off by default, owner only (anyone else gets nothing from the server, so the panel stays hidden).
export default function BadgePanel({ site, refreshKey }) {
  const [view, setView] = useState(null), [hidden, setHidden] = useState(false), [busy, setBusy] = useState(""), [error, setError] = useState(""), [copied, setCopied] = useState(false);
  useEffect(() => {
    let live = true;
    api.badge(site.id).then(v => live && setView(v)).catch(() => live && setHidden(true));
    return () => { live = false; };
  }, [site.id, refreshKey]);
  if (hidden || !view) return null;
  const run = async (name, work) => { setBusy(name); setError(""); try { setView(await work()); } catch (e) { setError(e.message); } finally { setBusy(""); } };
  const status = badgeStatus(view);
  const copy = async () => { try { await navigator.clipboard.writeText(view.embed); setCopied(true); setTimeout(() => setCopied(false), 2000); } catch { setError("Copy did not work: select the code and copy it by hand."); } };
  return <section className="panel sw-box" aria-label="Badge" data-testid="badge-panel">
    <h2><BadgeCheck size={15} /> Badge for your website</h2>
    {error && <div className="form-error" role="alert"><ShieldAlert size={15} />{error}</div>}
    <p className="sw-note">Show visitors a small "Scanned by Cyberssn" badge with your grade and the scan date, linking to a public page.</p>
    <p className={`tone-${status.tone}`} data-testid="badge-status">{status.text}</p>
    <p className="sw-note">{BADGE_RULES(view)}</p>
    <div className="sw-confirm">
      <button type="button" className={view.enabled ? "secondary-button" : "primary-button"} disabled={Boolean(busy)} data-testid="badge-switch"
        onClick={() => run("switch", () => api.setBadge(site.id, !view.enabled))}>{busy === "switch" && <LoaderCircle className="spin" size={14} />}{view.enabled ? "Switch off" : "Switch on"}</button>
      {view.enabled && <button type="button" className="secondary-button" disabled={Boolean(busy)}
        onClick={() => { if (window.confirm("Make a new address? The badge at the old address shows nothing from now on.")) run("address", () => api.newBadgeAddress(site.id)); }}>New address</button>}
    </div>
    {view.enabled && view.embed && <>
      {view.showing && <p><a href={view.page} target="_blank" rel="noopener noreferrer"><img src={view.image} alt="Your badge" height="20" /></a></p>}
      <label className="form-field"><span>Code for your website</span><textarea readOnly rows={3} value={view.embed} onFocus={e => e.target.select()} data-testid="badge-embed" /></label>
      <button type="button" className="secondary-button" onClick={copy}>{copied ? "Copied" : "Copy code"}</button>
    </>}
  </section>;
}
