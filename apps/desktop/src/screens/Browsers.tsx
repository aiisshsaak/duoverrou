import { useCallback, useEffect, useState } from "react";
import { api, errText, fmtDate, type BrowserStatus } from "../api";
import { Icon, Modal, Switch, useToast } from "../components/ui";

export function BrowsersScreen() {
  const [st, setSt] = useState<BrowserStatus | null>(null);
  const [revoking, setRevoking] = useState<string | null>(null);
  const toast = useToast();
  const load = useCallback(() => { api.browserStatus().then(setSt).catch((e) => toast(errText(e), "bad")); }, [toast]);
  useEffect(() => {
    load();
    // A browser may connect (or a prompt end) while this page is open.
    const un = api.onBrowserPrompt(load);
    return () => { un.then((f) => f()); };
  }, [load]);

  const toggle = async (on: boolean) => {
    try { await api.browserRegister(on); toast(on ? "Chrome and Edge can now reach DuoVerrou." : "Browser connection removed.", "ok"); } catch (e) { toast(errText(e), "bad"); }
    load();
  };

  return (
    <div className="page">
      <div className="page-head">
        <div><h1>Browser extension</h1><p>Fill passwords in Chrome and Edge, and get offered to save new accounts. The extension never sees your vault: DuoVerrou answers one site at a time, after your approval.</p></div>
      </div>
      {st?.pipe_error && <div className="banner bad" style={{ marginBottom: 14 }}><Icon name="warn" /><div className="b-text">Browser connection unavailable: {st.pipe_error}</div></div>}
      <div className="card" style={{ marginBottom: 14 }}>
        <div className="row" style={{ justifyContent: "space-between" }}>
          <div><h3 style={{ margin: 0 }}>Allow browsers to connect</h3><div className="small muted">Registers DuoVerrou with Chrome and Edge for your Windows account only.</div></div>
          <Switch checked={!!st?.registered} onChange={toggle} />
        </div>
        {st && st.extension_ids.length === 0 && <p className="small" style={{ color: "var(--warn)" }}>This build has no extension id configured, so no browser can connect.</p>}
      </div>
      <div className="card" style={{ marginBottom: 14 }}>
        <h3>Connected browsers</h3>
        {!st?.unlocked && <p className="muted small">Unlock the vault to see them.</p>}
        {st?.unlocked && st.pairings.length === 0 && <p className="muted small">None yet. In the browser, open the DuoVerrou extension and choose “Connect to DuoVerrou”, then confirm the code here.</p>}
        <div className="list">
          {st?.pairings.map((p) => (
            <div key={p.id} className="list-row">
              <Icon name="globe" size={16} className="muted" />
              <div style={{ flex: 1 }}><div className="entry-title">{p.name}</div><div className="entry-sub">Connected {fmtDate(p.created_at)}</div></div>
              <button className="btn sm danger" onClick={() => setRevoking(p.id)}>Disconnect</button>
            </div>
          ))}
        </div>
      </div>
      <div className="card">
        <h3>How it protects you</h3>
        <ul className="small muted" style={{ margin: 0, paddingLeft: 18, lineHeight: 1.7 }}>
          <li>Passwords are offered only on the exact website saved with the account (or one you linked). Look-alike addresses never match.</li>
          <li>The first fill on each site after unlocking needs your OK here; critical accounts ask every time.</li>
          <li>Forms are never submitted for you, and nothing is saved without your choice.</li>
          <li>While DuoVerrou is locked, the browser gets nothing but “locked”.</li>
          <li>Messages between the browser and this app are encrypted with keys kept in your vault.</li>
        </ul>
        {import.meta.env.DEV && st && <p className="small muted" style={{ marginTop: 10 }}>Development extension id: <span className="mono">{st.extension_ids.join(", ")}</span> · load <span className="mono">apps/extension/dist</span> unpacked.</p>}
      </div>
      {revoking && (
        <Modal title="Disconnect this browser?" sub="It will have to be connected again (with a new code) to fill passwords." onClose={() => setRevoking(null)} foot={<>
          <button className="btn ghost" onClick={() => setRevoking(null)}>Cancel</button>
          <button className="btn danger" onClick={async () => { try { await api.browserRevoke(revoking); toast("Browser disconnected.", "ok"); } catch (e) { toast(errText(e), "bad"); } setRevoking(null); load(); }}>Disconnect</button>
        </>}><span /></Modal>
      )}
    </div>
  );
}
