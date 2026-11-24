import { useEffect, useState } from "react";
import { api, type EmailAddress } from "../api";
import { Icon, MaturityTag, ProtoBanner } from "../components/ui";
import { SYNTHETIC_ALIASES, SYNTHETIC_INBOXES } from "../prototypeData";

export function EmailScreen() {
  const [emails, setEmails] = useState<EmailAddress[]>([]);
  const [open, setOpen] = useState<string | null>(null);
  useEffect(() => { api.emails().then(setEmails).catch(() => {}); }, []);

  return (
    <div className="page">
      <div className="page-head"><div><h1>Email Identities <MaturityTag m="partial" /></h1><p>Which address is behind each account — and which aliases protect your real inbox.</p></div></div>

      <div className="card" style={{ marginBottom: 14 }}>
        <div className="row" style={{ marginBottom: 6 }}><h3 style={{ margin: 0 }}>Addresses used by your accounts</h3><MaturityTag m="live" /></div>
        <p className="card-sub" style={{ marginTop: 4 }}>Built from the registration email stored on each vault entry.</p>
        {emails.length === 0 && <p className="muted">No email addresses recorded yet. Add a registration email when you save an account.</p>}
        <div className="list">
          {emails.map((e) => (
            <div key={e.email}>
              <div className="list-row" style={{ cursor: "pointer" }} onClick={() => setOpen(open === e.email ? null : e.email)}>
                <div className="avatar"><Icon name="mail" size={16} /></div>
                <div style={{ flex: 1 }}><div style={{ fontWeight: 600 }} className="selectable">{e.email}</div><div className="small muted">{e.provider}</div></div>
                <span className="tag neutral">{e.accounts.length} account{e.accounts.length === 1 ? "" : "s"}</span>
                <Icon name="arrow" size={16} />
              </div>
              {open === e.email && (
                <div style={{ padding: "4px 0 12px 46px" }} className="small">
                  {e.accounts.map(([t, d], i) => <div key={i} className="row" style={{ padding: "3px 0" }}><b>{t}</b><span className="muted">{d}</span></div>)}
                </div>
              )}
            </div>
          ))}
        </div>
      </div>

      <ProtoBanner>Inbox connections (OAuth) and alias management are not connected yet. DuoVerrou will never ask for your email password: Gmail and Outlook will be linked through their official OAuth sign-in, with tokens stored encrypted in your vault (Phase 4).</ProtoBanner>

      <div className="grid g2">
        <div className="card">
          <div className="row" style={{ marginBottom: 12 }}><h3 style={{ margin: 0 }}>Connected inboxes</h3><MaturityTag m="proto" /></div>
          <div className="list">
            {SYNTHETIC_INBOXES.map((i) => (
              <div key={i.email} className="list-row">
                <span className={`dot ${i.status === "connected" ? "ok" : "warn"}`} />
                <div style={{ flex: 1 }}><div style={{ fontWeight: 600 }}>{i.email}</div><div className="small muted">{i.provider} · {i.category} · {i.note}</div></div>
              </div>
            ))}
          </div>
          <div className="row" style={{ marginTop: 12 }}>
            <button className="btn" disabled title="Phase 4">Connect Gmail</button>
            <button className="btn" disabled title="Phase 4">Connect Outlook</button>
          </div>
        </div>
        <div className="card">
          <div className="row" style={{ marginBottom: 12 }}><h3 style={{ margin: 0 }}>Email aliases</h3><MaturityTag m="proto" /></div>
          <table className="t small">
            <thead><tr><th>Alias</th><th>Used by</th><th>Status</th></tr></thead>
            <tbody>{SYNTHETIC_ALIASES.map((a) => <tr key={a.alias}><td className="mono">{a.alias}</td><td>{a.site}</td><td>{a.enabled ? <span className="tag live">Forwarding</span> : <span className="tag neutral">Disabled</span>}</td></tr>)}</tbody>
          </table>
          <p className="small muted" style={{ marginBottom: 0 }}>Aliases require a real alias provider (e.g. SimpleLogin, addy.io, Fastmail masked email). DuoVerrou will integrate their documented APIs; it cannot create aliases on its own.</p>
          <button className="btn" disabled style={{ marginTop: 10 }} title="Phase 4">Create alias</button>
        </div>
      </div>
    </div>
  );
}
