import { useEffect, useState } from "react";
import { api, fmtAgo, roleLabel, type Device, type EntrySummary, type SecurityOverview } from "../api";
import { avatarColor, Icon } from "../components/ui";
import type { Page } from "../App";

export function Dashboard({ go }: { go: (p: Page) => void }) {
  const [entries, setEntries] = useState<EntrySummary[]>([]);
  const [devices, setDevices] = useState<Device[]>([]);
  const [sec, setSec] = useState<SecurityOverview | null>(null);
  const [emails, setEmails] = useState(0);

  useEffect(() => {
    api.entries().then(setEntries).catch(() => {});
    api.devices().then(setDevices).catch(() => {});
    api.security().then(setSec).catch(() => {});
    api.emails().then((e) => setEmails(e.length)).catch(() => {});
  }, []);

  const usb = devices.filter((d) => d.role !== "recovery_code" && d.status === "active");
  const recent = [...entries].sort((a, b) => b.modified_at - a.modified_at).slice(0, 6);
  const deviceActivity = devices.filter((d) => d.last_used_at).sort((a, b) => (b.last_used_at ?? 0) - (a.last_used_at ?? 0)).slice(0, 3);

  const Stat = ({ v, l, page, tone }: { v: number | string; l: string; page: Page; tone?: "bad" | "warn" | "ok" }) => (
    <div className="card stat-card clickable" onClick={() => go(page)}>
      <div className="stat"><div className="v" style={{ color: tone === "bad" ? "var(--bad)" : tone === "warn" ? "var(--warn)" : undefined }}>{v}</div><div className="l">{l}</div></div>
    </div>
  );

  return (
    <div className="page">
      <div className="page-head">
        <div><h1>Dashboard</h1><p>Your identity at a glance. Everything below is decrypted locally and never leaves this computer.</p></div>
        <div className="actions"><button className="btn primary" onClick={() => go("vault")}><Icon name="plus" size={16} />Add account</button></div>
      </div>

      {sec && sec.warnings.length > 0 && (
        <div className={`banner ${sec.warnings[0].level === "critical" ? "bad" : "info"}`} style={{ marginBottom: 16, cursor: "pointer" }} onClick={() => go("security")}>
          <Icon name="warn" />
          <div style={{ flex: 1 }}><div className="b-title">{sec.warnings[0].title}</div><div className="b-text">{sec.warnings[0].detail}{sec.warnings.length > 1 ? ` · ${sec.warnings.length - 1} more in Security Center` : ""}</div></div>
          <Icon name="arrow" />
        </div>
      )}

      <div className="grid g3" style={{ marginBottom: 14 }}>
        <Stat v={entries.length} l="Accounts in vault" page="vault" />
        <Stat v={emails} l="Email addresses in use" page="email" />
        <Stat v={usb.length} l="Active USB keys" page="usb" tone={usb.length < 2 ? "warn" : "ok"} />
      </div>
      <div className="grid g3" style={{ marginBottom: 14 }}>
        <Stat v={sec?.report.weak ?? "—"} l="Weak passwords" page="security" tone={sec?.report.weak ? "bad" : undefined} />
        <Stat v={sec?.report.reused ?? "—"} l="Reused passwords" page="security" tone={sec?.report.reused ? "bad" : undefined} />
        <Stat v={sec ? `${sec.score}/100` : "—"} l="Security score" page="security" tone={sec && sec.score < 60 ? "warn" : "ok"} />
      </div>

      <div className="grid g2">
        <div className="card">
          <h3>Recent activity</h3>
          {recent.length === 0 && deviceActivity.length === 0 && <p className="muted">No activity yet.</p>}
          <div className="list">
            {deviceActivity.map((d) => (
              <div className="list-row" key={d.slot_id}>
                <div className="avatar"><Icon name={d.role === "recovery_code" ? "key" : "usb"} size={16} /></div>
                <div style={{ flex: 1 }}><div className="entry-title">Vault unlocked with {d.label}</div><div className="entry-sub">{roleLabel[d.role]}</div></div>
                <span className="small muted">{fmtAgo(d.last_used_at)}</span>
              </div>
            ))}
            {recent.map((e) => (
              <div className="list-row" key={e.id}>
                <div className="avatar" style={{ color: avatarColor(e.title) }}>{e.title.charAt(0).toUpperCase()}</div>
                <div style={{ flex: 1, minWidth: 0 }}><div className="entry-title">{e.title} updated</div><div className="entry-sub">{e.domain || e.username}</div></div>
                <span className="small muted">{fmtAgo(e.modified_at)}</span>
              </div>
            ))}
          </div>
        </div>
        <div className="card">
          <h3>Protection status</h3>
          <div className="list">
            <StatusRow ok={usb.length >= 2} title="Backup USB key" detail={usb.length >= 2 ? `${usb.length} USB keys can unlock this vault` : "Only one USB key — enrol a backup"} onClick={() => go("usb")} />
            <StatusRow ok={!!sec?.has_recovery_usb} title="Recovery USB with encrypted backup" detail={sec?.has_recovery_usb ? "Enrolled" : "Not set up"} onClick={() => go("usb")} />
            <StatusRow ok={!!sec?.has_recovery_code} title="Paper recovery code" detail={sec ? `Created ${sec.recovery_code_age_days} day(s) ago` : ""} onClick={() => go("backups")} />
            <StatusRow ok title="USB removal lock" detail="Active — removing the key locks instantly" onClick={() => go("settings")} />
            <StatusRow ok={false} warnOnly title="Browser autofill" detail="Extension planned for Phase 3" onClick={() => go("settings")} />
          </div>
        </div>
      </div>
    </div>
  );
}

function StatusRow({ ok, title, detail, onClick, warnOnly }: { ok: boolean; title: string; detail: string; onClick: () => void; warnOnly?: boolean }) {
  return (
    <div className="list-row" style={{ cursor: "pointer" }} onClick={onClick}>
      <span className={`dot ${ok ? "ok" : warnOnly ? "warn" : "bad"}`} />
      <div style={{ flex: 1 }}><div style={{ fontWeight: 550 }}>{title}</div><div className="small muted">{detail}</div></div>
      <Icon name="arrow" size={16} className="muted" />
    </div>
  );
}
