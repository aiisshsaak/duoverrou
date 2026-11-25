import { useEffect, useState } from "react";
import { api, errText, fmtAgo, type BreachStatus, type SecurityOverview } from "../api";
import { Icon, Spinner, useToast } from "../components/ui";
import type { Page } from "../App";

const PROTECTED = [
  ["Stolen USB key", "Useless without your passphrase and the vault file."],
  ["Stolen or lost computer", "The vault file is encrypted; no key material is stored on the PC."],
  ["Database theft", "Every record is authenticated-encrypted; tampering is detected."],
  ["Lost passphrase", "Paper recovery code resets it without any USB key."],
  ["Lost USB key", "Any other enrolled key or the recovery code; then revoke the lost key."],
  ["Leaked key file copy", "Revoke the key: the vault key rotates and all copies stop working."],
];
const NOT_PROTECTED = [
  ["Malware on this PC", "Keyloggers and memory-reading malware can capture secrets while you use them."],
  ["Detecting cloned USB keys", "Ordinary USB storage is copyable; clones cannot be reliably detected."],
  ["Screenshots and screen sharing", "Revealed passwords are visible to anything that can see the screen."],
  ["Losing everything", "Passphrase/USB keys and the recovery code all lost: no one can recover the data."],
];

export function SecurityScreen({ go }: { go: (p: Page) => void }) {
  const [s, setS] = useState<SecurityOverview | null>(null);
  const [b, setB] = useState<BreachStatus | null>(null);
  const [checking, setChecking] = useState(false);
  const toast = useToast();
  const load = () => { api.security().then(setS).catch(() => {}); api.breachStatus().then(setB).catch(() => {}); };
  useEffect(() => { load(); const u = api.onBreachesChecked(() => load()); return () => { u.then((f) => f()); }; }, []);
  const checkNow = async () => {
    setChecking(true);
    try { const r = await api.checkBreaches(); setB(r); api.security().then(setS).catch(() => {}); toast(r.breached.length ? `${r.breached.length} password(s) found in data breaches.` : "No stored password was found in known data breaches.", r.breached.length ? "bad" : "ok"); }
    catch (e) { toast(errText(e), "bad"); } finally { setChecking(false); }
  };
  if (!s) return <div className="page" />;
  const color = s.score >= 80 ? "var(--ok)" : s.score >= 55 ? "var(--warn)" : "var(--bad)";
  const C = 2 * Math.PI * 52;
  return (
    <div className="page">
      <div className="page-head"><div><h1>Security Center</h1><p>Live analysis of your vault, keys and recovery setup. Computed locally.</p></div></div>
      <div className="grid" style={{ gridTemplateColumns: "300px 1fr", marginBottom: 14 }}>
        <div className="card row" style={{ gap: 18 }}>
          <div className="score-ring">
            <svg width="120" height="120" viewBox="0 0 120 120"><circle cx="60" cy="60" r="52" stroke="var(--line)" strokeWidth="10" fill="none" />
              <circle cx="60" cy="60" r="52" stroke={color} strokeWidth="10" fill="none" strokeLinecap="round" strokeDasharray={`${(s.score / 100) * C} ${C}`} transform="rotate(-90 60 60)" /></svg>
            <div className="n">{s.score}</div>
          </div>
          <div><div style={{ fontWeight: 650 }}>Security score</div><div className="small muted">{s.warnings.length === 0 ? "No open issues." : `${s.warnings.length} item(s) need attention.`}</div></div>
        </div>
        <div className="grid g4">
          {[["Weak", s.report.weak], ["Reused", s.report.reused], ["Renewal due", s.report.expired], ["Critical w/o 2FA", s.report.without_totp_critical]].map(([l, v]) => (
            <div key={l as string} className="card stat"><div className="v" style={{ color: (v as number) > 0 ? "var(--bad)" : "var(--ok)" }}>{v}</div><div className="l">{l} passwords</div></div>
          ))}
        </div>
      </div>

      <div className="card row" style={{ marginBottom: 14, gap: 14 }}>
        <Icon name="shield" size={22} />
        <div style={{ flex: 1 }}>
          <div style={{ fontWeight: 650 }}>Leaked passwords</div>
          <div className="small muted">
            {!b?.enabled ? "Off. Turn it on in Settings to be warned when a stored password appears in a known data breach."
              : b.checked_at === null ? "Not checked yet since unlocking."
              : b.breached.length ? `${b.breached.length} password(s) found in data breaches · checked ${fmtAgo(b.checked_at)}`
              : `None of your passwords were found in known breaches · checked ${fmtAgo(b.checked_at)}`}
          </div>
        </div>
        {b?.enabled ? <button className="btn" disabled={checking} onClick={checkNow}>{checking ? <><Spinner /> Checking…</> : <><Icon name="refresh" size={15} />Check now</>}</button>
          : <button className="btn" onClick={() => go("settings" as Page)}>Open Settings</button>}
      </div>

      <div className="card" style={{ marginBottom: 14 }}>
        <h3>Recommendations</h3>
        {s.warnings.length === 0 && <p className="muted">Everything looks good.</p>}
        <div className="list">
          {s.warnings.map((w, i) => (
            <div key={i} className="list-row" style={{ cursor: "pointer" }} onClick={() => go(w.page as Page)}>
              <span className={`dot ${w.level === "medium" ? "warn" : "bad"}`} />
              <div style={{ flex: 1 }}><div style={{ fontWeight: 600 }}>{w.title}</div><div className="small muted">{w.detail}</div></div>
              <span className={`tag ${w.level === "medium" ? "proto" : "bad"}`}>{w.level}</span>
              <Icon name="arrow" size={16} className="muted" />
            </div>
          ))}
        </div>
      </div>

      <div className="grid g2">
        <div className="card">
          <h3>What DuoVerrou protects you against</h3>
          <div className="list">{PROTECTED.map(([t, d]) => <div className="list-row" key={t}><Icon name="check" size={16} /><div><div style={{ fontWeight: 550 }}>{t}</div><div className="small muted">{d}</div></div></div>)}</div>
        </div>
        <div className="card">
          <h3>What it cannot protect you against</h3>
          <div className="list">{NOT_PROTECTED.map(([t, d]) => <div className="list-row" key={t}><Icon name="x" size={16} /><div><div style={{ fontWeight: 550 }}>{t}</div><div className="small muted">{d}</div></div></div>)}</div>
        </div>
      </div>
    </div>
  );
}
