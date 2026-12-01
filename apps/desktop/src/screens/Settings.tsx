import { useEffect, useState } from "react";
import { api, errText, fmtDate, type Settings, type VaultInfo } from "../api";
import { Field, Icon, MaturityTag, Modal, Spinner, StrengthMeter, Switch, useToast, type Maturity, PasswordInput } from "../components/ui";

const FEATURES: [string, Maturity | "planned", string][] = [
  ["Encrypted vault, USB keys, recovery", "live", "Phase 1"],
  ["Auto-lock: USB removal, inactivity, Windows lock, sleep, exit", "live", "Phase 2"],
  ["Password generator, weak / reused detection", "live", "Phase 2"],
  ["Leaked password check (optional)", "live", "Phase 2"],
  ["Email addresses used by accounts", "live", "Phase 4"],
  ["Gmail / Outlook OAuth, aliases", "proto", "Phase 4"],
  ["Passkeys (WebAuthn / FIDO2)", "proto", "Phase 4"],
  ["Browser extension & secure autofill", "planned", "Phase 3"],
  ["Import from other password managers", "planned", "Phase 2"],
  ["Encrypted cloud sync (optional)", "planned", "Phase 5"],
];

export function SettingsScreen() {
  const [s, setS] = useState<Settings | null>(null);
  const [info, setInfo] = useState<VaultInfo | null>(null);
  const [changing, setChanging] = useState(false);
  const toast = useToast();
  useEffect(() => { api.getSettings().then(setS); api.info().then(setInfo).catch(() => {}); }, []);

  const save = async (next: Settings) => { setS(next); try { setS(await api.setSettings(next)); toast("Settings saved.", "ok"); } catch (e) { toast(errText(e), "bad"); } };
  if (!s) return <div className="page" />;

  return (
    <div className="page">
      <div className="page-head"><div><h1>Settings</h1><p>Locking behaviour, passphrase and vault information.</p></div></div>
      <div className="grid g2">
        <div className="card">
          <h3>Automatic locking</h3>
          <div className="list">
            <div className="list-row"><div style={{ flex: 1 }}><div style={{ fontWeight: 550 }}>Lock when the USB key is removed</div><div className="small muted">Always on. Checked 4 times per second.</div></div><span className="tag live">Always</span></div>
            <div className="list-row"><div style={{ flex: 1 }}><div style={{ fontWeight: 550 }}>Lock after inactivity</div><div className="small muted">No mouse or keyboard activity in DuoVerrou.</div></div>
              <select className="select" style={{ width: 130 }} value={s.inactivity_minutes} onChange={(e) => save({ ...s, inactivity_minutes: +e.target.value })}>
                {[1, 2, 5, 10, 15, 30, 60, 0].map((m) => <option key={m} value={m}>{m === 0 ? "Never" : `${m} min`}</option>)}
              </select></div>
            <div className="list-row"><div style={{ flex: 1 }}><div style={{ fontWeight: 550 }}>Lock when Windows is locked</div><div className="small muted">Win + L, screen saver lock, user switch.</div></div><Switch checked={s.lock_on_os_lock} onChange={(v) => save({ ...s, lock_on_os_lock: v })} /></div>
            <div className="list-row"><div style={{ flex: 1 }}><div style={{ fontWeight: 550 }}>Lock when the computer sleeps</div><div className="small muted">Sleep or hibernation.</div></div><Switch checked={s.lock_on_sleep} onChange={(v) => save({ ...s, lock_on_sleep: v })} /></div>
            <div className="list-row"><div style={{ flex: 1 }}><div style={{ fontWeight: 550 }}>Lock when DuoVerrou closes</div></div><span className="tag live">Always</span></div>
          </div>
        </div>
        <div className="card">
          <h3>Revealing secrets</h3>
          <div className="col" style={{ gap: 14 }}>
            <Field label={`Hide revealed passwords after ${s.reveal_seconds} seconds`}><input type="range" min={5} max={60} value={s.reveal_seconds} onChange={(e) => setS({ ...s, reveal_seconds: +e.target.value })} onMouseUp={() => save(s)} onKeyUp={() => save(s)} /></Field>
            <Field label={`Ask for the passphrase again after ${s.reauth_minutes} minute(s)`} hint="Revealing a password after this window requires your passphrase."><input type="range" min={1} max={60} value={s.reauth_minutes} onChange={(e) => setS({ ...s, reauth_minutes: +e.target.value })} onMouseUp={() => save(s)} onKeyUp={() => save(s)} /></Field>
          </div>
          <div className="divider" />
          <h3>Master passphrase</h3>
          <p className="small muted">Changing it re-protects every USB key (they don't need to be inserted) and rotates the vault key.</p>
          <button className="btn" onClick={() => setChanging(true)}><Icon name="key" size={15} />Change passphrase</button>
        </div>
        <div className="card">
          <h3>Leaked password check</h3>
          <div className="list-row" style={{ padding: 0 }}>
            <div style={{ flex: 1 }}>
              <div style={{ fontWeight: 550 }}>Warn me if a password appears in a data breach</div>
              <div className="small muted">Uses the free “Have I Been Pwned” list. Your passwords never leave this PC: only the first 5 characters of a scrambled code (SHA-1 hash) are sent, shared by hundreds of other passwords. No account names or emails are sent.</div>
            </div>
            <Switch checked={s.breach_check} onChange={async (v) => { await save({ ...s, breach_check: v }); if (v) api.checkBreaches().then((r) => toast(r.breached.length ? `${r.breached.length} password(s) found in data breaches. See Security Center.` : "No stored password was found in known data breaches.", r.breached.length ? "bad" : "ok")).catch((e) => toast(errText(e), "bad")); }} />
          </div>
          <p className="small muted" style={{ marginBottom: 0 }}>Off by default. This is the only DuoVerrou feature that uses the internet (api.pwnedpasswords.com).</p>
        </div>
        <div className="card">
          <h3>Vault</h3>
          {info && <div className="kv small">
            <div className="k">Vault ID</div><div className="v mono">{info.vault_id}</div>
            <div className="k">Created</div><div className="v">{fmtDate(info.created_at)}</div>
            <div className="k">Last key rotation</div><div className="v">{fmtDate(info.last_rotation_at)}</div>
            <div className="k">Header generation</div><div className="v">{info.generation}</div>
            <div className="k">Key derivation</div><div className="v">Argon2id · {info.kdf_m_kib / 1024} MiB · t={info.kdf_t} · p={info.kdf_p}</div>
            <div className="k">Encryption</div><div className="v">XChaCha20-Poly1305 · HPKE X25519 key slots</div>
            <div className="k">Location</div><div className="v mono">{info.path}</div>
          </div>}
        </div>
        <div className="card">
          <h3>Feature status</h3>
          <table className="t small"><tbody>
            {FEATURES.map(([f, m, ph]) => <tr key={f}><td>{f}</td><td className="muted" style={{ whiteSpace: "nowrap" }}>{ph}</td><td style={{ textAlign: "right" }}>{m === "planned" ? <span className="tag neutral">Planned</span> : <MaturityTag m={m} />}</td></tr>)}
          </tbody></table>
        </div>
      </div>
      {changing && <ChangePassphrase recovery={info?.unlocked_with === "recovery_code"} onClose={() => setChanging(false)} onDone={() => { setChanging(false); toast("Passphrase changed. Vault key rotated.", "ok"); api.info().then(setInfo); }} />}
    </div>
  );
}

export function ChangePassphrase({ recovery, onClose, onDone }: { recovery: boolean; onClose: () => void; onDone: () => void }) {
  const [cur, setCur] = useState("");
  const [n1, setN1] = useState("");
  const [n2, setN2] = useState("");
  const [bits, setBits] = useState(0);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  useEffect(() => { api.strength(n1).then(setBits).catch(() => {}); }, [n1]);
  const ok = (recovery || cur) && [...n1].length >= 12 && n1 === n2 && bits >= 50;
  const go = async () => {
    setBusy(true); setErr("");
    try { await api.changePassphrase(recovery ? null : cur, n1); onDone(); } catch (e) { setErr(errText(e)); } finally { setBusy(false); }
  };
  return (
    <Modal title="Change master passphrase" sub={recovery ? "You unlocked with the recovery code, so your current passphrase is not required." : undefined} onClose={() => !busy && onClose()} foot={<>
      <button className="btn ghost" onClick={onClose} disabled={busy}>Cancel</button>
      <button className="btn primary" disabled={!ok || busy} onClick={go}>{busy ? <><Spinner /> Re-encrypting…</> : "Change passphrase"}</button>
    </>}>
      <div className="col" style={{ gap: 12 }}>
        {!recovery && <Field label="Current passphrase"><PasswordInput value={cur} onChange={(e) => setCur(e.target.value)} autoFocus /></Field>}
        <Field label="New passphrase" hint="4+ random words recommended."><PasswordInput value={n1} onChange={(e) => setN1(e.target.value)} /></Field>
        {n1 && <StrengthMeter bits={bits} />}
        <Field label="Repeat new passphrase"><PasswordInput value={n2} onChange={(e) => setN2(e.target.value)} /></Field>
        {n2 && n1 !== n2 && <div className="error">The passphrases don't match.</div>}
        {err && <div className="error">{err}</div>}
      </div>
    </Modal>
  );
}
