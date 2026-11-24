import { useEffect, useState } from "react";
import { api, errText, type AppStatus, type Drive } from "../api";
import { Field, Icon, Logo, RecoveryCodeView, Spinner, StrengthMeter } from "../components/ui";

function useDrives(intervalMs = 1200) {
  const [drives, setDrives] = useState<Drive[]>([]);
  useEffect(() => {
    let alive = true;
    const tick = () => api.drives().then((d) => alive && setDrives(d)).catch(() => {});
    tick();
    const t = setInterval(tick, intervalMs);
    return () => { alive = false; clearInterval(t); };
  }, [intervalMs]);
  return drives;
}

export function DriveOption({ d, selected, onClick, disabled, note }: { d: Drive; selected: boolean; onClick: () => void; disabled?: boolean; note?: string }) {
  return (
    <button className={`drive-option ${selected ? "selected" : ""} ${disabled ? "disabled" : ""}`} onClick={() => !disabled && onClick()} type="button">
      <Icon name="usb" size={22} />
      <div style={{ flex: 1, minWidth: 0 }}>
        <div style={{ fontWeight: 600 }}>{d.label} <span className="muted small">({d.root})</span></div>
        <div className="small muted">{note ?? ({ active: "VAULTKEY key for this vault found", revoked: "This key has been revoked — it can no longer unlock", invalid: "Key file is corrupted or not enrolled", none: "No key for this vault" } as const)[d.key_status]}</div>
      </div>
      {d.simulated && <span className="tag proto" title="Development build only">Simulated</span>}
      {selected && <Icon name="check" />}
    </button>
  );
}

function NoDrives({ text }: { text: string }) {
  return (
    <div className="banner info"><Icon name="usb" /><div><div className="b-title">Waiting for a USB drive…</div><div className="b-text">{text}</div></div></div>
  );
}

export function AuthScreens({ status, lockMsg, onUnlocked, onChanged }: { status: AppStatus; lockMsg: string; onUnlocked: () => void; onChanged: () => void }) {
  const [mode, setMode] = useState<"welcome" | "create" | "restore">("welcome");
  if (status.vault_exists) return <Unlock lockMsg={lockMsg} onUnlocked={onUnlocked} />;
  if (mode === "create") return <CreateWizard onDone={onUnlocked} onBack={() => setMode("welcome")} />;
  if (mode === "restore") return <Restore onBack={() => setMode("welcome")} onRestored={onChanged} />;
  return (
    <div className="center-screen">
      <div className="auth-card wide">
        <Logo size={44} />
        <h1>Welcome to VAULTKEY</h1>
        <p className="lead">One vault for your passwords and digital identity, opened with your master passphrase <b>and</b> an ordinary USB key.</p>
        <div className="concepts">
          <div className="concept"><Icon name="key" /><div className="t">Passphrase</div><div className="d">Something you know. Only you have it — we can't reset it.</div></div>
          <div className="concept"><Icon name="usb" /><div className="t">USB key</div><div className="d">Something you have. Any USB stick works. Removing it locks the vault.</div></div>
          <div className="concept"><Icon name="backup" /><div className="t">Recovery</div><div className="d">A paper code and spare USB keys protect you if something is lost.</div></div>
        </div>
        {status.dev_simulated_usb && <div className="banner proto" style={{ marginBottom: 14 }}><Icon name="info" /><div className="b-text">Development build: simulated USB drives are enabled (VAULTKEY_DEV_SIMULATED_USB). Release builds only see real removable drives.</div></div>}
        <div className="row">
          <button className="btn primary lg" onClick={() => setMode("create")}>Create my vault<Icon name="arrow" size={16} /></button>
          <button className="btn lg" onClick={() => setMode("restore")}>Restore from recovery USB</button>
        </div>
      </div>
    </div>
  );
}

// ------------------------------------------------------------------ unlock

function Unlock({ lockMsg, onUnlocked }: { lockMsg: string; onUnlocked: () => void }) {
  const drives = useDrives();
  const withKey = drives.filter((d) => d.key_status === "active");
  const unusable = drives.filter((d) => d.key_status === "revoked" || d.key_status === "invalid");
  const [root, setRoot] = useState("");
  const [pw, setPw] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [recovery, setRecovery] = useState(false);
  const [code, setCode] = useState("");
  const selected = withKey.find((d) => d.root === root) ?? withKey[0];

  const unlock = async () => {
    setBusy(true); setErr("");
    try {
      if (recovery) await api.unlockRecovery(code);
      else await api.unlockUsb(selected!.root, pw);
      setPw(""); setCode("");
      onUnlocked();
    } catch (e) { setErr(errText(e)); } finally { setBusy(false); }
  };

  return (
    <div className="center-screen">
      <div className="auth-card">
        <Logo size={44} />
        <h1>{recovery ? "Recover access" : "Unlock your vault"}</h1>
        <p className="lead">{recovery ? "Enter the paper recovery code you wrote down when you created the vault." : "Insert one of your VAULTKEY USB keys and enter your master passphrase."}</p>
        {lockMsg && <div className="banner info" style={{ marginBottom: 16 }}><Icon name="lock" /><div className="b-text">{lockMsg}</div></div>}
        {!recovery ? (
          <div className="col" style={{ gap: 14 }}>
            {withKey.length === 0 ? (
              <NoDrives text={drives.length ? "The connected drive(s) don't hold a key for this vault. Insert your master or backup USB key." : "Insert your master or backup USB key."} />
            ) : (
              <div className="col">{withKey.map((d) => <DriveOption key={d.root} d={d} selected={selected?.root === d.root} onClick={() => setRoot(d.root)} />)}</div>
            )}
            {unusable.map((d) => <DriveOption key={d.root} d={d} selected={false} disabled onClick={() => {}} />)}
            <Field label="Master passphrase">
              <input className="input" type="password" value={pw} autoFocus onChange={(e) => setPw(e.target.value)} onKeyDown={(e) => e.key === "Enter" && selected && pw && !busy && unlock()} />
            </Field>
            {err && <div className="error">{err}</div>}
            <button className="btn primary lg block" disabled={!selected || !pw || busy} onClick={unlock}>{busy ? <><Spinner /> Deriving key…</> : <><Icon name="lock" size={16} /> Unlock</>}</button>
            <button className="btn ghost" onClick={() => { setRecovery(true); setErr(""); }}>Forgot passphrase or lost all USB keys?</button>
          </div>
        ) : (
          <div className="col" style={{ gap: 14 }}>
            <Field label="Recovery code" hint="Format VKR1-XXXXX-… Dashes, spaces and letter case are ignored. A typo is detected before unlocking.">
              <textarea className="textarea mono" rows={3} value={code} autoFocus onChange={(e) => setCode(e.target.value)} />
            </Field>
            {err && <div className="error">{err}</div>}
            <button className="btn primary lg block" disabled={!code || busy} onClick={unlock}>{busy ? <><Spinner /> Checking…</> : "Unlock with recovery code"}</button>
            <button className="btn ghost" onClick={() => { setRecovery(false); setErr(""); }}>Back to USB key unlock</button>
          </div>
        )}
      </div>
    </div>
  );
}

// ------------------------------------------------------------------ create

function CreateWizard({ onDone, onBack }: { onDone: () => void; onBack: () => void }) {
  const drives = useDrives();
  const [step, setStep] = useState(0);
  const [root, setRoot] = useState("");
  const [label, setLabel] = useState("USB 01 — Master");
  const [pw, setPw] = useState("");
  const [pw2, setPw2] = useState("");
  const [bits, setBits] = useState(0);
  const [ack, setAck] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [code, setCode] = useState("");
  const [confirmFirst, setConfirmFirst] = useState("");
  const [confirmLast, setConfirmLast] = useState("");

  useEffect(() => { api.strength(pw).then(setBits).catch(() => {}); }, [pw]);
  const usable = drives.filter((d) => !d.has_key);
  const groups = code.split("-");
  const codeOk = code && confirmFirst.trim().toUpperCase() === groups[1] && confirmLast.trim().toUpperCase() === groups[groups.length - 1];
  const pwOk = [...pw].length >= 12 && pw === pw2 && bits >= 50;

  const create = async () => {
    setBusy(true); setErr("");
    try {
      const r = await api.createVault(pw, root, label);
      setPw(""); setPw2("");
      setCode(r.recovery_code);
      setStep(3);
    } catch (e) { setErr(errText(e)); } finally { setBusy(false); }
  };

  return (
    <div className="center-screen">
      <div className="auth-card wide">
        <div className="steps">{[0, 1, 2, 3].map((i) => <span key={i} className={i <= step ? "on" : ""} />)}</div>
        {step === 0 && <>
          <h1>Choose your master USB key</h1>
          <p className="lead">Any ordinary USB stick works. VAULTKEY writes one small key file to a <span className="mono">VAULTKEY</span> folder; your other files are not touched.</p>
          <div className="col">
            {usable.length === 0 && <NoDrives text="Insert the USB stick you will use every day." />}
            {usable.map((d) => <DriveOption key={d.root} d={d} selected={root === d.root} onClick={() => setRoot(d.root)} note="Ready to become your master key" />)}
          </div>
          <div style={{ height: 14 }} />
          <Field label="Name for this key" hint="Only stored encrypted inside your vault."><input className="input" value={label} onChange={(e) => setLabel(e.target.value)} /></Field>
          <div className="banner" style={{ marginTop: 14 }}><Icon name="info" /><div className="b-text">A USB key file can be copied like any file. That is why VAULTKEY always requires your passphrase as well — and why you can revoke a key at any time.</div></div>
          <div className="modal-foot"><button className="btn ghost" onClick={onBack}>Back</button><button className="btn primary" disabled={!usable.some((d) => d.root === root)} onClick={() => setStep(1)}>Continue</button></div>
        </>}
        {step === 1 && <>
          <h1>Create your master passphrase</h1>
          <p className="lead">Use four or more random words, e.g. <i>"orbit candle maple fjord"</i>. Longer is stronger. You will type it every time you unlock.</p>
          <div className="col" style={{ gap: 14 }}>
            <Field label="Master passphrase"><input className="input" type="password" autoFocus value={pw} onChange={(e) => setPw(e.target.value)} /></Field>
            {pw && <StrengthMeter bits={bits} />}
            <Field label="Repeat passphrase"><input className="input" type="password" value={pw2} onChange={(e) => setPw2(e.target.value)} /></Field>
            {pw2 && pw !== pw2 && <div className="error">The passphrases don't match.</div>}
            {pw && [...pw].length < 12 && <div className="small muted">At least 12 characters.</div>}
            <label className="check"><input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} /><span>I understand that if I lose my passphrase <b>and</b> my recovery code, nobody — not even VAULTKEY's developers — can recover my data.</span></label>
          </div>
          <div className="modal-foot"><button className="btn ghost" onClick={() => setStep(0)}>Back</button><button className="btn primary" disabled={!pwOk || !ack} onClick={() => setStep(2)}>Continue</button></div>
        </>}
        {step === 2 && <>
          <h1>Ready to create your vault</h1>
          <p className="lead">VAULTKEY will generate a random 256-bit vault key, protect it with your passphrase and the USB key, and create your paper recovery code.</p>
          <div className="card"><div className="kv">
            <div className="k">Master USB</div><div className="v">{drives.find((d) => d.root === root)?.label} ({root}) — “{label}”</div>
            <div className="k">Key derivation</div><div className="v">Argon2id, 512 MiB, calibrated to ≥ 1 s on this PC</div>
            <div className="k">Encryption</div><div className="v">XChaCha20-Poly1305 per record · HPKE (RFC 9180) key slots</div>
          </div></div>
          {err && <p className="error">{err}</p>}
          <div className="modal-foot"><button className="btn ghost" disabled={busy} onClick={() => setStep(1)}>Back</button><button className="btn primary" disabled={busy} onClick={create}>{busy ? <><Spinner /> Creating vault…</> : "Create vault"}</button></div>
        </>}
        {step === 3 && <>
          <h1>Your recovery code</h1>
          <p className="lead">This code unlocks your vault if you forget your passphrase or lose every USB key.</p>
          <RecoveryCodeView code={code} />
          <div className="grid g2" style={{ marginTop: 16 }}>
            <Field label={`Type the first group (after VKR1)`}><input className="input mono" value={confirmFirst} onChange={(e) => setConfirmFirst(e.target.value)} /></Field>
            <Field label="Type the last group"><input className="input mono" value={confirmLast} onChange={(e) => setConfirmLast(e.target.value)} /></Field>
          </div>
          <div className="modal-foot"><button className="btn primary" disabled={!codeOk} onClick={() => { setCode(""); onDone(); }}>I've written it down — open my vault</button></div>
        </>}
      </div>
    </div>
  );
}

// ------------------------------------------------------------------ restore

function Restore({ onBack, onRestored }: { onBack: () => void; onRestored: () => void }) {
  const drives = useDrives();
  const withBackup = drives.filter((d) => d.any_backup);
  const [root, setRoot] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const go = async () => {
    setBusy(true); setErr("");
    try { await api.restoreBackup(root); onRestored(); } catch (e) { setErr(errText(e)); } finally { setBusy(false); }
  };
  return (
    <div className="center-screen">
      <div className="auth-card">
        <Logo size={44} />
        <h1>Restore on this computer</h1>
        <p className="lead">Insert your <b>recovery USB</b>. VAULTKEY copies the encrypted backup to this computer. You will then unlock it with that USB and your passphrase, or with your recovery code.</p>
        <div className="col">
          {withBackup.length === 0 && <NoDrives text="Insert your recovery USB key." />}
          {withBackup.map((d) => <DriveOption key={d.root} d={d} selected={root === d.root} onClick={() => setRoot(d.root)} note="Encrypted VAULTKEY backup found" />)}
        </div>
        {err && <p className="error">{err}</p>}
        <div className="modal-foot"><button className="btn ghost" onClick={onBack}>Back</button><button className="btn primary" disabled={!root || busy} onClick={go}>{busy ? <><Spinner /> Restoring…</> : "Restore backup"}</button></div>
      </div>
    </div>
  );
}
