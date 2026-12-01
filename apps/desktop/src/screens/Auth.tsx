import { DeviceSync } from "./DeviceSync";
import { useEffect, useState } from "react";
import { api, errText, integrityIssue, pickFolder, type AppStatus, type Drive, type IntegrityIssue, type VaultRef } from "../api";
import { IntegrityDialog } from "./Integrity";
import { Field, Icon, Logo, RecoveryCodeCheck, RecoveryCodeView, Spinner, StrengthMeter, PasswordInput } from "../components/ui";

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
        <div className="small muted">{note ?? ({ active: "DuoVerrou key for this vault found", revoked: "This key has been revoked — it can no longer unlock", invalid: "Key file is corrupted or not enrolled", none: "No key for this vault" } as const)[d.key_status]}</div>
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
  const hasVaults = status.vault_count > 0;
  // After an automatic lock, go straight back to unlocking the same vault;
  // when the app opens, ask: unlock a vault, or create a new one.
  const [mode, setMode] = useState<"welcome" | "unlock" | "create" | "restore">(hasVaults && lockMsg ? "unlock" : "welcome");
  const back = () => { setMode("welcome"); onChanged(); };
  if (mode === "unlock" && status.vault_exists) return <Unlock lockMsg={lockMsg} vaultName={status.vault_name} onUnlocked={onUnlocked} onBack={back} />;
  if (mode === "create") return <CreateWizard firstVault={!hasVaults} onDone={onUnlocked} onBack={back} />;
  if (mode === "restore") return <Restore onBack={back} onRestored={() => { onChanged(); setMode("unlock"); }} />;
  if (hasVaults) return <Start lockMsg={lockMsg} onUnlock={() => { onChanged(); setMode("unlock"); }} onCreate={() => setMode("create")} onRestore={() => setMode("restore")} />;
  return (
    <div className="center-screen">
      <div className="auth-card wide">
        <Logo size={44} />
        <h1>Welcome to DuoVerrou</h1>
        <p className="lead">One vault for your passwords and digital identity, opened with your master passphrase <b>and</b> an ordinary USB key.</p>
        <div className="concepts">
          <div className="concept"><Icon name="key" /><div className="t">Passphrase</div><div className="d">Something you know. Only you have it — we can't reset it.</div></div>
          <div className="concept"><Icon name="usb" /><div className="t">USB key</div><div className="d">Something you have. Any USB stick works. Removing it locks the vault.</div></div>
          <div className="concept"><Icon name="backup" /><div className="t">Recovery</div><div className="d">A paper code and spare USB keys protect you if something is lost.</div></div>
        </div>
        {status.dev_simulated_usb && <div className="banner proto" style={{ marginBottom: 14 }}><Icon name="info" /><div className="b-text">Development build: simulated USB drives are enabled (DUOVERROU_DEV_SIMULATED_USB). Release builds only see real removable drives.</div></div>}
        <div className="row">
          <button className="btn primary lg" onClick={() => setMode("create")}>Create my vault<Icon name="arrow" size={16} /></button>
          <button className="btn lg" onClick={() => setMode("restore")}>Restore from recovery USB</button>
        </div>
      </div>
    </div>
  );
}

// ------------------------------------------------------------------ start (vaults exist)

/** Shown when DuoVerrou opens: unlock one of the vaults on this PC, or create a new one. */
function Start({ lockMsg, onUnlock, onCreate, onRestore }: { lockMsg: string; onUnlock: () => void; onCreate: () => void; onRestore: () => void }) {
  const [vaults, setVaults] = useState<VaultRef[]>([]);
  const [err, setErr] = useState("");
  useEffect(() => { api.vaults().then(setVaults).catch(() => {}); }, []);
  const open = async (v: VaultRef) => {
    setErr("");
    try { await api.selectVault(v.file); onUnlock(); } catch (e) { setErr(errText(e)); }
  };
  return (
    <div className="center-screen">
      <div className="auth-card">
        <Logo size={44} />
        <h1>Welcome back</h1>
        <p className="lead">{vaults.length > 1 ? "Choose the vault to unlock, or create a new one." : "Unlock your vault, or create a new one."}</p>
        {lockMsg && <div className="banner info" style={{ marginBottom: 16 }}><Icon name="lock" /><div className="b-text">{lockMsg}</div></div>}
        <div className="col">
          {vaults.map((v) => (
            <button key={v.file} type="button" className={`drive-option ${v.current ? "selected" : ""}`} onClick={() => open(v)}>
              <Icon name="vault" size={22} />
              <div style={{ flex: 1, minWidth: 0 }}>
                <div style={{ fontWeight: 600 }}>{v.name}</div>
                <div className="small muted mono">ID {v.vault_id.slice(0, 8)}…</div>
              </div>
              <span className="btn primary sm"><Icon name="lock" size={14} />Unlock</span>
            </button>
          ))}
        </div>
        {err && <p className="error">{err}</p>}
        <div className="divider" />
        <div className="col" style={{ gap: 8 }}>
          <button className="btn block" onClick={onCreate}><Icon name="plus" size={16} />Create a new vault</button>
          <button className="btn ghost block" onClick={onRestore}>Restore a vault from a backup</button>
        </div>
        <p className="small muted" style={{ marginBottom: 0 }}>Each vault has its own USB keys, passphrase and recovery code. Creating a new vault never changes your existing ones.</p>
      </div>
    </div>
  );
}

// ------------------------------------------------------------------ unlock

function Unlock({ lockMsg, vaultName, onUnlocked, onBack }: { lockMsg: string; vaultName: string; onUnlocked: () => void; onBack: () => void }) {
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

  const [issue, setIssue] = useState<IntegrityIssue | null>(null);
  const [switched, setSwitched] = useState(false);

  const attempt = async (accept: boolean) => {
    if (recovery) await api.unlockRecovery(code, accept);
    else await api.unlockUsb(selected!.root, pw, accept);
    setPw(""); setCode(""); setIssue(null);
    onUnlocked();
  };
  const unlock = async () => {
    setBusy(true); setErr(""); setSwitched(false);
    try { await attempt(false); } catch (e) {
      const i = integrityIssue(e);
      if (i) setIssue(i); else setErr(errText(e));
    } finally { setBusy(false); }
  };

  return (
    <div className="center-screen">
      <div className="auth-card">
        <Logo size={44} />
        <h1>{recovery ? "Recover access" : "Unlock your vault"}</h1>
        {vaultName && <div className="tag neutral" style={{ marginBottom: 10 }}>{vaultName}</div>}
        <p className="lead">{recovery ? "Enter the paper recovery code you wrote down when you created the vault." : "Insert one of your DuoVerrou USB keys and enter your master passphrase."}</p>
        {switched
          ? <div className="banner ok" style={{ marginBottom: 16 }}><Icon name="check" /><div className="b-text">Switched to the backup copy. Unlock it with your USB key and passphrase.</div></div>
          : lockMsg && <div className="banner info" style={{ marginBottom: 16 }}><Icon name="lock" /><div className="b-text">{lockMsg}</div></div>}
        {issue && <IntegrityDialog issue={issue} creds={recovery ? { recoveryCode: code } : { driveRoot: selected?.root, passphrase: pw }} onCancel={() => setIssue(null)} onOpenAnyway={() => attempt(true)} onSwitched={() => { setIssue(null); setSwitched(true); }} />}
        {!recovery ? (
          <div className="col" style={{ gap: 14 }}>
            {withKey.length === 0 ? (
              <NoDrives text={drives.length ? "The connected drive(s) don't hold a key for this vault. Insert your master or backup USB key." : "Insert your master or backup USB key."} />
            ) : (
              <div className="col">{withKey.map((d) => <DriveOption key={d.root} d={d} selected={selected?.root === d.root} onClick={() => setRoot(d.root)} />)}</div>
            )}
            {unusable.map((d) => <DriveOption key={d.root} d={d} selected={false} disabled onClick={() => {}} />)}
            <Field label="Master passphrase">
              <PasswordInput value={pw} autoFocus onChange={(e) => setPw(e.target.value)} onKeyDown={(e) => e.key === "Enter" && selected && pw && !busy && unlock()} />
            </Field>
            {err && <div className="error">{err}</div>}
            <button className="btn primary lg block" disabled={!selected || !pw || busy} onClick={unlock}>{busy ? <><Spinner /> Deriving key…</> : <><Icon name="lock" size={16} /> Unlock</>}</button>
            <button className="btn ghost" onClick={() => { setRecovery(true); setErr(""); }}>Forgot passphrase or lost all USB keys?</button>
            <button className="btn ghost" onClick={onBack}>← All vaults / create a new vault</button>
          </div>
        ) : (
          <div className="col" style={{ gap: 14 }}>
            <Field label="Recovery code" hint="Type the 11 boxes from your paper, in order. Spaces, dashes and small letters are fine. You don’t need to type DVR1. A typo is detected before anything happens.">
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

function CreateWizard({ firstVault, onDone, onBack }: { firstVault: boolean; onDone: () => void; onBack: () => void }) {
  const drives = useDrives();
  const [step, setStep] = useState(0);
  const [name, setName] = useState(firstVault ? "My vault" : "");
  const [root, setRoot] = useState("");
  const [label, setLabel] = useState("USB 01 — Master");
  const [pw, setPw] = useState("");
  const [pw2, setPw2] = useState("");
  const [bits, setBits] = useState(0);
  const [ack, setAck] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [code, setCode] = useState("");
  const [wroteDown, setWroteDown] = useState(false);
  const [checkOk, setCheckOk] = useState(false);

  useEffect(() => { api.strength(pw).then(setBits).catch(() => {}); }, [pw]);
  // One stick can carry keys for several vaults (each in its own key file).
  const usable = drives;
  const pwOk = [...pw].length >= 12 && pw === pw2 && bits >= 50;

  const create = async () => {
    setBusy(true); setErr("");
    try {
      const r = await api.createVault(pw, root, label, name);
      setPw(""); setPw2("");
      setCode(r.recovery_code);
      setStep(3);
    } catch (e) { setErr(errText(e)); } finally { setBusy(false); }
  };

  return (
    <div className="center-screen">
      <div className="auth-card wide">
        <div className="steps">{[0, 1, 2, 3, 4].map((i) => <span key={i} className={i <= step ? "on" : ""} />)}</div>
        {step === 0 && <>
          <h1>{firstVault ? "Choose your master USB key" : "Create a new vault"}</h1>
          {!firstVault && <>
            <Field label="Name of the new vault" hint="Shown on the start screen, e.g. Personal, Work, Family. Visible without unlocking."><input className="input" autoFocus value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Work" /></Field>
            <div style={{ height: 14 }} />
            <h3 style={{ margin: "0 0 8px", fontSize: 14 }}>Master USB key for this vault</h3>
          </>}
          <p className="lead">Any ordinary USB stick works. DuoVerrou writes one small key file to a <span className="mono">DUOVERROU</span> folder; your other files are not touched.</p>
          <div className="col">
            {usable.length === 0 && <NoDrives text="Insert the USB stick you will use every day." />}
            {usable.map((d) => <DriveOption key={d.root} d={d} selected={root === d.root} onClick={() => setRoot(d.root)} note={d.has_key || d.other_vault_keys ? "Already holds a key for another vault. It can hold this one too." : "Ready to become your master key"} />)}
          </div>
          <div style={{ height: 14 }} />
          <Field label="Name for this key" hint="Only stored encrypted inside your vault."><input className="input" value={label} onChange={(e) => setLabel(e.target.value)} /></Field>
          <div className="banner" style={{ marginTop: 14 }}><Icon name="info" /><div className="b-text">A USB key file can be copied like any file. That is why DuoVerrou always requires your passphrase as well — and why you can revoke a key at any time.</div></div>
          <div className="modal-foot"><button className="btn ghost" onClick={onBack}>Back</button><button className="btn primary" disabled={!usable.some((d) => d.root === root) || (!firstVault && !name.trim())} onClick={() => setStep(1)}>Continue</button></div>
        </>}
        {step === 1 && <>
          <h1>Create your master passphrase</h1>
          <p className="lead">Use four or more random words, e.g. <i>"orbit candle maple fjord"</i>. Longer is stronger. You will type it every time you unlock.</p>
          <div className="col" style={{ gap: 14 }}>
            <Field label="Master passphrase"><PasswordInput autoFocus value={pw} onChange={(e) => setPw(e.target.value)} /></Field>
            {pw && <StrengthMeter bits={bits} />}
            <Field label="Repeat passphrase"><PasswordInput value={pw2} onChange={(e) => setPw2(e.target.value)} /></Field>
            {pw2 && pw !== pw2 && <div className="error">The passphrases don't match.</div>}
            {pw && [...pw].length < 12 && <div className="small muted">At least 12 characters.</div>}
            <label className="check"><input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} /><span>I understand that if I lose my passphrase <b>and</b> my recovery code, nobody — not even DuoVerrou's developers — can recover my data.</span></label>
          </div>
          <div className="modal-foot"><button className="btn ghost" onClick={() => setStep(0)}>Back</button><button className="btn primary" disabled={!pwOk || !ack} onClick={() => setStep(2)}>Continue</button></div>
        </>}
        {step === 2 && <>
          <h1>Ready to create your vault</h1>
          <p className="lead">DuoVerrou will now lock your vault with your passphrase and this USB key, and give you a paper recovery code.</p>
          <div className="card"><div className="kv">
            {!firstVault && <><div className="k">Vault</div><div className="v">{name}</div></>}
            <div className="k">USB key</div><div className="v">“{label}” on {drives.find((d) => d.root === root)?.label}</div>
            <div className="k">Passphrase</div><div className="v">Set ✓</div>
            <div className="k">Takes about</div><div className="v">A few seconds</div>
          </div></div>
          <p className="small muted" style={{ marginBottom: 0 }}>Technical details: Argon2id key derivation (512 MiB, ≥ 1 s), XChaCha20-Poly1305 encryption, HPKE (RFC 9180) key slots.</p>
          {err && <p className="error">{err}</p>}
          <div className="modal-foot"><button className="btn ghost" disabled={busy} onClick={() => setStep(1)}>Back</button><button className="btn primary" disabled={busy} onClick={create}>{busy ? <><Spinner /> Creating vault…</> : "Create vault"}</button></div>
        </>}
        {step === 3 && <>
          <h1>Write down your recovery code</h1>
          <p className="lead">If you ever forget your passphrase or lose all your USB keys, this code is the only way back in. Copy it onto paper, or print it.</p>
          <RecoveryCodeView code={code} />
          <label className="check" style={{ marginTop: 16 }}><input type="checkbox" checked={wroteDown} onChange={(e) => setWroteDown(e.target.checked)} /><span>I have written down or printed my recovery code.</span></label>
          <div className="modal-foot"><button className="btn primary" disabled={!wroteDown} onClick={() => { setCheckOk(false); setStep(4); }}>Next</button></div>
        </>}
        {step === 4 && <>
          <h1>Check your copy</h1>
          <p className="lead">Look at <b>your paper</b> and type the two boxes below. This makes sure your copy is correct.</p>
          <RecoveryCodeCheck code={code} onValidChange={setCheckOk} />
          <p className="small muted">Capital or small letters both work.</p>
          <div className="modal-foot">
            <button className="btn ghost" onClick={() => { setWroteDown(false); setStep(3); }}>Show the code again</button>
            <button className="btn primary" disabled={!checkOk} onClick={() => { setCode(""); onDone(); }}>Open my vault</button>
          </div>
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
  const go = async (fn: () => Promise<void>) => {
    setBusy(true); setErr("");
    try { await fn(); onRestored(); } catch (e) { setErr(errText(e)); } finally { setBusy(false); }
  };
  const fromFolder = async () => {
    const dir = await pickFolder("Choose the folder that holds your DuoVerrou backup (e.g. OneDrive)");
    if (dir) go(() => api.restoreFromFolder(dir));
  };
  return (
    <div className="center-screen">
      <div className="auth-card">
        <Logo size={44} />
        <h1>Restore on this computer</h1>
        <p className="lead">Bring back your vault from a backup. It stays locked: afterwards you open it with one of your USB keys and your passphrase, or with your recovery code.</p>
        <h3 style={{ margin: "0 0 8px", fontSize: 14 }}>From a USB stick</h3>
        <div className="col">
          {withBackup.length === 0 && <NoDrives text="Insert the USB stick that holds your backup." />}
          {withBackup.map((d) => <DriveOption key={d.root} d={d} selected={root === d.root} onClick={() => setRoot(d.root)} note="Encrypted DuoVerrou backup found" />)}
        </div>
        <button className="btn primary block" style={{ marginTop: 10 }} disabled={!root || busy} onClick={() => go(() => api.restoreBackup(root))}>{busy ? <><Spinner /> Restoring…</> : "Restore from this USB stick"}</button>
        <div className="divider" />
        <h3 style={{ margin: "0 0 6px", fontSize: 14 }}>From another of my devices</h3>
        <p className="small muted" style={{ marginTop: 0 }}>Turn on device sync, then pair this PC with a device that has your backups (in DuoVerrou on that device: Backups → Sync backups between my devices → Add a device).</p>
        <DeviceSync restore onRestore={(folder) => go(() => api.restoreFromFolder(folder))} />
        <div className="divider" />
        <h3 style={{ margin: "0 0 6px", fontSize: 14 }}>From a cloud folder</h3>
        <p className="small muted" style={{ marginTop: 0 }}>Sign in to OneDrive, Google Drive, Dropbox… and let it finish downloading. Then pick the folder where DuoVerrou saved your backup.</p>
        <button className="btn block" disabled={busy} onClick={fromFolder}><Icon name="backup" size={16} />Choose a folder…</button>
        {err && <p className="error">{err}</p>}
        <div className="modal-foot"><button className="btn ghost" onClick={onBack}>Back</button></div>
      </div>
    </div>
  );
}
