import { useEffect, useState } from "react";
import { api, errText, fmtAgo, fmtDate, type Drive, type VaultInfo } from "../api";
import { Icon, Modal, PassphraseDialog, RecoveryCodeView, Spinner, useToast } from "../components/ui";
import { AutoBackupCard } from "./AutoBackup";

export function BackupsScreen() {
  const [drives, setDrives] = useState<Drive[]>([]);
  const [info, setInfo] = useState<VaultInfo | null>(null);
  const [busy, setBusy] = useState("");
  const [rotate, setRotate] = useState(false);
  const [newCode, setNewCode] = useState("");
  const toast = useToast();

  const loadInfo = () => api.info().then(setInfo).catch(() => {});
  useEffect(() => {
    loadInfo();
    const t = () => api.drives().then(setDrives).catch(() => {});
    t(); const i = setInterval(t, 1500); return () => clearInterval(i);
  }, []);

  const backup = async (d: Drive) => {
    setBusy(d.root);
    try { await api.writeBackup(d.root); toast(`Encrypted backup written to ${d.label}.`, "ok"); setDrives(await api.drives()); }
    catch (e) { toast(errText(e), "bad"); } finally { setBusy(""); }
  };

  return (
    <div className="page">
      <div className="page-head"><div><h1>Backups & Recovery</h1><p>Encrypted copies of your vault on your USB sticks and, if you want, in your cloud storage.</p></div></div>

      <AutoBackupCard />

      <div className="card" style={{ marginBottom: 14 }}>
        <h3>Manual backup to any connected drive</h3>
        <p className="card-sub">A backup is a complete copy of the encrypted vault. It can only be opened with an enrolled USB key + passphrase, or the recovery code.</p>
        {drives.length === 0 && <div className="banner info"><Icon name="usb" /><div className="b-text">Insert a USB drive to write or check a backup.</div></div>}
        <table className="t">
          {drives.length > 0 && <thead><tr><th>Drive</th><th>Backup</th><th>Status</th><th /></tr></thead>}
          <tbody>
            {drives.map((d) => {
              const stale = d.has_backup && info && d.backup_generation !== null && d.backup_generation < info.generation;
              return (
                <tr key={d.root}>
                  <td><div style={{ fontWeight: 600 }}>{d.label}</div><div className="small muted">{d.root}{d.has_key ? " · holds a key" : ""}</div></td>
                  <td>{d.has_backup ? <>{fmtDate(d.backup_modified_at)} <span className="muted small">({fmtAgo(d.backup_modified_at)})</span></> : <span className="muted">None</span>}</td>
                  <td>{!d.has_backup ? <span className="tag neutral">No backup</span> : stale ? <span className="tag proto" title="Changes or key rotations happened since this backup">Outdated</span> : <span className="tag live">Up to date</span>}</td>
                  <td style={{ textAlign: "right" }}><button className="btn sm" disabled={!!busy} onClick={() => backup(d)}>{busy === d.root ? <Spinner /> : <Icon name="backup" size={15} />}{d.has_backup ? "Update backup" : "Write backup"}</button></td>
                </tr>
              );
            })}
          </tbody>
        </table>
        <p className="small muted" style={{ marginBottom: 0 }}>Older backups keep the keys that were valid when they were written. After revoking a USB key, update your backups.</p>
      </div>

      <div className="grid g2" style={{ marginBottom: 14 }}>
        <div className="card">
          <h3>Paper recovery code</h3>
          <p className="card-sub">Unlocks the vault without passphrase or USB key. Created {fmtDate(info?.recovery_code_created_at)}.</p>
          <p className="small muted">Replace it if it may have been seen by someone else, or after you used it. The old code stops working immediately.</p>
          <button className="btn" onClick={() => setRotate(true)}><Icon name="refresh" size={15} />Replace recovery code</button>
        </div>
        <div className="card">
          <h3>Restoring on a new computer</h3>
          <ol className="small" style={{ paddingLeft: 18, margin: 0, color: "var(--text-2)" }}>
            <li>Install DuoVerrou and choose <b>Restore from recovery USB</b>.</li>
            <li>Insert your recovery USB; the encrypted backup is copied.</li>
            <li>Unlock with that USB + passphrase, or with your recovery code.</li>
            <li>If you used the code: set a new passphrase and replace the code.</li>
          </ol>
        </div>
      </div>

      <div className="card">
        <h3>Recovery scenarios</h3>
        <table className="t small">
          <thead><tr><th>If you…</th><th>You need</th><th>Then</th></tr></thead>
          <tbody>
            <tr><td>Lose your master USB</td><td>Backup USB + passphrase</td><td>Enrol a new USB, revoke the lost one</td></tr>
            <tr><td>Forget your passphrase</td><td>Recovery code</td><td>Set a new passphrase (all USB keys keep working)</td></tr>
            <tr><td>Lose this computer</td><td>Recovery USB + passphrase</td><td>Restore on a new computer</td></tr>
            <tr><td>Lose computer and passphrase</td><td>Recovery USB + recovery code</td><td>Restore, then set a new passphrase</td></tr>
            <tr><td>Lose all USB keys</td><td>Recovery code</td><td>Enrol new keys, revoke all old ones</td></tr>
            <tr><td><b>Lose everything</b></td><td>—</td><td><b>No recovery is possible.</b> There is no backdoor.</td></tr>
          </tbody>
        </table>
      </div>

      {rotate && <PassphraseDialog title="Replace recovery code" sub="A new code will be generated and the current one revoked. Your vault key is rotated." confirmLabel="Generate new code" onClose={() => setRotate(false)}
        onSubmit={async (p) => { const c = await api.rotateRecovery(p); setRotate(false); setNewCode(c); loadInfo(); }} />}
      {newCode && <Modal title="Your new recovery code" sub="Write it down now. The previous code no longer works." onClose={() => {}} foot={<button className="btn primary" onClick={() => setNewCode("")}>I've written it down</button>}><RecoveryCodeView code={newCode} /></Modal>}
    </div>
  );
}
