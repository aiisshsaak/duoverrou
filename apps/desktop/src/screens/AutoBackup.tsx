import { useCallback, useEffect, useState } from "react";
import { api, errText, fmtAgo, pickFolder, roleLabel, type BackupStatus, type BackupTarget, type CloudSuggestion } from "../api";
import { Icon, Spinner, Switch, useToast } from "../components/ui";

const STATE: Record<BackupTarget["state"], [string, string]> = {
  up_to_date: ["live", "Up to date"],
  outdated: ["proto", "Updating…"],
  missing: ["proto", "Not yet backed up"],
  newer_elsewhere: ["bad", "Newer than this PC — not overwritten"],
  unavailable: ["bad", "Folder not found"],
  excluded: ["neutral", "Not used for backups"],
};

export function AutoBackupCard() {
  const [st, setSt] = useState<BackupStatus | null>(null);
  const [suggest, setSuggest] = useState<CloudSuggestion[]>([]);
  const [busy, setBusy] = useState(false);
  const [syncthing, setSyncthing] = useState(false);
  const toast = useToast();

  const load = useCallback(() => api.backupStatus().then(setSt).catch(() => {}), []);
  useEffect(() => {
    load();
    const refreshSuggestions = () => { api.cloudSuggestions().then(setSuggest).catch(() => {}); api.syncthingInstalled().then(setSyncthing).catch(() => {}); };
    refreshSuggestions();
    const i = setInterval(load, 2000);
    return () => clearInterval(i);
  }, [load]);

  if (!st) return null;
  const s = st.settings;
  const save = async (patch: Partial<typeof s>) => {
    try { await api.setSettings({ ...s, ...patch }); load(); } catch (e) { toast(errText(e), "bad"); }
  };
  const addFolder = async (path: string | null) => {
    if (!path) return;
    try { await api.addBackupFolder(path); toast("Folder added. A backup was written there.", "ok"); load(); }
    catch (e) { toast(errText(e), "bad"); }
  };
  const syncNow = async () => {
    setBusy(true);
    try { const n = await api.syncBackups(); toast(n ? `${n} backup(s) updated.` : "All backups are already up to date.", "ok"); load(); }
    catch (e) { toast(errText(e), "bad"); } finally { setBusy(false); }
  };
  const usb = st.targets.filter((t) => t.kind === "usb");
  const folders = st.targets.filter((t) => t.kind === "folder");
  const unusedSuggestions = suggest.filter((c) => !s.backup_folders.some((f) => f.toLowerCase() === c.path.toLowerCase()));
  const p2p = unusedSuggestions.filter((c) => c.kind === "p2p");
  const cloud = unusedSuggestions.filter((c) => c.kind === "cloud");
  const recheck = () => { api.cloudSuggestions().then(setSuggest).catch(() => {}); api.syncthingInstalled().then(setSyncthing).catch(() => {}); };

  return (
    <div className="card" style={{ marginBottom: 14 }}>
      <div className="row" style={{ marginBottom: 4 }}>
        <h3 style={{ margin: 0 }}>Automatic backups</h3>
        <span className="spacer" />
        <button className="btn sm" onClick={syncNow} disabled={busy}>{busy ? <Spinner /> : <Icon name="refresh" size={15} />}Back up now</button>
      </div>
      <p className="card-sub" style={{ marginTop: 6 }}>Your vault on this PC is the main copy. DuoVerrou keeps encrypted copies up to date automatically while the vault is unlocked.</p>

      <div className="grid g2" style={{ marginBottom: 14 }}>
        <button type="button" className={`drive-option ${!s.cloud_backup ? "selected" : ""}`} onClick={() => save({ cloud_backup: false })}>
          <Icon name="usb" size={22} /><div style={{ flex: 1 }}><div style={{ fontWeight: 600 }}>USB sticks only</div><div className="small muted">Nothing leaves your desk. Plug in your backup stick now and then.</div></div>
          {!s.cloud_backup && <Icon name="check" />}
        </button>
        <button type="button" className={`drive-option ${s.cloud_backup ? "selected" : ""}`} onClick={() => save({ cloud_backup: true })}>
          <Icon name="globe" size={22} /><div style={{ flex: 1 }}><div style={{ fontWeight: 600 }}>USB sticks + online copies</div><div className="small muted">Also copied to your other devices (Syncthing, no company involved) or to a cloud service. Survives a lost house or PC.</div></div>
          {s.cloud_backup && <Icon name="check" />}
        </button>
      </div>

      <div className="list">
        <div className="list-row">
          <div style={{ flex: 1 }}><div style={{ fontWeight: 550 }}>Update my backup and recovery USB sticks when I plug them in</div><div className="small muted">Checked every few seconds while the vault is unlocked.</div></div>
          <Switch checked={s.auto_backup_usb} onChange={(v) => save({ auto_backup_usb: v })} />
        </div>
        <div className="list-row">
          <div style={{ flex: 1 }}>
            <div style={{ fontWeight: 550 }}>Also keep a backup on my everyday (master) USB key</div>
            <div className="small muted">Convenient, but if that stick is stolen, the thief has both a key and your data and can try to guess your passphrase. Only turn on with a strong passphrase.</div>
          </div>
          <Switch checked={s.backup_on_master} onChange={(v) => save({ backup_on_master: v })} />
        </div>
      </div>

      <div className="divider" />
      <h3 style={{ fontSize: 13 }}>USB keys plugged in now</h3>
      {usb.length === 0 && <p className="small muted" style={{ margin: 0 }}>None of your USB keys is plugged in. Plug in your backup or recovery stick to update it.</p>}
      {usb.map((t) => <TargetRow key={t.path} t={t} />)}

      {s.cloud_backup && <>
        <div className="divider" />
        <h3 style={{ fontSize: 13 }}>Online copies <span className="muted small">({s.backup_folders.length} of 5 folders)</span></h3>
        {folders.map((t) => <TargetRow key={t.path} t={t} onRemove={async () => { await api.removeBackupFolder(t.path); load(); }} />)}

        <div className="card" style={{ background: "var(--bg-2)", marginTop: 12 }}>
          <div className="row" style={{ marginBottom: 6 }}><Icon name="usb" size={16} /><b>Decentralized — your own devices</b><span className="tag live">No company</span></div>
          <p className="small muted" style={{ marginTop: 0 }}>With <b>Syncthing</b> (free, open source), your PC, phone and other computers copy the backup directly to each other. No account, no server, no company in the middle.</p>
          {!syncthing ? (
            <ol className="small" style={{ margin: "0 0 10px", paddingLeft: 18, color: "var(--text-2)" }}>
              <li>Install Syncthing on this PC and on your other devices (website: <span className="mono selectable">syncthing.net</span>; on Windows, “Syncthing Tray” is the easiest).</li>
              <li>In Syncthing, share a folder between your devices, e.g. “DuoVerrou Backups”.</li>
              <li>Come back here and press <b>Check again</b>, then choose that folder.</li>
            </ol>
          ) : p2p.length === 0 ? (
            <p className="small muted">Syncthing is installed. Share a folder with your other devices in Syncthing, then press <b>Check again</b>, or use “Choose another folder…”.</p>
          ) : null}
          <div className="row" style={{ flexWrap: "wrap" }}>
            {s.backup_folders.length < 5 && p2p.map((c) => <button key={c.path} className="btn sm" title={c.path} onClick={() => addFolder(c.path)}><Icon name="plus" size={14} />Use {c.name}</button>)}
            <button className="btn sm ghost" onClick={recheck}><Icon name="refresh" size={14} />Check again</button>
          </div>
          {p2p.some((c) => c.note) && <p className="small" style={{ color: "var(--warn)", marginBottom: 0 }}>{p2p.find((c) => c.note)!.note}</p>}
        </div>

        <div className="card" style={{ background: "var(--bg-2)", marginTop: 10 }}>
          <div className="row" style={{ marginBottom: 6 }}><Icon name="globe" size={16} /><b>Cloud services</b></div>
          <p className="small muted" style={{ marginTop: 0 }}>OneDrive, Google Drive, Dropbox, MEGA, Proton Drive… DuoVerrou writes one encrypted file into their folder and their app uploads it.</p>
          {s.backup_folders.length < 5 && (
            <div className="row" style={{ flexWrap: "wrap" }}>
              {cloud.map((c) => <button key={c.path} className="btn sm" title={c.path} onClick={() => addFolder(c.path)}><Icon name="plus" size={14} />Use {c.name}</button>)}
              <button className="btn sm" onClick={async () => addFolder(await pickFolder("Choose a synced folder (Syncthing or cloud) for DuoVerrou backups"))}><Icon name="plus" size={14} />Choose another folder…</button>
            </div>
          )}
        </div>
        <div className="banner info" style={{ marginTop: 12 }}><Icon name="info" /><div className="b-text">Every online copy is scrambled. Without one of your USB keys plus your passphrase, or your paper recovery code, the file is useless to whoever stores it. Keep the recovery code offline.</div></div>
      </>}
    </div>
  );
}

function TargetRow({ t, onRemove }: { t: BackupTarget; onRemove?: () => void }) {
  const [tone, text] = STATE[t.state];
  return (
    <div className="list-row">
      <div className="avatar"><Icon name={t.kind === "usb" ? "usb" : "globe"} size={16} /></div>
      <div style={{ flex: 1, minWidth: 0 }}>
        <div style={{ fontWeight: 600 }}>{t.label}{t.role && <span className="muted small"> · {roleLabel[t.role]}</span>}</div>
        <div className="small muted" style={{ whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>{t.path}{t.modified_at ? ` · saved ${fmtAgo(t.modified_at)}` : ""}</div>
      </div>
      <span className={`tag ${tone}`}>{text}</span>
      {onRemove && <button className="btn sm ghost" onClick={onRemove} title="Stop backing up here (the existing file is left in place)"><Icon name="x" size={15} /></button>}
    </div>
  );
}
