import { useCallback, useEffect, useState } from "react";
import { api, errText, type SyncView } from "../api";
import { Icon, Spinner, Switch, useToast } from "../components/ui";

/**
 * Device-to-device backup sync through the Syncthing bundled with DuoVerrou.
 * Used on the Backups page and on the "Restore on this computer" screen
 * (`restore`), where backups arriving from another device can be restored.
 */
export function DeviceSync({ restore, onRestore }: { restore?: boolean; onRestore?: (folder: string) => void }) {
  const [v, setV] = useState<SyncView | null>(null);
  const [busy, setBusy] = useState("");
  const [id, setId] = useState("");
  const [name, setName] = useState("");
  const [adding, setAdding] = useState(false);
  const toast = useToast();

  const load = useCallback(() => api.syncStatus().then(setV).catch(() => {}), []);
  useEffect(() => { load(); const i = setInterval(load, 3000); return () => clearInterval(i); }, [load]);

  const run = async (key: string, fn: () => Promise<SyncView>, ok?: string) => {
    setBusy(key);
    try { setV(await fn()); if (ok) toast(ok, "ok"); return true; }
    catch (e) { toast(errText(e), "bad"); return false; }
    finally { setBusy(""); }
  };

  if (!v) return null;
  if (!v.bundled) {
    return <p className="small muted">Device sync is not included in this copy of DuoVerrou. Reinstall DuoVerrou to get it.</p>;
  }

  const copyId = async () => {
    if (!v.device_id) return;
    try { await navigator.clipboard.writeText(v.device_id); toast("Device ID copied. It is not secret.", "ok"); } catch { /* select it manually */ }
  };

  return (
    <div className="col" style={{ gap: 12 }}>
      <div className="list-row" style={{ padding: 0 }}>
        <div style={{ flex: 1 }}>
          <div style={{ fontWeight: 550 }}>Sync backups between my devices</div>
          <div className="small muted">Encrypted backups travel directly between your own PCs and phone, using the Syncthing built into DuoVerrou (version {v.version}). No account and no company in the middle. Keeps running in the background after DuoVerrou closes.</div>
        </div>
        {busy === "toggle" ? <Spinner /> : <Switch checked={v.enabled} onChange={(on) => run("toggle", () => api.syncEnable(on), on ? "Device sync is on." : "Device sync is off.")} />}
      </div>

      {v.enabled && !v.running && <div className="banner info"><Icon name="info" /><div className="b-text">Starting device sync…</div></div>}

      {v.enabled && v.running && v.device_id && <>
        <div className="row" style={{ gap: 14, alignItems: "flex-start" }}>
          {v.qr && <img src={v.qr} alt="QR code of this PC's device ID" width={112} height={112} style={{ borderRadius: 8, background: "#fff", padding: 4 }} />}
          <div style={{ flex: 1, minWidth: 0 }}>
            <div className="small muted">This PC's device ID — enter it (or scan the code) in Syncthing on your other device:</div>
            <div className="mono selectable" style={{ fontSize: 12, wordBreak: "break-all", margin: "6px 0" }}>{v.device_id}</div>
            <button className="btn sm" onClick={copyId}><Icon name="copy" size={14} />Copy ID</button>
          </div>
        </div>

        {v.pending.map((p) => (
          <div key={p.id} className="banner info">
            <Icon name="info" />
            <div className="b-text" style={{ flex: 1 }}>
              <b>{p.name || "A device"}</b> wants to connect{p.address ? ` (${p.address})` : ""}.<div className="mono small" style={{ wordBreak: "break-all" }}>{p.id}</div>
              <div className="small">Only accept if this is one of your own devices and its ID matches.</div>
              <div className="row" style={{ gap: 8, marginTop: 8 }}>
                <button className="btn sm primary" disabled={!!busy} onClick={() => run("acc" + p.id, () => api.syncAddDevice(p.id, p.name), "Device added. Backups will sync with it.")}>Accept</button>
                <button className="btn sm ghost" disabled={!!busy} onClick={() => run("ign" + p.id, () => api.syncDismissPending(p.id))}>Ignore</button>
              </div>
            </div>
          </div>
        ))}

        <div>
          <div style={{ fontWeight: 550, marginBottom: 6 }}>My devices</div>
          {v.devices.length === 0 && <p className="small muted" style={{ margin: 0 }}>No device yet. Add your phone or another computer below.</p>}
          {v.devices.map((d) => (
            <div key={d.id} className="list-row">
              <span className={`dot ${d.connected ? "ok" : "warn"}`} />
              <div style={{ flex: 1, minWidth: 0 }}><div style={{ fontWeight: 600 }}>{d.name || "Device"}</div><div className="small muted mono" style={{ overflow: "hidden", textOverflow: "ellipsis" }}>{d.connected ? "Connected" : "Not connected right now"} · {d.id.slice(0, 7)}…</div></div>
              <button className="btn sm ghost" disabled={!!busy} onClick={() => run("rm" + d.id, () => api.syncRemoveDevice(d.id), "Device removed. It no longer receives new backups.")}>Remove</button>
            </div>
          ))}
        </div>

        {!adding ? (
          <button className="btn" onClick={() => setAdding(true)}><Icon name="plus" size={15} />Add a device</button>
        ) : (
          <div className="col" style={{ gap: 8 }}>
            <ol className="small" style={{ margin: 0, paddingLeft: 18, color: "var(--text-2)" }}>
              <li>On the other device, install Syncthing (Android: “Syncthing-Fork”; another PC: DuoVerrou, or Syncthing from syncthing.net).</li>
              <li>Find its device ID (in DuoVerrou: this same screen; in Syncthing: “Show ID”) and paste it here.</li>
              <li>On the other device, accept this PC and the “DuoVerrou Backups” folder when asked.</li>
            </ol>
            <input className="input mono" placeholder="XXXXXXX-XXXXXXX-XXXXXXX-XXXXXXX-XXXXXXX-XXXXXXX-XXXXXXX-XXXXXXX" value={id} onChange={(e) => setId(e.target.value)} />
            <input className="input" placeholder="Name, e.g. My phone" value={name} onChange={(e) => setName(e.target.value)} />
            <div className="row" style={{ gap: 8 }}>
              <button className="btn primary" disabled={!id.trim() || !!busy} onClick={async () => { if (await run("add", () => api.syncAddDevice(id, name), "Device added. Backups will sync with it.")) { setAdding(false); setId(""); setName(""); } }}>{busy === "add" ? <Spinner /> : "Add device"}</button>
              <button className="btn ghost" onClick={() => setAdding(false)}>Cancel</button>
            </div>
          </div>
        )}

        {restore && (
          v.backups_in_folder > 0
            ? <button className="btn primary block" onClick={() => onRestore?.(v.folder)}><Icon name="backup" size={16} />Restore from the synced backup</button>
            : <div className="banner info"><Spinner /><div className="b-text">Waiting for a backup to arrive from your other device. Keep both devices on and connected.</div></div>
        )}
      </>}
    </div>
  );
}
