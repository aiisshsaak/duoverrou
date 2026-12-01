import { useCallback, useEffect, useState } from "react";
import { api, errText, fmtAgo, type BackupCopy, type CopyCredentials, type IntegrityIssue } from "../api";
import { Icon, Modal, PassphraseDialog, Spinner, useToast } from "../components/ui";

/** Backup copies that could replace this PC's vault, best first. */
function useCopies(minGeneration: (live: number) => number) {
  const [copies, setCopies] = useState<BackupCopy[] | null>(null);
  const [live, setLive] = useState(0);
  const load = useCallback(async () => {
    try {
      const v = await api.backupCopies();
      setLive(v.live_generation);
      setCopies(v.copies.filter((c) => c.generation >= minGeneration(v.live_generation)).sort((a, b) => b.generation - a.generation));
    } catch { setCopies([]); }
  }, [minGeneration]);
  useEffect(() => { load(); }, [load]);
  return { copies, live, reload: load };
}

function CopyList({ copies, live, busy, onUse }: { copies: BackupCopy[]; live: number; busy: string; onUse: (c: BackupCopy) => void }) {
  return (
    <div className="col" style={{ gap: 8 }}>
      {copies.map((c) => (
        <div key={c.file} className="row" style={{ justifyContent: "space-between", gap: 12, padding: "10px 12px", border: "1px solid var(--line)", borderRadius: 10 }}>
          <div style={{ minWidth: 0 }}>
            <div style={{ fontWeight: 600 }}><Icon name={c.kind === "usb" ? "usb" : "backup"} size={14} /> {c.label}</div>
            <div className="muted" style={{ fontSize: 12 }}>
              Version {c.generation}{c.generation > live ? ` · ${c.generation - live} change(s) newer than this PC` : " · same version as this PC"} · saved {fmtAgo(c.modified_at)}
            </div>
          </div>
          <button className="btn primary" disabled={!!busy} onClick={() => onUse(c)}>
            {busy === c.file ? <><Spinner /> Switching…</> : "Use this copy"}
          </button>
        </div>
      ))}
    </div>
  );
}

/**
 * Shown on the unlock screen when the vault fails an integrity check.
 * The safe choices come first; opening the suspicious vault needs a second,
 * explicit click.
 */
export function IntegrityDialog({ issue, creds, onCancel, onOpenAnyway, onSwitched }: {
  issue: IntegrityIssue; creds: CopyCredentials; onCancel: () => void; onOpenAnyway: () => Promise<void>; onSwitched: () => void;
}) {
  const rollback = issue.kind === "rollback";
  const min = useCallback((live: number) => (rollback ? live + 1 : live), [rollback]);
  const { copies, live, reload } = useCopies(min);
  const [busy, setBusy] = useState("");
  const [confirm, setConfirm] = useState(false);
  const [err, setErr] = useState("");

  const use = async (c: BackupCopy) => {
    setBusy(c.file); setErr("");
    try { await api.useBackupCopy(c.file, creds); onSwitched(); } catch (e) { setErr(errText(e)); setBusy(""); }
  };
  const openAnyway = async () => {
    setBusy("open"); setErr("");
    try { await onOpenAnyway(); } catch (e) { setErr(errText(e)); setBusy(""); }
  };

  return (
    <Modal wide title={rollback ? "This vault is older than expected" : "This vault was changed outside DuoVerrou"} onClose={() => !busy && onCancel()}
      foot={<button className="btn ghost" onClick={onCancel} disabled={!!busy}>Cancel</button>}>
      <div className="banner bad" style={{ marginBottom: 14 }}>
        <Icon name="warn" />
        <div className="b-text">
          {issue.kind === "rollback" ? (
            <>Your USB key was last used with <b>version {issue.seen_generation}</b> of your vault, but the vault on this PC is <b>version {issue.vault_generation}</b>. Recent passwords may be missing. This happens if an older backup was restored — or if someone replaced the file to undo your recent changes.</>
          ) : (
            <>Some saved items were removed, added or swapped by something other than DuoVerrou. The file may have been tampered with, or the disk may be damaged. Nothing can be read without your keys, but what you see might not be what you saved.</>
          )}
        </div>
      </div>

      <h3 style={{ margin: "4px 0 8px" }}>{rollback ? "Use a newer copy (recommended)" : "Use a backup copy (recommended)"}</h3>
      {copies === null ? <Spinner /> : copies.length ? (
        <CopyList copies={copies} live={live} busy={busy} onUse={use} />
      ) : (
        <div className="banner info">
          <Icon name="usb" />
          <div className="b-text">
            No {rollback ? "newer " : ""}copy is connected. Plug in your backup USB key (or make sure your backup folder is available), then check again.
            <div style={{ marginTop: 8 }}><button className="btn" onClick={reload}><Icon name="refresh" size={14} /> Check again</button></div>
          </div>
        </div>
      )}
      <p className="muted" style={{ fontSize: 12, marginTop: 8 }}>DuoVerrou first checks the copy by opening it with the key and passphrase (or recovery code) you just entered. A fake or damaged copy is refused and nothing changes. When it switches, the current file is kept next to it (vault.replaced-….dvdb).</p>

      <div style={{ marginTop: 16, paddingTop: 12, borderTop: "1px solid var(--line)" }}>
        {!confirm ? (
          <button className="btn ghost" disabled={!!busy} onClick={() => setConfirm(true)}>Open this version anyway…</button>
        ) : (
          <div className="col" style={{ gap: 8 }}>
            <div className="b-text">
              {rollback
                ? "DuoVerrou will treat this older version as current. Newer backups will be kept aside as separate files, never overwritten, so you can still recover them later."
                : "DuoVerrou will accept the vault as it is now and stop warning about these changes."}
            </div>
            <div className="row" style={{ gap: 8 }}>
              <button className="btn danger" disabled={!!busy} onClick={openAnyway}>{busy === "open" ? <><Spinner /> Opening…</> : "Yes, open this version"}</button>
              <button className="btn ghost" disabled={!!busy} onClick={() => setConfirm(false)}>Back</button>
            </div>
          </div>
        )}
      </div>
      {err && <p className="error">{err}</p>}
    </Modal>
  );
}

/**
 * In-app rollback alarm: a backup or USB key has seen a newer version than
 * the vault open on this PC. Rendered at the top of every page while it holds.
 */
export function RollbackAlarm({ onResolved }: { onResolved?: () => void }) {
  const toast = useToast();
  const [newest, setNewest] = useState<number | null>(null);
  const [live, setLive] = useState(0);
  const [choose, setChoose] = useState(false);
  const [keep, setKeep] = useState(false);

  const refresh = useCallback(async () => {
    try { const s = await api.backupStatus(); setNewest(s.newest_elsewhere); setLive(s.live_generation); } catch { /* locked */ }
  }, []);
  useEffect(() => {
    refresh();
    const a = api.onIntegrityAlert(() => refresh());
    const b = api.onBackupsSynced(() => refresh());
    return () => { a.then((f) => f()); b.then((f) => f()); };
  }, [refresh]);

  if (newest === null) return null;
  return (
    <>
      <div className="banner bad" style={{ marginBottom: 16 }}>
        <Icon name="warn" />
        <div style={{ flex: 1 }}>
          <div className="b-title">A newer copy of your vault exists</div>
          <div className="b-text">
            A backup or USB key has seen version {newest}, but this PC has version {live}. This PC's vault may have been replaced with an older copy.
            Newer backups are protected: DuoVerrou will not overwrite them until you choose.
          </div>
          <div className="row" style={{ gap: 8, marginTop: 10 }}>
            <button className="btn primary" onClick={() => setChoose(true)}>Switch to the newer copy…</button>
            <button className="btn ghost" onClick={() => setKeep(true)}>Keep this PC's version</button>
          </div>
        </div>
      </div>
      {choose && <SwitchDialog onClose={() => setChoose(false)} />}
      {keep && (
        <PassphraseDialog danger title="Keep this PC's version?" confirmLabel="Keep this version"
          sub={`This PC's vault (version ${live}) becomes the current one. Copies holding version ${newest} are kept aside as separate files, never overwritten, and automatic backups resume.`}
          onClose={() => setKeep(false)}
          onSubmit={async (pw) => { await api.keepThisVault(pw); setKeep(false); toast("This PC's vault is now the current version. Newer copies were kept aside.", "ok"); await refresh(); onResolved?.(); }} />
      )}
    </>
  );
}

function SwitchDialog({ onClose }: { onClose: () => void }) {
  const min = useCallback((live: number) => live + 1, []);
  const { copies, live, reload } = useCopies(min);
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState("");
  const [pending, setPending] = useState<BackupCopy | null>(null);
  // The copy is proven genuine with your passphrase (and the USB key in use)
  // before anything is replaced; then the app locks and you unlock the copy.
  const use = async (c: BackupCopy) => { setErr(""); setPending(c); };
  const confirm = async (pw: string) => {
    const c = pending!;
    setBusy(c.file);
    try { await api.useBackupCopy(c.file, { passphrase: pw }); } catch (e) { setBusy(""); setPending(null); setErr(errText(e)); throw e; }
  };
  return (
    <Modal wide title="Switch to a newer copy" sub="The vault locks, the newer copy replaces the one on this PC, and you unlock it as usual. The current file is kept next to it." onClose={() => !busy && onClose()}
      foot={<button className="btn ghost" onClick={onClose} disabled={!!busy}>Cancel</button>}>
      {copies === null ? <Spinner /> : copies.length ? <CopyList copies={copies} live={live} busy={busy} onUse={use} /> : (
        <div className="banner info"><Icon name="usb" /><div className="b-text">
          Only a USB key's memory shows the newer version; no newer backup file is connected. Plug in your backup USB key or check your backup folders, then check again.
          <div style={{ marginTop: 8 }}><button className="btn" onClick={reload}><Icon name="refresh" size={14} /> Check again</button></div>
        </div></div>
      )}
      {err && <p className="error">{err}</p>}
      {pending && <PassphraseDialog title="Check this copy" sub="DuoVerrou opens the copy with your USB key and passphrase to make sure it is really yours before switching. A fake or damaged copy is refused." confirmLabel="Check and switch" onClose={() => { setPending(null); }} onSubmit={confirm} />}
    </Modal>
  );
}
