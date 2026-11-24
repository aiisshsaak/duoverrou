import { useCallback, useEffect, useState } from "react";
import { api, errText, fmtAgo, fmtDate, roleLabel, type Device, type Drive, type Role } from "../api";
import { Field, Icon, Modal, PassphraseDialog, useToast } from "../components/ui";
import { DriveOption } from "./Auth";

const ROLE_HELP: Record<string, string> = {
  backup: "A spare key stored in another safe place. Unlocks the vault on its own with your passphrase.",
  recovery_usb: "Kept offline. Holds its own key plus a full encrypted backup, so you can restore on a new computer.",
  master: "A replacement everyday key (for example after losing your master USB).",
};

export function UsbScreen() {
  const [devices, setDevices] = useState<Device[]>([]);
  const [enrolling, setEnrolling] = useState(false);
  const [revoking, setRevoking] = useState<Device | null>(null);
  const [showRevoked, setShowRevoked] = useState(false);
  const toast = useToast();
  const load = useCallback(() => api.devices().then(setDevices).catch(() => {}), []);
  useEffect(() => { load(); }, [load]);

  const active = devices.filter((d) => d.status === "active");
  const revoked = devices.filter((d) => d.status === "revoked");

  return (
    <div className="page">
      <div className="page-head">
        <div><h1>USB Devices</h1><p>Every key that can open this vault. Any single active USB key plus your passphrase unlocks it.</p></div>
        <div className="actions"><button className="btn primary" onClick={() => setEnrolling(true)}><Icon name="plus" size={16} />Enrol a USB key</button></div>
      </div>

      <div className="grid g2">
        {active.map((d) => <DeviceCard key={d.slot_id} d={d} onRevoke={() => setRevoking(d)} />)}
      </div>

      {revoked.length > 0 && (
        <div style={{ marginTop: 18 }}>
          <button className="btn ghost sm" onClick={() => setShowRevoked((s) => !s)}>{showRevoked ? "Hide" : "Show"} {revoked.length} revoked device(s)</button>
          {showRevoked && <div className="grid g2" style={{ marginTop: 10 }}>{revoked.map((d) => <DeviceCard key={d.slot_id} d={d} />)}</div>}
        </div>
      )}

      <div className="card" style={{ marginTop: 18 }}>
        <h3>About USB keys</h3>
        <div className="grid g3 small">
          <div><b>Copyable by design.</b> <span className="muted">A USB key is an ordinary file. A copy works like the original and cannot be reliably detected — your passphrase is always the second barrier.</span></div>
          <div><b>Revoking re-encrypts.</b> <span className="muted">Revoking a key rotates your vault key and re-encrypts every record, so every copy of that key stops working immediately.</span></div>
          <div><b>No serial numbers.</b> <span className="muted">DuoVerrou never trusts drive names, serials or IDs — they are trivially cloned. Only the random key inside the file matters.</span></div>
        </div>
      </div>

      {enrolling && <EnrollDialog onClose={() => setEnrolling(false)} onDone={() => { setEnrolling(false); load(); }} />}
      {revoking && (
        <PassphraseDialog danger title={`Revoke “${revoking.label}”?`} confirmLabel="Revoke and re-encrypt"
          sub={<>This key will never unlock the vault again. Your vault key is rotated and all records are re-encrypted, so copies of this key also stop working. If someone may also know your passphrase, change it afterwards.</>}
          onClose={() => setRevoking(null)}
          onSubmit={async (p) => { await api.revoke(p, revoking.slot_id); toast(`${revoking.label} revoked. Vault key rotated.`, "ok"); setRevoking(null); load(); }} />
      )}
    </div>
  );
}

function DeviceCard({ d, onRevoke }: { d: Device; onRevoke?: () => void }) {
  const isCode = d.role === "recovery_code";
  return (
    <div className="card" style={{ opacity: d.status === "revoked" ? 0.6 : 1 }}>
      <div className="row" style={{ marginBottom: 12 }}>
        <div className="avatar"><Icon name={isCode ? "key" : "usb"} size={18} /></div>
        <div style={{ flex: 1, minWidth: 0 }}>
          <div style={{ fontWeight: 650 }}>{d.label}</div>
          <div className="row small" style={{ gap: 6, marginTop: 3 }}>
            <span className="tag neutral">{roleLabel[d.role]}</span>
            {d.status === "active" ? <span className="tag live">Authorized</span> : <span className="tag bad">Revoked</span>}
            {d.is_current && <span className="tag partial">This session</span>}
          </div>
        </div>
        {onRevoke && !d.is_current && <button className="btn sm danger" onClick={onRevoke}>Revoke</button>}
      </div>
      <div className="kv small">
        <div className="k">Enrolled</div><div className="v">{fmtDate(d.enrolled_at)}</div>
        <div className="k">Last successful use</div><div className="v">{fmtAgo(d.last_used_at)}</div>
        {d.revoked_at && <><div className="k">Revoked</div><div className="v">{fmtDate(d.revoked_at)}</div></>}
        <div className="k">Slot ID</div><div className="v mono muted">{d.slot_id.slice(0, 8)}…</div>
      </div>
    </div>
  );
}

function EnrollDialog({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const [drives, setDrives] = useState<Drive[]>([]);
  const [root, setRoot] = useState("");
  const [role, setRole] = useState<Role>("backup");
  const [label, setLabel] = useState("USB 02 — Backup");
  const [askPw, setAskPw] = useState(false);
  const [err, setErr] = useState("");
  const toast = useToast();
  useEffect(() => {
    const t = () => api.drives().then(setDrives).catch(() => {});
    t(); const i = setInterval(t, 1200); return () => clearInterval(i);
  }, []);
  useEffect(() => { setLabel(role === "backup" ? "USB 02 — Backup" : role === "recovery_usb" ? "USB 03 — Recovery" : "USB — Master (replacement)"); }, [role]);
  const candidates = drives.filter((d) => d.key_status !== "active");

  return (
    <>
      <Modal title="Enrol a USB key" sub="Insert the USB stick to enrol. Use a different physical drive from your other keys." onClose={onClose} foot={<>
        <button className="btn ghost" onClick={onClose}>Cancel</button>
        <button className="btn primary" disabled={!candidates.some((d) => d.root === root)} onClick={() => setAskPw(true)}>Continue</button>
      </>}>
        <div className="col">
          {candidates.length === 0 && <div className="banner info"><Icon name="usb" /><div className="b-text">Waiting for a USB drive without a key for this vault…</div></div>}
          {candidates.map((d) => <DriveOption key={d.root} d={d} selected={root === d.root} onClick={() => setRoot(d.root)} note={d.key_status === "revoked" ? "Holds a revoked key — will be replaced" : "Available"} />)}
          {drives.filter((d) => d.key_status === "active").map((d) => <DriveOption key={d.root} d={d} selected={false} disabled onClick={() => {}} note="Already holds a key for this vault" />)}
        </div>
        <div className="divider" />
        <div className="col">
          <Field label="Role">
            <div className="chips">{(["backup", "recovery_usb", "master"] as Role[]).map((r) => <button key={r} className={`chip ${role === r ? "on" : ""}`} onClick={() => setRole(r)}>{roleLabel[r]}</button>)}</div>
          </Field>
          <p className="small muted" style={{ margin: 0 }}>{ROLE_HELP[role]}</p>
          <Field label="Name"><input className="input" value={label} onChange={(e) => setLabel(e.target.value)} /></Field>
          {err && <p className="error">{err}</p>}
        </div>
      </Modal>
      {askPw && <PassphraseDialog title="Confirm enrolment" sub="Your passphrase protects the new key slot." confirmLabel="Enrol key" onClose={() => setAskPw(false)}
        onSubmit={async (p) => {
          try { await api.enroll(p, root, role, label); toast(`${label} enrolled.`, "ok"); onDone(); }
          catch (e) { setErr(errText(e)); setAskPw(false); }
        }} />}
    </>
  );
}
