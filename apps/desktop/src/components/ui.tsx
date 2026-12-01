import { createContext, useCallback, useContext, useEffect, useState, type InputHTMLAttributes, type ReactNode } from "react";

// ------------------------------------------------------------------ icons (inline, no external assets)
const paths: Record<string, ReactNode> = {
  dashboard: <><rect x="3" y="3" width="7" height="9" rx="1.5" /><rect x="14" y="3" width="7" height="5" rx="1.5" /><rect x="14" y="12" width="7" height="9" rx="1.5" /><rect x="3" y="16" width="7" height="5" rx="1.5" /></>,
  vault: <><rect x="3" y="4" width="18" height="16" rx="2" /><circle cx="12" cy="12" r="3.2" /><path d="M12 8.8V7M12 17v-1.8M15.2 12H17M7 12h1.8" /></>,
  mail: <><rect x="3" y="5" width="18" height="14" rx="2" /><path d="m3.5 7 8.5 6 8.5-6" /></>,
  passkey: <><circle cx="9" cy="8" r="4" /><path d="M3 20c0-3.3 2.7-6 6-6 1.3 0 2.5.4 3.5 1.1" /><circle cx="17.5" cy="14.5" r="2.5" /><path d="M17.5 17v4M17.5 19.5h2" /></>,
  usb: <><path d="M9 2h6v5H9z" /><rect x="7" y="7" width="10" height="15" rx="2" /><path d="M10.5 4.5h.01M13.5 4.5h.01" /></>,
  shield: <><path d="M12 3 4.5 6v5.5c0 4.6 3.1 8.4 7.5 9.5 4.4-1.1 7.5-4.9 7.5-9.5V6z" /><path d="m9 12 2 2 4-4" /></>,
  backup: <><path d="M4 7c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3Z" /><path d="M4 7v5c0 1.7 3.6 3 8 3s8-1.3 8-3V7" /><path d="M4 12v5c0 1.7 3.6 3 8 3s8-1.3 8-3v-5" /></>,
  settings: <><circle cx="12" cy="12" r="3" /><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1Z" /></>,
  lock: <><rect x="4.5" y="10.5" width="15" height="10" rx="2" /><path d="M8 10.5V7.5a4 4 0 0 1 8 0v3" /></>,
  plus: <path d="M12 5v14M5 12h14" />,
  search: <><circle cx="11" cy="11" r="6.5" /><path d="m20 20-4.2-4.2" /></>,
  eye: <><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12Z" /><circle cx="12" cy="12" r="3" /></>,
  eyeOff: <><path d="M3 3l18 18M10.6 5.1A10 10 0 0 1 12 5c6.4 0 10 7 10 7a17 17 0 0 1-3.3 4.2M6.3 6.3A17 17 0 0 0 2 12s3.6 7 10 7a10 10 0 0 0 4.2-.9" /><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2" /></>,
  edit: <><path d="M4 20h4L19 9l-4-4L4 16z" /><path d="m13.5 6.5 4 4" /></>,
  trash: <><path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3" /></>,
  refresh: <><path d="M20 11a8 8 0 0 0-14.9-3M4 4v4h4M4 13a8 8 0 0 0 14.9 3M20 20v-4h-4" /></>,
  key: <><circle cx="8" cy="15" r="4" /><path d="m11 12 9-9M17 6l3 3M15 8l2 2" /></>,
  warn: <><path d="M12 3 2 20h20z" /><path d="M12 10v4M12 17h.01" /></>,
  copy: <><rect x="9" y="9" width="11" height="11" rx="2" /><path d="M5 15V5a2 2 0 0 1 2-2h8" /></>,
  check: <path d="m5 12 5 5 9-10" />,
  x: <path d="M6 6l12 12M18 6 6 18" />,
  arrow: <path d="M9 6l6 6-6 6" />,
  info: <><circle cx="12" cy="12" r="9" /><path d="M12 11v5M12 8h.01" /></>,
  globe: <><circle cx="12" cy="12" r="9" /><path d="M3 12h18M12 3c2.5 2.7 3.8 5.7 3.8 9s-1.3 6.3-3.8 9c-2.5-2.7-3.8-5.7-3.8-9S9.5 5.7 12 3Z" /></>,
  wand: <><path d="m4 20 11-11M14 4v3M18.5 5.5l-2 2M20 10h-3M12 6h3" /></>,
  power: <><path d="M12 3v9" /><path d="M6.4 7a8 8 0 1 0 11.2 0" /></>,
  card: <><rect x="2.5" y="5" width="19" height="14" rx="2" /><path d="M2.5 10h19M6 15h4" /></>,
  repeat: <><path d="M17 2l4 4-4 4" /><path d="M3 11V9a3 3 0 0 1 3-3h15" /><path d="M7 22l-4-4 4-4" /><path d="M21 13v2a3 3 0 0 1-3 3H3" /></>,
  receipt: <><path d="M5 3h14v18l-3-2-2 2-2-2-2 2-2-2-3 2z" /><path d="M9 8h6M9 12h6M9 16h3" /></>,
  star: <path d="m12 3 2.7 5.6 6.1.9-4.4 4.3 1 6.1L12 17l-5.4 2.9 1-6.1L3.2 9.5l6.1-.9z" />,
  calendar: <><rect x="3" y="5" width="18" height="16" rx="2" /><path d="M3 10h18M8 3v4M16 3v4" /></>,
};

export function Icon({ name, size = 18, className }: { name: keyof typeof paths | string; size?: number; className?: string }) {
  return (
    <svg className={className} width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.7} strokeLinecap="round" strokeLinejoin="round" aria-hidden>
      {paths[name] ?? null}
    </svg>
  );
}

export function Logo({ size = 30 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 512 512" aria-hidden>
      <defs><linearGradient id="lg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor="#8b96ff" /><stop offset="1" stopColor="#3ddc97" /></linearGradient></defs>
      <rect width="512" height="512" rx="112" fill="#131822" />
      <path d="M256 84 L392 136 V252 C392 340 334 406 256 432 C178 406 120 340 120 252 V136 Z" fill="none" stroke="url(#lg)" strokeWidth="30" strokeLinejoin="round" />
      <circle cx="256" cy="232" r="42" fill="url(#lg)" />
      <rect x="241" y="258" width="30" height="88" rx="10" fill="url(#lg)" />
    </svg>
  );
}

// ------------------------------------------------------------------ status tags
export type Maturity = "live" | "partial" | "proto";
export function MaturityTag({ m }: { m: Maturity }) {
  const t = { live: "Live", partial: "Partial", proto: "Coming soon" }[m];
  return <span className={`tag ${m}`} title={m === "live" ? "Connected to the real encrypted backend" : m === "partial" ? "Partly connected; some sections are prototypes" : "Not available yet"}>{t}</span>;
}

export function ProtoBanner({ children }: { children: ReactNode }) {
  return (
    <div className="banner proto" style={{ marginBottom: 16 }}>
      <Icon name="info" />
      <div><div className="b-title">Coming soon</div><div className="b-text">{children}</div></div>
    </div>
  );
}

// ------------------------------------------------------------------ modal
/** Open dialogs, innermost last: Escape closes only the top one. */
const modalStack: object[] = [];

export function Modal({ title, sub, children, onClose, wide, foot }: { title: string; sub?: ReactNode; children: ReactNode; onClose: () => void; wide?: boolean; foot?: ReactNode }) {
  const [me] = useState(() => ({}));
  useEffect(() => {
    modalStack.push(me);
    return () => { const i = modalStack.indexOf(me); if (i >= 0) modalStack.splice(i, 1); };
  }, [me]);
  useEffect(() => {
    const k = (e: KeyboardEvent) => { if (e.key === "Escape" && modalStack[modalStack.length - 1] === me) onClose(); };
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [onClose, me]);
  return (
    <div className="overlay" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className={`modal ${wide ? "wide" : ""}`} role="dialog" aria-modal>
        <h2>{title}</h2>
        {sub && <p className="sub">{sub}</p>}
        {children}
        {foot && <div className="modal-foot">{foot}</div>}
      </div>
    </div>
  );
}

export function Field({ label, hint, children }: { label: string; hint?: ReactNode; children: ReactNode }) {
  return <div className="field"><label>{label}</label>{children}{hint && <div className="hint">{hint}</div>}</div>;
}

export function Switch({ checked, onChange }: { checked: boolean; onChange: (v: boolean) => void }) {
  return <label className="switch"><input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} /><span /></label>;
}

/** Password field with a show/hide toggle. Re-hides when the window loses focus. */
export function PasswordInput(props: Omit<InputHTMLAttributes<HTMLInputElement>, "type">) {
  const [show, setShow] = useState(false);
  useEffect(() => {
    const hide = () => setShow(false);
    window.addEventListener("blur", hide);
    return () => window.removeEventListener("blur", hide);
  }, []);
  return (
    <div className="pw-wrap">
      <input {...props} className={`input ${props.className ?? ""}`} type={show ? "text" : "password"} autoComplete="off" spellCheck={false} />
      <button type="button" className="pw-eye" tabIndex={-1} title={show ? "Hide" : "Show what I typed"} aria-label={show ? "Hide passphrase" : "Show passphrase"}
        onMouseDown={(e) => e.preventDefault()} onClick={() => setShow((v) => !v)}>
        <Icon name={show ? "eyeOff" : "eye"} size={17} />
      </button>
    </div>
  );
}

export function Spinner() {
  return <span className="spinner" />;
}

export function StrengthMeter({ bits }: { bits: number }) {
  const pct = Math.min(100, (bits / 128) * 100);
  const [color, label] = bits < 40 ? ["var(--bad)", "Very weak"] : bits < 60 ? ["var(--warn)", "Weak"] : bits < 90 ? ["var(--accent)", "Good"] : ["var(--ok)", "Strong"];
  return (
    <div className="col" style={{ gap: 4 }}>
      <div className="meter"><div style={{ width: `${pct}%`, background: color }} /></div>
      <div className="small muted">{label} · ~{bits} bits (estimate)</div>
    </div>
  );
}

// ------------------------------------------------------------------ passphrase prompt
export function PassphraseDialog({ title, sub, confirmLabel = "Confirm", danger, onSubmit, onClose }: {
  title: string; sub?: ReactNode; confirmLabel?: string; danger?: boolean;
  onSubmit: (passphrase: string) => Promise<void>; onClose: () => void;
}) {
  const [pw, setPw] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const go = async () => {
    setBusy(true); setErr("");
    try { await onSubmit(pw); setPw(""); } catch (e) { setErr(String(e)); setBusy(false); }
  };
  return (
    <Modal title={title} sub={sub} onClose={() => !busy && onClose()} foot={<>
      <button className="btn ghost" onClick={onClose} disabled={busy}>Cancel</button>
      <button className={`btn ${danger ? "danger" : "primary"}`} onClick={go} disabled={busy || !pw}>{busy ? <><Spinner /> Verifying…</> : confirmLabel}</button>
    </>}>
      <Field label="Master passphrase" hint="Required for security-sensitive actions. Verification takes about a second.">
        <PasswordInput autoFocus value={pw} onChange={(e) => setPw(e.target.value)} onKeyDown={(e) => e.key === "Enter" && pw && !busy && go()} />
      </Field>
      {err && <p className="error">{err}</p>}
    </Modal>
  );
}

// ------------------------------------------------------------------ recovery code display
/** "DVR1-ABCDE-FGHIJ-…" → ["ABCDE", "FGHIJ", …] (the DVR1 prefix is not a box). */
export function codeGroups(code: string): string[] {
  return code.split("-").slice(1);
}

/** Forgiving comparison for hand-copied text: case, spaces and look-alikes. */
export function normalizeCodeInput(s: string): string {
  return s.toUpperCase().replace(/[\s-]/g, "").replace(/0/g, "O").replace(/1/g, "I").replace(/8/g, "B");
}

export function RecoveryCodeView({ code }: { code: string }) {
  const groups = codeGroups(code);
  return (
    <div className="col" style={{ gap: 14 }}>
      <div className="code-grid" aria-label="Recovery code">
        {groups.map((g, i) => (
          <div key={i} className="code-cell"><span className="n">{i + 1}</span><span className="g">{g}</span></div>
        ))}
      </div>
      <div className="row" style={{ justifyContent: "space-between", flexWrap: "wrap" }}>
        <span className="small muted">Copy the 11 boxes in order. Letters and the digits 2–7 only — no zeros or ones.</span>
        <button type="button" className="btn" onClick={() => window.print()}><Icon name="backup" size={16} />Print</button>
      </div>
      <div className="banner bad">
        <Icon name="warn" />
        <div className="b-text">Keep this paper somewhere safe, <b>not with your USB keys</b>. Anyone who has it can open your vault. Don't photograph it or save it on a computer or in the cloud. It is shown only now.</div>
      </div>
      {/* Only visible when printing */}
      <div className="print-sheet">
        <h1>DuoVerrou — Recovery code</h1>
        <p>Printed {new Date().toLocaleDateString()}</p>
        <div className="print-grid">{groups.map((g, i) => <div key={i}><small>{i + 1}</small> {g}</div>)}</div>
        <p>Use this code if you forget your master passphrase or lose all your USB keys:<br />open DuoVerrou → “Forgot passphrase or lost all USB keys?” → type the 11 boxes in order.</p>
        <p><b>Keep this sheet in a safe place, away from your USB keys. Anyone holding it can open your vault.</b></p>
      </div>
    </div>
  );
}

/** Asks for two randomly chosen boxes from the user's paper copy. */
export function RecoveryCodeCheck({ code, onValidChange }: { code: string; onValidChange: (ok: boolean) => void }) {
  const groups = codeGroups(code);
  const [picks] = useState(() => {
    const a = Math.floor(Math.random() * groups.length);
    let b = Math.floor(Math.random() * (groups.length - 1));
    if (b >= a) b += 1;
    return [Math.min(a, b), Math.max(a, b)];
  });
  const [vals, setVals] = useState(["", ""]);
  const ok = picks.map((p, i) => normalizeCodeInput(vals[i]) === groups[p]);
  useEffect(() => { onValidChange(ok[0] && ok[1]); }, [ok[0], ok[1]]); // eslint-disable-line
  return (
    <div className="grid g2">
      {picks.map((p, i) => (
        <Field key={p} label={`Box ${p + 1}`}>
          <div className="pw-wrap">
            <input className={`input mono code-input ${ok[i] ? "ok" : ""}`} maxLength={7} autoFocus={i === 0} placeholder="5 characters"
              value={vals[i]} onChange={(e) => setVals((v) => v.map((x, j) => (j === i ? e.target.value : x)))} spellCheck={false} autoComplete="off" />
            {ok[i] && <span className="pw-eye" style={{ color: "var(--ok)" }}><Icon name="check" size={18} /></span>}
          </div>
        </Field>
      ))}
    </div>
  );
}

// ------------------------------------------------------------------ toasts
type Toast = { id: number; text: string; kind: "ok" | "bad" | "info" };
const ToastCtx = createContext<(text: string, kind?: Toast["kind"]) => void>(() => {});
export const useToast = () => useContext(ToastCtx);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<Toast[]>([]);
  const push = useCallback((text: string, kind: Toast["kind"] = "info") => {
    const id = Date.now() + Math.random();
    setItems((x) => [...x, { id, text, kind }]);
    setTimeout(() => setItems((x) => x.filter((t) => t.id !== id)), 4500);
  }, []);
  return (
    <ToastCtx.Provider value={push}>
      {children}
      <div className="toast-wrap">{items.map((t) => <div key={t.id} className={`toast ${t.kind}`}>{t.text}</div>)}</div>
    </ToastCtx.Provider>
  );
}

export function avatarColor(s: string): string {
  let h = 0;
  for (const c of s) h = (h * 31 + c.charCodeAt(0)) % 360;
  return `hsl(${h} 55% 62%)`;
}
