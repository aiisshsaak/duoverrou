import { useCallback, useEffect, useState } from "react";
import { api, errText, fmtMoney, today, type MethodKind, type Payment, type PaymentMethod, type PaymentMethodInput, type SubscriptionView, methodLabel } from "../api";
import { Field, Icon, Modal, useToast } from "../components/ui";
import { SubStatusTag } from "../components/finance";

const KINDS: MethodKind[] = ["credit_card", "debit_card", "paypal", "bank_transfer", "other"];
const isCard = (k: MethodKind | null) => k === "credit_card" || k === "debit_card";

/** "expired" / "soon" / null. "Soon" comes from the backend's rule (the same
 *  60-day window as the dashboard reminder), so the two never disagree. */
function expiry(m: PaymentMethod, expiring: Set<string>): "expired" | "soon" | null {
  if (!m.exp_month || !m.exp_year) return null;
  // A card is valid through the last day of its expiry month.
  const lastMonth = `${m.exp_year}-${String(m.exp_month).padStart(2, "0")}`;
  if (today().slice(0, 7) > lastMonth) return "expired";
  return expiring.has(m.id) ? "soon" : null;
}

export function PaymentMethodsScreen() {
  const [methods, setMethods] = useState<PaymentMethod[]>([]);
  const [subs, setSubs] = useState<SubscriptionView[]>([]);
  const [payments, setPayments] = useState<Payment[]>([]);
  const [editing, setEditing] = useState<PaymentMethod | "new" | null>(null);
  const [expiring, setExpiring] = useState<Set<string>>(new Set());
  const toast = useToast();

  const load = useCallback(async () => {
    const [m, s, p, o] = await Promise.all([api.paymentMethods(), api.subscriptions(), api.payments(), api.financeOverview()]);
    setMethods(m); setSubs(s); setPayments(p); setExpiring(new Set(o.cards_expiring));
  }, []);
  useEffect(() => { load().catch((e) => toast(errText(e), "bad")); }, [load, toast]);

  return (
    <div className="page">
      <div className="page-head">
        <div><h1>Payment methods</h1><p>Cards and accounts you pay with, to see which subscriptions use what. Only a nickname and the last 4 digits are kept: never the full card number or the security code.</p></div>
        <div className="actions"><button className="btn primary" onClick={() => setEditing("new")}><Icon name="plus" size={16} />Add payment method</button></div>
      </div>

      {methods.length === 0 ? (
        <div className="card empty">
          <Icon name="card" size={40} />
          <h3>No payment methods yet</h3>
          <p>Add a card or account by nickname to link it to your subscriptions and payments.</p>
          <div className="row" style={{ justifyContent: "center", marginTop: 14 }}><button className="btn primary" onClick={() => setEditing("new")}><Icon name="plus" size={16} />Add payment method</button></div>
        </div>
      ) : (
        <div className="grid g2">
          {methods.map((m) => {
            const linked = subs.filter((s) => s.payment_method_id === m.id);
            const used = payments.filter((p) => p.method_id === m.id).length;
            const ex = expiry(m, expiring);
            return (
              <div key={m.id} className="card clickable" onClick={() => setEditing(m)}>
                <div className="row" style={{ marginBottom: 10 }}>
                  <div className="avatar"><Icon name={isCard(m.method_type) ? "card" : "receipt"} size={18} /></div>
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div className="entry-title">{m.nickname}</div>
                    <div className="entry-sub">{methodLabel[m.method_type]}{m.brand ? ` · ${m.brand}` : ""}{m.holder ? ` · ${m.holder}` : ""}</div>
                  </div>
                  {m.last4 && <span className="mono">•••• {m.last4}</span>}
                </div>
                <div className="row small" style={{ justifyContent: "space-between", marginBottom: 8 }}>
                  <span className="muted">{m.exp_month && m.exp_year ? `Expires ${String(m.exp_month).padStart(2, "0")}/${m.exp_year}` : "No expiry recorded"}</span>
                  {ex === "expired" && <span className="tag bad">Expired</span>}
                  {ex === "soon" && <span className="tag proto">Expires soon</span>}
                </div>
                {ex && linked.length > 0 && <p className="small" style={{ color: "var(--warn)", margin: "0 0 8px" }}>Update the card with {linked.length === 1 ? "this service" : "these services"} to avoid failed payments.</p>}
                <div className="small muted" style={{ marginBottom: 4 }}>{linked.length} linked subscription{linked.length === 1 ? "" : "s"} · {used} payment{used === 1 ? "" : "s"}</div>
                <div className="list">
                  {linked.map((s) => (
                    <div key={s.id} className="list-row" style={{ padding: "6px 0" }}><div style={{ flex: 1 }}>{s.name}</div><span className="mono small">{fmtMoney(s.current_price)}</span><SubStatusTag s={s.status} /></div>
                  ))}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {editing && (
        <MethodEditor initial={editing === "new" ? null : editing} linked={editing === "new" ? 0 : subs.filter((s) => s.payment_method_id === editing.id).length + payments.filter((p) => p.method_id === editing.id).length}
          onClose={() => setEditing(null)} onSaved={() => { setEditing(null); load(); }} />
      )}
    </div>
  );
}

function MethodEditor({ initial, linked, onClose, onSaved }: { initial: PaymentMethod | null; linked: number; onClose: () => void; onSaved: () => void }) {
  const [f, setF] = useState<PaymentMethodInput>(initial
    ? { method_type: initial.method_type, nickname: initial.nickname, brand: initial.brand, last4: initial.last4, exp_month: initial.exp_month, exp_year: initial.exp_year, holder: initial.holder, notes: initial.notes }
    : { method_type: "credit_card", nickname: "", brand: "", last4: null, exp_month: null, exp_year: null, holder: "", notes: "" });
  const [expiryText, setExpiryText] = useState(initial?.exp_month && initial.exp_year ? `${String(initial.exp_month).padStart(2, "0")}/${initial.exp_year}` : "");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [confirmDel, setConfirmDel] = useState(false);
  const toast = useToast();
  const set = <K extends keyof PaymentMethodInput>(k: K, v: PaymentMethodInput[K]) => setF((x) => ({ ...x, [k]: v }));
  const card = isCard(f.method_type);

  const save = async () => {
    setErr("");
    let exp_month: number | null = null, exp_year: number | null = null;
    if (card && expiryText.trim()) {
      const m = /^\s*(\d{1,2})\s*\/\s*(\d{2}|\d{4})\s*$/.exec(expiryText);
      if (!m) { setErr("Enter the expiry as MM/YY or MM/YYYY."); return; }
      exp_month = +m[1];
      exp_year = m[2].length === 2 ? 2000 + +m[2] : +m[2];
    }
    setBusy(true);
    try {
      await api.savePaymentMethod(initial?.id ?? null, { ...f, last4: card ? f.last4 : null, exp_month, exp_year });
      toast(initial ? "Payment method updated." : "Payment method saved.", "ok");
      onSaved();
    } catch (e) { setErr(errText(e)); setBusy(false); }
  };

  return (
    <Modal title={initial ? `Edit ${initial.nickname}` : "Add payment method"} onClose={onClose} foot={<>
      {initial && <button className="btn danger" onClick={() => setConfirmDel(true)} disabled={linked > 0} title={linked > 0 ? "Still used by subscriptions or payments" : undefined}><Icon name="trash" size={15} />Delete</button>}
      <span className="spacer" />
      <button className="btn ghost" onClick={onClose}>Cancel</button>
      <button className="btn primary" onClick={save} disabled={busy || !f.nickname.trim()}>Save</button>
    </>}>
      <div className="banner info" style={{ marginBottom: 12 }}><Icon name="info" /><div className="b-text">Never type the full card number, the security code (CVV) or a PIN. DuoVerrou refuses anything that looks like a full card number.</div></div>
      <div className="grid g2">
        <Field label="Type">
          <select className="select" value={f.method_type ?? "other"} onChange={(e) => set("method_type", e.target.value as MethodKind)}>{KINDS.map((k) => <option key={k} value={k}>{methodLabel[k]}</option>)}</select>
        </Field>
        <Field label="Nickname"><input className="input" autoFocus value={f.nickname} onChange={(e) => set("nickname", e.target.value)} placeholder="e.g. Everyday card" /></Field>
        <Field label={card ? "Brand" : "Provider"}><input className="input" value={f.brand} onChange={(e) => set("brand", e.target.value)} placeholder={card ? "Visa, Mastercard…" : ""} /></Field>
        {card && <Field label="Last 4 digits"><input className="input mono" inputMode="numeric" maxLength={4} value={f.last4 ?? ""} onChange={(e) => set("last4", e.target.value.replace(/\D/g, "").slice(0, 4) || null)} placeholder="1234" /></Field>}
        {card && <Field label="Expiry (MM/YY)"><input className="input mono" value={expiryText} onChange={(e) => setExpiryText(e.target.value)} placeholder="08/28" /></Field>}
        <Field label={card ? "Name on card (optional)" : "Account holder (optional)"}><input className="input" value={f.holder} onChange={(e) => set("holder", e.target.value)} /></Field>
      </div>
      <div style={{ marginTop: 10 }}><Field label="Notes"><input className="input" value={f.notes} onChange={(e) => set("notes", e.target.value)} /></Field></div>
      {initial && linked > 0 && <p className="small muted">Used by {linked} subscription(s) or payment(s): change those first to delete this method.</p>}
      {err && <p className="error">{err}</p>}
      {confirmDel && initial && (
        <Modal title={`Delete “${initial.nickname}”?`} sub="Removed from your vault. Older backups may still contain it." onClose={() => setConfirmDel(false)} foot={<>
          <button className="btn ghost" onClick={() => setConfirmDel(false)}>Cancel</button>
          <button className="btn danger" onClick={async () => { try { await api.deletePaymentMethod(initial.id); toast("Payment method deleted.", "ok"); onSaved(); } catch (e) { toast(errText(e), "bad"); } }}>Delete</button>
        </>}><span /></Modal>
      )}
    </Modal>
  );
}
