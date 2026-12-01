import { useCallback, useEffect, useMemo, useState } from "react";
import {
  api, daysUntil, errText, fmtDay, fmtMoney, fmtMoneyList, sumByCurrency, today,
  type Money, type Payment, type PaymentInput, type PaymentMethod, type PaymentStatus, type SubscriptionView, paymentStatusLabel,
} from "../api";
import { Field, Icon, Modal, useToast } from "../components/ui";
import { AmountInput, DayInput, draftOf, parseDraft, PayStatusTag, relDays, type AmountDraft } from "../components/finance";

type Sort = "date" | "amount" | "service";
const STATUSES: PaymentStatus[] = ["expected", "paid", "failed", "refunded", "cancelled"];

/** The date a payment belongs to: when it happened, or when it is expected. */
const dateOf = (p: Payment) => p.paid_date ?? p.expected_date ?? "";
/** Money that actually left (paid) or came back (refunds are negative). */
const counts = (p: Payment) => (p.status === "paid" || p.status === "refunded") && !!p.paid_date;

export function PaymentsScreen() {
  const [payments, setPayments] = useState<Payment[]>([]);
  const [subs, setSubs] = useState<SubscriptionView[]>([]);
  const [methods, setMethods] = useState<PaymentMethod[]>([]);
  const [q, setQ] = useState("");
  const [status, setStatus] = useState<"all" | PaymentStatus>("all");
  const [method, setMethod] = useState("All");
  const [cat, setCat] = useState("All");
  const [from, setFrom] = useState<string | null>(null);
  const [to, setTo] = useState<string | null>(null);
  const [minAmount, setMinAmount] = useState("");
  const [sort, setSort] = useState<Sort>("date");
  const [editing, setEditing] = useState<Payment | "new" | null>(null);
  const toast = useToast();

  const load = useCallback(async () => {
    const [p, s, m] = await Promise.all([api.payments(), api.subscriptions(), api.paymentMethods()]);
    setPayments(p); setSubs(s); setMethods(m);
  }, []);
  useEffect(() => { load().catch((e) => toast(errText(e), "bad")); }, [load, toast]);

  const sub = (id: string | null) => subs.find((s) => s.id === id);
  const serviceOf = (p: Payment) => p.service || sub(p.subscription_id)?.name || "—";
  const categoryOf = (p: Payment) => sub(p.subscription_id)?.category || "Uncategorised";
  const methodName = (id: string | null) => methods.find((m) => m.id === id)?.nickname ?? "";
  const cats = useMemo(() => ["All", ...Array.from(new Set(payments.map(categoryOf)))].sort((a, b) => (a === "All" ? -1 : b === "All" ? 1 : a.localeCompare(b))), [payments, subs]); // eslint-disable-line

  const t = today();
  const month = t.slice(0, 7);
  const year = t.slice(0, 4);
  const paidThisMonth = sumByCurrency(payments.filter((p) => counts(p) && p.paid_date!.startsWith(month)).map((p) => p.amount));
  const paidThisYear = sumByCurrency(payments.filter((p) => counts(p) && p.paid_date!.startsWith(year)).map((p) => p.amount));
  const upcoming = payments.filter((p) => p.status === "expected" && p.expected_date && p.expected_date >= t).sort((a, b) => dateOf(a).localeCompare(dateOf(b)));
  const awaiting = payments.filter((p) => p.status === "expected" && p.expected_date && p.expected_date < t);
  const failed = payments.filter((p) => p.status === "failed");

  // Spending by month (last 12 months) and by category (this year), per currency.
  const months = useMemo(() => {
    const out: { key: string; totals: Money[] }[] = [];
    const [y, m] = [+t.slice(0, 4), +t.slice(5, 7)];
    for (let i = 11; i >= 0; i--) {
      const mm = m - i;
      const yy = y + Math.floor((mm - 1) / 12);
      const key = `${yy}-${String(((mm - 1) % 12 + 12) % 12 + 1).padStart(2, "0")}`;
      out.push({ key, totals: sumByCurrency(payments.filter((p) => counts(p) && p.paid_date!.startsWith(key)).map((p) => p.amount)) });
    }
    return out;
  }, [payments, t]);
  const byCategory = useMemo(() => {
    const m = new Map<string, Money[]>();
    for (const p of payments.filter((p) => counts(p) && p.paid_date!.startsWith(year))) m.set(categoryOf(p), [...(m.get(categoryOf(p)) ?? []), p.amount]);
    return [...m.entries()].map(([k, v]) => ({ k, totals: sumByCurrency(v) })).sort((a, b) => a.k.localeCompare(b.k));
  }, [payments, subs, year]); // eslint-disable-line

  // Exact minimum-amount filter: compare in minor units of each payment's currency.
  const [minMoney, setMinMoney] = useState<Record<string, number>>({});
  useEffect(() => {
    if (!minAmount.trim()) { setMinMoney({}); return; }
    const currencies = Array.from(new Set(payments.map((p) => p.amount.currency)));
    let live = true; // ignore answers for text the user has since changed
    Promise.all(currencies.map((c) => api.parseAmount(minAmount, c).then((m) => [c, m.minor] as const).catch(() => null)))
      .then((r) => { if (live) setMinMoney(Object.fromEntries(r.filter((x): x is readonly [string, number] => !!x))); });
    return () => { live = false; };
  }, [minAmount, payments]);

  const shown = payments
    .filter((p) => {
      const s = q.toLowerCase();
      if (s && ![serviceOf(p), p.notes, methodName(p.method_id), categoryOf(p)].some((x) => x.toLowerCase().includes(s))) return false;
      if (status !== "all" && p.status !== status) return false;
      if (method !== "All" && p.method_id !== method) return false;
      if (cat !== "All" && categoryOf(p) !== cat) return false;
      const d = dateOf(p);
      if (from && d < from) return false;
      if (to && d > to) return false;
      if (minAmount.trim() && !(p.amount.currency in minMoney && Math.abs(p.amount.minor) >= minMoney[p.amount.currency])) return false;
      return true;
    })
    .sort((a, b) => sort === "service" ? serviceOf(a).localeCompare(serviceOf(b))
      : sort === "amount" ? a.amount.currency.localeCompare(b.amount.currency) || b.amount.minor - a.amount.minor
      : dateOf(b).localeCompare(dateOf(a)));

  const confirm = async (p: Payment, st: "paid" | "failed") => {
    try {
      await api.savePayment(p.id, { ...inputOf(p), status: st, paid_date: st === "paid" ? p.expected_date ?? t : p.paid_date });
      toast(st === "paid" ? "Marked as paid." : "Marked as failed.", "ok");
      await load();
    } catch (e) { toast(errText(e), "bad"); }
  };

  const maxMonth = (cur: string) => Math.max(1, ...months.map((m) => Math.abs(m.totals.find((x) => x.currency === cur)?.minor ?? 0)));
  const monthCurrencies = Array.from(new Set(months.flatMap((m) => m.totals.map((x) => x.currency))));

  return (
    <div className="page" style={{ maxWidth: 1400 }}>
      <div className="page-head">
        <div><h1>Payments</h1><p>Every payment you record or expect. An expected payment is never marked as paid by itself; you confirm it.</p></div>
        <div className="actions"><button className="btn primary" onClick={() => setEditing("new")}><Icon name="plus" size={16} />Add payment</button></div>
      </div>

      <div className="grid g4" style={{ marginBottom: 14 }}>
        <div className="card stat-card"><div className="stat"><div className="v money-v">{fmtMoneyList(paidThisMonth)}</div><div className="l">Paid this month</div></div></div>
        <div className="card stat-card"><div className="stat"><div className="v money-v">{fmtMoneyList(paidThisYear)}</div><div className="l">Paid in {year}</div></div></div>
        <div className="card stat-card clickable" onClick={() => setStatus("expected")}><div className="stat"><div className="v">{upcoming.length}</div><div className="l">Upcoming · {fmtMoneyList(sumByCurrency(upcoming.map((p) => p.amount)))}</div></div></div>
        <div className="card stat-card clickable" onClick={() => setStatus("failed")}><div className="stat"><div className="v" style={{ color: failed.length ? "var(--bad)" : undefined }}>{failed.length}</div><div className="l">Failed payments</div></div></div>
      </div>

      {awaiting.length > 0 && (
        <div className="card" style={{ marginBottom: 14, borderColor: "var(--warn)" }}>
          <h3>Did these payments go through?</h3>
          <p className="small muted" style={{ marginTop: -4 }}>Their expected date has passed. DuoVerrou doesn't assume they were paid.</p>
          <div className="list">
            {awaiting.map((p) => (
              <div key={p.id} className="list-row">
                <div style={{ flex: 1 }}><div className="entry-title">{serviceOf(p)}</div><div className="entry-sub">Expected {fmtDay(p.expected_date)} ({relDays(daysUntil(p.expected_date!))})</div></div>
                <span className="mono">{fmtMoney(p.amount)}</span>
                <button className="btn sm" onClick={() => confirm(p, "paid")}><Icon name="check" size={14} />Paid</button>
                <button className="btn sm danger" onClick={() => confirm(p, "failed")}>Failed</button>
              </div>
            ))}
          </div>
        </div>
      )}

      {payments.some(counts) && (
        <div className="grid g2" style={{ marginBottom: 14 }}>
          <div className="card">
            <h3>Spending by month</h3>
            {monthCurrencies.map((cur) => (
              <div key={cur} style={{ marginBottom: 8 }}>
                {monthCurrencies.length > 1 && <div className="small muted">{cur}</div>}
                <div className="bars">
                  {months.map((m) => {
                    const v = m.totals.find((x) => x.currency === cur);
                    // Bar height is display only (a ratio of integers), never a stored amount.
                    const h = Math.round((Math.abs(v?.minor ?? 0) * 100) / maxMonth(cur));
                    return (
                      <div key={m.key} className="bar" title={`${m.key}: ${v ? fmtMoney(v) : "—"}`}>
                        <div className="fill" style={{ height: `${h}%` }} /><span>{m.key.slice(5)}</span>
                      </div>
                    );
                  })}
                </div>
              </div>
            ))}
          </div>
          <div className="card">
            <h3>Spending by category <span className="muted small">({year})</span></h3>
            <div className="list">
              {byCategory.map((c) => (
                <div key={c.k} className="list-row"><div style={{ flex: 1 }}>{c.k}</div><span className="mono">{fmtMoneyList(c.totals)}</span></div>
              ))}
              {byCategory.length === 0 && <p className="muted small">No payments this year.</p>}
            </div>
          </div>
        </div>
      )}

      {payments.length === 0 ? (
        <div className="card empty">
          <Icon name="receipt" size={40} />
          <h3>No payments recorded</h3>
          <p>Record payments by hand, or add the expected payment from a subscription's page.</p>
          <div className="row" style={{ justifyContent: "center", marginTop: 14 }}><button className="btn primary" onClick={() => setEditing("new")}><Icon name="plus" size={16} />Add payment</button></div>
        </div>
      ) : (
        <div className="card" style={{ padding: 14 }}>
          <div className="filter-bar">
            <div style={{ position: "relative", flex: "1 1 200px" }}>
              <span style={{ position: "absolute", left: 11, top: 10 }} className="muted"><Icon name="search" size={16} /></span>
              <input className="input" style={{ paddingLeft: 34 }} placeholder="Search service, notes, category" value={q} onChange={(e) => setQ(e.target.value)} />
            </div>
            <select className="select" value={status} onChange={(e) => setStatus(e.target.value as typeof status)}>
              <option value="all">Any status</option>{STATUSES.map((s) => <option key={s} value={s}>{paymentStatusLabel[s]}</option>)}
            </select>
            <select className="select" value={cat} onChange={(e) => setCat(e.target.value)}>{cats.map((c) => <option key={c} value={c}>{c === "All" ? "All categories" : c}</option>)}</select>
            <select className="select" value={method} onChange={(e) => setMethod(e.target.value)}>
              <option value="All">All payment methods</option>{methods.map((m) => <option key={m.id} value={m.id}>{m.nickname}</option>)}
            </select>
            <div className="row" style={{ gap: 4 }}><span className="small muted">From</span><div style={{ width: 150 }}><DayInput value={from} onChange={setFrom} /></div></div>
            <div className="row" style={{ gap: 4 }}><span className="small muted">to</span><div style={{ width: 150 }}><DayInput value={to} onChange={setTo} /></div></div>
            <input className="input mono" style={{ width: 120 }} placeholder="Min. amount" value={minAmount} onChange={(e) => setMinAmount(e.target.value)} />
            <select className="select" value={sort} onChange={(e) => setSort(e.target.value as Sort)}>
              <option value="date">Sort: date</option><option value="amount">Sort: amount</option><option value="service">Sort: service</option>
            </select>
          </div>
          <table className="table" style={{ marginTop: 10 }}>
            <thead><tr><th>Date</th><th>Service</th><th>Amount</th><th>Status</th><th>Payment method</th><th>Category</th></tr></thead>
            <tbody>
              {shown.map((p) => (
                <tr key={p.id} className="clickable" onClick={() => setEditing(p)}>
                  <td>{fmtDay(dateOf(p))}{p.status === "expected" && <div className="small muted">expected</div>}</td>
                  <td><div className="entry-title">{serviceOf(p)}</div>{p.source !== "manual" && <div className="entry-sub">from {p.source}</div>}</td>
                  <td className="mono">{fmtMoney(p.amount)}</td>
                  <td><PayStatusTag s={p.status} /></td>
                  <td>{methodName(p.method_id) || <span className="muted">—</span>}</td>
                  <td>{categoryOf(p)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {shown.length === 0 && <p className="muted small" style={{ padding: 10 }}>No matching payments.</p>}
        </div>
      )}

      {editing && <PaymentEditor initial={editing === "new" ? null : editing} subs={subs} methods={methods} onClose={() => setEditing(null)} onSaved={() => { setEditing(null); load(); }} />}
    </div>
  );
}

function inputOf(p: Payment): PaymentInput {
  return { subscription_id: p.subscription_id, service: p.service, amount: p.amount, expected_date: p.expected_date, paid_date: p.paid_date, status: p.status, method_id: p.method_id, source: p.source, notes: p.notes };
}

function PaymentEditor({ initial, subs, methods, onClose, onSaved }: { initial: Payment | null; subs: SubscriptionView[]; methods: PaymentMethod[]; onClose: () => void; onSaved: () => void }) {
  const [f, setF] = useState<PaymentInput>(initial ? inputOf(initial) : {
    subscription_id: null, service: "", amount: null, expected_date: null, paid_date: today(), status: "paid", method_id: null, source: "manual", notes: "",
  });
  const [amount, setAmount] = useState<AmountDraft>(draftOf(initial?.amount));
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [confirmDel, setConfirmDel] = useState(false);
  const toast = useToast();
  const set = <K extends keyof PaymentInput>(k: K, v: PaymentInput[K]) => setF((x) => ({ ...x, [k]: v }));

  const pickSub = (id: string) => {
    const s = subs.find((x) => x.id === id);
    setF((x) => ({ ...x, subscription_id: id || null, service: s && !x.service ? s.name : x.service, method_id: s?.payment_method_id ?? x.method_id }));
    if (s && !amount.text.trim()) setAmount(draftOf(s.next_due_price ?? s.current_price));
  };

  const save = async () => {
    setErr(""); setBusy(true); // one click = one payment
    try {
      const a = await parseDraft(amount, "Amount");
      if (!a) throw new Error("Enter the amount.");
      await api.savePayment(initial?.id ?? null, { ...f, amount: a });
      toast(initial ? "Payment updated." : "Payment saved.", "ok");
      onSaved();
    } catch (e) { setErr(errText(e instanceof Error ? e.message : e)); setBusy(false); }
  };

  return (
    <Modal wide title={initial ? "Edit payment" : "Add payment"} sub="Never enter a full card number or security code." onClose={onClose} foot={<>
      {initial && <button className="btn danger" onClick={() => setConfirmDel(true)}><Icon name="trash" size={15} />Delete</button>}
      <span className="spacer" />
      <button className="btn ghost" onClick={onClose}>Cancel</button>
      <button className="btn primary" onClick={save} disabled={busy || !amount.text.trim()}>Save</button>
    </>}>
      <div className="grid g2">
        <Field label="Subscription (optional)">
          <select className="select" value={f.subscription_id ?? ""} onChange={(e) => pickSub(e.target.value)}>
            <option value="">— none —</option>{subs.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
          </select>
        </Field>
        <Field label="Service"><input className="input" value={f.service} onChange={(e) => set("service", e.target.value)} placeholder={f.subscription_id ? "Same as the subscription" : "Who was paid"} /></Field>
        <Field label="Amount" hint="A refund is entered as a negative amount, e.g. -9.99."><AmountInput value={amount} onChange={setAmount} /></Field>
        <Field label="Status">
          <select className="select" value={f.status ?? "expected"} onChange={(e) => set("status", e.target.value as PaymentStatus)}>
            {STATUSES.map((s) => <option key={s} value={s}>{paymentStatusLabel[s]}</option>)}
          </select>
        </Field>
        <Field label="Expected date"><DayInput value={f.expected_date} onChange={(v) => set("expected_date", v)} /></Field>
        <Field label="Date paid" hint="Required for paid and refunded payments."><DayInput value={f.paid_date} onChange={(v) => set("paid_date", v)} /></Field>
        <Field label="Payment method">
          <select className="select" value={f.method_id ?? ""} onChange={(e) => set("method_id", e.target.value || null)}>
            <option value="">—</option>{methods.map((m) => <option key={m.id} value={m.id}>{m.nickname}{m.last4 ? ` ·••• ${m.last4}` : ""}</option>)}
          </select>
        </Field>
        <Field label="Notes"><input className="input" value={f.notes} onChange={(e) => set("notes", e.target.value)} /></Field>
      </div>
      {err && <p className="error">{err}</p>}
      {confirmDel && initial && (
        <Modal title="Delete this payment?" sub="The record is removed from your vault. Older backups may still contain it." onClose={() => setConfirmDel(false)} foot={<>
          <button className="btn ghost" onClick={() => setConfirmDel(false)}>Cancel</button>
          <button className="btn danger" onClick={async () => { try { await api.deletePayment(initial.id); toast("Payment deleted.", "ok"); onSaved(); } catch (e) { toast(errText(e), "bad"); } }}>Delete</button>
        </>}><span /></Modal>
      )}
    </Modal>
  );
}
