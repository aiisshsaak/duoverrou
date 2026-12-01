import { useCallback, useEffect, useMemo, useState } from "react";
import {
  api, daysUntil, errText, fmtDay, fmtDate, fmtInterval, fmtMoney, fmtMoneyList, sumByCurrency, today,
  type EntrySummary, type FinanceOverview, type Interval, type Payment, type PaymentMethod, type SubscriptionInput, type SubscriptionStatus,
  type SubscriptionView, type Trial, statusLabel,
} from "../api";
import { Field, Icon, Modal, useToast } from "../components/ui";
import {
  AmountInput, annualEq, DayInput, draftOf, IntervalInput, monthlyEq, parseDraft, PayStatusTag, relDays, SubStatusTag, type AmountDraft,
} from "../components/finance";

type Sort = "renewal" | "service" | "amount" | "category" | "frequency" | "status";
type StatusFilter = "all" | "active" | "trial" | "stopped" | "payment_failed";
const STATUSES: SubscriptionStatus[] = ["active", "trial", "paused", "cancelled", "expired", "payment_failed"];

/** Approximate period length in days, only to sort by billing frequency. */
const periodDays = (i: Interval) => i.count * { day: 1, week: 7, month: 30, year: 365 }[i.unit];

export function SubscriptionsScreen({ openPayments }: { openPayments: () => void }) {
  const [subs, setSubs] = useState<SubscriptionView[]>([]);
  const [overview, setOverview] = useState<FinanceOverview | null>(null);
  const [methods, setMethods] = useState<PaymentMethod[]>([]);
  const [logins, setLogins] = useState<EntrySummary[]>([]);
  const [payments, setPayments] = useState<Payment[]>([]);
  const [q, setQ] = useState("");
  const [status, setStatus] = useState<StatusFilter>("all");
  const [cat, setCat] = useState("All");
  const [method, setMethod] = useState("All");
  const [freq, setFreq] = useState("All");
  const [within, setWithin] = useState(0); // renewing within N days (0 = any)
  const [sort, setSort] = useState<Sort>("renewal");
  const [byCategory, setByCategory] = useState(false);
  const [open, setOpen] = useState<string | null>(null);
  const [editing, setEditing] = useState<SubscriptionView | "new" | null>(null);
  const toast = useToast();

  const load = useCallback(async () => {
    const [s, o, m, l, p] = await Promise.all([api.subscriptions(), api.financeOverview(), api.paymentMethods(), api.entries(), api.payments()]);
    setSubs(s); setOverview(o); setMethods(m); setLogins(l); setPayments(p);
  }, []);
  useEffect(() => { load().catch((e) => toast(errText(e), "bad")); }, [load, toast]);

  const cats = useMemo(() => ["All", ...Array.from(new Set(subs.map((s) => s.category).filter(Boolean))).sort()], [subs]);
  const freqs = useMemo(() => ["All", ...Array.from(new Set(subs.map((s) => fmtInterval(s.interval))))], [subs]);
  const methodName = (id: string | null) => methods.find((m) => m.id === id)?.nickname ?? "";

  const shown = subs
    .filter((s) => {
      const t = q.toLowerCase();
      if (t && ![s.name, s.category, s.domain, s.description, methodName(s.payment_method_id)].some((x) => x.toLowerCase().includes(t))) return false;
      if (status === "active" && s.status !== "active") return false;
      if (status === "trial" && s.status !== "trial") return false;
      if (status === "stopped" && !["cancelled", "expired", "paused"].includes(s.status)) return false;
      if (status === "payment_failed" && s.status !== "payment_failed") return false;
      if (cat !== "All" && s.category !== cat) return false;
      if (method !== "All" && (method === "none" ? s.payment_method_id : s.payment_method_id !== method)) return false;
      if (freq !== "All" && fmtInterval(s.interval) !== freq) return false;
      if (within && !(s.next_due && daysUntil(s.next_due) <= within)) return false;
      return true;
    })
    .sort((a, b) => {
      switch (sort) {
        case "service": return a.name.localeCompare(b.name);
        // Amounts compare only within a currency; currency first keeps them apart.
        case "amount": return a.monthly.currency.localeCompare(b.monthly.currency) || b.monthly.minor - a.monthly.minor;
        case "category": return (a.category || "~").localeCompare(b.category || "~") || a.name.localeCompare(b.name);
        case "frequency": return periodDays(a.interval) - periodDays(b.interval) || a.name.localeCompare(b.name);
        case "status": return STATUSES.indexOf(a.status) - STATUSES.indexOf(b.status) || a.name.localeCompare(b.name);
        default: return (a.next_due ?? "9999-99-99").localeCompare(b.next_due ?? "9999-99-99") || a.name.localeCompare(b.name);
      }
    });

  const groups = useMemo(() => {
    const m = new Map<string, SubscriptionView[]>();
    for (const s of shown) m.set(s.category || "Uncategorised", [...(m.get(s.category || "Uncategorised") ?? []), s]);
    return [...m.entries()].sort(([a], [b]) => a.localeCompare(b));
  }, [shown]);

  const current = subs.find((s) => s.id === open) ?? null;

  return (
    <div className="page" style={{ maxWidth: 1400 }}>
      <div className="page-head">
        <div><h1>Subscriptions</h1><p>Recurring plans and free trials. Amounts are kept exactly, per currency; nothing is converted or guessed.</p></div>
        <div className="actions"><button className="btn primary" onClick={() => setEditing("new")}><Icon name="plus" size={16} />Add subscription</button></div>
      </div>

      {overview && (
        <div className="grid g4" style={{ marginBottom: 14 }}>
          <div className="card stat-card"><div className="stat"><div className="v money-v">{fmtMoneyList(overview.monthly_total)}</div><div className="l">Per month (equivalent)</div></div></div>
          <div className="card stat-card"><div className="stat"><div className="v money-v">{fmtMoneyList(overview.annual_total)}</div><div className="l">Per year (estimate)</div></div></div>
          <div className="card stat-card clickable" onClick={() => setStatus("active")}><div className="stat"><div className="v">{overview.active_count}</div><div className="l">Active</div></div></div>
          <div className="card stat-card clickable" onClick={() => setStatus("trial")}><div className="stat"><div className="v">{overview.trial_count}</div><div className="l">Free trials · {overview.cancelled_count} cancelled</div></div></div>
        </div>
      )}

      {overview && overview.payment_failed.length > 0 && (
        <div className="banner bad" style={{ marginBottom: 12, cursor: "pointer" }} onClick={() => setStatus("payment_failed")}>
          <Icon name="warn" /><div className="b-text"><b>{overview.payment_failed.length} subscription{overview.payment_failed.length === 1 ? "" : "s"} with a failed payment.</b> Check the payment method with the service to avoid losing access.</div>
        </div>
      )}

      {overview && (overview.upcoming.length > 0 || overview.trials_ending.length > 0) && (
        <div className="grid g2" style={{ marginBottom: 14 }}>
          <div className="card">
            <h3>Upcoming renewals <span className="muted small">(next 30 days)</span></h3>
            {overview.upcoming.length === 0 && <p className="muted small">Nothing due.</p>}
            <div className="list">
              {overview.upcoming.slice(0, 6).map((u) => (
                <div key={u.id} className="list-row clickable" onClick={() => setOpen(u.id)}>
                  <Icon name="calendar" size={16} className="muted" />
                  <div style={{ flex: 1 }}><div className="entry-title">{u.name}</div><div className="entry-sub">{fmtDay(u.date)} · {relDays(daysUntil(u.date))}</div></div>
                  <span className="mono">{fmtMoney(u.amount)}</span>
                </div>
              ))}
            </div>
          </div>
          <div className="card">
            <h3>Free trials ending <span className="muted small">(next 14 days)</span></h3>
            {overview.trials_ending.length === 0 && <p className="muted small">No trial ends soon.</p>}
            <div className="list">
              {overview.trials_ending.map((u) => (
                <div key={u.id} className="list-row clickable" onClick={() => setOpen(u.id)}>
                  <span className="warn-text"><Icon name="warn" size={16} /></span>
                  <div style={{ flex: 1 }}><div className="entry-title">{u.name}</div><div className="entry-sub">Trial ends {fmtDay(u.date)} · {relDays(daysUntil(u.date))}</div></div>
                  <span className="mono small">then {fmtMoney(u.amount)}?</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {subs.length === 0 ? (
        <div className="card empty">
          <Icon name="repeat" size={40} />
          <h3>No subscriptions yet</h3>
          <p>Add the services you pay for regularly to see what they cost per month and per year, and when they renew.</p>
          <div className="row" style={{ justifyContent: "center", marginTop: 14 }}><button className="btn primary" onClick={() => setEditing("new")}><Icon name="plus" size={16} />Add subscription</button></div>
        </div>
      ) : (
        <div className="card" style={{ padding: 14 }}>
          <div className="filter-bar">
            <div style={{ position: "relative", flex: "1 1 220px" }}>
              <span style={{ position: "absolute", left: 11, top: 10 }} className="muted"><Icon name="search" size={16} /></span>
              <input className="input" style={{ paddingLeft: 34 }} placeholder="Search service, category, card" value={q} onChange={(e) => setQ(e.target.value)} />
            </div>
            <select className="select" value={cat} onChange={(e) => setCat(e.target.value)}>{cats.map((c) => <option key={c} value={c}>{c === "All" ? "All categories" : c}</option>)}</select>
            <select className="select" value={method} onChange={(e) => setMethod(e.target.value)}>
              <option value="All">All payment methods</option><option value="none">No payment method</option>
              {methods.map((m) => <option key={m.id} value={m.id}>{m.nickname}</option>)}
            </select>
            <select className="select" value={freq} onChange={(e) => setFreq(e.target.value)}>{freqs.map((f) => <option key={f} value={f}>{f === "All" ? "Any frequency" : f}</option>)}</select>
            <select className="select" value={within} onChange={(e) => setWithin(+e.target.value)}>
              <option value={0}>Any renewal date</option><option value={7}>Renews within 7 days</option><option value={30}>Within 30 days</option><option value={90}>Within 90 days</option>
            </select>
            <select className="select" value={sort} onChange={(e) => setSort(e.target.value as Sort)}>
              <option value="renewal">Sort: next renewal</option><option value="service">Sort: service</option><option value="amount">Sort: monthly cost</option>
              <option value="category">Sort: category</option><option value="frequency">Sort: frequency</option><option value="status">Sort: status</option>
            </select>
          </div>
          <div className="row" style={{ justifyContent: "space-between", margin: "10px 0" }}>
            <div className="chips">
              {([["all", "All"], ["active", "Active"], ["trial", "Trials"], ["payment_failed", "Payment failed"], ["stopped", "Cancelled / paused"]] as [StatusFilter, string][]).map(([k, l]) => (
                <button key={k} className={`chip ${status === k ? "on" : ""}`} onClick={() => setStatus(k)}>{l}</button>
              ))}
            </div>
            <label className="check small"><input type="checkbox" checked={byCategory} onChange={(e) => setByCategory(e.target.checked)} />Group by category</label>
          </div>
          {shown.length === 0 && <p className="muted small" style={{ padding: 10 }}>No matching subscriptions.</p>}
          {byCategory
            ? groups.map(([g, list]) => (
              <div key={g} style={{ marginBottom: 14 }}>
                <div className="group-head"><b>{g}</b><span className="muted small">{list.length} · {fmtMoneyList(sumByCurrency(list.filter((s) => s.billing).map((s) => s.monthly)))} / month</span></div>
                <SubTable list={list} methodName={methodName} onOpen={setOpen} />
              </div>
            ))
            : <SubTable list={shown} methodName={methodName} onOpen={setOpen} />}
        </div>
      )}

      {current && (
        <SubscriptionDetail
          sub={current} methods={methods} logins={logins} payments={payments.filter((p) => p.subscription_id === current.id)}
          onClose={() => setOpen(null)} onEdit={() => { setEditing(current); setOpen(null); }} onChanged={load} openPayments={openPayments}
        />
      )}
      {editing && (
        <SubscriptionEditor
          initial={editing === "new" ? null : editing} methods={methods}
          onClose={() => setEditing(null)} onSaved={(id) => { setEditing(null); load().then(() => setOpen(id)); }}
        />
      )}
    </div>
  );
}

function SubTable({ list, methodName, onOpen }: { list: SubscriptionView[]; methodName: (id: string | null) => string; onOpen: (id: string) => void }) {
  if (list.length === 0) return null;
  return (
    <table className="table">
      <thead><tr><th>Service</th><th>Price</th><th>Frequency</th><th>Per month</th><th>Next renewal</th><th>Payment method</th><th>Status</th></tr></thead>
      <tbody>
        {list.map((s) => {
          const d = s.next_due ? daysUntil(s.next_due) : null;
          return (
            <tr key={s.id} className="clickable" onClick={() => onOpen(s.id)}>
              <td><div className="entry-title">{s.name}</div><div className="entry-sub">{s.category || s.domain || " "}</div></td>
              <td className="mono">{fmtMoney(s.current_price)}{scheduled(s) && <div className="small warn-text" title="A price change is scheduled">→ {fmtMoney(s.price)}</div>}</td>
              <td>{fmtInterval(s.current_interval)}</td>
              <td className="mono">{s.billing ? fmtMoney(s.monthly) : <span className="muted">—</span>}</td>
              <td>{s.next_due ? <><div>{fmtDay(s.next_due)}</div><div className={`small ${d !== null && d <= 3 ? "warn-text" : "muted"}`}>{relDays(d ?? 0)}</div></> : <span className="muted">{s.status === "trial" ? "First charge unknown" : "—"}</span>}</td>
              <td>{methodName(s.payment_method_id) || <span className="muted">—</span>}</td>
              <td><SubStatusTag s={s.status} /></td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

// ------------------------------------------------------------------ detail

function SubscriptionDetail({ sub, methods, logins, payments, onClose, onEdit, onChanged, openPayments }: {
  sub: SubscriptionView; methods: PaymentMethod[]; logins: EntrySummary[]; payments: Payment[];
  onClose: () => void; onEdit: () => void; onChanged: () => Promise<void>; openPayments: () => void;
}) {
  const [confirmDel, setConfirmDel] = useState(false);
  const [confirmCancel, setConfirmCancel] = useState(false);
  const toast = useToast();
  const method = methods.find((m) => m.id === sub.payment_method_id);
  // The link is stored on the account (one source of truth); several accounts can share a plan.
  const accounts = logins.filter((l) => l.subscription_id === sub.id);
  const t = sub.trial;
  const history = [...sub.price_history].sort((a, b) => a.effective_date.localeCompare(b.effective_date) || a.recorded_at - b.recorded_at);
  const todayDay = today();
  const future = history.filter((h) => h.effective_date > todayDay);

  /** Save with the same fields and one change applied. */
  const update = async (patch: Partial<SubscriptionInput>, msg: string) => {
    try { await api.saveSubscription(sub.id, { ...inputOf(sub), ...patch }); toast(msg, "ok"); await onChanged(); } catch (e) { toast(errText(e), "bad"); }
  };
  const recordExpected = async () => {
    if (!sub.next_due) return;
    try {
      await api.savePayment(null, { subscription_id: sub.id, service: sub.name, amount: sub.next_due_price ?? sub.current_price, expected_date: sub.next_due, paid_date: null, status: "expected", method_id: sub.payment_method_id, source: "manual", notes: "" });
      toast("Expected payment added. Confirm it as paid or failed once it has happened.", "ok");
      await onChanged();
    } catch (e) { toast(errText(e), "bad"); }
  };

  return (
    <Modal wide title={sub.name} sub={<><SubStatusTag s={sub.status} /> · {fmtInterval(sub.current_interval)} · {fmtMoney(sub.current_price)}{sub.category ? ` · ${sub.category}` : ""}</>} onClose={onClose} foot={<>
      <button className="btn danger" onClick={() => setConfirmDel(true)}><Icon name="trash" size={15} />Delete</button>
      <span className="spacer" />
      {sub.status !== "cancelled" && <button className="btn" onClick={() => setConfirmCancel(true)}>Mark as cancelled</button>}
      <button className="btn primary" onClick={onEdit}><Icon name="edit" size={15} />Edit</button>
    </>}>
      <div className="grid g3" style={{ marginBottom: 14 }}>
        <div className="mini-stat"><div className="l">Per month</div><div className="v mono">{sub.billing ? fmtMoney(sub.monthly) : "—"}</div></div>
        <div className="mini-stat"><div className="l">Per year</div><div className="v mono">{sub.billing ? fmtMoney(sub.annual) : "—"}</div></div>
        <div className="mini-stat"><div className="l">Next renewal</div><div className="v">{sub.next_due ? `${fmtDay(sub.next_due)} (${relDays(daysUntil(sub.next_due))})` : "—"}</div></div>
      </div>
      {!sub.billing && sub.status !== "trial" && <p className="small muted" style={{ marginTop: -6 }}>{statusLabel[sub.status]} plans are not counted in your totals.</p>}

      {t && (
        <div className={`banner ${t.cancelled ? "info" : "proto"}`} style={{ marginBottom: 14 }}>
          <Icon name="info" />
          <div className="b-text" style={{ flex: 1 }}>
            <b>Free trial{t.cancelled ? " (cancelled by you)" : ""}</b><br />
            {t.start ? `Started ${fmtDay(t.start)} · ` : ""}ends {fmtDay(t.end)} ({relDays(daysUntil(t.end))}).{" "}
            First payment: {t.first_charge_date ? fmtDay(t.first_charge_date) : "not known"}; expected amount: {t.expected_price ? fmtMoney(t.expected_price) : fmtMoney(sub.current_price) + " (plan price)"}.{" "}
            {t.auto_converts === "yes" ? "You noted that it turns into a paid plan automatically." : t.auto_converts === "no" ? "You noted that it does not renew by itself." : "Whether it turns into a paid plan by itself is not known; check with the service."}
            {method && <> Payment method: {method.nickname}.</>}
            {!t.cancelled && sub.status === "trial" && <div style={{ marginTop: 8 }}><button className="btn sm" onClick={() => update({ trial: { ...t, cancelled: true }, status: "cancelled" }, "Trial marked as cancelled.")}>I cancelled this trial</button></div>}
          </div>
        </div>
      )}

      <div className="kv" style={{ marginBottom: 14 }}>
        <div className="k">Website</div><div className="v">{sub.url ? <span className="selectable">{sub.url}</span> : sub.domain || <span className="muted">—</span>}</div>
        <div className="k">Accounts</div><div className="v">{accounts.length ? accounts.map((l) => `${l.title}${l.display_name ? ` (${l.display_name})` : ""} · ${l.username || l.email || l.domain}`).join("; ") : <span className="muted">None linked. Link an account from its page in Password Vault.</span>}</div>
        <div className="k">Payment method</div><div className="v">{method ? `${method.nickname}${method.last4 ? ` ·••• ${method.last4}` : ""}` : <span className="muted">—</span>}</div>
        <div className="k">First billing date</div><div className="v">{fmtDay(sub.anchor_date)}{sub.start_date ? ` · customer since ${fmtDay(sub.start_date)}` : ""}</div>
        {sub.next_due_override && <><div className="k">Next date (manual)</div><div className="v">{fmtDay(sub.next_due_override)}</div></>}
        {sub.cancel_url && <><div className="k">How to cancel</div><div className="v selectable">{sub.cancel_url}</div></>}
        {sub.description && <><div className="k">Description</div><div className="v">{sub.description}</div></>}
        {sub.notes && <><div className="k">Notes</div><div className="v selectable" style={{ whiteSpace: "pre-wrap" }}>{sub.notes}</div></>}
      </div>

      <h3>Price history</h3>
      {future.length > 0 && <p className="small" style={{ color: "var(--warn)" }}>A price change takes effect on {fmtDay(future[0].effective_date)}. Totals use the current price until then.</p>}
      <table className="table compact">
        <thead><tr><th>From</th><th>Price</th><th>Frequency</th><th>Change</th><th>Monthly impact</th><th>Yearly impact</th></tr></thead>
        <tbody>
          {history.map((h, i) => {
            const prev = history[i - 1];
            const same = prev && prev.price.currency === h.price.currency;
            const diff = (a: { minor: number; currency: string }, b: { minor: number; currency: string }) => ({ minor: a.minor - b.minor, currency: a.currency });
            const signed = (m: { minor: number; currency: string }) => (m.minor > 0 ? "+" : "") + fmtMoney(m);
            return (
              <tr key={i}>
                <td>{fmtDay(h.effective_date)}{h.effective_date > todayDay && <span className="tag partial" style={{ marginLeft: 6 }}>upcoming</span>}</td>
                <td className="mono">{fmtMoney(h.price)}</td>
                <td>{fmtInterval(h.interval)}</td>
                <td className="mono">{!prev ? <span className="muted">first price</span> : same ? signed(diff(h.price, prev.price)) : <span className="muted">currency changed</span>}</td>
                <td className="mono">{prev && same ? signed(diff(monthlyEq(h.price, h.interval), monthlyEq(prev.price, prev.interval))) : "—"}</td>
                <td className="mono">{prev && same ? signed(diff(annualEq(h.price, h.interval), annualEq(prev.price, prev.interval))) : "—"}</td>
              </tr>
            );
          })}
        </tbody>
      </table>

      <div className="row" style={{ justifyContent: "space-between", marginTop: 18 }}>
        <h3 style={{ margin: 0 }}>Payments</h3>
        <div className="row" style={{ gap: 6 }}>
          {sub.next_due && sub.billing && !payments.some((p) => p.expected_date === sub.next_due) && <button className="btn sm" onClick={recordExpected}><Icon name="plus" size={14} />Add expected payment for {fmtDay(sub.next_due)}</button>}
          <button className="btn sm ghost" onClick={() => { onClose(); openPayments(); }}>All payments<Icon name="arrow" size={14} /></button>
        </div>
      </div>
      {payments.length === 0 ? <p className="muted small">No payments recorded for this subscription.</p> : (
        <table className="table compact">
          <tbody>
            {[...payments].sort((a, b) => (b.paid_date ?? b.expected_date ?? "").localeCompare(a.paid_date ?? a.expected_date ?? "")).slice(0, 8).map((p) => (
              <tr key={p.id}><td>{fmtDay(p.paid_date ?? p.expected_date)}</td><td className="mono">{fmtMoney(p.amount)}</td><td><PayStatusTag s={p.status} /></td></tr>
            ))}
          </tbody>
        </table>
      )}

      <h3 style={{ marginTop: 18 }}>Status history</h3>
      <div className="small muted">{sub.status_history.map((h, i) => <span key={i}>{i > 0 && " → "}{statusLabel[h.status]} ({fmtDate(h.at)})</span>)}</div>

      {confirmCancel && (
        <Modal title={`Mark “${sub.name}” as cancelled?`} sub="This only updates your records. Cancel the plan with the service itself too. The price and status history is kept." onClose={() => setConfirmCancel(false)} foot={<>
          <button className="btn ghost" onClick={() => setConfirmCancel(false)}>Back</button>
          <button className="btn primary" onClick={async () => { setConfirmCancel(false); await update({ status: "cancelled" }, "Marked as cancelled."); }}>Mark as cancelled</button>
        </>}><span /></Modal>
      )}
      {confirmDel && (
        <Modal title={`Delete “${sub.name}”?`} sub="The subscription and its price history are removed. Recorded payments are kept (no longer linked), and a linked account loses this link. Older backups may still contain it." onClose={() => setConfirmDel(false)} foot={<>
          <button className="btn ghost" onClick={() => setConfirmDel(false)}>Cancel</button>
          <button className="btn danger" onClick={async () => {
            try { await api.deleteSubscription(sub.id); toast("Subscription deleted.", "ok"); setConfirmDel(false); onClose(); await onChanged(); } catch (e) { toast(errText(e), "bad"); }
          }}>Delete</button>
        </>}><span /></Modal>
      )}
    </Modal>
  );
}

/** Back from a stored subscription to the editable input. */
function inputOf(s: SubscriptionView): SubscriptionInput {
  return {
    name: s.name, url: s.url, domain: s.domain, category: s.category, description: s.description, price: s.price, interval: s.interval,
    anchor_date: s.anchor_date, start_date: s.start_date, next_due_override: s.next_due_override, trial: s.trial, status: s.status,
    payment_method_id: s.payment_method_id, cancel_url: s.cancel_url, notes: s.notes, change_effective_date: null,
  };
}

// ------------------------------------------------------------------ editor

function SubscriptionEditor({ initial, methods, onClose, onSaved }: {
  initial: SubscriptionView | null; methods: PaymentMethod[]; onClose: () => void; onSaved: (id: string) => void;
}) {
  const base: SubscriptionInput = initial ? inputOf(initial) : {
    name: "", url: "", domain: "", category: "", description: "", price: null, interval: { unit: "month", count: 1 }, anchor_date: today(),
    start_date: null, next_due_override: null, trial: null, status: null, payment_method_id: null, cancel_url: "", notes: "", change_effective_date: null,
  };
  const [f, setF] = useState<SubscriptionInput>(base);
  const [price, setPrice] = useState<AmountDraft>(draftOf(initial?.price));
  const [trialPrice, setTrialPrice] = useState<AmountDraft>(draftOf(initial?.trial?.expected_price, initial?.price.currency));
  const [hasTrial, setHasTrial] = useState(!!initial?.trial);
  const [effective, setEffective] = useState<string | null>(today());
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const toast = useToast();
  const set = <K extends keyof SubscriptionInput>(k: K, v: SubscriptionInput[K]) => setF((x) => ({ ...x, [k]: v }));
  const trial: Trial = f.trial ?? { start: today(), end: today(), first_charge_date: null, expected_price: null, auto_converts: "unknown", cancelled: false };
  const setTrial = (p: Partial<Trial>) => set("trial", { ...trial, ...p });
  const priceChanged = !!initial && (amountKey(price) !== amountKey(draftOf(initial.price)) || f.interval?.unit !== initial.interval.unit || f.interval?.count !== initial.interval.count);

  const save = async () => {
    setErr(""); setBusy(true);
    try {
      const p = await parseDraft(price, "Price");
      if (!p) throw new Error("Enter the price.");
      const input: SubscriptionInput = {
        ...f, price: p,
        trial: hasTrial ? { ...trial, expected_price: await parseDraft(trialPrice, "Expected price after the trial") } : null,
        status: f.status ?? (hasTrial ? "trial" : "active"),
        change_effective_date: priceChanged ? effective : null,
      };
      const id = await api.saveSubscription(initial?.id ?? null, input);
      toast(initial ? "Subscription updated." : "Subscription saved.", "ok");
      onSaved(id);
    } catch (e) { setErr(errText(e instanceof Error ? e.message : e)); setBusy(false); }
  };

  return (
    <Modal wide title={initial ? `Edit ${initial.name}` : "Add subscription"} sub="Saved encrypted in your vault. Never enter a full card number or security code." onClose={onClose} foot={<>
      <button className="btn ghost" onClick={onClose}>Cancel</button>
      <button className="btn primary" onClick={save} disabled={busy || !f.name.trim() || !price.text.trim()}>Save</button>
    </>}>
      <div className="grid g2">
        <Field label="Service"><input className="input" autoFocus value={f.name} onChange={(e) => set("name", e.target.value)} placeholder="e.g. Music streaming" /></Field>
        <Field label="Category"><input className="input" value={f.category} onChange={(e) => set("category", e.target.value)} placeholder="Entertainment, Software, Utilities…" /></Field>
        <Field label="Price" hint={initial && scheduled(initial) ? `Scheduled price; ${fmtMoney(initial.current_price)} applies until then.` : undefined}><AmountInput value={price} onChange={setPrice} /></Field>
        <Field label="Billing frequency"><IntervalInput value={f.interval ?? { unit: "month", count: 1 }} onChange={(v) => set("interval", v)} /></Field>
      </div>
      {priceChanged && (
        <div className="banner info" style={{ margin: "10px 0" }}><Icon name="info" /><div className="b-text" style={{ flex: 1 }}>
          The price or frequency changes. The old price stays in the history.
          <div className="row" style={{ marginTop: 6 }}><span className="small">New price applies from</span><div style={{ width: 180 }}><DayInput value={effective} onChange={setEffective} /></div></div>
        </div></div>
      )}
      <div className="grid g3" style={{ marginTop: 10 }}>
        <Field label="First billing date" hint="Renewals are counted from this date (month ends are kept)."><DayInput value={f.anchor_date} onChange={(v) => set("anchor_date", v)} /></Field>
        <Field label="Customer since (optional)"><DayInput value={f.start_date} onChange={(v) => set("start_date", v)} /></Field>
        <Field label="Next date override (optional)" hint="Only if the service's real date differs."><DayInput value={f.next_due_override} onChange={(v) => set("next_due_override", v)} /></Field>
      </div>
      <div className="grid g2" style={{ marginTop: 10 }}>
        <Field label="Status">
          <select className="select" value={f.status ?? (hasTrial ? "trial" : "active")} onChange={(e) => set("status", e.target.value as SubscriptionStatus)}>
            {STATUSES.map((s) => <option key={s} value={s}>{statusLabel[s]}</option>)}
          </select>
        </Field>
        <Field label="Payment method">
          <select className="select" value={f.payment_method_id ?? ""} onChange={(e) => set("payment_method_id", e.target.value || null)}>
            <option value="">—</option>{methods.map((m) => <option key={m.id} value={m.id}>{m.nickname}{m.last4 ? ` ·••• ${m.last4}` : ""}</option>)}
          </select>
        </Field>
      </div>

      <div className="divider" />
      <label className="check"><input type="checkbox" checked={hasTrial} onChange={(e) => {
        setHasTrial(e.target.checked);
        if (e.target.checked && !f.status) set("status", "trial");
        // No trial any more: a "trial" status would make the plan neither billed nor a trial.
        if (!e.target.checked && f.status === "trial") set("status", initial && initial.status !== "trial" ? initial.status : "active");
      }} />This is (or started as) a free trial</label>
      {hasTrial && (
        <div className="grid g3" style={{ marginTop: 10 }}>
          <Field label="Trial start"><DayInput value={trial.start} onChange={(v) => setTrial({ start: v })} /></Field>
          <Field label="Trial end"><DayInput value={trial.end} onChange={(v) => v && setTrial({ end: v })} /></Field>
          <Field label="First payment date" hint="Leave empty if you don't know it."><DayInput value={trial.first_charge_date} onChange={(v) => setTrial({ first_charge_date: v })} /></Field>
          <Field label="Expected amount after the trial" hint="Empty = the plan price."><AmountInput value={trialPrice} onChange={setTrialPrice} /></Field>
          <Field label="Turns into a paid plan by itself?">
            <select className="select" value={trial.auto_converts} onChange={(e) => setTrial({ auto_converts: e.target.value as Trial["auto_converts"] })}>
              <option value="unknown">I don't know</option><option value="yes">Yes</option><option value="no">No</option>
            </select>
          </Field>
          <Field label="Cancelled during the trial"><label className="check"><input type="checkbox" checked={trial.cancelled} onChange={(e) => setTrial({ cancelled: e.target.checked })} />I cancelled it</label></Field>
        </div>
      )}

      <div className="divider" />
      <div className="grid g2">
        <Field label="Website"><input className="input" value={f.url} onChange={(e) => set("url", e.target.value)} placeholder="https://…" /></Field>
        <Field label="Cancellation page or instructions"><input className="input" value={f.cancel_url} onChange={(e) => set("cancel_url", e.target.value)} /></Field>
      </div>
      <div className="grid g2" style={{ marginTop: 10 }}>
        <Field label="Description"><textarea className="textarea" rows={2} value={f.description} onChange={(e) => set("description", e.target.value)} /></Field>
        <Field label="Notes"><textarea className="textarea" rows={2} value={f.notes} onChange={(e) => set("notes", e.target.value)} /></Field>
      </div>
      {err && <p className="error">{err}</p>}
    </Modal>
  );
}

/** A recorded price change has not taken effect yet. */
const scheduled = (s: SubscriptionView) => s.price.minor !== s.current_price.minor || s.price.currency !== s.current_price.currency
  || s.interval.unit !== s.current_interval.unit || s.interval.count !== s.current_interval.count;

const amountKey = (d: AmountDraft) => `${d.text.trim().replace(",", ".")}|${d.currency}`;
