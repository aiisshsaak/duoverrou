// Shared pieces for subscriptions, payments and payment methods.
// Amounts are exact integers (minor units); nothing here uses floating point
// for money.
import { useEffect, useState } from "react";
import { api, CURRENCIES, amountText, type Interval, type Money, type PaymentStatus, type SubscriptionStatus, statusLabel, paymentStatusLabel } from "../api";

// ------------------------------------------------------------------ exact period equivalents (mirror of core finance.rs)

/** a * num / den rounded half-to-even, exact (BigInt). */
function mulDivHalfEven(a: number, num: bigint, den: bigint): number {
  const n = BigInt(a) * num;
  let q = n / den;
  let r = n % den;
  if (r < 0n) { r += den; q -= 1n; } // floor division
  const twice = 2n * r;
  if (twice > den || (twice === den && q % 2n !== 0n)) q += 1n;
  return Number(q);
}

/** Monthly equivalent (Gregorian average month), as the backend computes it. */
export function monthlyEq(price: Money, i: Interval): Money {
  const c = BigInt(i.count);
  const minor = {
    day: () => mulDivHalfEven(price.minor, 146_097n, 4800n * c),
    week: () => mulDivHalfEven(price.minor, 146_097n, 33_600n * c),
    month: () => mulDivHalfEven(price.minor, 1n, c),
    year: () => mulDivHalfEven(price.minor, 1n, 12n * c),
  }[i.unit]();
  return { minor, currency: price.currency };
}

/** Yearly equivalent (Gregorian average year). */
export function annualEq(price: Money, i: Interval): Money {
  const c = BigInt(i.count);
  const minor = {
    day: () => mulDivHalfEven(price.minor, 146_097n, 400n * c),
    week: () => mulDivHalfEven(price.minor, 146_097n, 2800n * c),
    month: () => mulDivHalfEven(price.minor, 12n, c),
    year: () => mulDivHalfEven(price.minor, 1n, c),
  }[i.unit]();
  return { minor, currency: price.currency };
}

// ------------------------------------------------------------------ inputs

/** Amount typed as text + currency. The text is parsed exactly by the backend on save. */
export interface AmountDraft { text: string; currency: string }
export const draftOf = (m: Money | null | undefined, fallbackCurrency = "EUR"): AmountDraft => ({ text: amountText(m), currency: m?.currency ?? fallbackCurrency });

/** Exact parse through the backend; null for an empty box. Throws a readable message. */
export async function parseDraft(d: AmountDraft, what: string): Promise<Money | null> {
  if (!d.text.trim()) return null;
  try { return await api.parseAmount(d.text, d.currency); } catch (e) { throw new Error(`${what}: ${String(e)}`); }
}

export function AmountInput({ value, onChange, placeholder }: { value: AmountDraft; onChange: (v: AmountDraft) => void; placeholder?: string }) {
  const [err, setErr] = useState("");
  // Live check while typing (same exact parser as on save).
  useEffect(() => {
    if (!value.text.trim()) { setErr(""); return; }
    const t = setTimeout(() => api.parseAmount(value.text, value.currency).then(() => setErr("")).catch((e) => setErr(String(e))), 300);
    return () => clearTimeout(t);
  }, [value.text, value.currency]);
  const opts = CURRENCIES.includes(value.currency) ? CURRENCIES : [value.currency, ...CURRENCIES];
  return (
    <div className="col" style={{ gap: 4 }}>
      <div className="row" style={{ gap: 6 }}>
        <input className="input mono" inputMode="decimal" value={value.text} placeholder={placeholder ?? "0.00"} onChange={(e) => onChange({ ...value, text: e.target.value })} />
        <select className="select" style={{ width: 96 }} value={value.currency} onChange={(e) => onChange({ ...value, currency: e.target.value })}>
          {opts.map((c) => <option key={c} value={c}>{c}</option>)}
        </select>
      </div>
      {err && <div className="small" style={{ color: "var(--bad)" }}>{err}</div>}
    </div>
  );
}

export const INTERVAL_PRESETS: { label: string; v: Interval }[] = [
  { label: "Weekly", v: { unit: "week", count: 1 } },
  { label: "Monthly", v: { unit: "month", count: 1 } },
  { label: "Quarterly", v: { unit: "month", count: 3 } },
  { label: "Every 6 months", v: { unit: "month", count: 6 } },
  { label: "Yearly", v: { unit: "year", count: 1 } },
];

export function IntervalInput({ value, onChange }: { value: Interval; onChange: (v: Interval) => void }) {
  const preset = INTERVAL_PRESETS.find((p) => p.v.unit === value.unit && p.v.count === value.count);
  const [custom, setCustom] = useState(!preset);
  return (
    <div className="row" style={{ gap: 6 }}>
      <select className="select" value={custom ? "custom" : preset?.label} onChange={(e) => {
        const p = INTERVAL_PRESETS.find((x) => x.label === e.target.value);
        if (p) { setCustom(false); onChange(p.v); } else setCustom(true);
      }}>
        {INTERVAL_PRESETS.map((p) => <option key={p.label}>{p.label}</option>)}
        <option value="custom">Custom…</option>
      </select>
      {custom && <>
        <span className="small muted">every</span>
        <input className="input" type="number" min={1} max={999} style={{ width: 80 }} value={value.count} onChange={(e) => onChange({ ...value, count: Math.max(1, Math.min(999, Math.trunc(+e.target.value) || 1)) })} />
        <select className="select" style={{ width: 110 }} value={value.unit} onChange={(e) => onChange({ ...value, unit: e.target.value as Interval["unit"] })}>
          <option value="day">days</option><option value="week">weeks</option><option value="month">months</option><option value="year">years</option>
        </select>
      </>}
    </div>
  );
}

/** <input type="date"> that speaks "YYYY-MM-DD" | null. */
export function DayInput({ value, onChange }: { value: string | null; onChange: (v: string | null) => void }) {
  return <input className="input" type="date" min="1970-01-01" max="9999-12-31" value={value ?? ""} onChange={(e) => onChange(e.target.value || null)} />;
}

// ------------------------------------------------------------------ tags

const SUB_TONE: Record<SubscriptionStatus, string> = { active: "live", trial: "partial", paused: "neutral", cancelled: "neutral", expired: "neutral", payment_failed: "bad" };
export function SubStatusTag({ s }: { s: SubscriptionStatus }) {
  return <span className={`tag ${SUB_TONE[s]}`}>{statusLabel[s]}</span>;
}
const PAY_TONE: Record<PaymentStatus, string> = { expected: "partial", paid: "live", failed: "bad", refunded: "neutral", cancelled: "neutral" };
export function PayStatusTag({ s }: { s: PaymentStatus }) {
  return <span className={`tag ${PAY_TONE[s]}`}>{paymentStatusLabel[s]}</span>;
}

/** "in 3 days", "today", "2 days ago". */
export function relDays(n: number): string {
  if (n === 0) return "today";
  if (n === 1) return "tomorrow";
  if (n === -1) return "yesterday";
  return n > 0 ? `in ${n} days` : `${-n} days ago`;
}
