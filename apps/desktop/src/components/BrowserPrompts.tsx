// Approvals the browser extension asks for (pairing, first fill on a site)
// and suggestions it sends (new account / changed password). Nothing is
// saved or filled without a click here (decisions D4, D6).
import { useCallback, useEffect, useState } from "react";
import { addDays, api, CURRENCIES, errText, today, type BrowserPrompt, type BrowserSuggestion, type SubDraft } from "../api";
import { Field, Icon, Modal, useToast } from "./ui";

export function BrowserPrompts() {
  const [prompts, setPrompts] = useState<BrowserPrompt[]>([]);
  const [suggestions, setSuggestions] = useState<BrowserSuggestion[]>([]);
  const [drafts, setDrafts] = useState<SubDraft[]>([]);
  const [reviewing, setReviewing] = useState(false);
  const toast = useToast();

  const loadPrompts = useCallback(() => { api.browserPrompts().then(setPrompts).catch(() => setPrompts([])); }, []);
  const loadSuggestions = useCallback(() => {
    api.browserSuggestions().then(setSuggestions).catch(() => setSuggestions([]));
    api.browserSubscriptionDrafts().then(setDrafts).catch(() => setDrafts([]));
  }, []);
  useEffect(() => {
    loadPrompts(); loadSuggestions();
    const a = api.onBrowserPrompt(loadPrompts);
    const b = api.onBrowserSuggestion(() => { loadSuggestions(); });
    return () => { a.then((f) => f()); b.then((f) => f()); };
  }, [loadPrompts, loadSuggestions]);

  const answer = async (p: BrowserPrompt, allow: boolean) => {
    try { await api.browserAnswer(p.id, allow); } catch (e) { toast(errText(e), "bad"); }
    setPrompts((x) => x.filter((y) => y.id !== p.id));
  };

  const top = prompts[0];
  return (
    <>
      {suggestions.length + drafts.length > 0 && !reviewing && (
        <div className="banner info" style={{ marginBottom: 14, cursor: "pointer" }} onClick={() => setReviewing(true)}>
          <Icon name="globe" />
          <div className="b-text" style={{ flex: 1 }}><b>{suggestions.length + drafts.length} suggestion{suggestions.length + drafts.length === 1 ? "" : "s"} from your browser</b> · review before anything is saved.</div>
          <Icon name="arrow" />
        </div>
      )}
      {reviewing && <SuggestionsDialog list={suggestions} drafts={drafts} onChanged={loadSuggestions} onClose={() => setReviewing(false)} />}
      {top && top.kind === "pair" && (
        <Modal title={`Connect ${top.browser} to DuoVerrou?`} sub="A browser extension asks to connect to this vault." onClose={() => answer(top, false)} foot={<>
          <button className="btn ghost" onClick={() => answer(top, false)}>Refuse</button>
          <button className="btn primary" onClick={() => answer(top, true)}>The codes match: connect</button>
        </>}>
          <p>Check that the browser shows exactly this code:</p>
          <div className="pair-code">{top.code.slice(0, 3)} {top.code.slice(3)}</div>
          <p className="small muted">If the codes differ, or you did not start this, refuse. A connected browser can ask to fill passwords on the sites you visit; each first fill after unlocking still needs your approval here.</p>
        </Modal>
      )}
      {top && top.kind === "fill" && (
        <Modal title="Fill a password in your browser?" onClose={() => answer(top, false)} foot={<>
          <button className="btn ghost" onClick={() => answer(top, false)}>Refuse</button>
          <button className="btn primary" onClick={() => answer(top, true)}>Allow</button>
        </>}>
          <div className="kv">
            <div className="k">Website</div><div className="v mono">{top.site}</div>
            <div className="k">Account</div><div className="v">{top.account}</div>
          </div>
          <p className="small muted" style={{ marginTop: 12 }}>Asked once per site after unlocking, and every time for critical accounts. Only this site's exact address is accepted; the page is never submitted for you.</p>
        </Modal>
      )}
    </>
  );
}

function SuggestionsDialog({ list, drafts, onChanged, onClose }: { list: BrowserSuggestion[]; drafts: SubDraft[]; onChanged: () => void; onClose: () => void }) {
  const toast = useToast();
  useEffect(() => { if (list.length + drafts.length === 0) onClose(); }, [list.length, drafts.length, onClose]);
  return (
    <Modal wide title="Suggestions from your browser" sub="Passwords seen when you signed up or changed a password. Nothing is saved until you choose." onClose={onClose} foot={<button className="btn ghost" onClick={onClose}>Close</button>}>
      <div className="list">
        {list.map((s) => <SuggestionRow key={s.id} s={s} onDone={(msg) => { if (msg) toast(msg, "ok"); onChanged(); }} />)}
        {drafts.map((d) => <DraftRow key={d.id} d={d} onDone={(msg) => { if (msg) toast(msg, "ok"); onChanged(); }} />)}
      </div>
    </Modal>
  );
}

function SuggestionRow({ s, onDone }: { s: BrowserSuggestion; onDone: (msg?: string) => void }) {
  const [title, setTitle] = useState(s.site);
  // A changed password goes to an existing account only if the user picks it.
  const [target, setTarget] = useState<string>(s.mode === "change" && s.matches.length === 1 ? s.matches[0].id : "");
  const [err, setErr] = useState("");
  const save = async () => {
    setErr("");
    try {
      await api.browserSaveSuggestion(s.id, target || null, title);
      onDone(target ? "Password updated. The old one is kept in its history." : "Account saved.");
    } catch (e) { setErr(errText(e)); }
  };
  return (
    <div className="list-row" style={{ alignItems: "flex-start", flexDirection: "column", gap: 8 }}>
      <div><b>{s.mode === "new" ? "New account" : "Changed password"}</b> on <span className="mono">{s.site}</span>{s.username && <> · {s.username}</>}</div>
      <div className="grid g2" style={{ width: "100%" }}>
        <Field label="Save as">
          <select className="select" value={target} onChange={(e) => setTarget(e.target.value)}>
            <option value="">A new account</option>
            {s.matches.map((m) => <option key={m.id} value={m.id}>New password for {m.title}{m.label ? ` (${m.label})` : ""} · {m.username}</option>)}
          </select>
        </Field>
        {!target && <Field label="Name"><input className="input" value={title} onChange={(e) => setTitle(e.target.value)} /></Field>}
      </div>
      {err && <p className="error">{err}</p>}
      <div className="row" style={{ gap: 6 }}>
        <button className="btn sm primary" onClick={save}><Icon name="check" size={14} />Save</button>
        <button className="btn sm ghost" onClick={async () => { await api.browserDismissSuggestion(s.id); onDone(); }}>Dismiss</button>
      </div>
    </div>
  );
}

/** A subscription the user picked out on a web page. Saved only from here,
 *  after review; a free trial never assumes a first payment date. */
function DraftRow({ d, onDone }: { d: SubDraft; onDone: (msg?: string) => void }) {
  const [name, setName] = useState(d.name || d.site);
  const [amount, setAmount] = useState(d.amount);
  const [currency, setCurrency] = useState(CURRENCIES.includes(d.currency) ? d.currency : "EUR");
  const [unit, setUnit] = useState<SubDraft["unit"]>(d.unit);
  const [trialDays, setTrialDays] = useState(d.trial_days ? String(d.trial_days) : "");
  const [err, setErr] = useState("");
  const save = async () => {
    setErr("");
    try {
      const price = await api.parseAmount(amount, currency);
      const t = today();
      const days = trialDays.trim() ? Math.max(1, Math.min(366, Math.trunc(Number(trialDays)) || 0)) : 0;
      await api.saveSubscription(null, {
        name, url: "", domain: d.site, category: "", description: "", price, interval: { unit, count: d.count || 1 },
        anchor_date: days ? addDays(t, days) : t, start_date: t, next_due_override: null,
        trial: days ? { start: t, end: addDays(t, days), first_charge_date: null, expected_price: price, auto_converts: "unknown", cancelled: false } : null,
        status: days ? "trial" : "active", payment_method_id: null, cancel_url: "", notes: "", change_effective_date: null,
      });
      await api.browserDismissSuggestion(d.id);
      onDone("Subscription added. Check its dates in Subscriptions.");
    } catch (e) { setErr(errText(e)); }
  };
  return (
    <div className="list-row" style={{ alignItems: "flex-start", flexDirection: "column", gap: 8 }}>
      <div><b>Possible subscription</b> on <span className="mono">{d.site}</span></div>
      <div className="grid g3" style={{ width: "100%" }}>
        <Field label="Service"><input className="input" value={name} onChange={(e) => setName(e.target.value)} /></Field>
        <Field label="Price">
          <div className="row" style={{ gap: 6 }}>
            <input className="input mono" value={amount} onChange={(e) => setAmount(e.target.value)} />
            <select className="select" style={{ width: 90 }} value={currency} onChange={(e) => setCurrency(e.target.value)}>{CURRENCIES.map((c) => <option key={c}>{c}</option>)}</select>
          </div>
        </Field>
        <Field label="Every">
          <select className="select" value={unit} onChange={(e) => setUnit(e.target.value as SubDraft["unit"])}><option value="week">Week</option><option value="month">Month</option><option value="year">Year</option></select>
        </Field>
        <Field label="Free trial (days)" hint="Empty if none."><input className="input" value={trialDays} onChange={(e) => setTrialDays(e.target.value)} /></Field>
      </div>
      {err && <p className="error">{err}</p>}
      <div className="row" style={{ gap: 6 }}>
        <button className="btn sm primary" onClick={save} disabled={!name.trim() || !amount.trim()}><Icon name="check" size={14} />Add subscription</button>
        <button className="btn sm ghost" onClick={async () => { await api.browserDismissSuggestion(d.id); onDone(); }}>Dismiss</button>
      </div>
    </div>
  );
}
