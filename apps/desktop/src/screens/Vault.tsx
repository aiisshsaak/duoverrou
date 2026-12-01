import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, errText, fmtAgo, fmtDate, type Classification, type EntryDetail, type EntryForm, type EntrySummary, type GeneratorOptions, type SubscriptionView } from "../api";
import { avatarColor, Field, Icon, Modal, PassphraseDialog, StrengthMeter, useToast } from "../components/ui";

type Filter = "all" | "favourites" | "leaked" | "weak" | "reused" | "duplicates" | "critical";

/** Same site and same login identity: probably saved twice. Several
 *  different accounts on one site are normal and not flagged. */
function duplicateIds(entries: EntrySummary[]): Set<string> {
  const seen = new Map<string, string[]>();
  for (const e of entries) {
    const who = (e.username || e.email).trim().toLowerCase();
    if (!e.domain || !who) continue;
    const k = `${e.domain.toLowerCase()}|${who}`;
    seen.set(k, [...(seen.get(k) ?? []), e.id]);
  }
  return new Set([...seen.values()].filter((v) => v.length > 1).flat());
}

export function VaultScreen() {
  const [entries, setEntries] = useState<EntrySummary[]>([]);
  const [q, setQ] = useState("");
  const [cat, setCat] = useState<string>("All");
  const [filter, setFilter] = useState<Filter>("all");
  const [sel, setSel] = useState<string | null>(null);
  const [editing, setEditing] = useState<EntryDetail | "new" | null>(null);
  const [leaked, setLeaked] = useState<Record<string, number>>({});
  const toast = useToast();

  const load = useCallback(async () => {
    const list = await api.entries();
    setEntries(list);
    api.breachStatus().then((b) => setLeaked(Object.fromEntries(b.breached.map((x) => [x.id, x.count])))).catch(() => {});
    setSel((s) => (s && list.some((e) => e.id === s) ? s : list[0]?.id ?? null));
  }, []);
  useEffect(() => { load().catch(() => {}); const u = api.onBreachesChecked(() => { load().catch(() => {}); }); return () => { u.then((f) => f()); }; }, [load]);

  const cats = useMemo(() => ["All", ...Array.from(new Set(entries.map((e) => e.category).filter(Boolean))).sort()], [entries]);
  const dups = useMemo(() => duplicateIds(entries), [entries]);
  const shown = entries.filter((e) => {
    const s = q.toLowerCase();
    if (s && ![e.title, e.domain, e.username, e.email, e.display_name, ...e.tags].some((x) => x.toLowerCase().includes(s))) return false;
    if (cat !== "All" && e.category !== cat) return false;
    if (filter === "favourites") return e.favourite;
    if (filter === "duplicates") return dups.has(e.id);
    if (filter === "leaked") return e.id in leaked;
    if (filter === "weak") return e.weak;
    if (filter === "reused") return e.reused;
    if (filter === "critical") return e.classification === "critical";
    return true;
  });

  return (
    <div className="page" style={{ maxWidth: 1400 }}>
      <div className="page-head">
        <div><h1>Password Vault</h1><p>{entries.length} account{entries.length === 1 ? "" : "s"} · every record is individually encrypted with XChaCha20-Poly1305.</p></div>
        <div className="actions"><button className="btn primary" onClick={() => setEditing("new")}><Icon name="plus" size={16} />Add account</button></div>
      </div>

      {entries.length === 0 ? (
        <EmptyVault onAdd={() => setEditing("new")} onSamples={async () => { try { const n = await api.loadSamples(); toast(`${n} synthetic demo accounts added.`, "ok"); load(); } catch (e) { toast(errText(e), "bad"); } }} />
      ) : (
        <div className="vault-layout">
          <div className="card" style={{ padding: 12 }}>
            <div className="row" style={{ position: "relative", marginBottom: 10 }}>
              <span style={{ position: "absolute", left: 11, top: 10 }} className="muted"><Icon name="search" size={16} /></span>
              <input className="input" style={{ paddingLeft: 34 }} placeholder="Search accounts, domains, emails" value={q} onChange={(e) => setQ(e.target.value)} />
            </div>
            <div className="chips" style={{ marginBottom: 8 }}>
              {(["all", "favourites", "leaked", "weak", "reused", "duplicates", "critical"] as Filter[])
                .filter((f) => (f !== "leaked" || Object.keys(leaked).length > 0) && (f !== "duplicates" || dups.size > 0) && (f !== "favourites" || entries.some((e) => e.favourite)))
                .map((f) => (
                <button key={f} className={`chip ${filter === f ? "on" : ""}`} onClick={() => setFilter(f)}>
                  {f === "all" ? "All" : f === "favourites" ? "★ Favourites" : f === "duplicates" ? `Duplicates (${dups.size})` : f === "leaked" ? `Leaked (${Object.keys(leaked).length})` : f === "weak" ? `Weak (${entries.filter((e) => e.weak).length})` : f === "reused" ? `Reused (${entries.filter((e) => e.reused).length})` : "Critical"}
                </button>
              ))}
            </div>
            <select className="select" value={cat} onChange={(e) => setCat(e.target.value)} style={{ marginBottom: 6 }}>
              {cats.map((c) => <option key={c} value={c}>{c === "All" ? "All categories" : c}</option>)}
            </select>
            <div className="entry-list">
              {shown.map((e) => (
                <div key={e.id} className={`entry-item ${sel === e.id ? "active" : ""}`} onClick={() => setSel(e.id)}>
                  <div className="avatar" style={{ color: avatarColor(e.title) }}>{e.title.charAt(0).toUpperCase()}</div>
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div className="entry-title">{e.favourite && <span className="fav"><Icon name="star" size={12} /> </span>}{e.title}{e.display_name && <span className="muted"> · {e.display_name}</span>}</div>
                    <div className="entry-sub">{e.username || e.email || e.domain}</div>
                  </div>
                  {dups.has(e.id) && <span className="tag proto" title="Same site and same username/email as another entry">Duplicate?</span>}
                  {e.id in leaked && <span className="tag bad">Leaked</span>}
                  {e.weak && <span className="tag bad">Weak</span>}
                  {e.reused && <span className="tag bad">Reused</span>}
                </div>
              ))}
              {shown.length === 0 && <p className="muted small" style={{ padding: 10 }}>No matching accounts.</p>}
            </div>
          </div>
          {sel ? <Detail key={sel} id={sel} leakedCount={leaked[sel]} summary={entries.find((e) => e.id === sel)} onEdit={setEditing} onDeleted={() => { setSel(null); load(); }} onChanged={() => { load().catch(() => {}); }} /> : <div />}
        </div>
      )}
      {editing && <EntryEditor initial={editing === "new" ? null : editing} onClose={() => setEditing(null)} onSaved={(id) => { setEditing(null); setSel(id); load(); }} />}
    </div>
  );
}

function EmptyVault({ onAdd, onSamples }: { onAdd: () => void; onSamples: () => void }) {
  return (
    <div className="card empty">
      <Icon name="vault" size={40} />
      <h3>Your vault is empty</h3>
      <p>Add your first account to get started.</p>
      <div className="row" style={{ justifyContent: "center", marginTop: 14 }}>
        <button className="btn primary" onClick={onAdd}><Icon name="plus" size={16} />Add account</button>
        {import.meta.env.DEV && <button className="btn" onClick={onSamples}>Load synthetic demo data (dev build)</button>}
      </div>
    </div>
  );
}

// ------------------------------------------------------------------ detail with timed reveal

function useReveal() {
  const [values, setValues] = useState<Record<string, string[]>>({});
  const [left, setLeft] = useState(0);
  const timer = useRef<number | undefined>(undefined);
  const hide = useCallback(() => { setValues({}); setLeft(0); window.clearInterval(timer.current); }, []);
  useEffect(() => {
    // Hide immediately when the window loses focus or is minimised.
    const onBlur = () => hide();
    window.addEventListener("blur", onBlur);
    document.addEventListener("visibilitychange", onBlur);
    return () => { window.removeEventListener("blur", onBlur); document.removeEventListener("visibilitychange", onBlur); hide(); };
  }, [hide]);
  const show = useCallback((field: string, v: string[], seconds: number) => {
    setValues((x) => ({ ...x, [field]: v }));
    setLeft(seconds);
    window.clearInterval(timer.current);
    timer.current = window.setInterval(() => setLeft((s) => { if (s <= 1) { hide(); return 0; } return s - 1; }), 1000);
  }, [hide]);
  return { values, left, show, hide };
}

function Detail({ id, summary, leakedCount, onEdit, onDeleted, onChanged }: { id: string; summary?: EntrySummary; leakedCount?: number; onEdit: (d: EntryDetail) => void; onDeleted: () => void; onChanged: () => void }) {
  const [d, setD] = useState<EntryDetail | null>(null);
  const [subName, setSubName] = useState("");
  const [reauthFor, setReauthFor] = useState<null | "password" | "recovery_codes" | "totp" | "history">(null);
  const [confirmDel, setConfirmDel] = useState(false);
  const [revealSecs, setRevealSecs] = useState(15);
  const reveal = useReveal();
  const toast = useToast();

  useEffect(() => { api.entry(id).then(setD).catch((e) => toast(errText(e), "bad")); api.getSettings().then((s) => setRevealSecs(s.reveal_seconds)); }, [id, toast]);
  useEffect(() => {
    if (!d?.subscription_id) { setSubName(""); return; }
    api.subscriptions().then((l) => setSubName(l.find((x) => x.id === d.subscription_id)?.name ?? "")).catch(() => {});
  }, [d?.subscription_id]);
  const toggleFavourite = async () => {
    if (!d) return;
    try {
      await api.updateEntry(d.id, { ...formOf(d), favourite: !d.favourite });
      setD({ ...d, favourite: !d.favourite });
      onChanged();
    } catch (e) { toast(errText(e), "bad"); }
  };

  const doReveal = async (field: "password" | "recovery_codes" | "totp" | "history", passphrase?: string) => {
    try {
      const v = await api.reveal(id, field, passphrase);
      reveal.show(field, v, revealSecs);
      setReauthFor(null);
    } catch (e) {
      if (String(e) === "REAUTH_REQUIRED") setReauthFor(field);
      else throw e;
    }
  };
  const tryReveal = (f: "password" | "recovery_codes" | "totp" | "history") => doReveal(f).catch((e) => toast(errText(e), "bad"));

  if (!d) return <div className="card" />;
  const shown = reveal.values;
  return (
    <div className="card" style={{ padding: 22 }}>
      <div className="row" style={{ marginBottom: 18 }}>
        <div className="avatar" style={{ width: 48, height: 48, fontSize: 20, color: avatarColor(d.title) }}>{d.title.charAt(0).toUpperCase()}</div>
        <div style={{ flex: 1, minWidth: 0 }}>
          <div style={{ fontSize: 18, fontWeight: 650 }}>{d.title}{d.display_name && <span className="muted" style={{ fontWeight: 400 }}> · {d.display_name}</span>}</div>
          <div className="muted small">{d.category || "Uncategorised"} · {d.classification} · updated {fmtAgo(d.modified_at)}</div>
        </div>
        <button className={`btn sm ${d.favourite ? "fav" : ""}`} onClick={toggleFavourite} title={d.favourite ? "Remove from favourites" : "Add to favourites"}><Icon name="star" size={15} /></button>
        <button className="btn sm" onClick={() => onEdit(d)}><Icon name="edit" size={15} />Edit</button>
        <button className="btn sm danger" onClick={() => setConfirmDel(true)}><Icon name="trash" size={15} /></button>
      </div>
      {leakedCount !== undefined && (
        <div className="banner bad" style={{ marginBottom: 12 }}><Icon name="warn" /><div className="b-text">
          <b>This password appears in known data breaches</b> ({leakedCount.toLocaleString()} time{leakedCount === 1 ? "" : "s"}). Attackers try these passwords first. Change it on the website now, then edit this account and generate a new one.
        </div></div>
      )}
      {(summary?.weak || summary?.reused || summary?.expired) && (
        <div className="banner bad" style={{ marginBottom: 16 }}><Icon name="warn" /><div className="b-text">
          {summary?.weak && "This password is weak. "}{summary?.reused && "This password is used by other accounts. "}{summary?.expired && "This password is past its renewal date. "}Edit the account and generate a new one.
        </div></div>
      )}
      <div className="kv">
        <div className="k">Website</div><div className="v row"><Icon name="globe" size={15} className="muted" />{d.domain || <span className="muted">—</span>}</div>
        {d.url && <><div className="k">Sign-in address</div><div className="v selectable">{d.url}</div></>}
        {d.related_domains.length > 0 && <><div className="k">Also used on</div><div className="v">{d.related_domains.join(", ")}</div></>}
        <div className="k">Username</div><div className="v selectable">{d.username || <span className="muted">—</span>}</div>
        <div className="k">Email</div><div className="v selectable">{d.email || <span className="muted">—</span>}</div>
        <div className="k">Password</div>
        <div className="v row">
          <span className="secret selectable" style={{ flex: 1 }}>{shown.password ? shown.password[0] : d.has_password ? "••••••••••••••" : "—"}</span>
          {d.has_password && (shown.password
            ? <button className="btn sm" onClick={reveal.hide}><Icon name="eyeOff" size={15} />Hide ({reveal.left}s)</button>
            : <button className="btn sm" onClick={() => tryReveal("password")} title="Be careful when sharing your screen"><Icon name="eye" size={15} />Reveal</button>)}
        </div>
        <div className="k">Strength</div><div className="v"><StrengthMeter bits={d.strength_bits} /></div>
        <div className="k">Two-factor</div>
        <div className="v row">{shown.totp ? <span className="selectable">{shown.totp[0]}</span> : d.has_totp ? <><span className="tag live">Configured</span><button className="btn sm ghost" onClick={() => tryReveal("totp")}>Show details</button></> : <span className="muted">Not recorded</span>}</div>
        <div className="k">Recovery codes</div>
        <div className="v">{shown.recovery_codes ? <div className="mono selectable">{shown.recovery_codes.join("  ·  ")}</div> : d.recovery_codes_count ? <div className="row"><span>{d.recovery_codes_count} stored</span><button className="btn sm ghost" onClick={() => tryReveal("recovery_codes")}>Reveal</button></div> : <span className="muted">None</span>}</div>
        <div className="k">Password history</div>
        <div className="v">{shown.history ? <div className="mono small selectable">{shown.history.map((h, i) => <div key={i}>{h} <span className="muted">(replaced {fmtDate(d.history[i])})</span></div>)}</div> : d.history.length ? <div className="row"><span>{d.history.length} previous</span><button className="btn sm ghost" onClick={() => tryReveal("history")}>Reveal</button></div> : <span className="muted">None</span>}</div>
        {d.subscription_id && <><div className="k">Subscription</div><div className="v">{subName || <span className="muted">linked</span>}</div></>}
        {d.tags.length > 0 && <><div className="k">Tags</div><div className="v tag-list">{d.tags.map((t) => <span key={t} className="tag neutral">{t}</span>)}</div></>}
        <div className="k">Notes</div><div className="v selectable" style={{ whiteSpace: "pre-wrap" }}>{d.notes || <span className="muted">—</span>}</div>
        <div className="k">Dates</div><div className="v small muted">Created {fmtDate(d.created_at)} · password changed {fmtDate(d.password_changed_at)}{d.expires_after_days ? ` · renew every ${d.expires_after_days} days` : ""}</div>
      </div>
      <div className="divider" />
      <div className="banner info"><Icon name="info" /><div className="b-text">DuoVerrou never copies passwords to the clipboard. Revealed values hide after {revealSecs} s or when this window loses focus. Secure browser autofill arrives with the browser extension. Watch out when screen sharing.</div></div>

      {reauthFor && <PassphraseDialog title="Confirm it's you" sub="Your re-authentication window expired. Enter your master passphrase to reveal this secret." confirmLabel="Reveal" onClose={() => setReauthFor(null)} onSubmit={(p) => doReveal(reauthFor, p)} />}
      {confirmDel && (
        <Modal title={`Delete “${d.title}”?`} sub="The encrypted record is removed from your vault. Older backups may still contain it." onClose={() => setConfirmDel(false)} foot={<>
          <button className="btn ghost" onClick={() => setConfirmDel(false)}>Cancel</button>
          <button className="btn danger" onClick={async () => { await api.deleteEntry(d.id); toast("Account deleted.", "ok"); onDeleted(); }}>Delete</button>
        </>}><span /></Modal>
      )}
    </div>
  );
}

// ------------------------------------------------------------------ editor + generator

const CLASSES: Classification[] = ["critical", "high", "normal", "low"];

/** An edit form that keeps every secret as stored (null = unchanged). */
function formOf(d: EntryDetail): EntryForm {
  return {
    title: d.title, domain: d.domain, username: d.username, email: d.email, notes: d.notes, category: d.category, classification: d.classification,
    expires_after_days: d.expires_after_days, password: null, recovery_codes: null, totp_info: null,
    url: d.url, display_name: d.display_name, tags: d.tags, favourite: d.favourite, subscription_id: d.subscription_id ?? "",
  };
}

function EntryEditor({ initial, onClose, onSaved }: { initial: EntryDetail | null; onClose: () => void; onSaved: (id: string) => void }) {
  const isNew = !initial;
  const [f, setF] = useState<EntryForm>({
    title: initial?.title ?? "", domain: initial?.domain ?? "", username: initial?.username ?? "", email: initial?.email ?? "",
    notes: initial?.notes ?? "", category: initial?.category ?? "", classification: initial?.classification ?? "normal",
    expires_after_days: initial?.expires_after_days ?? null, password: isNew ? "" : null, recovery_codes: isNew ? [] : null, totp_info: isNew ? "" : null,
    url: initial?.url ?? "", display_name: initial?.display_name ?? "", tags: initial?.tags ?? [], favourite: initial?.favourite ?? false, subscription_id: initial?.subscription_id ?? "",
  });
  const [tagsText, setTagsText] = useState((initial?.tags ?? []).join(", "));
  const [subs, setSubs] = useState<SubscriptionView[]>([]);
  useEffect(() => { api.subscriptions().then(setSubs).catch(() => {}); }, []);
  const [changePw, setChangePw] = useState(isNew);
  const [showPw, setShowPw] = useState(false);
  const [bits, setBits] = useState(0);
  const [gen, setGen] = useState<GeneratorOptions>({ length: 24, lowercase: true, uppercase: true, digits: true, symbols: true, exclude_ambiguous: true });
  const [codesText, setCodesText] = useState("");
  const [err, setErr] = useState("");
  const toast = useToast();
  const set = <K extends keyof EntryForm>(k: K, v: EntryForm[K]) => setF((x) => ({ ...x, [k]: v }));

  useEffect(() => { if (f.password) api.strength(f.password).then(setBits); else setBits(0); }, [f.password]);
  // Optional leak check of the typed password (only when turned on in Settings).
  const [leakCheck, setLeakCheck] = useState(false);
  const [leakCount, setLeakCount] = useState<number | null>(null);
  useEffect(() => { api.getSettings().then((x) => setLeakCheck(x.breach_check)).catch(() => {}); }, []);
  useEffect(() => {
    setLeakCount(null);
    if (!leakCheck || !changePw || !f.password) return;
    const pw = f.password;
    const t = setTimeout(() => { api.checkPasswordBreach(pw).then(setLeakCount).catch(() => {}); }, 700);
    return () => clearTimeout(t);
  }, [f.password, leakCheck, changePw]);
  const generate = async () => { set("password", await api.generate(gen)); setShowPw(false); };
  useEffect(() => { if (isNew) generate(); }, []); // eslint-disable-line

  const save = async () => {
    setErr("");
    const form: EntryForm = {
      ...f, password: changePw ? f.password ?? "" : null, recovery_codes: codesText.trim() ? codesText.split(/\r?\n/) : isNew ? [] : null,
      tags: tagsText.split(",").map((t) => t.trim()).filter(Boolean),
      // On edit an empty box keeps the stored two-factor info (as the hint says).
      totp_info: isNew || f.totp_info?.trim() ? f.totp_info : null,
    };
    try {
      if (isNew) { const id = await api.addEntry(form); toast("Account saved.", "ok"); onSaved(id); }
      else { await api.updateEntry(initial!.id, form); toast("Account updated.", "ok"); onSaved(initial!.id); }
    } catch (e) { setErr(errText(e)); }
  };

  return (
    <Modal wide title={isNew ? "Add account" : `Edit ${initial!.title}`} sub="All fields are encrypted before they are written to disk." onClose={onClose} foot={<>
      <button className="btn ghost" onClick={onClose}>Cancel</button>
      <button className="btn primary" onClick={save} disabled={!f.title.trim()}>Save</button>
    </>}>
      <div className="grid g2">
        <Field label="Name"><input className="input" autoFocus value={f.title} onChange={(e) => set("title", e.target.value)} placeholder="e.g. GitHub" /></Field>
        <Field label="Exact website domain" hint="Autofill will only ever match this exact domain."><input className="input" value={f.domain} onChange={(e) => set("domain", e.target.value)} placeholder="accounts.example.com" /></Field>
        <Field label="Username"><input className="input" value={f.username} onChange={(e) => set("username", e.target.value)} /></Field>
        <Field label="Registration email"><input className="input" value={f.email} onChange={(e) => set("email", e.target.value)} /></Field>
        <Field label="Account label (optional)" hint="Tells several accounts on one site apart, e.g. Work."><input className="input" value={f.display_name ?? ""} onChange={(e) => set("display_name", e.target.value)} /></Field>
        <Field label="Sign-in address (optional)"><input className="input" value={f.url ?? ""} onChange={(e) => set("url", e.target.value)} placeholder="https://accounts.example.com/login" /></Field>
      </div>
      <div className="divider" />
      {!changePw ? (
        <div className="row"><span className="muted">Password unchanged.</span><button className="btn sm" onClick={() => { setChangePw(true); set("password", ""); generate(); }}><Icon name="refresh" size={15} />Change password</button></div>
      ) : (
        <div className="col">
          <Field label="Password">
            <div className="row">
              <input className="input mono" type={showPw ? "text" : "password"} value={f.password ?? ""} onChange={(e) => set("password", e.target.value)} />
              <button className="btn" onClick={() => setShowPw((s) => !s)} title="Show / hide"><Icon name={showPw ? "eyeOff" : "eye"} size={16} /></button>
              <button className="btn" onClick={generate}><Icon name="wand" size={16} />Generate</button>
            </div>
          </Field>
          {f.password && <StrengthMeter bits={bits} />}
          {leakCount !== null && leakCount > 0 && <div className="error">This password appears in {leakCount.toLocaleString()} known data breach{leakCount === 1 ? "" : "es"}. Choose another one (press Generate).</div>}
          {leakCount === 0 && <div className="small muted"><Icon name="check" size={13} /> Not found in known data breaches.</div>}
          <div className="row small" style={{ flexWrap: "wrap", gap: 14 }}>
            <label className="row">Length <input type="range" min={12} max={64} value={gen.length} onChange={(e) => setGen({ ...gen, length: +e.target.value })} /> <b>{gen.length}</b></label>
            {(["uppercase", "digits", "symbols", "exclude_ambiguous"] as const).map((k) => (
              <label key={k} className="check" style={{ alignItems: "center" }}><input type="checkbox" checked={gen[k]} onChange={(e) => setGen({ ...gen, [k]: e.target.checked })} />{k === "exclude_ambiguous" ? "No look-alikes" : k}</label>
            ))}
          </div>
        </div>
      )}
      <div className="divider" />
      <div className="grid g3">
        <Field label="Category"><input className="input" value={f.category} onChange={(e) => set("category", e.target.value)} placeholder="Finance, Email…" /></Field>
        <Field label="Security classification">
          <select className="select" value={f.classification} onChange={(e) => set("classification", e.target.value as Classification)}>{CLASSES.map((c) => <option key={c} value={c}>{c}</option>)}</select>
        </Field>
        <Field label="Renew password every (days)"><input className="input" type="number" min={0} value={f.expires_after_days ?? ""} onChange={(e) => set("expires_after_days", e.target.value ? +e.target.value : null)} placeholder="Never" /></Field>
      </div>
      <div className="grid g2" style={{ marginTop: 14 }}>
        <Field label="Two-factor information" hint={isNew ? undefined : "Leave empty to keep the stored value."}><input className="input" value={f.totp_info ?? ""} onChange={(e) => set("totp_info", e.target.value)} placeholder="e.g. Authenticator app on phone" /></Field>
        <Field label="Recovery codes (one per line)" hint={isNew ? undefined : "Leave empty to keep stored codes."}><textarea className="textarea mono" rows={3} value={codesText} onChange={(e) => setCodesText(e.target.value)} /></Field>
      </div>
      <div className="grid g3" style={{ marginTop: 14 }}>
        <Field label="Tags (comma separated)"><input className="input" value={tagsText} onChange={(e) => setTagsText(e.target.value)} placeholder="family, shared" /></Field>
        <Field label="Subscription this account pays for">
          <select className="select" value={f.subscription_id ?? ""} onChange={(e) => set("subscription_id", e.target.value)}>
            <option value="">—</option>{subs.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
          </select>
        </Field>
        <Field label="Favourite"><label className="check"><input type="checkbox" checked={!!f.favourite} onChange={(e) => set("favourite", e.target.checked)} />Show in favourites</label></Field>
      </div>
      <div style={{ marginTop: 14 }}><Field label="Notes"><textarea className="textarea" value={f.notes} onChange={(e) => set("notes", e.target.value)} /></Field></div>
      {err && <p className="error">{err}</p>}
    </Modal>
  );
}
