import { el, mount, send } from "./ui.js";

interface Account { handle: string | null; title: string; label: string; username: string; match: "exact" | "related" | "same_site" }

let note: HTMLElement | null = null;
function say(text: string, kind: "ok" | "bad" | "" = "") {
  note = el("div", { class: `msg ${kind}`, text });
  render();
}

let state: any = null;
async function load() {
  state = await send({ cmd: "state" });
  render();
}

function render() {
  const s = state;
  const head = el("div", { class: "row" }, el("h1", { text: "DuoVerrou" }), s?.site ? el("span", { class: "tag", text: s.site }) : null);
  if (!s) return mount(head, el("p", { class: "muted", text: "Connecting…" }));
  if (!s.paired) {
    return mount(head, note, el("p", { text: "Connect this browser to the DuoVerrou app on your PC to fill and save passwords." }),
      el("button", { class: "primary", text: "Connect to DuoVerrou", onclick: () => chrome.runtime.openOptionsPage() }));
  }
  if (s.ok === false) return mount(head, el("div", { class: "msg bad", text: s.error }), el("button", { text: "Try again", onclick: load }));
  if (!s.unlocked) return mount(head, el("div", { class: "msg", text: "DuoVerrou is locked. Unlock it with your USB key, then reopen this window." }));
  if (!s.tab) return mount(head, el("p", { class: "muted", text: "Open a website to use DuoVerrou here." }));

  const accounts: Account[] = s.accounts ?? [];
  const fillable = accounts.filter((a) => a.handle);
  const suggested = accounts.filter((a) => !a.handle);
  const list = el("div", {},
    ...fillable.map((a) => el("div", { class: "acct" },
      el("div", {}, el("div", { class: "t", text: a.label ? `${a.title} · ${a.label}` : a.title }), el("div", { class: "u", text: a.username || "—" })),
      el("button", { class: "primary", text: "Fill", onclick: () => fill(a) }))),
  );
  const empty = fillable.length === 0 ? el("p", { class: "muted", text: "No account saved for this site." }) : null;
  const sameSite = suggested.length ? el("div", { class: "card small" },
    el("div", { class: "muted", text: `${suggested.length} account${suggested.length === 1 ? "" : "s"} saved for another address of this site (${suggested.map((a) => a.title).join(", ")}). To use ${suggested.length === 1 ? "it" : "them"} here, add this address as a related site in DuoVerrou.` })) : null;

  const gen = el("div", { class: "row" },
    el("button", { text: "Generate a password here", onclick: generate }),
    s.pendingGenerated ? el("button", { text: "Signed up? Save it", onclick: saveGenerated }) : null);
  const detect = s.tab.origin.startsWith("https://") ? el("label", { class: "row small" }, (() => {
    const c = el("input");
    c.type = "checkbox";
    c.checked = !!s.detection;
    c.addEventListener("change", () => toggleDetection(c.checked));
    return c;
  })(), "Offer to save new accounts and changed passwords on this site") : null;

  mount(head, note, el("h2", { text: "Accounts for this site" }), list, empty, sameSite,
    el("h2", { text: "Tools" }), gen, detect,
    el("div", { class: "row", }, el("button", { text: "Is this page a subscription?", onclick: scan }), el("button", { text: "Open DuoVerrou", onclick: () => send({ cmd: "open_desktop" }) })),
    el("p", { class: "small muted", text: "DuoVerrou fills only the exact site saved with the account and never submits forms for you." }));
}

async function fill(a: Account) {
  say("Waiting for DuoVerrou… (approve in the app if asked)");
  const r = await send({ cmd: "fill", origin: state.tab.origin, handle: a.handle });
  if (r.ok) { window.close(); return; }
  say(r.error ?? "Could not fill.", "bad");
  await load(); // handles are single-use: get fresh ones
}

async function generate() {
  const r = await send({ cmd: "generate", length: 20 });
  if (!r.ok) return say(r.error ?? "Could not generate.", "bad");
  state.pendingGenerated = true;
  say(`Strong password filled in ${r.filled} field${r.filled === 1 ? "" : "s"}. After you sign up, choose “Signed up? Save it”.`, "ok");
}

async function saveGenerated() {
  const r = await send({ cmd: "save_generated" });
  state.pendingGenerated = false;
  say(r.ok ? "Sent to DuoVerrou: confirm it there to save the account." : r.error ?? "Could not send.", r.ok ? "ok" : "bad");
}

async function toggleDetection(on: boolean) {
  const origin = state.tab.origin;
  // The permission prompt must come from this click (user gesture).
  if (on && !(await chrome.permissions.request({ origins: [origin + "/*"] }))) return load();
  const r = await send({ cmd: "detection", origin, on });
  state.detection = !!r.on;
  say(r.on ? "On: reload the page to start." : "Off for this site.");
}

// ------------------------------------------------------------------ subscription review (on demand, decision D9)

async function scan() {
  const r = await send({ cmd: "scan_checkout" });
  const cands: any[] = r.scan?.candidates ?? [];
  const best = cands.find((c) => c.confidence === "high") ?? cands.find((c) => c.confidence === "medium") ?? cands[0];
  const name = el("input"); name.value = (r.scan?.title ?? "").split(/[|–—-]/)[0].trim();
  const amount = el("input"); amount.value = best?.amount ?? ""; amount.placeholder = "9.99";
  const currency = el("input"); currency.value = best?.currency ?? "EUR"; currency.size = 4;
  const unit = el("select");
  for (const [v, t] of [["month", "Monthly"], ["year", "Yearly"], ["week", "Weekly"]]) { const o = el("option", { text: t }); o.value = v; unit.append(o); }
  unit.value = best?.unit || "month";
  const trial = el("input"); trial.value = best?.trial_days ? String(best.trial_days) : ""; trial.placeholder = "none"; trial.size = 4;
  const f = (label: string, input: HTMLElement) => el("label", { class: "f" }, el("span", { text: label }), input);
  const found = cands.length
    ? el("div", { class: "small muted", text: `Found on the page (${best.confidence} confidence): “${best.text}”. Check every field.` })
    : el("div", { class: "small muted", text: "No price found on this page. Fill in what you know." });
  mount(el("h1", { text: "Add as a subscription?" }), found,
    f("Service", name), el("div", { class: "row" }, f("Price", amount), f("Currency", currency), f("Every", unit)), f("Free trial (days)", trial),
    el("p", { class: "small muted", text: "This only records a subscription to review in DuoVerrou. It says nothing about a payment being made." }),
    el("div", { class: "row" },
      el("button", { class: "primary", text: "Send to DuoVerrou", onclick: async () => {
        const res = await send({ cmd: "suggest_subscription", origin: state.tab.origin, fields: { name: name.value, amount: amount.value, currency: currency.value.toUpperCase(), unit: unit.value, count: 1, trial_days: trial.value ? Number(trial.value) : null } });
        say(res.ok ? "Sent: review it in DuoVerrou." : res.error ?? "Could not send.", res.ok ? "ok" : "bad");
      } }),
      el("button", { text: "Back", onclick: () => render() })));
}

(async () => {
  await load();
  if (state?.ok !== false && state?.tab) {
    const g = await send({ cmd: "has_generated" });
    if (g.pending) { state.pendingGenerated = true; render(); }
  }
})();
