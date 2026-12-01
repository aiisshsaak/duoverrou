// Functions run in the page (top frame only) through chrome.scripting.
// Each must be self-contained: Chrome serialises the function source, so it
// cannot use anything defined outside it. None of them submits a form.

/** Fill username + password into the login form. Checks the page origin first. */
export function dvFill(expectedOrigin: string, username: string, password: string): string {
  if (location.origin !== expectedOrigin) return "ORIGIN_CHANGED";
  const visible = (el: HTMLInputElement) => {
    const r = el.getBoundingClientRect();
    const s = getComputedStyle(el);
    return r.width > 1 && r.height > 1 && s.visibility !== "hidden" && s.display !== "none" && Number(s.opacity) > 0.05 && !el.disabled && !el.readOnly;
  };
  const set = (el: HTMLInputElement, v: string) => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(el, v);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  };
  const pws = [...document.querySelectorAll<HTMLInputElement>("input[type=password]")].filter(visible);
  const target = pws.find((e) => e.autocomplete === "current-password") ?? pws.find((e) => e.autocomplete !== "new-password") ?? pws[0];
  // Two-step logins: only the username is shown on the first page.
  const scope: ParentNode = target?.form ?? document;
  const users = [...scope.querySelectorAll<HTMLInputElement>("input")].filter((e) =>
    visible(e) && ["text", "email", "tel", ""].includes(e.type) && e.autocomplete !== "one-time-code" && !/^cc-/.test(e.autocomplete));
  const user = users.find((e) => /username|email/.test(e.autocomplete))
    ?? (target ? users.filter((e) => e.compareDocumentPosition(target) & Node.DOCUMENT_POSITION_FOLLOWING).pop() : users[0]);
  if (!target && !user) return "NO_FIELD";
  if (user && username) set(user, username);
  if (target) set(target, password);
  (target ?? user)?.focus();
  return "OK";
}

/** Put a generated password into the new-password (and confirm) fields. Returns how many. */
export function dvFillNew(expectedOrigin: string, password: string): number {
  if (location.origin !== expectedOrigin) return 0;
  const visible = (el: HTMLInputElement) => {
    const r = el.getBoundingClientRect();
    const s = getComputedStyle(el);
    return r.width > 1 && r.height > 1 && s.visibility !== "hidden" && s.display !== "none" && !el.disabled && !el.readOnly;
  };
  const pws = [...document.querySelectorAll<HTMLInputElement>("input[type=password]")].filter(visible);
  let targets = pws.filter((e) => e.autocomplete === "new-password");
  if (targets.length === 0) {
    // current + new + confirm → skip the first; new + confirm or a single field → all.
    targets = pws.length === 3 ? pws.slice(1) : pws.filter((e) => e.autocomplete !== "current-password");
  }
  for (const el of targets) {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(el, password);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }
  return targets.length;
}

/** The username / email currently typed in the signup form. */
export function dvReadUsername(expectedOrigin: string): string {
  if (location.origin !== expectedOrigin) return "";
  const inputs = [...document.querySelectorAll<HTMLInputElement>("input")].filter((e) => ["text", "email", "tel", ""].includes(e.type) && e.value && e.autocomplete !== "one-time-code" && !/^cc-/.test(e.autocomplete));
  const best = inputs.find((e) => /username|email/.test(e.autocomplete)) ?? inputs.find((e) => e.type === "email" || /user|login|mail|identifiant|courriel/i.test(e.name + " " + e.id)) ?? inputs[0];
  return (best?.value ?? "").slice(0, 256);
}

export interface CheckoutScan {
  title: string;
  host: string;
  candidates: { text: string; amount: string; currency: string; unit: "week" | "month" | "year" | ""; trial_days: number | null; confidence: "high" | "medium" | "low" }[];
}

/** Look for recurring prices and free trials in the text the user can see
 *  (EN + FR). Reads nothing from form fields, never card data. */
export function dvScanCheckout(expectedOrigin: string): CheckoutScan | null {
  if (location.origin !== expectedOrigin) return null;
  const text = (document.body?.innerText ?? "").slice(0, 200_000);
  const lines = text.split(/\n+/).map((l) => l.trim()).filter((l) => l.length > 3 && l.length < 300);
  const sym: Record<string, string> = { "€": "EUR", "$": "USD", "£": "GBP", "¥": "JPY", "CHF": "CHF", "EUR": "EUR", "USD": "USD", "GBP": "GBP", "CAD": "CAD" };
  const money = /(?:(€|\$|£|¥|CHF|EUR|USD|GBP|CAD)\s?(\d{1,6}(?:[.,]\d{1,2})?))|(?:(\d{1,6}(?:[.,]\d{1,2})?)\s?(€|\$|£|CHF|EUR|USD|GBP|CAD))/i;
  const period: [RegExp, "week" | "month" | "year"][] = [
    [/(\/|per|a|par|chaque)\s?(month|mo\b|mois)|monthly|mensuel/i, "month"],
    [/(\/|per|a|par|chaque)\s?(year|yr\b|an\b|année|annee)|yearly|annual|annuel/i, "year"],
    [/(\/|per|a|par|chaque)\s?(week|wk\b|semaine)|weekly|hebdomadaire/i, "week"],
  ];
  const trial = /(\d{1,3})[-\s]?(day|days|jour|jours)\s?(free\s?trial|trial|d['’]essai|essai gratuit|gratuits?)|(free\s?trial|essai gratuit)\s?(of|de)?\s?(\d{1,3})\s?(day|days|jour|jours)/i;
  const renew = /(renew|renouvel|auto-renew|cancel anytime|annulable|sans engagement|subscription|abonnement)/i;
  const out: CheckoutScan["candidates"] = [];
  for (const l of lines) {
    const m = money.exec(l);
    const t = trial.exec(l);
    const p = period.find(([re]) => re.test(l));
    if (!m && !t) continue;
    if (m && !p && !t && !renew.test(l)) continue;
    const cur = m ? sym[(m[1] ?? m[4]).toUpperCase()] ?? sym[m[1] ?? m[4]] ?? "" : "";
    const days = t ? Number(t[1] ?? t[6]) : null;
    out.push({
      text: l.slice(0, 160),
      amount: m ? (m[2] ?? m[3]) : "",
      currency: cur,
      unit: p ? p[1] : "",
      trial_days: days,
      confidence: m && p ? (renew.test(l) || t ? "high" : "medium") : "low",
    });
    if (out.length >= 8) break;
  }
  return { title: document.title.slice(0, 120), host: location.hostname, candidates: out };
}
