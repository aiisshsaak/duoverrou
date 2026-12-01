// Signup / password-change detection. Registered only for sites where the
// user switched detection on (optional per-site permission). It reports a
// submitted form to the service worker, then whether the submit seems to
// have worked (the form went away). Nothing is saved here: the desktop
// app asks the user first. Login-only forms, one-time codes and card fields
// are ignored.
(() => {
  const SIGNUP = /sign\s?up|register|create\s(an\s|your\s)?account|join|s['’]inscrire|inscription|cr[ée]er\s(un\s|votre\s)?compte|nouveau\scompte/i;
  const CHANGE = /change|update|new\spassword|reset|modifier|changer|nouveau\smot\sde\spasse|r[ée]initialiser/i;

  const visible = (el: HTMLElement) => {
    const r = el.getBoundingClientRect();
    const s = getComputedStyle(el);
    return r.width > 1 && r.height > 1 && s.visibility !== "hidden" && s.display !== "none";
  };
  const passwords = (root: ParentNode) =>
    [...root.querySelectorAll<HTMLInputElement>("input[type=password]")].filter((e) => visible(e) && e.autocomplete !== "one-time-code" && !/^cc-/.test(e.autocomplete));

  function username(root: ParentNode): string {
    const inputs = [...root.querySelectorAll<HTMLInputElement>("input")].filter((e) =>
      ["text", "email", "tel", ""].includes(e.type) && e.value && e.autocomplete !== "one-time-code" && !/^cc-/.test(e.autocomplete));
    const best = inputs.find((e) => /username|email/.test(e.autocomplete))
      ?? inputs.find((e) => e.type === "email" || /user|login|mail|identifiant|courriel/i.test(e.name + " " + e.id))
      ?? inputs[0];
    return (best?.value ?? "").slice(0, 256);
  }

  function classify(form: HTMLFormElement): { mode: "new" | "change"; username: string; password: string } | null {
    const pws = passwords(form);
    if (pws.length === 0) return null;
    const ac = pws.map((e) => e.autocomplete);
    const words = `${form.innerText} ${document.title}`.slice(0, 3000);
    let mode: "new" | "change" | null = null;
    let password = "";
    if (ac.includes("current-password") && ac.includes("new-password")) {
      mode = "change";
      password = pws.find((e) => e.autocomplete === "new-password")!.value;
    } else if (pws.length >= 3) {
      if (pws[1].value !== pws[2].value) return null; // confirmation does not match: the site will refuse
      mode = "change";
      password = pws[1].value;
    } else if (pws.length === 2) {
      if (pws[0].value === pws[1].value) {
        mode = CHANGE.test(words) && !SIGNUP.test(words) ? "change" : "new";
        password = pws[0].value;
      } else if (CHANGE.test(words)) {
        mode = "change";
        password = pws[1].value;
      } else return null;
    } else if (ac[0] === "new-password" || SIGNUP.test(words)) {
      mode = "new";
      password = pws[0].value;
    } else {
      return null; // a plain login form
    }
    if (!password) return null;
    return { mode, username: username(form), password };
  }

  let watched: HTMLFormElement | null = null;
  function onSubmit(form: HTMLFormElement | null) {
    if (!form || form === watched) return;
    const r = classify(form);
    if (!r) return;
    watched = form;
    chrome.runtime.sendMessage({ cmd: "submitted", ...r }).catch(() => {});
    r.password = "";
    // Single-page sites: success if the form disappears within 10 s.
    const start = Date.now();
    const t = setInterval(() => {
      const gone = !document.contains(form) || !visible(form) || passwords(form).length === 0;
      if (gone || Date.now() - start > 10_000) {
        clearInterval(t);
        watched = null;
        chrome.runtime.sendMessage({ cmd: "outcome", success: gone }).catch(() => {});
      }
    }, 500);
  }

  document.addEventListener("submit", (e) => onSubmit(e.target as HTMLFormElement), true);
  document.addEventListener("click", (e) => {
    const b = (e.target as HTMLElement | null)?.closest?.("button, input[type=submit]") as HTMLButtonElement | HTMLInputElement | null;
    const f = b?.form ?? (b?.closest("form") as HTMLFormElement | null);
    if (f) setTimeout(() => onSubmit(f), 0);
  }, true);

  // A new page after a submit: it worked if no password form is shown again.
  chrome.runtime.sendMessage({ cmd: "outcome", success: passwords(document).length === 0 }).catch(() => {});
  if (passwords(document).length > 0) chrome.runtime.sendMessage({ cmd: "page" }).catch(() => {});
})();
