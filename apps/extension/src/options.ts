import { el, mount, send } from "./ui.js";

async function show() {
  const { pairing } = await send({ cmd: "pairing" });
  if (pairing) {
    return mount(el("h1", { text: "DuoVerrou is connected" }),
      el("p", { class: "muted", text: `This browser (${pairing.name}) is connected to your DuoVerrou app. You can disconnect it here or in the app (Browser Extension page).` }),
      el("button", { text: "Disconnect this browser", onclick: async () => { await send({ cmd: "unpair" }); show(); } }));
  }
  mount(el("h1", { text: "Connect to DuoVerrou" }),
    el("ol", {},
      el("li", { text: "Open the DuoVerrou app on this PC and unlock it." }),
      el("li", { text: "On its Browser Extension page, switch on “Allow browsers to connect”." }),
      el("li", { text: "Click Connect below, then check that the app shows the same code." })),
    el("button", { class: "primary", text: "Connect", onclick: start }));
}

async function start() {
  const r = await send({ cmd: "pair_start" });
  if (!r.ok) return mount(el("h1", { text: "Connect to DuoVerrou" }), el("div", { class: "msg bad", text: r.error }), el("button", { text: "Try again", onclick: show }));
  mount(el("h1", { text: "Confirm in DuoVerrou" }),
    el("p", { text: "DuoVerrou shows a code. Accept only if it is exactly this one:" }),
    el("div", { class: "code", text: `${r.code.slice(0, 3)} ${r.code.slice(3)}` }),
    el("p", { class: "muted small", text: "Waiting for your answer in the app (2 minutes)…" }));
  const f = await send({ cmd: "pair_finish" });
  if (f.ok) return show();
  mount(el("h1", { text: "Not connected" }), el("div", { class: "msg bad", text: f.error }), el("button", { text: "Try again", onclick: show }));
}

show();
