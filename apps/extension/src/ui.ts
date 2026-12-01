// Tiny DOM helpers for the popup and options page. Text is always set with
// textContent (never innerHTML), so nothing from a page or the desktop can
// inject markup into extension pages.
export function el<K extends keyof HTMLElementTagNameMap>(tag: K, props: { class?: string; text?: string; onclick?: () => void; disabled?: boolean } = {}, ...kids: (Node | string | null | false)[]): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag);
  if (props.class) e.className = props.class;
  if (props.text !== undefined) e.textContent = props.text;
  if (props.onclick) e.addEventListener("click", props.onclick);
  if (props.disabled) (e as HTMLButtonElement).disabled = true;
  for (const k of kids) if (k) e.append(k);
  return e;
}
export function mount(...kids: (Node | null | false)[]) {
  const app = document.getElementById("app")!;
  app.replaceChildren(...kids.filter((k): k is Node => !!k));
}
export async function send(msg: Record<string, unknown>): Promise<any> {
  return chrome.runtime.sendMessage(msg);
}
