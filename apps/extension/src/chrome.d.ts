// Minimal typings for the Chrome extension APIs DuoVerrou uses (no
// dependency on @types/chrome).
declare namespace chrome {
  namespace runtime {
    interface Port {
      postMessage(msg: unknown): void;
      disconnect(): void;
      onMessage: { addListener(cb: (msg: any) => void): void };
      onDisconnect: { addListener(cb: () => void): void };
    }
    interface MessageSender { tab?: tabs.Tab; frameId?: number; origin?: string; url?: string; id?: string }
    const id: string;
    const lastError: { message?: string } | undefined;
    function connectNative(app: string): Port;
    function sendMessage(msg: unknown): Promise<any>;
    function openOptionsPage(): Promise<void>;
    const onMessage: { addListener(cb: (msg: any, sender: MessageSender, reply: (r: unknown) => void) => boolean | void): void };
  }
  namespace tabs {
    interface Tab { id?: number; url?: string; title?: string; active: boolean; windowId: number }
    function query(q: { active?: boolean; currentWindow?: boolean }): Promise<Tab[]>;
    function get(id: number): Promise<Tab>;
    const onRemoved: { addListener(cb: (tabId: number) => void): void };
  }
  namespace scripting {
    interface InjectionResult<T> { result?: T; frameId: number }
    function executeScript<A extends unknown[], T>(o: { target: { tabId: number; frameIds?: number[] }; func: (...a: A) => T; args?: A; world?: "ISOLATED" | "MAIN" }): Promise<InjectionResult<Awaited<T>>[]>;
    interface RegisteredContentScript { id: string; matches?: string[]; js?: string[]; runAt?: "document_idle" | "document_end" | "document_start"; allFrames?: boolean; persistAcrossSessions?: boolean }
    function registerContentScripts(s: RegisteredContentScript[]): Promise<void>;
    function unregisterContentScripts(f?: { ids?: string[] }): Promise<void>;
    function getRegisteredContentScripts(f?: { ids?: string[] }): Promise<RegisteredContentScript[]>;
  }
  namespace permissions {
    function request(p: { origins?: string[] }): Promise<boolean>;
    function remove(p: { origins?: string[] }): Promise<boolean>;
    function contains(p: { origins?: string[] }): Promise<boolean>;
  }
  namespace storage {
    interface Area { get(keys?: string | string[] | null): Promise<Record<string, any>>; set(items: Record<string, unknown>): Promise<void>; remove(keys: string | string[]): Promise<void> }
    const local: Area;
  }
  namespace action {
    function setBadgeText(d: { text: string; tabId?: number }): Promise<void>;
    function setBadgeBackgroundColor(d: { color: string; tabId?: number }): Promise<void>;
  }
}
