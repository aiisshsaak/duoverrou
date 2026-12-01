// Typed wrappers around the Rust backend. Every call goes through Tauri IPC;
// key material never reaches this layer.
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { open } from "@tauri-apps/plugin-dialog";

/** Native folder picker. Returns null if the user cancels. */
export async function pickFolder(title: string): Promise<string | null> {
  const r = await open({ directory: true, multiple: false, title });
  return typeof r === "string" ? r : null;
}

export type Role = "master" | "backup" | "recovery_usb" | "recovery_code";
export type Classification = "critical" | "high" | "normal" | "low";

export interface VaultRef { file: string; name: string; vault_id: string; current: boolean }
export interface AppStatus { vault_exists: boolean; vault_count: number; vault_name: string; unlocked: boolean; vault_id: string | null; dev_simulated_usb: boolean }
export interface Drive {
  root: string; label: string; simulated: boolean; has_key: boolean; has_backup: boolean;
  backup_generation: number | null; backup_modified_at: number | null; other_vault_keys: number; any_backup: boolean; key_status: "active" | "revoked" | "invalid" | "none";
}
export interface Device {
  slot_id: string; role: Role; status: "active" | "revoked"; label: string;
  enrolled_at: number; last_used_at: number | null; revoked_at: number | null; is_current: boolean;
}
export interface VaultInfo {
  vault_id: string; path: string; generation: number; created_at: number; last_rotation_at: number;
  recovery_code_created_at: number; kdf_m_kib: number; kdf_t: number; kdf_p: number;
  unlocked_with: "usb" | "recovery_code"; entry_count: number;
}
export interface EntrySummary {
  id: string; title: string; domain: string; username: string; email: string; category: string;
  classification: Classification; modified_at: number; password_changed_at: number; has_totp: boolean;
  strength_bits: number; weak: boolean; reused: boolean; expired: boolean;
  display_name: string; url: string; favourite: boolean; tags: string[]; subscription_id: string | null;
}
export interface EntryDetail {
  id: string; title: string; domain: string; username: string; email: string; notes: string; category: string;
  classification: Classification; expires_after_days: number | null; created_at: number; modified_at: number;
  password_changed_at: number; has_password: boolean; strength_bits: number; recovery_codes_count: number;
  has_totp: boolean; history: number[];
  url: string; display_name: string; tags: string[]; favourite: boolean; subscription_id: string | null; related_domains: string[];
}
export interface EntryForm {
  title: string; domain: string; username: string; password: string | null; email: string; notes: string;
  recovery_codes: string[] | null; totp_info: string | null; category: string; classification: Classification;
  expires_after_days: number | null;
  /** Format v2 fields: omitted / null = keep the stored value. subscription_id "" clears the link. */
  url?: string | null; display_name?: string | null; tags?: string[] | null; favourite?: boolean | null; subscription_id?: string | null;
}
export interface GeneratorOptions { length: number; lowercase: boolean; uppercase: boolean; digits: boolean; symbols: boolean; exclude_ambiguous: boolean }
export interface Warning { level: "critical" | "high" | "medium"; title: string; detail: string; page: string }
export interface SecurityOverview {
  report: { total: number; weak: number; reused: number; expired: number; without_totp_critical: number };
  score: number; active_usb: number; has_backup_usb: boolean; has_recovery_usb: boolean; has_recovery_code: boolean;
  recovery_code_age_days: number; unlocked_with_recovery: boolean; warnings: Warning[];
}
export interface Settings {
  inactivity_minutes: number; lock_on_os_lock: boolean; lock_on_sleep: boolean; reveal_seconds: number; reauth_minutes: number;
  auto_backup_usb: boolean; backup_on_master: boolean; cloud_backup: boolean; backup_folders: string[];
  breach_check: boolean; p2p_sync: boolean;
}
export interface SyncView {
  bundled: boolean; enabled: boolean; running: boolean; version: string; device_id: string | null; qr: string | null;
  devices: { id: string; name: string; connected: boolean }[]; pending: { id: string; name: string; address: string }[];
  folder: string; backups_in_folder: number; error: string | null;
}
export interface BreachStatus { enabled: boolean; checked_at: number | null; breached: { id: string; count: number }[] }
export interface BackupTarget {
  kind: "usb" | "folder"; label: string; path: string; role: Role | null;
  state: "up_to_date" | "outdated" | "missing" | "newer_elsewhere" | "unavailable" | "excluded"; modified_at: number | null;
  generation: number | null; key_seen: number | null;
}
export interface BackupStatus { settings: Settings; targets: BackupTarget[]; live_generation: number; newest_elsewhere: number | null }
export type IntegrityIssue =
  | { kind: "rollback"; vault_generation: number; seen_generation: number }
  | { kind: "contents_mismatch" };
export interface BackupCopy { kind: "usb" | "folder"; label: string; file: string; generation: number; modified_at: number }
export interface CopyCredentials { passphrase?: string; driveRoot?: string; recoveryCode?: string }
export interface CopiesView { live_generation: number; copies: BackupCopy[] }
export interface CloudSuggestion { name: string; path: string; kind: "cloud" | "p2p"; note: string | null }
export interface EmailAddress { email: string; provider: string; accounts: [string, string][] }

// ------------------------------------------------------------------ subscriptions & payments
/** Exact money: integer minor units + ISO 4217 code. Never a float. */
export interface Money { minor: number; currency: string }
/** Calendar date "YYYY-MM-DD" (no time zone). */
export type Day = string;
export type IntervalUnit = "day" | "week" | "month" | "year";
export interface Interval { unit: IntervalUnit; count: number }
export type SubscriptionStatus = "active" | "trial" | "paused" | "cancelled" | "expired" | "payment_failed";
export type AutoConvert = "yes" | "no" | "unknown";
export interface Trial { start: Day | null; end: Day; first_charge_date: Day | null; expected_price: Money | null; auto_converts: AutoConvert; cancelled: boolean }
export interface PriceChange { price: Money; interval: Interval; effective_date: Day; recorded_at: number }
export interface StatusChange { status: SubscriptionStatus; at: number }
export interface SubscriptionInput {
  name: string; url: string; domain: string; category: string; description: string; price: Money | null; interval: Interval | null;
  anchor_date: Day | null; start_date: Day | null; next_due_override: Day | null; trial: Trial | null; status: SubscriptionStatus | null;
  payment_method_id: string | null; cancel_url: string; notes: string; change_effective_date: Day | null;
}
export interface Subscription extends Omit<SubscriptionInput, "price" | "interval" | "anchor_date" | "status" | "change_effective_date"> {
  id: string; price: Money; interval: Interval; anchor_date: Day; status: SubscriptionStatus;
  price_history: PriceChange[]; status_history: StatusChange[]; created_at: number; modified_at: number;
}
/** A subscription plus values computed for `today` by the backend. */
export interface SubscriptionView extends Subscription {
  next_due: Day | null; monthly: Money; annual: Money; billing: boolean;
  /** Price and interval in force today (`price` is the latest recorded one, which may apply only later). */
  current_price: Money; current_interval: Interval;
  /** Price that applies on `next_due`. */
  next_due_price: Money | null;
}
export type PaymentStatus = "expected" | "paid" | "failed" | "refunded" | "cancelled";
export type PaymentSource = "manual" | "browser" | "csv" | "bank";
export interface PaymentInput {
  subscription_id: string | null; service: string; amount: Money | null; expected_date: Day | null; paid_date: Day | null;
  status: PaymentStatus | null; method_id: string | null; source: PaymentSource; notes: string;
}
export interface Payment extends Omit<PaymentInput, "amount" | "status"> { id: string; amount: Money; status: PaymentStatus; created_at: number; modified_at: number }
export type MethodKind = "credit_card" | "debit_card" | "paypal" | "bank_transfer" | "other";
export interface PaymentMethodInput {
  method_type: MethodKind | null; nickname: string; brand: string; last4: string | null; exp_month: number | null; exp_year: number | null; holder: string; notes: string;
}
export interface PaymentMethod extends Omit<PaymentMethodInput, "method_type"> { id: string; method_type: MethodKind; created_at: number; modified_at: number }
export interface Upcoming { id: string; name: string; date: Day; amount: Money }
export interface FinanceOverview {
  monthly_total: Money[]; annual_total: Money[]; active_count: number; trial_count: number; cancelled_count: number;
  upcoming: Upcoming[]; trials_ending: Upcoming[]; payment_failed: string[]; awaiting_confirmation: string[];
  failed_payments: string[]; cards_expiring: string[];
}

// ------------------------------------------------------------------ browser extension
export interface PairingView { id: string; name: string; created_at: number }
export interface BrowserStatus { registered: boolean; pipe_error: string | null; extension_ids: string[]; pairings: PairingView[]; unlocked: boolean }
export interface BrowserPrompt { id: string; kind: "pair" | "fill"; browser: string; site: string; account: string; code: string }
export interface SubDraft { id: string; site: string; name: string; amount: string; currency: string; unit: "week" | "month" | "year"; count: number; trial_days: number | null; at: number }
export interface BrowserSuggestion {
  id: string; mode: "new" | "change"; site: string; username: string; at: number;
  matches: { id: string; title: string; label: string; username: string }[];
}

export const api = {
  status: () => invoke<AppStatus>("app_status"),
  drives: () => invoke<Drive[]>("list_drives"),
  createVault: (passphrase: string, driveRoot: string, label: string, name: string) =>
    invoke<{ recovery_code: string }>("create_vault", { passphrase, driveRoot, label, name }),
  vaults: () => invoke<VaultRef[]>("list_vaults"),
  selectVault: (file: string) => invoke<void>("select_vault", { file }),
  unlockUsb: (driveRoot: string, passphrase: string, acceptIntegrity = false) =>
    invoke<void>("unlock_usb", { driveRoot, passphrase, acceptIntegrity }),
  unlockRecovery: (code: string, acceptIntegrity = false) => invoke<void>("unlock_recovery", { code, acceptIntegrity }),
  backupCopies: () => invoke<CopiesView>("list_backup_copies"),
  /** Switch to a backup copy. The backend first proves the copy genuine by unlocking it. */
  useBackupCopy: (file: string, creds: CopyCredentials) =>
    invoke<void>("use_backup_copy", { file, passphrase: creds.passphrase ?? null, driveRoot: creds.driveRoot ?? null, recoveryCode: creds.recoveryCode ?? null }),
  keepThisVault: (passphrase: string) => invoke<void>("keep_this_vault", { passphrase }),
  lock: () => invoke<void>("lock"),
  touch: () => invoke<void>("touch"),
  info: () => invoke<VaultInfo>("vault_info"),
  devices: () => invoke<Device[]>("devices"),
  enroll: (passphrase: string, driveRoot: string, role: Role, label: string) =>
    invoke<Device>("enroll_usb", { passphrase, driveRoot, role, label }),
  revoke: (passphrase: string, slotId: string) => invoke<void>("revoke_device", { passphrase, slotId }),
  entries: () => invoke<EntrySummary[]>("list_entries"),
  entry: (id: string) => invoke<EntryDetail>("entry_detail", { id }),
  reveal: (id: string, field: "password" | "recovery_codes" | "totp" | "history", passphrase?: string) =>
    invoke<string[]>("reveal_secret", { id, field, passphrase: passphrase ?? null }),
  addEntry: (form: EntryForm) => invoke<string>("add_entry", { form }),
  updateEntry: (id: string, form: EntryForm) => invoke<void>("update_entry", { id, form }),
  deleteEntry: (id: string) => invoke<void>("delete_entry", { id }),
  generate: (options: GeneratorOptions) => invoke<string>("generate_password", { options }),
  strength: (password: string) => invoke<number>("password_strength", { password }),
  security: () => invoke<SecurityOverview>("security_report"),
  changePassphrase: (current: string | null, next: string) => invoke<void>("change_passphrase", { current, new: next }),
  rotateRecovery: (passphrase: string) => invoke<string>("rotate_recovery_code", { passphrase }),
  writeBackup: (driveRoot: string) => invoke<string>("write_backup", { driveRoot }),
  restoreBackup: (driveRoot: string) => invoke<void>("restore_backup", { driveRoot }),
  getSettings: () => invoke<Settings>("get_settings"),
  setSettings: (settings: Settings) => invoke<Settings>("set_settings", { settings }),
  loadSamples: () => invoke<number>("load_sample_entries"),
  emails: () => invoke<EmailAddress[]>("email_overview"),
  backupStatus: () => invoke<BackupStatus>("backup_status"),
  syncBackups: () => invoke<number>("sync_backups_now"),
  cloudSuggestions: () => invoke<CloudSuggestion[]>("suggest_cloud_folders"),
  syncthingInstalled: () => invoke<boolean>("syncthing_installed"),
  addBackupFolder: (path: string) => invoke<Settings>("add_backup_folder", { path }),
  removeBackupFolder: (path: string) => invoke<Settings>("remove_backup_folder", { path }),
  restoreFromFolder: (path: string) => invoke<void>("restore_from_folder", { path }),
  syncStatus: () => invoke<SyncView>("sync_status"),
  syncEnable: (on: boolean) => invoke<SyncView>("sync_enable", { on }),
  syncAddDevice: (id: string, name: string) => invoke<SyncView>("sync_add_device", { id, name }),
  syncRemoveDevice: (id: string) => invoke<SyncView>("sync_remove_device", { id }),
  syncDismissPending: (id: string) => invoke<SyncView>("sync_dismiss_pending", { id }),
  breachStatus: () => invoke<BreachStatus>("breach_status"),
  checkBreaches: () => invoke<BreachStatus>("check_breaches"),
  checkPasswordBreach: (password: string) => invoke<number>("check_password_breach", { password }),
  onBreachesChecked: (cb: (n: number) => void): Promise<UnlistenFn> => listen<number>("breaches-checked", (e) => cb(e.payload)),
  onBackupsSynced: (cb: (n: number) => void): Promise<UnlistenFn> => listen<number>("backups-synced", (e) => cb(e.payload)),
  onIntegrityAlert: (cb: (newest: number) => void): Promise<UnlistenFn> => listen<number>("integrity-alert", (e) => cb(e.payload)),
  parseAmount: (text: string, currency: string) => invoke<Money>("parse_amount", { text, currency }),
  subscriptions: () => invoke<SubscriptionView[]>("list_subscriptions", { today: today() }),
  saveSubscription: (id: string | null, input: SubscriptionInput) => invoke<string>("save_subscription", { id, input, today: today() }),
  deleteSubscription: (id: string) => invoke<void>("delete_subscription", { id }),
  payments: () => invoke<Payment[]>("list_payments"),
  savePayment: (id: string | null, input: PaymentInput) => invoke<string>("save_payment", { id, input }),
  deletePayment: (id: string) => invoke<void>("delete_payment", { id }),
  paymentMethods: () => invoke<PaymentMethod[]>("list_payment_methods"),
  savePaymentMethod: (id: string | null, input: PaymentMethodInput) => invoke<string>("save_payment_method", { id, input }),
  deletePaymentMethod: (id: string) => invoke<void>("delete_payment_method", { id }),
  financeOverview: () => invoke<FinanceOverview>("finance_overview", { today: today() }),
  browserStatus: () => invoke<BrowserStatus>("browser_status"),
  browserRegister: (enable: boolean) => invoke<boolean>("browser_register", { enable }),
  browserRevoke: (id: string) => invoke<void>("browser_revoke", { id }),
  browserPrompts: () => invoke<BrowserPrompt[]>("browser_prompts"),
  browserAnswer: (id: string, allow: boolean) => invoke<void>("browser_answer", { id, allow }),
  browserSuggestions: () => invoke<BrowserSuggestion[]>("browser_suggestions"),
  browserSaveSuggestion: (id: string, entryId: string | null, title: string) => invoke<string>("browser_save_suggestion", { id, entryId, title }),
  browserDismissSuggestion: (id: string) => invoke<void>("browser_dismiss_suggestion", { id }),
  browserSubscriptionDrafts: () => invoke<SubDraft[]>("browser_subscription_drafts"),
  onBrowserPrompt: (cb: () => void): Promise<UnlistenFn> => listen("browser-prompt", () => cb()),
  onBrowserSuggestion: (cb: () => void): Promise<UnlistenFn> => listen("browser-suggestion", () => cb()),
  onLocked: (cb: (reason: string) => void): Promise<UnlistenFn> => listen<string>("vault-locked", (e) => cb(e.payload)),
};

/** Integrity problems found at unlock come back as `INTEGRITY:{json}`. */
export function integrityIssue(e: unknown): IntegrityIssue | null {
  const s = typeof e === "string" ? e : e instanceof Error ? e.message : "";
  if (!s.startsWith("INTEGRITY:")) return null;
  try { return JSON.parse(s.slice("INTEGRITY:".length)) as IntegrityIssue; } catch { return null; }
}

export function errText(e: unknown): string {
  if (integrityIssue(e)) return "This vault failed an integrity check.";
  const s = typeof e === "string" ? e : e instanceof Error ? e.message : String(e);
  return s.charAt(0).toUpperCase() + s.slice(1);
}

export function fmtDate(ts: number | null | undefined): string {
  if (!ts) return "—";
  return new Date(ts * 1000).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

export function fmtAgo(ts: number | null | undefined): string {
  if (!ts) return "never";
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}

export const roleLabel: Record<Role, string> = {
  master: "Master", backup: "Backup", recovery_usb: "Recovery USB", recovery_code: "Recovery code",
};

// ------------------------------------------------------------------ money & calendar helpers (no floating point)

/** Decimal places per currency (mirror of the backend table; default 2). */
const ZERO_DECIMALS = new Set(["JPY", "KRW", "ISK", "CLP", "VND", "XOF", "XAF", "XPF", "PYG", "UGX"]);
const THREE_DECIMALS = new Set(["BHD", "KWD", "OMR", "JOD", "TND", "LYD", "IQD"]);
export function decimals(currency: string): number {
  return ZERO_DECIMALS.has(currency) ? 0 : THREE_DECIMALS.has(currency) ? 3 : 2;
}
/** Currencies offered in forms (the backend accepts these and more). */
export const CURRENCIES = ["EUR", "USD", "GBP", "CHF", "CAD", "AUD", "SEK", "NOK", "DKK", "PLN", "CZK", "JPY", "INR", "CNY", "BRL", "MXN", "ZAR", "AED", "MAD", "DZD", "TND"];

/** "1 234,56 €"-style text built from integer minor units only. */
export function fmtMoney(m: Money | null | undefined): string {
  if (!m) return "—";
  const d = decimals(m.currency);
  const neg = m.minor < 0;
  const abs = Math.abs(m.minor);
  const p = 10 ** d;
  const frac = abs % p; // integer arithmetic only (|minor| <= 10^15 < 2^53)
  const whole = (abs - frac) / p;
  const wholeText = new Intl.NumberFormat(undefined, { maximumFractionDigits: 0 }).format(whole);
  const sep = new Intl.NumberFormat().formatToParts(1.5).find((x) => x.type === "decimal")?.value ?? ".";
  const body = d === 0 ? wholeText : `${wholeText}${sep}${String(frac).padStart(d, "0")}`;
  return `${neg ? "−" : ""}${body} ${m.currency}`;
}
/** Plain amount text for an input box ("12.99"), exact. */
export function amountText(m: Money | null | undefined): string {
  if (!m) return "";
  const d = decimals(m.currency);
  const abs = Math.abs(m.minor);
  const p = 10 ** d;
  const frac = abs % p;
  return `${m.minor < 0 ? "-" : ""}${(abs - frac) / p}${d ? "." + String(frac).padStart(d, "0") : ""}`;
}
/** Sum per currency, never mixing currencies. */
export function sumByCurrency(items: Money[]): Money[] {
  const t = new Map<string, number>();
  for (const m of items) t.set(m.currency, (t.get(m.currency) ?? 0) + m.minor);
  return [...t.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([currency, minor]) => ({ currency, minor }));
}
export function fmtMoneyList(list: Money[]): string {
  return list.length ? list.map(fmtMoney).join(" + ") : "—";
}

/** The user's local calendar date, "YYYY-MM-DD". */
export function today(): Day {
  const d = new Date();
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}
/** Whole days from today to `day` (negative = past). Calendar maths in UTC to avoid DST shifts. */
export function daysUntil(day: Day): number {
  const [y, m, d] = day.split("-").map(Number);
  const [ty, tm, td] = today().split("-").map(Number);
  return Math.round((Date.UTC(y, m - 1, d) - Date.UTC(ty, tm - 1, td)) / 86_400_000);
}
/** Calendar date plus whole days (UTC arithmetic, no time-zone shift). */
export function addDays(day: Day, n: number): Day {
  const [y, m, d] = day.split("-").map(Number);
  const t = new Date(Date.UTC(y, m - 1, d + n));
  return `${t.getUTCFullYear()}-${String(t.getUTCMonth() + 1).padStart(2, "0")}-${String(t.getUTCDate()).padStart(2, "0")}`;
}
export function fmtDay(day: Day | null | undefined): string {
  if (!day) return "—";
  const [y, m, d] = day.split("-").map(Number);
  return new Date(Date.UTC(y, m - 1, d)).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric", timeZone: "UTC" });
}
export function fmtInterval(i: Interval): string {
  if (i.count === 1) return { day: "Daily", week: "Weekly", month: "Monthly", year: "Yearly" }[i.unit];
  if (i.unit === "month" && i.count === 3) return "Quarterly";
  if (i.unit === "month" && i.count === 6) return "Every 6 months";
  return `Every ${i.count} ${i.unit}s`;
}
export const statusLabel: Record<SubscriptionStatus, string> = {
  active: "Active", trial: "Free trial", paused: "Paused", cancelled: "Cancelled", expired: "Expired", payment_failed: "Payment failed",
};
export const paymentStatusLabel: Record<PaymentStatus, string> = {
  expected: "Expected", paid: "Paid", failed: "Failed", refunded: "Refunded", cancelled: "Cancelled",
};
export const methodLabel: Record<MethodKind, string> = {
  credit_card: "Credit card", debit_card: "Debit card", paypal: "PayPal", bank_transfer: "Bank transfer", other: "Other",
};
