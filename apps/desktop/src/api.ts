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

export interface AppStatus { vault_exists: boolean; unlocked: boolean; vault_id: string | null; dev_simulated_usb: boolean }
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
}
export interface EntryDetail {
  id: string; title: string; domain: string; username: string; email: string; notes: string; category: string;
  classification: Classification; expires_after_days: number | null; created_at: number; modified_at: number;
  password_changed_at: number; has_password: boolean; strength_bits: number; recovery_codes_count: number;
  has_totp: boolean; history: number[];
}
export interface EntryForm {
  title: string; domain: string; username: string; password: string | null; email: string; notes: string;
  recovery_codes: string[] | null; totp_info: string | null; category: string; classification: Classification;
  expires_after_days: number | null;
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
export interface CopiesView { live_generation: number; copies: BackupCopy[] }
export interface CloudSuggestion { name: string; path: string; kind: "cloud" | "p2p"; note: string | null }
export interface EmailAddress { email: string; provider: string; accounts: [string, string][] }

export const api = {
  status: () => invoke<AppStatus>("app_status"),
  drives: () => invoke<Drive[]>("list_drives"),
  createVault: (passphrase: string, driveRoot: string, label: string) =>
    invoke<{ recovery_code: string }>("create_vault", { passphrase, driveRoot, label }),
  unlockUsb: (driveRoot: string, passphrase: string, acceptIntegrity = false) =>
    invoke<void>("unlock_usb", { driveRoot, passphrase, acceptIntegrity }),
  unlockRecovery: (code: string, acceptIntegrity = false) => invoke<void>("unlock_recovery", { code, acceptIntegrity }),
  backupCopies: () => invoke<CopiesView>("list_backup_copies"),
  useBackupCopy: (file: string) => invoke<void>("use_backup_copy", { file }),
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
