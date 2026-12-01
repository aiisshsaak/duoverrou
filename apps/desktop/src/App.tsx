import { useCallback, useEffect, useRef, useState } from "react";
import { api, type AppStatus, type VaultInfo, type Device } from "./api";
import { Icon, Logo, MaturityTag, type Maturity, useToast } from "./components/ui";
import { AuthScreens } from "./screens/Auth";
import { Dashboard } from "./screens/Dashboard";
import { VaultScreen } from "./screens/Vault";
import { EmailScreen } from "./screens/Email";
import { PasskeysScreen } from "./screens/Passkeys";
import { UsbScreen } from "./screens/Usb";
import { SecurityScreen } from "./screens/Security";
import { BackupsScreen } from "./screens/Backups";
import { SettingsScreen } from "./screens/Settings";
import { SubscriptionsScreen } from "./screens/Subscriptions";
import { PaymentsScreen } from "./screens/Payments";
import { PaymentMethodsScreen } from "./screens/PaymentMethods";
import { BrowsersScreen } from "./screens/Browsers";
import { BrowserPrompts } from "./components/BrowserPrompts";
import { RollbackAlarm } from "./screens/Integrity";

export type Page = "dashboard" | "vault" | "subscriptions" | "payments" | "methods" | "browsers" | "email" | "passkeys" | "usb" | "security" | "backups" | "settings";

const NAV: { id: Page; label: string; icon: string; m: Maturity }[] = [
  { id: "dashboard", label: "Dashboard", icon: "dashboard", m: "live" },
  { id: "vault", label: "Password Vault", icon: "vault", m: "live" },
  { id: "subscriptions", label: "Subscriptions", icon: "repeat", m: "live" },
  { id: "payments", label: "Payments", icon: "receipt", m: "live" },
  { id: "methods", label: "Payment Methods", icon: "card", m: "live" },
  { id: "browsers", label: "Browser Extension", icon: "globe", m: "partial" },
  { id: "email", label: "Email Identities", icon: "mail", m: "partial" },
  { id: "passkeys", label: "Passkeys", icon: "passkey", m: "proto" },
  { id: "usb", label: "USB Devices", icon: "usb", m: "live" },
  { id: "security", label: "Security Center", icon: "shield", m: "live" },
  { id: "backups", label: "Backups & Recovery", icon: "backup", m: "live" },
  { id: "settings", label: "Settings", icon: "settings", m: "live" },
];

const LOCK_REASONS: Record<string, string> = {
  usb_removed: "Vault locked: your USB key was removed.",
  inactivity: "Vault locked after a period of inactivity.",
  os_lock: "Vault locked because Windows was locked.",
  sleep: "Vault locked because the computer went to sleep.",
  manual: "Vault locked.",
  app_exit: "Vault locked.",
  replaced_with_copy: "Switched to the backup copy. Unlock it with your USB key and passphrase.",
};

export default function App() {
  const [status, setStatus] = useState<AppStatus | null>(null);
  const [page, setPage] = useState<Page>("dashboard");
  const [lockMsg, setLockMsg] = useState<string>("");
  const toast = useToast();

  const refresh = useCallback(async () => setStatus(await api.status()), []);

  useEffect(() => {
    refresh();
    const un = api.onLocked((reason) => {
      setLockMsg(LOCK_REASONS[reason] ?? "Vault locked.");
      refresh();
    });
    return () => { un.then((f) => f()); };
  }, [refresh]);

  if (!status) return <div className="center-screen"><Logo size={48} /></div>;
  if (!status.unlocked) {
    return <AuthScreens status={status} lockMsg={lockMsg} onUnlocked={() => { setLockMsg(""); setPage("dashboard"); refresh(); }} onChanged={refresh} />;
  }
  return <Shell page={page} setPage={setPage} onLock={async () => { await api.lock(); toast("Vault locked.", "ok"); }} />;
}

function Shell({ page, setPage, onLock }: { page: Page; setPage: (p: Page) => void; onLock: () => void }) {
  const [info, setInfo] = useState<VaultInfo | null>(null);
  const [current, setCurrent] = useState<Device | null>(null);
  const lastTouch = useRef(0);
  const [pageKey, setPageKey] = useState(0); // bump to reload the current page

  useEffect(() => {
    api.info().then(setInfo).catch(() => {});
    api.devices().then((d) => setCurrent(d.find((x) => x.is_current) ?? null)).catch(() => {});
  }, [page]);

  // Tell the user when a backup was refreshed in the background.
  const toast = useToast();
  useEffect(() => {
    const un = api.onBackupsSynced((n) => toast(n === 1 ? "Encrypted backup updated." : `${n} encrypted backups updated.`, "ok"));
    return () => { un.then((f) => f()); };
  }, [toast]);

  // Activity heartbeat for the inactivity lock (throttled).
  useEffect(() => {
    const onAct = () => {
      const now = Date.now();
      if (now - lastTouch.current > 15000) { lastTouch.current = now; api.touch().catch(() => {}); }
    };
    window.addEventListener("mousemove", onAct);
    window.addEventListener("keydown", onAct);
    return () => { window.removeEventListener("mousemove", onAct); window.removeEventListener("keydown", onAct); };
  }, []);

  const viaRecovery = info?.unlocked_with === "recovery_code";
  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand"><Logo /><div><div className="brand-name">DuoVerrou</div><div className="brand-sub">Personal identity vault</div></div></div>
        {NAV.map((n) => (
          <button key={n.id} className={`nav-item ${page === n.id ? "active" : ""}`} onClick={() => setPage(n.id)}>
            <Icon name={n.icon} />{n.label}{n.m !== "live" && <MaturityTag m={n.m} />}
          </button>
        ))}
        <div className="sidebar-foot">
          <div className="session-chip" title="The vault locks instantly if this key is removed.">
            <span className={`dot ${viaRecovery ? "warn" : "ok"}`} />
            <div style={{ minWidth: 0 }}>
              <div className="t">{viaRecovery ? "Unlocked with recovery code" : "Unlocked"}</div>
              <div className="s" style={{ whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>{viaRecovery ? "Set a new passphrase soon" : `${current?.label ?? "USB key"} · remove to lock`}</div>
            </div>
          </div>
          <button className="btn danger block" onClick={onLock}><Icon name="lock" size={16} />Lock now</button>
        </div>
      </aside>
      <main className="main" key={pageKey}>
        <RollbackAlarm onResolved={() => setPageKey((k) => k + 1)} />
        <BrowserPrompts />
        {page === "dashboard" && <Dashboard go={setPage} />}
        {page === "vault" && <VaultScreen />}
        {page === "subscriptions" && <SubscriptionsScreen openPayments={() => setPage("payments")} />}
        {page === "payments" && <PaymentsScreen />}
        {page === "methods" && <PaymentMethodsScreen />}
        {page === "browsers" && <BrowsersScreen />}
        {page === "email" && <EmailScreen />}
        {page === "passkeys" && <PasskeysScreen />}
        {page === "usb" && <UsbScreen />}
        {page === "security" && <SecurityScreen go={setPage} />}
        {page === "backups" && <BackupsScreen />}
        {page === "settings" && <SettingsScreen />}
      </main>
    </div>
  );
}
