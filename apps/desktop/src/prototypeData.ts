// SYNTHETIC data for prototype screens only. These are not real accounts and
// are never stored in a vault. Screens that use this file show a
// "Prototype" badge.

export const SYNTHETIC_INBOXES = [
  { email: "alex.martin@example.com", provider: "Gmail (demo)", category: "Personal", status: "connected", note: "OAuth token would be stored encrypted" },
  { email: "a.martin@contoso.example", provider: "Outlook (demo)", category: "Work", status: "connected", note: "Read-only scope" },
  { email: "old.address@example.org", provider: "Other (demo)", category: "Legacy", status: "attention", note: "Still used by 2 accounts — migrate them" },
];

export const SYNTHETIC_ALIASES = [
  { alias: "shop.k3x9@alias.example", site: "Amazon (demo)", enabled: true },
  { alias: "news.p0q2@alias.example", site: "Newsletter (demo)", enabled: false },
  { alias: "travel.z81m@alias.example", site: "Airline (demo)", enabled: true },
];

export const SYNTHETIC_PASSKEYS = [
  { site: "github.com", user: "alex-martin-demo", store: "Windows Hello", created: "Mar 2026" },
  { site: "google.com", user: "alex.martin@example.com", store: "Google Password Manager", created: "Jan 2026" },
  { site: "microsoft.com", user: "a.martin@contoso.example", store: "Security key (FIDO2)", created: "Nov 2025" },
];
