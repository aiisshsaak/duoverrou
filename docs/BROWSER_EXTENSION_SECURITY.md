# DuoVerrou — Browser Extension Security Design (Phase 3)

Status: design approved for implementation; no extension code shipped yet.

## 1. Architecture

```
Web page ── content script (isolated world) ── service worker (MV3)
                                                   │ chrome.runtime.connectNative
                                                   ▼
                                     duoverrou-native-host.exe (stdio, per-user)
                                                   │ named pipe, per-user ACL
                                                   ▼
                                     DuoVerrou desktop (Rust) — decides everything
```

- Chromium **native messaging** (no localhost HTTP server, no WebSocket): the browser launches the host only for extension IDs listed in the host manifest `allowed_origins` (`chrome-extension://<pinned id>/`).
- Host ↔ desktop: Windows named pipe `\\.\pipe\duoverrou-<user SID>` with a DACL restricted to the current user; the desktop verifies the client process image path and Authenticode signature (release builds).
- Session key: X25519 pairing on first install, confirmed by the user in the desktop app (6-digit comparison code); later messages are AEAD-encrypted under the pairing key so a different same-user process cannot simply replay requests through the pipe.

## 2. Fill protocol

1. Content script detects a login form; sends `{tabId, frameUrl}` (no DOM data) to the service worker.
2. Service worker sends `fill_request{origin}` where `origin` comes from `chrome.tabs`/`sender.origin`, **never** from page content.
3. Desktop independently:
   - parses the origin (scheme must be `https`, except `http://localhost` in dev);
   - computes the exact host and compares to the entry's stored exact domain (case-insensitive, IDNA-normalised, no wildcard, no eTLD+1 broadening unless the user explicitly marks an entry "match subdomains");
   - rejects punycode look-alikes that differ from the stored domain;
   - requires the vault to be unlocked and the USB present;
   - shows a native approval prompt (first fill per site per session, or always for `critical` entries).
4. Desktop returns `{username, password}` for that single entry, encrypted to the pairing key; the content script fills only fields in the top-level frame or same-origin frames (no cross-origin iframes).
5. No clipboard, no external service, no caching in extension storage.

## 3. Threats

| Threat | Control |
|---|---|
| Malicious page requests arbitrary entries | Desktop only answers for entries whose exact domain equals the verified tab origin. No "list entries" API. |
| Look-alike domains (`paypa1.com`, IDN homographs) | Exact match + IDNA normalisation; no fuzzy matching. |
| Malicious extension impersonating ours | Native host `allowed_origins` pinned to our ID; pairing confirmation in desktop. |
| Compromised extension | Can only request fills for sites the user visits and approves; cannot enumerate the vault. A compromised extension can read filled values from the DOM — outside protection boundary. |
| Same-user malware talking to the pipe | Pairing key + process verification raise the bar; full same-user compromise is out of scope (THREAT_MODEL #4). |
| Clickjacking on fill | Fill only on user gesture (click on the DuoVerrou in-field icon or keyboard shortcut). |

## 4. Permissions (manifest)

`"permissions": ["nativeMessaging", "activeTab", "scripting"]` — no `<all_urls>` host permission, no `tabs` history access, no remote code (MV3 forbids it), strict CSP.

## 5. Firefox

Same native-messaging model (`allowed_extensions`), after Chromium ships.
