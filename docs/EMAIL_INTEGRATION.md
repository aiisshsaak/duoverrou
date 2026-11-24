# DuoVerrou — Email Identity Integration (Phase 4)

## Implemented now (Live)
- Each vault entry stores its registration email (encrypted).
- **Email Identities** screen aggregates addresses → accounts, entirely from local decrypted data.

## Planned

### Inbox connections (OAuth 2.0 + PKCE)
- Gmail: Google OAuth installed-app flow with loopback redirect (`http://127.0.0.1:<random port>`), PKCE S256, scopes minimal (`openid email`, optionally `gmail.metadata` for "which services email you" — requires Google verification; start with identity only).
- Outlook / Microsoft 365: Microsoft identity platform, public client, PKCE, `openid email offline_access User.Read`.
- **DuoVerrou never asks for an email password.**
- Refresh tokens stored as encrypted vault records (same XChaCha20-Poly1305 record encryption); access tokens kept in memory only.
- Revocation: "Disconnect" deletes the record and calls the provider's revocation endpoint.

### Aliases
- Integrations only with providers that offer documented APIs (candidates: SimpleLogin, addy.io, Fastmail Masked Email via JMAP). API keys stored encrypted.
- DuoVerrou records alias → site mapping; create/disable/delete only where the provider API supports it.
- DuoVerrou **cannot** create aliases without such a provider; the UI says so.

### Organisation
- Categories (personal, work, shopping, legacy), recovery-address tracking per entry, "accounts still on an old address" report.

## Not in scope
A DuoVerrou mail server or mail relay.
