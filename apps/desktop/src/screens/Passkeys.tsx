import { MaturityTag, ProtoBanner } from "../components/ui";
import { SYNTHETIC_PASSKEYS } from "../prototypeData";

export function PasskeysScreen() {
  return (
    <div className="page">
      <div className="page-head"><div><h1>Passkeys <MaturityTag m="proto" /></h1><p>Passwordless sign-in with standard WebAuthn / FIDO2 passkeys.</p></div></div>
      <ProtoBanner>This screen shows how passkeys will be presented. Nothing here is connected. DuoVerrou will use the standard WebAuthn APIs of Windows and the browser — never a proprietary protocol.</ProtoBanner>
      <div className="card" style={{ marginBottom: 14 }}>
        <table className="t">
          <thead><tr><th>Website</th><th>Account</th><th>Stored by</th><th>Created</th></tr></thead>
          <tbody>{SYNTHETIC_PASSKEYS.map((p) => <tr key={p.site + p.user}><td><b>{p.site}</b></td><td className="muted">{p.user}</td><td><span className="tag neutral">{p.store}</span></td><td className="muted">{p.created}</td></tr>)}</tbody>
        </table>
      </div>
      <div className="grid g3">
        <div className="card"><h3>Managed by Windows Hello</h3><p className="small muted">Passkeys created with Windows Hello stay in Windows. DuoVerrou can list sites that use them, but cannot read or export them.</p></div>
        <div className="card"><h3>Managed by other providers</h3><p className="small muted">Passkeys in Google Password Manager, iCloud Keychain or a hardware security key remain with that provider. DuoVerrou records where each one lives.</p></div>
        <div className="card"><h3>Migration plan</h3><p className="small muted">For sites that support passkeys, DuoVerrou will flag the account, guide you to create a passkey, and then let you retire the password.</p></div>
      </div>
    </div>
  );
}
