# 03 — Standalone web vault

A person with a supported browser and nothing installed must be able to enroll, unlock, manage and sync the vault. The web vault is part of the intended product and lands at milestone M3. It does not block the first private desktop release (decision D6). It is not an autofill provider, and it does not replace the OS integrations or the agent broker.

Only the R2 pack specified this client. This file restates it and aligns it with the rest of the consolidated design. Cryptographic compositions and browser behaviour remain review and feasibility gates (work order G0-08).

## 1. The trust statement, first

Web client code decrypts the vault. A compromised web origin, a malicious update, a hostile browser extension or an XSS flaw can steal data after unlock.

- TLS, end-to-end encryption, subresource integrity, CSP and a signed manifest checked by code from that same origin do not remove this risk.
- The risk is inherent to any hosted web vault. Signed native apps offer a separate delivery path, which is stronger but not absolute.
- Make no claim of zero knowledge against compromised client code.

Publish the incident steps in advance: suspend the web deployment, invalidate sessions, compare artefact hashes, notify the owner through a trusted device, then assess and rotate credentials and keys according to exposure.

## 2. What each surface does

| Surface | Works with nothing else installed | Main duties |
| --- | --- | --- |
| Web vault | Yes | Account bootstrap, device enrollment, recovery, create and edit, search, generator, one-time codes, explicit reveal and copy, passkey metadata, device revocation, import and export, attachments |
| Browser extension | No in the first release; it connects to the desktop app | Field detection, save and update, fill across origins. The OS provider is preferred for passkeys |
| Native desktop | Not applicable | Offline vault, OS-protected keys, system passkey provider, Quick Access fill, CLI and SSH broker |
| iOS and Android apps | Yes, each is independent | Native password and passkey providers, offline vault, approvals |
| Agent gateway | A provisioned workload or the desktop broker | Typed operations, requests and approvals. Never a web-session token |

The website cannot reach another origin's page and cannot act as a system authenticator. Reliable password fill on desktop still needs the extension.

## 3. Deployment

```text
https://vault.<owned-domain>    static React + TypeScript + Rust/WASM
   browser UI <-> dedicated crypto and storage worker
                        |
              ciphertext and signed operations
                        v
https://api.<owned-domain>      Cloudflare Worker: auth, schemas, limits
                        |
                 per-account routing
                        v
            Durable Object and private R2

Native apps and the browser's native host use the same sync protocol.
The agent broker uses separate credentials and a separate transport.
```

- A dedicated vault origin, not a path under a marketing site or another app.
- No third-party JavaScript, analytics, remote fonts, remote UI components, tag managers, preview widgets, or CDN features that rewrite scripts.
- Hashed assets served by Workers Static Assets. No server-rendered vault data.
- Separate deployment identities and least-privilege CI tokens for the static site and the API.
- Pinned JavaScript and Rust toolchains. Review npm dependencies and post-install scripts.
- Build from the reviewed commit. Record manifest hashes and signed provenance. Probe the live site independently and keep a rollback decision ready.
- Immutable caching for assets, revalidated HTML, `no-store` on account and secret-bearing API responses.
- Staging has its own origins and keys. Production vault data never goes to staging.

## 4. Shared core and storage

- `rp-wasm` exposes a narrow typed interface to the core, the crypto, canonical serialisation and sync verification.
- Storage and transport sit behind interfaces: SQLite and native HTTP on devices, IndexedDB and `fetch` in the browser. The WebAssembly target has no daemon and no filesystem dependency.
- Argon2id runs in a dedicated worker. Benchmark supported browser and device combinations against the approved minimum parameters. If memory is short or the runtime is unsupported, refuse to unlock and point to another client. Never lower the KDF silently.
- Do not assume threaded WebAssembly or `SharedArrayBuffer`. If needed, Gate 0 validates the isolation headers and browser support.
- Shared fixtures prove that every client produces identical encodings, signatures, ciphertexts, key wraps, migrations and conflict outcomes.

The UI sends typed commands to the crypto worker: `enroll`, `unlock`, `lock`, `query_metadata`, `save_item`, `prepare_reveal`, `generate`, `totp`, `sync_pull`, `sync_push`, `export_encrypted`.

- The worker owns the unlocked keyset and the decrypted search index. The UI sees only the fields an authorised operation needs. This limits accidental exposure. It is not a boundary against XSS.
- Render text only. No raw HTML, no scriptable rich text. Validate URL schemes. No secrets in URLs or error messages.
- Attachments are saved explicitly. No inline renderer for active HTML or PDF content.
- Persistent records are ciphertext, public device metadata, wrapped keys, opaque IDs, the signed roster and pending operations. No plaintext in `localStorage`, `sessionStorage`, caches, IndexedDB, history state, telemetry or crash reports.
- No service worker and no offline web shell in the first release. A browser may queue encrypted changes during a short disconnect. Unlock after a reload while offline is not promised. The native apps are the offline clients.
- If the browser evicts storage, re-enroll or recover. Never recreate the account silently.

## 5. Sign-in and unlock

Signing in to the service and unlocking the vault are separate. A server login alone can never unlock a vault.

### 5.1 States

`UNENROLLED → AUTHENTICATED_LOCKED → ENROLLING → LOCKED → UNLOCKED → LOCKED or REVOKED`

- A vault lock purges plaintext and keys at once.
- An expired transport session blocks sync until the next sign-in. It does not lock the vault by itself.
- Revocation closes sync, locks connected web clients and discards the session. It cannot erase data already copied.

### 5.2 Session rules

- Short-lived, scoped tokens with a device proof over the canonical method, path and body hash, a nonce, an expiry and an audience.
- A session cookie, if used, is host-only, `Secure`, `HttpOnly`, `SameSite=Strict`, with origin checks, a CSRF nonce and an exact CORS allowlist.
- No bearer tokens in `localStorage`, URLs or agent tools.
- Separate challenges for login and for enrollment.
- Same-site is not same-origin. Validate the exact origin and reject sibling domains.
- Rate-limit by account and device. Protect recovery from account enumeration.
- When WebAuthn is used for sign-in, verify the one-use challenge, exact origin, relying-party ID, audience, expiry, credential ownership, signature, user-presence and user-verification policy, and replay protection. Use reviewed libraries, not custom FIDO parsing. A WebAuthn signature is not a symmetric unwrap key.

### 5.3 First-time setup

1. Generate device keys, the Account Root Key and the Secret Key in the browser.
2. Show the Emergency Kit and confirm the owner saved it somewhere independent.
3. Register independent authenticators for sign-in and confirm that none depends on this vault. Record the access recovery code in the kit.

### 5.4 A new browser on an existing account

Two paths, matching `02_Architecture.md` section D.3:

- **Paired transfer.** The browser generates a device keyset and an ephemeral pairing key. A trusted device shows both fingerprints with the account and origin. The owner checks a short authentication string out of band and approves. The trusted device sends the keyset by HPKE and the roster gains a signed entry.
- **Recovery.** The owner signs in with an independent authenticator, or with the one-use access recovery code. The browser downloads the wrapped root key, unwraps it locally with the password and Secret Key, and enrolls fresh device keys under the recovered account authority.

The server cannot add a member who can decrypt. Pairing must resist substitution and replay. Verify the roster, epoch and checkpoint before accepting any record.

### 5.5 Temporary and remembered browsers

**Temporary session, the default.** The root key and device signing material live in memory only. Lock destroys them, and unlocking again needs a paired transfer or recovery. Label a shared-computer mode clearly and advise against untrusted machines.

**Remembered browser, optional, after Gate 0 validation.** If the authenticator and browser support the WebAuthn PRF extension:

1. Obtain the PRF output in a fresh user-verified ceremony.
2. Derive a wrapping key with reviewed HKDF, bound to the account, device, credential, purpose and version.
3. Wrap the browser's device keyset and the local root-key envelope with the suite's authenticated encryption.
4. Store only the encrypted envelope, the PRF salt and the credential ID. The PRF result stays on the client and is never part of what the server receives.
5. Require user verification at each unlock and check the expected credential binding.

Points to hold to:

- PRF credentials may be synced. They are not necessarily bound to one device.
- If PRF is unsupported, denied or reset, fall back to the temporary path. Never fall back to an unprotected remembered key.
- If PRF output is unavailable at registration, test support with a real assertion before enabling the feature.
- A non-extractable browser `CryptoKey` alone proves neither user verification nor hardware protection.
- Biometric prompts on the web come from the platform through WebAuthn. The OS may accept a PIN or security key instead. A website cannot demand Face ID or check a biometric template.

### 5.6 Lock handling

- Auto-lock after five minutes of inactivity by default, on explicit lock, on page freeze or navigation where observable, and on revocation at reconnect.
- The cross-tab lock broadcast carries no keys, tokens or plaintext. Each tab locks itself. Never share unlocked keys over `BroadcastChannel`.
- On lock: cancel pending reveals, clear decrypted DOM, clear the clipboard if still owned, terminate the crypto worker, drop key handles and search state.
- On back-forward cache restore and on tab resume, recheck lock and expiry before rendering.
- Fresh verification for export, for revealing high-risk items and for device enrollment.
- JavaScript garbage collection and the browser clipboard are best effort. The browser cannot see every OS sleep or lock event, so validate timers on resume.
- Never persist a decrypted session to restore a tab.
- Passkey private keys are not exportable from the web vault, except through a reviewed encrypted portability path.

## 6. Extension boundary

- First release: the extension connects to the desktop app as described in `02_Architecture.md` section F.2. The web vault manages items and copies values. The extension fills.
- Arbitrary websites may never call the vault origin or use `postMessage` to fetch credentials.
- A standalone extension is a later option, after the connected mode ships and passes independent review. It would embed `rp-wasm`, keep ciphertext in the extension's own origin, enroll as its own device and keep its own lock state.
- A standalone extension never borrows a web tab's session or DOM, never shares a key through a page bridge, and never sends private keys into a content script.
- When the Manifest V3 service worker is suspended, fail closed or unlock again through an approved extension context. No hidden plaintext persistence to stay alive.

## 7. Agents and the web vault

- The web dashboard may show enrolled devices and workloads, pending requests, grant scopes and redacted receipts. The owner may revoke from it.
- An agent never uses the owner's web session, browser storage, page DOM or unlock factors.
- Approval of an agent's use of a personal secret happens in a native app in the first release. Pre-authorised machine identities run unattended as described in `04_Agent_Access.md`.
- A WebAuthn-based web approval would need exact request binding, an independent review of the web-delivery risk, and separate explicit enablement.
- No bypass when no native device is available. No web endpoint returns raw personal credentials.

## 8. Security headers

Start from this policy and remove anything the real build does not need:

```text
default-src 'none'; base-uri 'none'; object-src 'none';
frame-ancestors 'none'; form-action 'self';
script-src 'self' 'wasm-unsafe-eval';
connect-src 'self' https://api.<owned-domain>;
worker-src 'self'; style-src 'self'; img-src 'self' data:
```

- Validate the WebAssembly CSP token on each supported browser. Never fall back to `unsafe-eval` or `unsafe-inline`.
- Bundle CSS. Avoid runtime inline styles.
- HSTS, `no-referrer`, `nosniff`, frame deny.
- Limit permissions. Camera only for a deliberate QR pairing path.
- Evaluate Trusted Types where supported, never as the only protection.
- No icon fetches by item URL.
- Explicit CORS. Body limits, schema version and credentials checked on every route.
- Test the real response headers in staging and production. Static assets and dynamic Worker responses may need different configuration.
- No debug console dumps in production.

## 9. Acceptance

Work orders G0-08 and W3-06 to W3-09 own this client. Suggested order: WebAssembly crypto vectors and KDF feasibility, the IndexedDB ciphertext adapter, enrollment and transport sign-in, lock and unlock, create-edit and sync, recovery with import and export, then hardening and release.

| Scenario | Required result |
| --- | --- |
| Fresh Chrome, Edge, Firefox and Safari with no app or extension | Enroll or recover, unlock, manage passwords, sync, lock and sign out |
| iOS Safari and Android Chrome | Responsive management in the browser; memory and KDF budgets pass. The native app stays the recommendation for fill |
| PRF unsupported, denied or reset | Recovery or paired transfer works. No silently weaker wrapper |
| Every authenticator lost | The access recovery code from the kit restores sign-in. No email-only key reset |
| Network captures, storage scans, telemetry and crash tests | No plaintext vault keys, passwords, one-time-code seeds or Secret Key. Expected clear metadata is documented |
| Web and native edits at the same time; revocation | Fixtures match, conflicts are kept, a revoked client cannot sync, no edit is lost |
| Tab lock, resume, back button, several tabs, expired session | No stale plaintext rendered. Locks hold on reactivation. Pending writes are ciphertext only |
| Hostile item content, cross-origin request, wrong relying party, clickjacking, tampered deployment | Denied or rendered inert. The first-party malicious-code limit is documented |
| Reload, storage eviction, private mode | The correct enrollment or recovery path. No account recreation and no plaintext residue |
| Import, export and recovery | Formats validated. No silent loss of unsupported passkeys. A restore drill on a clean browser |
| Agent call from a browser session | No implicit grant and no raw credential. Native approval or an agent-only identity is required |

**Release gate.** An independent browser security audit covering dependencies, XSS, enrollment, WebAuthn, PRF, storage, deployment integrity and session replay. Tests run on real supported browsers and operating systems, and unsupported configurations are published. Every web journey in this table passes before milestone M3 closes, alongside the gates in `05_Implementation.md`.

Nothing in this file implies that any test has been run.

## References

- Bitwarden: [security white paper](https://bitwarden.com/help/bitwarden-security-white-paper/); [password manager overview](https://bitwarden.com/en-gb/help/password-manager-overview/); [clients](https://github.com/bitwarden/clients).
- 1Password: [why it cannot read vault data](https://1password.com/blog/the-architectural-reason-1password-cant-read-your-vault-data); [browser extension security](https://support.1password.com/1password-x-security/).
- WebAuthn PRF: [W3C explainer](https://github.com/w3c/webauthn/blob/main/explainers/prf-extension.md); [MDN on WebAuthn extensions](https://developer.mozilla.org/en-US/docs/Web/API/Web_Authentication_API/WebAuthn_extensions); [Yubico developer guide](https://developers.yubico.com/WebAuthn/Concepts/PRF_Extension/Developers_Guide_to_PRF.html).
- Cloudflare: [static assets](https://developers.cloudflare.com/workers/static-assets/); [headers](https://developers.cloudflare.com/workers/static-assets/headers/); [security headers example](https://developers.cloudflare.com/workers/examples/security-headers/).
