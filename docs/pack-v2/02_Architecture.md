# 02 — Architecture

The server is treated as hostile. It stores and orders ciphertext, and every key and every sharing decision is checked on a device the owner controls. One Rust core holds the cryptography, data model, matching, passkey authenticator, sync and policy, and every client embeds it.

Everything in this file is a proposal for specialist review. No algorithm, composition or wire format is approved until work order G0-02 in `05_Implementation.md` closes.

## A. Goals and non-goals

**Goals**

- One owner, several trusted devices, each able to work offline.
- Windows, macOS, iOS and Android, each registered as the system credential provider where the OS offers one.
- A standalone web vault that needs no install.
- Ciphertext-only sync on Cloudflare, with a local-only mode that needs no cloud account.
- Bots and CI authorised separately from the owner, with no route to the personal vault.
- A key hierarchy that already supports sharing, so sharing can ship later without a new protocol.

**Non-goals for the first release**

- Enterprise SSO, directory sync and multi-tenant administration.
- Privileged access management, bundled VPN or identity-theft services.
- A Linux desktop app. The CLI covers Linux.
- Universal background typing, or fill in any app merely because it shows a password field.
- A custom OS sign-in provider that replaces Windows Hello.
- Family and team sharing in the product. The protocol supports it; the product ships it at P2.

## B. Components and trust boundaries

```text
 Apple app + AutoFill ext      Android app + provider
        | UniFFI                     | UniFFI
        +-------- Rust core ---------+
                     |
    crypto · vault · match · FIDO · sync · policy
                     |
      +--------------+----------------+
      |                               |
 rightpassd (desktop)          Web vault (WASM)
   |      |       |                   |
  UI   browser  CLI · MCP · SSH       |
       bridge     |                   |
         |     agent or model         |
     web page   (untrusted)           |
   (untrusted)                        |
      |                               |
      +------ signed ciphertext ------+
                     |
                     v
        Cloudflare Worker (API, holds no key)
          |            |             |
     Account        R2 blobs     D1 directory
  Durable Object  (ciphertext)   (no vault data)
```

| Component | Holds decrypted keys? | Notes |
| --- | --- | --- |
| Rust core | Only inside its host process | The one audited implementation of every security-critical path |
| `rightpassd` | Yes, while unlocked | One signed process per logged-in desktop user. Not an elevated service. Owns all decrypted key material and local writes on desktop |
| Desktop UI | No | A client of the daemon. Tauri 2 with bundled, signed assets and no remote navigation. No generic shell or filesystem RPC through the webview. Approval and provider surfaces are native |
| Apple extension, Android services | Yes, per request | Separate processes that must work on cold start. They cannot assume the main app or a daemon is alive. They reach a shared encrypted store through the OS sandbox |
| Browser extension | No | Thin. It asks the desktop app over native messaging and never persists a decrypted vault |
| Web vault | Yes, in a dedicated worker while unlocked | Same core through WebAssembly, with an IndexedDB ciphertext store. See `03_Web_Vault.md` |
| CLI, MCP server | No | Thin clients of the daemon or the workload broker |
| Workload broker | Only agent-vault keys | A separate process and identity for unattended jobs. See `04_Agent_Access.md` |
| Worker, Durable Object, R2, D1 | Never | Routing, ordering, limits and storage of ciphertext |

There is one schema, one set of FIDO primitives and one matching policy across all clients.

## C. Threat model

| Attacker or failure | Defences | What remains |
| --- | --- | --- |
| Cloud or database compromise | End-to-end encryption, opaque identifiers, a second secret the server never sees, device signatures, signed roster | Metadata such as traffic, account, sizes and timing. Deletion and denial of service. A fork or rollback shown to an isolated fresh device |
| Stolen locked device | OS-protected device key, vault lock, memory hygiene | An offline attack if the unlock factor or the OS is compromised |
| Malicious site or iframe | Exact origin and relying-party checks, top-frame policy, explicit fill, target binding | The target site sees a password after a legitimate fill |
| Prompt-injected agent | No secret reads by default, narrow capabilities, isolation, a trusted approval UI | An authorised action can still do damage. A response shown to the agent may contain secrets |
| Local malware running as the same user | Peer identity, code signature where available, sandboxing, a separate OS identity for untrusted agents | Same-user code, or an administrator, may read memory or input. This is not a strong boundary without OS isolation |
| Compromised web origin or active XSS | Isolated static origin, no third-party code, strict CSP, reviewed releases, no persistent unwrapped keys | Malicious delivered code can steal secrets at unlock. Signed native clients offer a separate delivery path |
| Malicious update or dependency | Signed artefacts, pinned dependencies, review, reproducible builds where feasible, no remote UI code | Compromise of the release signer |
| Lost devices or interrupted sync | Local offline vault, Emergency Kit, encrypted export, verified restore | Losing the password, the Secret Key and every device loses the vault |

Rules that follow from the model:

- Never promise that biometric unlock protects against a fully compromised OS.
- Never collect biometric templates. The OS does the verification.
- No secrets in telemetry, crash reports, screenshots, search indexes, push payloads or logs.
- Reveal and copy are deliberate human actions. Clipboard clearing is best effort and must never overwrite something the user copied later.
- The server still sees account identifiers, the device list, vault membership, item counts and sizes, timestamps and IP addresses. Say so plainly in the privacy policy.

## D. Cryptography

### D.1 Proposed suite, version 1

| Purpose | Choice | Notes |
| --- | --- | --- |
| Password hashing | Argon2id (RFC 9106) | Start testing at 64 MiB, 3 passes, 4 lanes. Calibrate for 250 to 750 ms. Raise memory where the platform allows |
| Key derivation | HKDF-SHA-256 with a distinct label per purpose | No key serves two roles |
| Authenticated encryption | XChaCha20-Poly1305 with random 192-bit nonces | An AES-GCM suite may be reviewed separately for compliance-bound deployments. There is no automatic downgrade |
| Signatures | Ed25519 | Account signing key and device signing keys |
| Key transfer | HPKE (RFC 9180) with X25519, HKDF-SHA-256, ChaCha20-Poly1305 | A hybrid post-quantum KEM is decision D7 in `06_Decisions_and_Risks.md` |
| Service sign-in | Device signatures, plus an independent WebAuthn authenticator | Kept independent of vault decryption. OPAQUE (RFC 9807) is the alternative under decision D3 |
| Passkeys | ES256 on P-256 first | An unsupported algorithm gets an explicit refusal. Passkey keys are independent of account keys |
| Randomness | OS generator on native; Web Crypto `getRandomValues` through a reviewed binding in the browser | |

Use reviewed primitives and one versioned, externally reviewed composition. No hand-rolled encryption, password hashing or signature verification.

### D.2 Key hierarchy

```text
 account password --Argon2id--+
                              +--HKDF--> Account Unlock Key
 Secret Key (Emergency Kit) --+           (never stored, never sent)
                                                |
                                             unwraps
                                                v
 OS-held device unlock key --unwraps--> Account Root Key
 (released by OS verification)                  |
                    +---------------------------+
                    |                           |
                 unwraps                     unwraps
                    v                           v
           Account keyset                  Vault key (one per vault)
   (encryption pair, signing pair)              |
                    |                        unwraps
                  signs                         v
                    v                      Item key (one per revision)
              device roster                     |
                                            decrypts
                                                v
                                           item fields

 Three ways a key is handed on. None passes the server unwrapped.
  1. Device transfer: HPKE to a new device the owner has verified.
  2. Sharing (P2): a vault or item key wrapped to a signed recipient key.
  3. Machine provisioning: an agent-vault key wrapped to an enrolled
     machine's key. No personal key is ever wrapped to an agent.
```

| Key | How it is made | What it protects |
| --- | --- | --- |
| Secret Key | 256 random bits, generated on the first device, printed in the Emergency Kit | With the password, the Account Unlock Key. The R2 pack calls this the recovery secret |
| Account Unlock Key | Argon2id over the account password, then HKDF with the Secret Key under a label bound to the account ID and suite version | The wrapped Account Root Key held by the server |
| Account Root Key | 256 random bits, generated on the first device, never sent unwrapped | The account keyset and the owner's vault keys. A password change rewraps this key and nothing else |
| Account keyset | An X25519 encryption pair and an Ed25519 signing pair | The signing key signs the device roster and, later, shares. The encryption key receives keys shared by others |
| Vault key | 256 random bits per vault, independent of every other key | Item keys. Typical vaults: personal, work, high-risk, agent |
| Item key | 256 random bits per item revision, wrapped by the vault key | One item, so a compromise or a later share is scoped to that item |
| Attachment key | 256 random bits per attachment | Chunks, with chunk index and total authenticated |
| Device keys | An Ed25519 signing key and an X25519 encryption key, generated on the device | Request proofs, signed mutations, key transfer. Private halves stay in the OS key store and are hardware-bound where the platform allows |
| Device unlock key | Created in the Secure Enclave, Android Keystore or TPM, released by OS verification | A local wrapped copy of the Account Root Key |

Rules for the hierarchy:

- An agent vault's key never derives from the personal root. A machine identity receives the agent vault key wrapped to its own public key and nothing else.
- No personal vault key or item key is ever wrapped to an agent, a remote broker or a vendor-hosted extension. Once a recipient holds a key, revoking its grant cannot take the key back. Personal credentials are used inside the owner-controlled broker, and a remote agent receives only the result.
- Every ciphertext and every key wrapper carries associated data that binds the account, vault and item identifiers, the parent revision, the suite version, the field or payload role and the key epoch, in an unambiguous canonical encoding. Associated data is not private, so titles and URLs never go there.
- The Argon2id salt is derived on the device from the Secret Key and the account ID. The server supplies nothing the first derivation depends on except parameters, and the client bounds those between a reviewed floor and a ceiling before it touches an untrusted envelope. No silent weakening.
- Signing and encryption keys are separate. Nonces are never reused under one key.
- Suspected root compromise means rotating keys and the credentials inside. Ciphertext and plaintext already copied cannot be recalled.

### D.3 Sign-in is independent of vault decryption

Two separate things happen when a device joins:

1. **Transport sign-in** proves to the sync service that this device may fetch and push ciphertext.
2. **Vault unlock** happens only on the device, with the password and Secret Key or a transfer from a trusted device.

Neither can stand in for the other. Resetting transport access can never decrypt data, and no password-derived value is ever sent to the server or stored there.

| Situation | Transport sign-in | Vault keys |
| --- | --- | --- |
| A device already enrolled | It signs a one-use server challenge with its device signing key. The service returns a short-lived session bound to the device, a nonce and an audience. Each request carries a proof over the canonical method, path and body hash | Already on the device, behind the OS-held key |
| A new device, with a trusted device at hand | The trusted device vouches during pairing, by QR code or short authentication string that binds both public keys, the account and the transaction | The trusted device, after fresh OS verification, sends the Account Root Key by HPKE. The roster gains a signed entry |
| A new device, with no trusted device | An independent WebAuthn authenticator: a hardware key, or a platform authenticator outside RightPass | Download the wrapped root key, unwrap it locally with the password and Secret Key, then enroll fresh device keys |
| No device and no authenticator | A one-use access recovery code from the Emergency Kit. It opens a recovery-scoped session that can fetch the wrapped root key and enroll one device, and nothing else | As above |

- Register at least two independent authenticators at setup. Never use a passkey stored only inside RightPass.
- The access recovery code is a transport secret. The server holds its hash. It is independent of the Secret Key, which the server never sees in any form.
- There is no email-only path to vault keys. Email can notify. It cannot recover.
- Section D.9 defines what each recovery step does to sessions and devices.

**The alternative under D3.** The single guide proposed OPAQUE (RFC 9807), with an input derived from the password and the Secret Key, so that one ceremony both signs in and bootstraps a new device. It needs no separate authenticator. It also couples sign-in to the vault secrets and places a password-derived record on the server. OPAQUE stops precomputation and makes online guessing a server round trip. After a server compromise, though, the record can be attacked offline, and only the Secret Key in the input makes that attack infeasible. The crypto reviewer should evaluate both designs at G0-02.

### D.4 Device enrollment and the roster

- The roster is the signed, monotonically versioned list of devices allowed to sync. Sharing later adds members to the same structure.
- The account signing key signs each roster version from a trusted device after fresh OS verification. That device countersigns, so the log shows which device acted.
- Every device pins the account signing key. Its fingerprint is printed in the Emergency Kit.
- A revoked device cannot write once the server has seen the new roster, and a malicious server cannot forge a roster change.
- Enrollment is authenticated pairing. Encrypting to a public key that the server supplied is not enough.

### D.5 Unlocking a device

1. On first sign-in the device derives the Account Unlock Key and unwraps the Account Root Key.
2. The device creates a hardware-backed wrapping key in the Secure Enclave, Android Keystore or TPM, tied to the current biometric enrollment.
3. It wraps a local copy of the Account Root Key with that key.
4. On later unlocks the OS prompts for Face ID, Touch ID, Windows Hello or Android biometrics, and only then releases the key to the core in memory.

Enrollment and unlock are separate. A change of enrolled biometrics may invalidate the local wrapper, and the fallback is the password with the Secret Key, or transfer from a trusted device. A locally cached password-only wrapper is not a default. Offer it only after an explicit review of the reduced security.

**Windows needs proof before any claim.** A `UserConsentVerifier` prompt alone is not cryptographic protection of a DPAPI blob. `KeyCredential.RequestSignAsync` is a signing operation. Gate 0 must demonstrate a documented OS-gated key unwrap. If it cannot, label the mode as less protected and fall back to the password with the Secret Key. Do not derive a symmetric key from Hello signatures, and do not treat user-scoped DPAPI as per-use biometrics.

On Android, strong biometric and device-credential configurations vary by API level. Use the documented key policy, and do not claim that weak face unlock equals hardware protection.

### D.6 Recovery at a glance

| Lost | Recovery |
| --- | --- |
| One device | Revoke it in the roster from another device. Rotate the credentials it could reach |
| All devices | Sign in with an independent authenticator or the access recovery code, then unlock with the password and the Secret Key from the Emergency Kit |
| Password, with a device still unlocked | Set a new password from that device, which rewraps the root key. If compromise is suspected, rotate the root key as well (D.9) |
| Every authenticator | The access recovery code from the kit, then register new authenticators |
| Password, Secret Key and every device | The vault is gone. Setup must make this plain and must confirm the kit was saved |

The Emergency Kit holds the Secret Key, the access recovery code, the account ID, the sync origin, the suite version, the signing-key fingerprint and the recovery generation at the time of printing. The owner saves it outside the cloud that holds the vault. Trusted-contact recovery after a waiting period is P2.

### D.7 Keys in memory

- No global unlocked singleton reachable from UI code. Use scoped handles to decrypted material.
- Zeroise buffers on drop, lock memory where practical, avoid string conversion and extra copies across FFI.
- Disable secret-bearing dumps where the OS permits: `PR_SET_DUMPABLE=0` on Linux, `PT_DENY_ATTACH` on macOS.
- Auto-lock on session lock, suspend, user switch, explicit lock, extension lifecycle, and after five minutes of inactivity by default.
- Sensitive operations need fresh verification per use, not merely an open vault.
- Zeroisation and memory protection are best effort. Say so.

### D.8 Passkeys as a provider

- The core embeds a software authenticator. Evaluate passkey-rs first.
- A passkey item stores the credential ID, relying-party ID, user handle, user name, algorithm, the private key, the sign-count policy, backup eligibility and backup state.
- On an assertion request the core decrypts the item in memory, signs, and zeroises the private key at once.
- Conform to WebAuthn Level 3. Check the relying party and origin through the trusted OS or browser request, secure context, `allowCredentials`, user handle, user-presence and user-verification flags, challenge and requested algorithm.
- Synced software passkeys are exportable encrypted keys. Do not fake attestation or user verification.
- Support several passkeys per relying party. Device-bound keys stay local and are never exported.
- Test with conformance vectors and FIDO tools, not a self-defined protocol.

### D.9 Recovery and credential lifecycle

Every change to how the account is reached or unlocked is a signed statement that carries a **recovery generation**: a counter that only goes up. The account signing key signs each generation. Every device pins the highest generation it has seen and refuses anything older.

| Operation | Who may authorise it | What changes | Effect on sessions and devices | Generation |
| --- | --- | --- | --- | --- |
| Change the password, routine | An unlocked enrolled device, with fresh OS verification and the current password | The root key is rewrapped under the new Account Unlock Key | None. Other devices keep their local wrappers | +1 |
| Re-issue the Secret Key, routine | The same | A new Secret Key and a new Emergency Kit. The root key is rewrapped. The old kit is void | None | +1 |
| Change the password or Secret Key after suspected compromise | The same, confirmed on a second device where one exists | A new Secret Key and kit, a **new Account Root Key**, a rewrapped keyset, and a new key epoch for every vault | All sessions are revoked. Every other device must pair again | +1 |
| Add or remove an authenticator | An unlocked enrolled device, with fresh OS verification | The list of transport credentials | Removing one ends the sessions it opened | +1 |
| Use an access recovery code | The code, once | The code is consumed. A new code is issued with a new kit page | Every other session is revoked. Enrolled devices are told at their next contact | +1 |
| Reset transport access when every authenticator is lost | An unlocked enrolled device | New authenticators replace the old ones | Sessions opened by the removed credentials end | +1 |
| Revoke a device | Another unlocked device, with fresh OS verification | A new signed roster version. The device's transport key and sessions are revoked | Its sessions end. If it was lost or stolen, give its vaults a new key epoch and rotate the credentials it could reach | Roster +1 |
| Recover on a new device | An authenticator or access code for transport; the password and Secret Key for keys | A new device entry in the roster | None, unless a recovery code was used | Roster +1 |

Why the compromise row differs: a routine password change rewraps the same root key. Anyone who kept the old envelope and holds the old password and old Secret Key can still unwrap it. After a suspected compromise, rotate the root key and the vault key epochs, and then the credentials inside as needed.

**When the server presents stale state**

- A device that has seen generation N refuses an envelope or a credential list marked below N, and anything not signed by the pinned account signing key.
- A fresh device has nothing pinned. It uses the generation and the signing-key fingerprint printed on the Emergency Kit as a floor. It cannot detect a state that is stale but newer than the kit. A cross-check with another device closes that gap, as it does for fork detection.
- A stale envelope helps only an attacker who also holds the old password and old Secret Key. That is the case the compromise row exists for.
- The server enforces single use of a recovery code, and a malicious server could replay one. The code grants transport only, and the signed generation bump that follows recovery makes a replay visible to every other device.
- Revocation cannot erase data already copied, and a malicious server can always deny service.

Each row above is a test case under work order W3-04.

## E. Data model

### E.1 Items

```text
Item    { id, vault_id, type, title, fields[], origin_rules[], app_bindings[],
          tags[], favorite, created, updated, notes, attachment_refs[],
          history_policy }
Field   { field_id, type, label, value, sensitivity, allowed_uses }
Login   { username, password, urls[], totp_seed?, recovery_codes[] }
Passkey { credential_id, rp_id, user_handle, user_name, cose_algorithm,
          private_key_ref, protection, sign_count_policy, backup_eligible,
          backup_state, extension_state, creation_time }
ApiCredential { service, auth_scheme, issuer, scope, expiry, secret_ref,
                allowed_hosts[], header_template }
SshKey  { public_key, private_key_ref, algorithm, fingerprint, constraints }
```

Also supported: payment cards, secure notes, identities, documents, licence keys and Wi-Fi. Card security codes and identity secrets are never copied into an agent vault by default.

- `allowed_uses` on a field says what may be done with it: fill, sign, inject into a request, reveal to the owner.
- Extensions are versioned, and unknown fields are preserved on round trip.
- `schemas/core-types.rs` is a starter for these types.

### E.2 Local store

- SQLite in WAL mode, with application-level encryption of every sensitive field. Lookup keys are opaque identifiers.
- The decrypted search index lives in memory only while unlocked. No full-text index of plaintext on disk.
- SQLCipher is optional defence in depth, to be added only after proving it works inside the mobile extensions.
- Tables: `schema_versions`, `device_state`, `vault_envelopes`, `item_revisions`, `current_heads`, `pending_ops`, `conflict_heads`, `attachment_refs`, `signed_roster`, `audit_events`.

### E.3 Generator, health, export

- The password generator uses the system random generator. Passphrases use a reviewed word list. No language model is involved.
- Health checks run locally: duplicates and weak passwords. Breach checks are opt-in and use k-anonymity, never sending a full password or hash.
- No automated password rotation unless a service offers a supported flow.
- Exports are encrypted by default. A plaintext export needs fresh verification, runs locally and shows a warning.

## F. Platform integration

The OS invokes RightPass in any participating app on iOS, Android and macOS, and for passkeys on Windows 11. Passwords in Windows apps are the one gap, covered by the browser extension and an explicit Quick Access fill.

| Platform | Passwords | Passkeys | Unlock key | Limits and fallback |
| --- | --- | --- | --- | --- |
| iOS and iPadOS 17+ | [Credential provider extension](https://developer.apple.com/documentation/authenticationservices/ascredentialproviderviewcontroller) with `ASCredentialIdentityStore`: fills Safari, other browsers and apps, supplies one-time codes, saves and generates | The same extension | Face ID or Touch ID releases a device-only Keychain item (`SecAccessControl`, `LAContext`) | The user must select the provider. The extension has tight memory and time budgets |
| macOS 14+ | The same extension class: Safari and native apps | The same extension | Touch ID, same mechanism | Chrome and Firefox passwords need the browser extension. Legacy fill needs the Accessibility permission. No secure-input bypass |
| Android 14+ | [Credential Manager provider](https://developer.android.com/identity/sign-in/credential-provider); Autofill service for older systems and for apps that have not adopted Credential Manager | The same provider service | `BiometricPrompt.CryptoObject` with an auth-per-use Keystore key, StrongBox where available | OEM and browser variation. Apps that draw their own fields. Verify `CallingAppInfo` by package signing certificate and Digital Asset Links. No accessibility scraping |
| Windows 11 with the November 2025 update or later | No provider API for passwords: browser extension, plus Quick Access fill into the focused, verified field | [Passkey plugin](https://learn.microsoft.com/en-us/windows/apps/develop/security/third-party): a COM authenticator registered by a packaged MSIX app, working in browsers and native apps, verified by Windows Hello | Windows Hello with a TPM-backed key, subject to the proof in D.5 | The user enables the plugin under Settings, Accounts, Passkeys, Advanced options. No fill on the secure desktop or into elevated prompts |
| Desktop browsers | Manifest V3 extension: inline fill, save, update, phishing checks | The OS provider where one exists; the extension only where none does | Handed to the desktop app over native messaging | A Safari web extension ships inside the macOS app if needed |

Test on every platform: enrollment reset, OS account lock, app reinstall, hardware unavailable, and the fallback path.

### F.1 Why the browser extension is mandatory on desktop

1. Windows has no password provider API for third parties.
2. Chrome and Firefox on macOS do not use the system credential provider for passwords.
3. Save prompts, phishing warnings and agent lockdown only exist where our code runs inside the page.

On iOS and Android no extension is needed. The system provider serves browsers and apps.

### F.2 Browser extension rules

- The content script detects fields and sends a schema-bound request to the background worker. It never touches the vault or native messaging directly.
- The background worker takes the origin, tab, frame, document ID and top-level origin from the browser, never from the page.
- The native host accepts only signed, registered extension IDs, after a pairing handshake, with bounded messages.
- The daemon returns one permitted value, into the matching target, after approval and lock policy pass.
- Revalidate navigation and frame immediately before the fill. Cancel a stale request.
- Match the exact HTTPS origin by default. Aliases are explicit, such as Apple's shared-login domains or verified app associations. A registrable-domain match may suggest an item for the user to confirm. It never fills by itself.
- Deny cross-origin iframes by default. Never fill hidden fields.
- No remote scripts and no blanket auto-submit. Confirm save and update. Never overwrite a password silently.
- Prefer the OS for passkeys. Intercept in the page only where necessary and permitted, after independent review, with clean abort and no double prompts.
- The extension holds no long-lived keys and no decrypted vault.

A standalone extension that embeds the core through WebAssembly is a later option, described in `03_Web_Vault.md`.

### F.3 Quick Access fill for native desktop apps

- An explicit global hotkey opens a trusted picker that shows the target app's identity.
- Verify the active process, its signature or executable identity, and the focused accessible field. Then fill once.
- Use UI Automation on Windows and the Accessibility API on macOS first. Keyboard emulation is a deliberate fallback where permitted.
- Abort if focus changes or the target cannot be verified.
- No monitoring of keystrokes, no fill into UAC, elevated or lock-screen prompts, no password harvesting.
- For `sudo` in a terminal, use OS-approved mechanisms and not password replay.
- Some apps refuse fill by design. Manual copy with a warning is the last resort.

### F.4 Import and export

- Support the FIDO Credential Exchange format, which iOS 26 uses to move passwords and passkeys between managers.
- Import a supported subset of NordPass, 1Password (including 1PUX), Bitwarden CSV and JSON, and KDBX.
- Report everything that was not imported. No silent drops.
- Passkeys that a vendor will not export must be registered again. Make no promise that every existing passkey migrates.

## G. Backend on Cloudflare

One Worker fronts a Durable Object per account. It signs devices in, checks access, orders writes and pushes change notices. It never holds a key.

| Component | Cloudflare product | Holds | Notes |
| --- | --- | --- | --- |
| API | Worker running Hono, with strict request schemas | Nothing | Sign-in, request proofs, rate limits, routing. No request-body logging |
| Account store | Durable Object with SQLite, one per account | The signed roster, transport credentials and sessions, recovery generations, wrapped keys, the append-only log of encrypted mutations, checkpoints | One writer keeps changes ordered and transactional. [10 GB per object](https://developers.cloudflare.com/durable-objects/platform/limits) † |
| Directory | D1 | Routing lookups only: email, credential ID and machine token to account | No vault contents and no credentials. [10 GB per database](https://developers.cloudflare.com/d1/platform/limits) on the paid plan † |
| Attachments and snapshots | R2, private buckets | Files encrypted on the device | Short-lived upload authorisation. Never a public bucket |
| Background work | Queues | Email, approval pushes, housekeeping | Optional. Keeps the request path short |
| Web vault | Workers Static Assets on its own origin | Static files only | See `03_Web_Vault.md` |

- No KV for counters, revocation or access control.
- Every table and every mutation is keyed by vault, so a shared vault can later live in its own Durable Object without a wire-format change. Decision D8.
- `schemas/directory-d1.sql` and `schemas/account-do.sql` are starter schemas.

### G.1 Endpoints, versioned under `/v1`

- `/accounts/bootstrap`, `/auth/challenge`, `/auth/webauthn/*`, `/auth/recovery-code`, `/auth/session`
- `/devices/enroll`, `/devices/revoke`, `/roster`
- `/sync/pull?cursor=…`, `/sync/push` (bounded batch, idempotency ID), `/sync/checkpoint`, `/sync/events` (WebSocket, notification only)
- `/blobs/init`, `/blobs/complete`, `/blobs/{opaque_id}`

### G.2 The mutation envelope

```text
Mutation { op_id, account_id, vault_id, item_id, base_heads[], key_epoch,
           tombstone, wrapped_item_key?, nonce?, ciphertext?,
           device_id, device_seq, protocol_version, signature }
```

- The device signs the canonical encoding of every field. Those signed bytes are the authoritative record. The server stores them whole, and its table columns are only indexes over them.
- `envelope_hash` is SHA-256 over the canonical signed bytes, so it is defined for a tombstone too.
- A tombstone carries no item key, nonce or ciphertext. A live mutation carries all three.
- The server keeps each mutation's parents and each item's current heads as normalised rows. More than one head for an item is a conflict.

### G.3 How sync works

1. The account's Durable Object keeps an append-only log of encrypted mutations. It assigns each a `server_seq` inside a transaction and extends a hash chain over the accepted envelopes. Each link is `H(previous link ‖ server_seq ‖ envelope_hash)`, so a mutation's position is bound into the chain.
2. A client pushes a bounded batch. The object checks roster membership, the device signature, the key epoch and the idempotency ID, then appends.
3. A client pulls everything after its cursor. It verifies the roster, epoch and signature, decrypts, removes duplicates, and only then applies.
4. Open WebSockets tell other devices that a new sequence exists. They carry no content and hibernate when idle.
5. Clients sign checkpoints of the chain, pin the highest checkpoint they have witnessed, and exchange checkpoints at enrollment. A client rejects a rollback or an inconsistent history.

A malicious server can still show a forked history to a client that has no earlier checkpoint. Detection is bounded by checkpoints the client already trusts or by a cross-check between devices. Do not claim complete fork prevention.

### G.4 Offline writes and conflicts

- A local write appends an encrypted pending mutation in the same transaction as the local state. It is pushed on reconnect with exponential backoff and jitter.
- Edits to different fields of one item may merge only deterministically, after decryption, when both parents are signed.
- Conflicting passwords or passkeys keep both revisions for the user to resolve. No silent last-writer-wins.
- Tombstones prevent resurrection. A delete against an edit asks the user.
- Garbage collection waits for explicit retention and acknowledgement by active devices, or for an epoch change.
- A revoked device cannot sync. Its offline cache cannot be erased remotely with certainty, so rotate the credentials it held.

### G.5 Attachments and limits

- Encrypt on the device, stream in chunks, authenticate order and length. Verify the ciphertext hash and authorisation before linking a blob to an item.
- Clean up partial uploads. No deduplication across accounts, because equality leaks.
- Proposed initial limits: 256 KiB per item, 100 operations or 2 MiB per batch, 50 MiB per attachment. Enforce quotas and bounded parsing.
- Rate-limit sign-in, pairing and recovery-code attempts by account and by IP. No password-derived value reaches the server, so there is nothing there to test a password guess against.
- Measure CPU and storage with synthetic load before choosing a plan. There is no promise that the free tier suffices.

### G.6 Operations

- Separate staging and production accounts, objects and credentials. Least-privilege deploy tokens. Pinned Wrangler. Versioned migrations.
- Cloudflare credentials are transport and admin keys. They are never personal decryption keys.
- Keep an encrypted client export in a backup outside Cloudflare. Provider point-in-time recovery is not a substitute.
- Run a restore drill monthly: enrollment recovery, conflict preservation, snapshots and R2 integrity.
- During a cloud outage the local vault and human fill keep working. New remote grants fail closed.

### G.7 Self-hosting

The same Hono app can run in a container with SQLite or Postgres and any S3-compatible store. Only the storage adapters differ, and the wire protocol stays the same. Durable Objects have no drop-in equivalent elsewhere, so keep storage behind adapters and test the container build in CI. Do not build the second backend until it is needed.

## H. Standards and platform sources

- **Apple:** [credential provider](https://developer.apple.com/documentation/authenticationservices/ascredentialproviderviewcontroller/); [Keychain items with Face ID or Touch ID](https://developer.apple.com/documentation/localauthentication/accessing-keychain-items-with-face-id-or-touch-id).
- **Android:** [credential provider](https://developer.android.com/identity/sign-in/credential-provider); [biometric authentication](https://developer.android.com/identity/sign-in/biometric-auth).
- **Windows:** [third-party passkey plugin](https://learn.microsoft.com/en-us/windows/apps/develop/security/third-party); [WebAuthn APIs](https://learn.microsoft.com/en-us/windows/security/identity-protection/hello-for-business/webauthn-apis); [Windows Hello](https://learn.microsoft.com/en-us/windows/apps/develop/security/windows-hello); [general availability announcement](https://techcommunity.microsoft.com/blog/windows-itpro-blog/windows-11-expands-passkey-manager-support/4467572).
- **WebAuthn and portability:** [WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/); [FIDO Credential Exchange](https://fidoalliance.org/specifications-credential-exchange-specifications/).
- **Browser:** [Chrome native messaging](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging).
- **Cryptography:** [RFC 9106 Argon2](https://www.rfc-editor.org/rfc/rfc9106.html); [RFC 9180 HPKE](https://www.rfc-editor.org/rfc/rfc9180.html); [RFC 5869 HKDF](https://www.rfc-editor.org/rfc/rfc5869.html); [RFC 9807 OPAQUE](https://www.rfc-editor.org/rfc/rfc9807.html).
- **Cloudflare:** [storage options](https://developers.cloudflare.com/workers/platform/storage-options/); [Durable Object limits](https://developers.cloudflare.com/durable-objects/platform/limits/); [D1 limits](https://developers.cloudflare.com/d1/platform/limits).

† carried from the source packs and not rechecked for this consolidation.
