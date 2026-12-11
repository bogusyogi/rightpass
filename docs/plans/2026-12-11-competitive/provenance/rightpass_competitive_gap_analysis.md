# RightPass: Competitive, Architectural & Open-Source Gap Analysis

**Date:** 2026-12-11  
**Scope:** Full audit of `D:\Claude\rightpass` (implemented Rust crates, Tauri desktop app, MV3 browser extension, Web/WASM vault, Android/Apple providers, packaging/CI) + planned architecture (`docs/pack-v2/`, `docs/READINESS.md`, `docs/HANDOFF.md`, `docs/BROWSER_ISOLATION.md`, `docs/WORKLOAD_BROKER.md`), benchmarked against commercial leaders (**1Password, NordPass, Dashlane, Keeper, Apple Passwords, Google Password Manager**) and open-source ecosystems (**Bitwarden, Proton Pass, KeePassXC, Vaultwarden, NodeWarden, KeePassDX, KeePassium, AliasVault, Passbolt, Padloc, gopass, Infisical, OpenBao**).

---

## 1. Executive Verdict: Where You Already Beat Everyone vs. The Brutal Reality

### Where RightPass Is Already Ahead of the Industry
Before listing gaps, be clear about your **genuine architectural moats** — do not dilute these while closing feature gaps:

1. **Best-in-Class Malicious-Server Cryptography (Post-ETH Zurich Feb 2026):** Combining a 256-bit device-held Secret Key, client-derived Argon2id salt, XChaCha20-Poly1305 with canonical AAD, strict transport-vs-decryption separation (zero password-derived values on the server), a signed monotonic device roster, hash-chained mutations, signed anti-rollback checkpoints, recovery generations, and a conflict-preserving multi-head DAG beats **Bitwarden, LastPass, Dashlane, and NordPass** on cryptographic threat modeling and matches or exceeds **1Password**.
2. **Most Principled AI-Agent & Workload Architecture in Existence:** Four trust lanes, pure deterministic policy authorization (`authorize()`), typed connectors with strict path-template enforcement (no raw secret reads or arbitrary URLs), fail-closed browser extension lockdown during active agent sessions ([BROWSER_ISOLATION.md](file:///D:/Claude/rightpass/docs/BROWSER_ISOLATION.md)), and an isolated unattended workload broker (`rp-broker`) with signed expiring credentials and monotonic revocation lists ([WORKLOAD_BROKER.md](file:///D:/Claude/rightpass/docs/WORKLOAD_BROKER.md)). Keeping personal keys strictly on owner devices (Decision D10) is cryptographically cleaner than **1Password for Agents'** server-enclave/hosted-browser extension model.
3. **Disciplined Security Boundaries Across Every Surface:** Zero-persistence browser extension with pre/post frame-change verification ([frames.ts](file:///D:/Claude/rightpass/extension/src/frames.ts)), no Android `AccessibilityService` scraping (enforced by Gradle build gate), strict Android Digital Asset Links + certificate pinning ([caller.rs](file:///D:/Claude/rightpass/crates/android-ffi/src/caller.rs)), Trusted Types + SRI + COOP/COEP + isolated WASM Worker in the web vault ([web/README.md](file:///D:/Claude/rightpass/web/README.md)), and workspace-wide `#![forbid(unsafe_code)]` / `deny(unwrap_used, panic)` in [Cargo.toml](file:///D:/Claude/rightpass/Cargo.toml).

### The Brutal Reality Check (Code vs. Plan)
Despite the impressive architecture, RightPass currently has **four structural blockers** separating it from a usable daily driver, let alone beating 1Password/Bitwarden/Proton Pass:

1. **Almost Every Non-Desktop Surface Is "Written Without a Toolchain / Unrun":**
   - `crates/win-passkey`, `crates/apple-ffi` + `apple/`, `crates/android-ffi` + `android/`, `crates/workload-broker`, `web/`, and `extension/` all explicitly document in their READMEs that they have **never been compiled, linked, or tested on a real OS/browser/device** ([README.md](file:///D:/Claude/rightpass/README.md#L12), [android/README.md](file:///D:/Claude/rightpass/android/README.md#L3), [apple/README.md](file:///D:/Claude/rightpass/apple/README.md#L6), [web/README.md](file:///D:/Claude/rightpass/web/README.md#L3), [WORKLOAD_BROKER.md](file:///D:/Claude/rightpass/docs/WORKLOAD_BROKER.md#L10)).
2. **All External Local IPC Callers Currently Fail Closed:**
   - [crates/engine/src/owner.rs](file:///D:/Claude/rightpass/crates/engine/src/owner.rs#L24-L26) leaves `MAC_TEAM_ID = ""` and `WINDOWS_SIGNER_COMMON_NAME = ""`. Because `owner::policy()` fails closed on empty values, `rp`, `rp-mcp`, `rightkit-vault-native-host`, and `rightpass-passkey-provider` are **all refused by the engine** until signing identities are populated.
3. **No Mobile Apps & No Sync Backend in Repo:**
   - `android/` and `apple/` contain **only Autofill / Credential Provider extensions** — zero main mobile app UI. Consequently, Android `DeviceUnlockKey.enroll()` has no caller ([android/README.md](file:///D:/Claude/rightpass/android/README.md#L192-L195)), iOS has no host app to write the App Group vault copy or create passkeys ([apple/README.md](file:///D:/Claude/rightpass/apple/README.md#L43-L47)), and the Cloudflare Worker backend (`/v2/pair/*`, `/v2/recovery/*`, sync DO) lives externally in `rightkit` and is not yet wired to the web vault ([web/README.md](file:///D:/Claude/rightpass/web/README.md#L196-L210)).
4. **Clean-Room Strategy & High-ROI Permissive Ecosystem Still Untapped:**
   - Core logic rightly stays in `RightKit` (`rk`) under clean ownership — meaning **GPL/AGPL repos should be clean-room behavioral references only** (never copied, avoiding future relicensing debt). However, `RightKit` and `rightpass` have not yet absorbed the **actively maintained permissive (MIT / Apache-2.0 / MPL-2.0)** building blocks and living datasets that save years of upkeep (`apple/password-manager-resources`, `2fa.directory`, `passkeys.directory`, `mozilla/uniffi-rs`, `keepass-rs`, `zxcvbn-rs`, `RustCrypto` `ml-kem`/`ssh-key`, `bitwarden/agent-access`), nor clean-room re-implemented the highest-impact patterns from Proton Pass, Bitwarden, KeePassXC, and KeePassDX/KeePassium.

---

## 2. Full Competitive Matrix

Legend: **Built** = exists in `rightpass` code today · **Unrun** = written in source, never compiled/run on target · **Planned** = in `docs/pack-v2/` · **Missing** = neither built nor planned (or P2/deferred).

| Dimension / Capability | RightPass (Code Today) | RightPass (Pack v2 Plan) | 1Password | NordPass | Bitwarden / Vaultwarden | Proton Pass | KeePassXC | Dashlane |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Vault Cipher & KDF** | XChaCha20-Poly1305 + Argon2id + 256b Secret Key | Same + canonical AAD | AES-256-GCM + 128b Secret Key + PBKDF2 | XChaCha20-Poly1305 + Argon2 | AES-256-CBC/GCM + Argon2id/PBKDF2 | AES-256-GCM (PGP/AEAD) + Argon2 | AES-256/ChaCha20/Twofish + Argon2id | AES-256 + Argon2d |
| **Malicious-Server Hardening** | Signed roster, checkpoints, DAG conflicts | Full ETH Zurich defense | Strong (Secret Key, SRP) | Moderate | Historical gaps (patching post-ETH) | Strong (signed shares, enc metadata) | N/A (local file) | Moderate |
| **Post-Quantum Protection** | None | Deferred to Suite 2 (D7) | Rolling out (2026) | No | No | No | No | No |
| **Biometric Desktop Unlock** | Engine wired (`vault.unlock_device`), **UI unwired** | P0 (proven key unwrap) | Touch ID / Hello / Linux Polkit | Touch ID / Hello | Touch ID / Hello / Polkit | Touch ID / Hello | Quick Unlock (Touch ID / Hello / Keyring) | Hello / Touch ID / PIN |
| **Hardware Key Unlock (YubiKey/FIDO2)** | WebAuthn PRF coded in `web/` (**disabled behind flag**) | Transport auth + Web PRF | WebAuthn 2FA | WebAuthn 2FA | WebAuthn 2FA + Passkey PRF unlock | WebAuthn 2FA | YubiKey HMAC-SHA1 + FIDO2 | WebAuthn / Passkey |
| **Item Types & Type-Specific UI** | 7 kinds in data; **1 generic form**, no custom secret add | 10 kinds (adds docs, licenses, Wi-Fi) | 20+ rich templates | 6+ structured types | 5+ structured types + custom typed fields | 6+ structured types + aliases | Arbitrary entries + custom protected attrs | Structured logins/cards/IDs/notes |
| **TOTP / 2FA Codes** | Web UI stub only; **Missing on Desktop & Mobile** | P0 (built-in TOTP) | Built-in + autofill + QR scan | Built-in (paid) | Built-in + autofill + QR scan | Built-in + autofill + QR scan | Built-in + QR + browser fill | Built-in + autofill |
| **Encrypted File Attachments** | **Missing** | P1 (M4, R2 50 MiB) | Yes (1 GB+) | Yes (3 GB) | Yes (1 GB / unlimited self-host) | Yes (10 GB) | Yes (in KDBX) | Yes (1 GB) |
| **Trash / Soft Delete & History** | **Missing** (hard delete, no history UI) | Tombstones + `history_policy` | 365-day Archive/Trash + full item history | Trash + password history | 30-day Trash + password history | Trash + item revision history | Recycle Bin + full entry history | History + trash |
| **Password / Passphrase Generator** | Random chars only (8–64, 4 classes) | + Passphrases (P0) | Passwords, Memorable, PIN, site rules, history | Passwords + passphrases + history | Passwords, passphrases, **usernames/aliases**, history | Passwords, passphrases, **email aliases**, history | Passwords, Diceware passphrases, custom sets | Passwords + history + site rules |
| **Browser Extension Autofill** | Popup-only, top-frame, single pwd, `<form>` submit only | Thin MV3, exact origin, save/capture | Inline dropdown, multi-step, iframes, Shadow DOM, CC/ID/TOTP, passkeys, Safari | Inline, multi-step, CC/ID, passkeys, Safari | Inline, Fill Assist, multi-step, iframes, Shadow DOM, CC/ID/TOTP, passkeys, Safari | Fathom ML detector, inline, multi-step, CC/ID/TOTP, aliases, passkeys, Safari | Browser bridge, TOTP, passkeys, custom fields | ~96% autofill, inline, multi-step, AI phishing, auto-changer |
| **Passkeys (OS Providers)** | Win11/Apple/Android code **unbuilt/unrun**; ES256 only; no PRF | Win11, macOS, iOS, Android | All OSes + Browser + Linux + syncing | All OSes + Browser + sharing | All OSes + Browser + Linux + PRF | All OSes + Browser | Browser ext (Win/Mac/Linux) | All OSes + Browser + linked domains |
| **Mobile Apps (iOS / Android)** | **Extensions only — NO mobile apps** | Full SwiftUI + Compose apps | Native iOS & Android + Watch | Native iOS & Android | Native iOS & Android | Native iOS & Android | 3rd-party (KeePassDX, KeePassium, Strongbox) | Native iOS & Android |
| **Linux Desktop** | **Missing** (explicit non-goal) | CLI only | Native app + Polkit + SSH + browser | Desktop app + ext | Desktop app + Polkit + SSH + ext | Desktop app + ext | Native Qt app + Secret Service DBus | Web / Extension |
| **Desktop Native App Autofill** | Win-only browser Quickfill (**refuses desktop apps**) | Quick Access (Win/Mac) | Universal Autofill (Mac) + Quick Access | Limited | Desktop copy/quick-access | Limited | Global Auto-Type (Win/Mac/Linux) | Limited |
| **Developer CLI & `.env` Injection** | 5 metadata commands only (`status/lock/list/match/generate`) | `rp run --profile` (owner-only) | `op` CLI, `op run`, `op inject`, `op read`, 50+ Shell Plugins, SDKs | None | `bw` CLI + Bitwarden Secrets Manager (`bws`) | `pass-cli` + secret injection | `keepassxc-cli` | Audit CLI only |
| **SSH Agent & Git Signing** | Agent-principals only (no human socket, `executable: None`) | P1 (sign-only agent) | First-class SSH Agent + Git commit signing + biometrics | None | SSH Agent + Git signing (2025) | SSH key storage | Full SSH Agent + KeeAgent + Pageant | None |
| **AI Agent Access** | MCP (9 methods), Workload Broker, Browser Lockdown | 4 lanes, typed connectors, browser broker | 1Password for Agents (hosted browser + ext + approval) | None | Bitwarden Agent Access SDK (Apache-2.0) | Scoped access tokens | None | Read-only audit MCP |
| **Import / Export & FIDO CXP/CXF** | RightPass encrypted backup only | P0: CXP/CXF, 1PUX, BW, NordPass, KDBX | 1PUX, CSV, competitors, CXP/CXF | CSV, competitors (no passkey export) | 40+ formats, encrypted JSON, CXP/CXF | 15+ formats, PGP/JSON, CXP/CXF | KDBX, CSV, 1PUX, Bitwarden, Proton | DASH, CSV, competitors |
| **Security Health / Breach Monitor** | **Missing** | P1 (M4: local + k-anon HIBP) | Watchtower (passwords, 2FA, passkeys, dev secrets, phishing DB) | Data Breach Scanner + Password Health | Vault Health Reports + HIBP | Proton Sentinel + Dark Web Monitor | HIBP + weak/reused report | Dark Web + real-time AI phishing |
| **Email Aliases** | **Missing** | P2 | Fastmail integration | Built-in email masking | 6+ providers (SimpleLogin, Addy, Fastmail, DDG, Relay) | Native SimpleLogin (unlimited) | None | None |
| **Sharing & Emergency Access** | **Missing** | P2 (keys/schema ready) | Vaults, 1-time Psst! links, Family/Team recovery | Item/folder sharing, Emergency Access | Orgs/Collections, **Bitwarden Send**, Emergency Access | Vault/item sharing, share links | Shared KDBX files | Sharing, Emergency Access |
| **Travel Mode / Duress** | **Missing** | **Dropped / Not planned** | Travel Mode (removes sensitive vaults) | No | No | No | No | No |
| **Self-Hosting** | External Worker (not in repo) | Cloudflare DO + Node adapter | No | No | Official Docker + **Vaultwarden** (Rust) | No (cloud-only) | Local file / Syncthing / WebDAV | No |

---

## 3. Concrete Gap Inventory (Code + Planned Architecture)

### Tier 0 — Critical Showstoppers & Broken Seams in Existing Code
These must be fixed before RightPass is even testable end-to-end:

1. **Empty Signing Identities Block Every External Caller:**
   - [crates/engine/src/owner.rs](file:///D:/Claude/rightpass/crates/engine/src/owner.rs#L24-L26) has `MAC_TEAM_ID = ""` and `WINDOWS_SIGNER_COMMON_NAME = ""`. `owner::policy()` fails closed, so `rp`, `rp-mcp`, `rightkit-vault-native-host`, and `rightpass-passkey-provider` are all rejected by `rightpass-engine`. Need a dev/debug admission story (or signed dev builds) plus release signing config.
2. **Engine Features Built But Unwired in Desktop UI:**
   - **Biometric Unlock:** `rightkit-password-vault` enables `protected-unlock` ([crates/engine/Cargo.toml](file:///D:/Claude/rightpass/crates/engine/Cargo.toml#L33)) and [sync.rs](file:///D:/Claude/rightpass/crates/engine/src/sync.rs#L937) intercepts `vault.unlock_device`, yet [src/lib/vault.ts](file:///D:/Claude/rightpass/src/lib/vault.ts) and [src/views/UnlockView.tsx](file:///D:/Claude/rightpass/src/views/UnlockView.tsx) never expose it.
   - **Master Password Change:** `vault.changePassword` exists in [src/lib/vault.ts](file:///D:/Claude/rightpass/src/lib/vault.ts#L54) but is never called anywhere in `src/`.
   - **Auto-Updater:** `@tauri-apps/plugin-updater` is configured in [tauri.conf.json](file:///D:/Claude/rightpass/src-tauri/tauri.conf.json#L33-L37) and wrapped in [src/lib/updates.ts](file:///D:/Claude/rightpass/src/lib/updates.ts), which is never imported or rendered anywhere.
   - **Engine CLI Contract:** [crates/engine/src/main.rs](file:///D:/Claude/rightpass/crates/engine/src/main.rs#L50-L115) still advertises template `echo` / `job submit` tools instead of actual vault capabilities.
3. **Uncompiled / Unverified Platform Surfaces & Placeholders:**
   - **Windows Passkey Provider (`crates/win-passkey`):** Never built/tested on Windows 11; [tauri.conf.json](file:///D:/Claude/rightpass/src-tauri/tauri.conf.json) only builds NSIS installers (no MSIX packaging pipeline for [AppxManifest.passkey-provider.fragment.xml](file:///D:/Claude/rightpass/packaging/windows/AppxManifest.passkey-provider.fragment.xml)); missing `WebAuthNPluginAuthenticatorAddCredentials` (no browser dropdown listing) and refuses when >1 passkey matches (`Refusal::Ambiguous`, no chooser UI).
   - **Apple (`apple/`, `crates/apple-ffi`):** Never built in Xcode; placeholder bundle/team IDs; `VaultCopyEnrollment` refuses enrollment because `RightKitCredentials` lacks `.biometryCurrentSet` ([apple/README.md](file:///D:/Claude/rightpass/apple/README.md#L165-L172)); macOS engine path disabled (`engineLocation = nil`) because `engine/src/passkey.rs::admit()` rejects the AutoFill extension binary and lacks password/sandbox support; no macOS Tauri helper to write the App Group vault copy; no passkey creation on iOS.
   - **Android (`android/`, `crates/android-ffi`):** Never compiled/run; [privileged_browsers.json](file:///D:/Claude/rightpass/android/app/src/main/assets/privileged_browsers.json) is `{"apps": []}` (refusing Chrome & Samsung Internet by default); `DeviceUnlockKey.enroll()` has no caller.
   - **Web Vault (`web/`):** Unrun; `sync_pull`/`sync_push` return `not_configured`; `PRF_UNLOCK_WIRED = false` ([web/src/enroll/types.ts](file:///D:/Claude/rightpass/web/src/enroll/types.ts#L10)); Worker routes `/v2/pair/*` and `/v2/recovery/*` do not exist yet; [DevicesPage.tsx](file:///D:/Claude/rightpass/web/src/ui/DevicesPage.tsx) is a stub.
   - **Extension (`extension/`):** Never tested in a real browser; native host manifests in `extension/native-host-manifests/` contain placeholders and are not registered by installers.
   - **Sync Server Transparency:** Cloudflare Worker code lives outside this repo (`rightkit`); synced collection names don't travel with key wraps (adopted collections show as `"Synced vault <12-char-id>"` in [crates/engine/src/sync.rs](file:///D:/Claude/rightpass/crates/engine/src/sync.rs#L2351)).
4. **Unreconciled `pack-v2` Schema & Wire Duplication Defects:**
   - Known defects in [READINESS.md](file:///D:/Claude/rightpass/docs/READINESS.md#L23-L31): missing SQL CHECK rejecting server-supplied KDF salt, Argon2 lanes mismatch (4 vs 1), `Aad.key_epoch` required on root wraps, Rust/SQL/MCP naming drift.
   - Wire/layout duplication across crates: [sync/enroll.rs](file:///D:/Claude/rightpass/crates/engine/src/sync/enroll.rs) and [sync/recovery.rs](file:///D:/Claude/rightpass/crates/engine/src/sync/recovery.rs) duplicate definitions from `rightkit-vault-wasm`; [android-ffi/src/store.rs](file:///D:/Claude/rightpass/crates/android-ffi/src/store.rs) and [apple-ffi/src/session.rs](file:///D:/Claude/rightpass/crates/apple-ffi/src/session.rs) duplicate passkey item layout and `AGENT_COLLECTION` from [crates/engine/src/passkey.rs](file:///D:/Claude/rightpass/crates/engine/src/passkey.rs).

---

### Tier 1 — Table-Stakes Parity Gaps (Required to Replace 1Password / NordPass / Bitwarden)

1. **Browser Extension Autofill Is Too Primitive for the Real Web:**
   In [extension/src/content.ts](file:///D:/Claude/rightpass/extension/src/content.ts), the extension currently fails on a huge percentage of real websites:
   - **No multi-step logins:** Google, Microsoft, AWS, Okta, GitHub, and most banks render email/username first and password on step 2. `fill()` returns `no_password_field` immediately when `passwords.length === 0` ([content.ts](file:///D:/Claude/rightpass/extension/src/content.ts#L106)).
   - **No signup / password-change handling:** `passwords.length > 1` aborts with `ambiguous_fields` ([content.ts](file:///D:/Claude/rightpass/extension/src/content.ts#L107)).
   - **No Shadow DOM piercing:** `document.querySelectorAll` misses Web Components (Lit, Shoelace, Salesforce, modern SaaS auth widgets).
   - **No iframe support:** `all_frames: false` and `window.top !== window` reject same-origin and authorized embedded login frames (e.g., Apple ID, Stripe, payment/SSO embeds).
   - **No SPA / AJAX credential capture:** Only listens to native `<form>` `submit` events ([content.ts](file:///D:/Claude/rightpass/extension/src/content.ts#L151)), missing React/Next.js/Vue login views that bind `onClick` + `fetch()`.
   - **No `http://localhost` / LAN dev-mode option:** Hardcoded `location.protocol !== "https:"` blocks developers testing local apps or accessing router/NAS/homelab admin panels (`192.168.x.x` / `localhost`).
   - **Popup-only UX:** No inline field icons/dropdown menu, no inline password generator, no TOTP autofill, no credit card / identity autofill, no keyboard shortcut (`Ctrl+Shift+L`), no Safari Web Extension.
   - **No WebAuthn JS Passkey Shim:** Without a `navigator.credentials.create/get` content-script bridge (opt-in fallback), passkeys cannot work in Firefox, Linux browsers, or older Windows/macOS versions where the OS plugin isn't active.

2. **Full Mobile Apps (iOS & Android) Do Not Exist:**
   Users cannot switch from 1Password or NordPass if they cannot browse, search, edit, generate, view TOTP, pair, sync, or recover on their phone. Both `android/` and `apple/` need real mobile host apps (Jetpack Compose + SwiftUI) sharing one UniFFI Rust core.

3. **Zero Third-Party Importers & No FIDO CXP/CXF:**
   Only RightPass's own `rightpass-backup/1` restore exists ([recovery.rs](file:///D:/Claude/rightpass/crates/engine/src/sync/recovery.rs)). Users cannot migrate from NordPass CSV, 1Password (1PUX/CSV), Bitwarden (JSON/CSV), KeePass (KDBX/XML), Dashlane, LastPass, Chrome, Firefox, or Apple Passwords. **FIDO Credential Exchange (CXF/CXP)** — the 2025–2026 standard for encrypted password + passkey portability — is planned as P0 but unbuilt.

4. **Built-In TOTP (2FA) Is Missing Everywhere Except a Web Stub:**
   Despite `rightkit-crypto` already owning TOTP ([READINESS.md](file:///D:/Claude/rightpass/docs/READINESS.md#L40)), Desktop (`src/`), Extension (`extension/`), Android (`android/`), and Apple (`apple/`, including iOS 18 `ASOneTimeCodeCredential`) have zero TOTP generation, countdown UI, `otpauth://` parsing, QR scanning, or auto-copy/autofill on login.

5. **Desktop App UX & Vault Ergonomics Are Minimalist Prototypes:**
   - **Single generic item form** ([src/views/ItemForm.tsx](file:///D:/Claude/rightpass/src/views/ItemForm.tsx)): No specialized fields for Credit Cards (cardholder, expiry, CVV, brand, PIN), Identities (address, phone, passport/ID), SSH Keys (keypair generator, public key display, fingerprint), Passkeys (RP ID, user handle, creation time), or Notes (multiline/markdown). Users also **cannot add additional named secret fields** (like recovery codes, PINs, or secondary API keys).
   - **No Trash / Soft-Delete & No Item/Password History UI:** Deleting an item is immediately permanent; accidentally overwriting a password during a broken signup flow loses the old password forever.
   - **No Encrypted Attachments:** Cannot store SSH certs, PGP keys, passport scans, software licenses, or recovery PDFs.
   - **No Organization Primitives:** No tags, favorites/pinning, sorting, collection rename/delete, or archive.
   - **No Settings UI:** Only About & Legal exist ([src/App.tsx](file:///D:/Claude/rightpass/src/App.tsx#L220-L228)); cannot configure auto-lock timeout, clipboard clear duration, dark/light theme (`appearance: false`), quickfill hotkey, or browser extension pairing.
   - **No Native File Picker:** Backup export/restore forces users to manually type filesystem paths ([RecoveryView.tsx](file:///D:/Claude/rightpass/src/views/RecoveryView.tsx)).
   - **Non-Concealed Clipboard on Desktop:** [src/lib/clipboard.ts](file:///D:/Claude/rightpass/src/lib/clipboard.ts) uses webview `navigator.clipboard` rather than native OS concealed clipboard markers (`ExcludeClipboardContentFromMonitorProcessing` on Windows, `org.nspasteboard.ConcealedType` on macOS), so Windows Clipboard History (`Win+V`) and macOS clipboard managers (Raycast/Alfred/Paste) capture copied passwords!

---

### Tier 2 — Competitive Differentiators Needed to Match 1Password, Proton Pass, Dashlane & KeePassXC

1. **Human Developer Workflow Starvation (Huge Opportunity vs. 1Password):**
   RightPass over-indexed on *AI agent* security and accidentally left the *human developer* behind:
   - **CLI (`crates/cli/src/main.rs`):** Only supports 5 metadata commands (`status`, `lock`, `list`, `match`, `generate`). Missing 1Password's killer developer features: `rp run --env-file=.env -- <cmd>`, `rp inject -i template -o config`, `rp read rp://vault/item/field`, shell plugins (AWS, Stripe, GitHub, Docker, npm), and `rp totp <item>`. (Note: `pack-v2/01_Research.md` listed `op run`-style CLI as P0, and `pack-v2/04_Agent_Access.md` explicitly allows `rp run --profile` for human Lane 1 — it just hasn't been built.)
   - **Human SSH Agent & Git Commit Signing:** [crates/engine/src/ssh.rs](file:///D:/Claude/rightpass/crates/engine/src/ssh.rs) only spins up per-agent-principal sockets and sets `PeerInfo.executable = None`. Developers need a default personal SSH agent (`~/.rightpass/agent.sock` / Windows OpenSSH-compatible named pipe) with **biometric approval per host/session**, **Git SSH commit signing**, and **in-vault Ed25519/RSA key generation** — matching 1Password and Bitwarden.
   - **Connector Ecosystem:** Currently hardcoded to only `github` and `stripe` ([workload.rs](file:///D:/Claude/rightpass/crates/engine/src/workload.rs#L168)) with `custom_connectors: Vec::new()` ([agents.rs](file:///D:/Claude/rightpass/crates/engine/src/agents.rs#L34)). Without declarative user-defined connectors (and OAuth2 token refresh flows), the agent broker cannot cover Linear, Slack, Jira, AWS, Cloudflare, Notion, Gmail, or internal APIs.
   - **CI/CD Workload Auth:** [WORKLOAD_BROKER.md](file:///D:/Claude/rightpass/docs/WORKLOAD_BROKER.md) requires a 4-message manual copy-paste enrollment, manual hosting of a static revocation URL, and shares one OS user between broker and agent. Compare against **Infisical / 1Password Service Accounts / OpenBao**, which support short-lived OIDC federation (GitHub Actions / Kubernetes JWT -> scoped session) and dynamic rotation.

2. **Watchtower / Security Health & Breach Monitoring:**
   Every commercial competitor (1Password Watchtower, NordPass Breach Scanner, Proton Sentinel, Bitwarden Health Reports, Dashlane Dark Web) ships password hygiene + breach alerts. RightPass needs:
   - Local zxcvbn entropy scoring, reused password detection, old/expiring API keys & cards, missing 2FA/passkey upgrade nudges (using [2fa.directory](https://2fa.directory) / `passkeys.directory` data!), and opt-in k-anonymity HIBP password & domain breach checks.
   - **Developer Watchtower** (1Password's 2025–2026 differentiator): scanning `.env` files / exposed local SSH keys / expiring API tokens.

3. **Email Aliasing (Proton Pass & NordPass's #1 Consumer Hook):**
   Deferred to P2 in `pack-v2`, which is a strategic miss if RightPass wants to beat Proton Pass and NordPass. You don't need to build an email company: support pluggable alias APIs (SimpleLogin, Addy.io, Fastmail, DuckDuckGo, Firefox Relay) **plus a first-party Cloudflare Email Routing Worker** (which fits RightPass's existing Cloudflare stack with zero extra hosting cost!).

4. **Equivalent Domains & Per-Site Password Rules:**
   Strict exact-origin matching is great for security, but real-world websites constantly split login/app domains (`amazon.com` / `amazon.co.uk`, `apple.com` / `icloud.com`, `microsoft.com` / `live.com` / `office.com`, `google.com` / `youtube.com`). Without curated equivalent-domain suggestions + per-site password rules (e.g., bank max-16-char no-symbols), users get constant friction.

5. **Linux Desktop & `org.freedesktop.secrets` (DBus Secret Service):**
   `pack-v2` explicitly declares Linux desktop a non-goal ([02_Architecture.md](file:///D:/Claude/rightpass/docs/pack-v2/02_Architecture.md#L22)). For a **GPL-3.0, Rust/Tauri, developer & AI-agent-first** password manager, skipping Linux desktop leaves a massive chunk of your core early adopters on KeePassXC or Bitwarden. Tauri 2 already compiles to Linux (`.deb`/`.rpm`/`AppImage`/Flatpak), and exposing `org.freedesktop.secrets` lets RightPass replace GNOME Keyring / KWallet cleanly.

6. **Desktop Native App Autofill Beyond Windows Browsers:**
   [src-tauri/src/quickfill.rs](file:///D:/Claude/rightpass/src-tauri/src/quickfill.rs) is Windows-only and explicitly refuses desktop apps. To match 1Password Universal Autofill (macOS) and KeePassXC Auto-Type, add macOS Accessibility Quickfill, verified desktop app bindings (`vault.matches_app`), and opt-in explicit Auto-Type.

7. **Passkey Completeness:**
   - Currently ES256 (`-7`) only across all providers; add **Ed25519 (`-8`)** and **RS256 (`-257`)** for enterprise/legacy RPs.
   - Support **WebAuthn `prf` / `hmac-secret` and `largeBlob` extensions** inside RightPass's software authenticator (`rightkit-passkeys`) so passkeys stored in RightPass can unlock other E2EE web apps (like Proton, Bitwarden, or RightPass Web itself!).
   - Support **multi-passkey chooser** on Windows 11, **passkey creation** on iOS, and **cross-device hybrid/QR (caBLE)** passkey flows.

8. **Packaging & Architecture Gaps:**
   - Desktop CI only targets `aarch64-apple-darwin` (no Intel/Universal macOS) and `x86_64-pc-windows-msvc` (no Windows ARM64, increasingly common on Snapdragon X laptops).
   - No PWA (`manifest.webmanifest` + optional reviewed Service Worker) for the web vault, and no real offline read-only fallback when the sync origin is down.

---

### Tier 3 — Blind Spots Missing Even From `docs/pack-v2` (To Beat Everyone on Every Aspect)

These are strategic gaps that `docs/pack-v2` either missed or silently dropped:

1. **Post-Quantum Hybrid KEM From Day One (Not "Someday Suite 2"):**
   1Password already announced post-quantum protection in 2026 ([01_Research.md](file:///D:/Claude/rightpass/docs/pack-v2/01_Research.md#L198)), and Signal/Apple iMessage/Chrome already deploy ML-KEM-768 hybrid key exchange. RightPass's HPKE device-transfer and future sharing envelopes are vulnerable to "harvest now, decrypt later" if classical X25519-only. RustCrypto's `ml-kem` / `X-Wing` (`X25519 + ML-KEM-768`) is compact and easy to adopt before freezing wire format v1 at G0-02!
2. **Travel Mode & Duress Vaults:**
   Mentioned for 1Password in [01_Research.md](file:///D:/Claude/rightpass/docs/pack-v2/01_Research.md#L43) and silently dropped everywhere else. Because RightPass already has **independent per-vault keys**, implementing Travel Mode (selectively un-syncing & wiping local ciphertext of non-travel vaults with a server-side flag) and even an optional **Duress Password** (unlocks only a decoy vault / wipes sensitive vaults locally) is architecturally trivial and a killer privacy differentiator.
3. **One-Time Encrypted Secret Sharing ("RightPass Send") & Family/Team Sharing:**
   Bitwarden Send, 1Password Psst!, and Keeper One-Time Share are beloved everyday features for sharing a Wi-Fi password, bank detail, or `.env` snippet with someone who doesn't use your password manager (using a URL fragment `#key` so the server never sees the decryption key). Even before full multi-user family vaults (P2), **zero-knowledge one-time Send links** on Cloudflare Workers + R2 take <1 week to build and drive massive viral adoption.
4. **Hardware Key (YubiKey / FIDO2) Direct Vault Unlock + Resident SSH Keys (`sk-ssh-ed25519`):**
   `pack-v2` only uses YubiKeys for *transport sign-in* (and optional Web PRF). Adding **FIDO2 PRF / HMAC-secret vault unlock on Desktop & Mobile** (like KeePassXC + Bitwarden Passkey Unlock) gives hardware-security-key power users true passwordless hardware-backed unlock offline.
5. **Agentic Browser Broker (`vault.agent.browser_login`) & Standard Interop:**
   Right now `vault.agent.browser_login` returns `unavailable`, while 1Password already shipped 1Password for Agents. To **beat** 1Password here:
   - Ship the local isolated browser broker (launching a dedicated ephemeral `--user-data-dir` Chromium/Playwright profile controlled by `rightpassd`, filling credentials directly via CDP/native bridge **before** handing the authenticated page or scoped cookies to the agent, without exposing the raw password to the LLM!).
   - Support **Bitwarden Agent Access SDK** (Apache-2.0) wire compatibility alongside MCP so any agent built for Bitwarden's open spec works out of the box with RightPass.
   - Add **OAuth 2.1 MCP Authorization / Token Vault** support so agents can obtain short-lived scoped OAuth access tokens (e.g., Google Calendar read-only, GitHub repo scope) managed & refreshed by RightPass without ever seeing refresh tokens.
6. **Zero-Friction Self-Hosting ("One-Click Deploy" Like Vaultwarden/NodeWarden):**
   Bitwarden's #1 community moat is **Vaultwarden** (`docker compose up` in 30 seconds). RightPass's Cloudflare Worker + DO server is currently hidden inside a separate repo (`rightkit`). To beat Bitwarden/Vaultwarden in the OSS community, ship an open-source, self-contained **1-click Cloudflare Deploy button (`wrangler deploy`) AND a single-binary / Docker SQLite server** right alongside RightPass.

---

## 4. Open-Source Strategy: Permissive Dependencies vs. Clean-Room Re-Implementation in `RightKit`

> [!IMPORTANT]
> **Owner Rule (Clean Ownership in `RightKit`):** All core logic lives in `RightKit` (`rk`). To retain 100% clean ownership and avoid GPL/AGPL relicensing constraints later, **only depend on or vendor actively maintained permissive (MIT / Apache-2.0 / MPL-2.0) libraries and living datasets** that need frequent upstream updates. Treat **all GPL-3.0 and AGPL-3.0 projects strictly as clean-room behavioral & architectural references** — absorb their designs, edge-case corpora, and UX into first-party `rightkit-*` crates without copying copyleft code.

### A. Depend On / Vendor Directly (Actively Maintained Permissive Libraries & Living Datasets)

| Source Repo | Licence | Why Depend / Keep Updated | Exact Gap It Solves in `RightKit` / `rightpass` |
| :--- | :--- | :--- | :--- |
| **[apple/password-manager-resources](https://github.com/apple/password-manager-resources)** | MIT | Living web-quirks dataset updated continuously by Apple & community | `shared-credentials.json` (equivalent domains), `password-rules.json` (site-compatible password gen), `change-password-URLs.json` (Watchtower deep links), OTP quirks |
| **[1Password/passkey-rs](https://github.com/1Password/passkey-rs)** | Apache-2.0 / MIT | Actively maintained WebAuthn/CTAP2 Rust core (already behind `rightkit-passkeys`) | Extend usage for `prf`/`hmac-secret`, `largeBlob`, Ed25519 (`-8`), RS256 (`-257`) |
| **[2fa.directory](https://github.com/2factorauth/twofactorauth) & [passkeys.directory](https://github.com/passkeys-directory/passkeys-directory)** | MIT / Apache-2.0 | Continuously updated crowdsourced registries of 2FA & passkey-capable sites | Watchtower "Enable 2FA" and "Upgrade to Passkey" actionable nudges (matching 1Password) |
| **[mozilla/uniffi-rs](https://github.com/mozilla/uniffi-rs)** | MPL-2.0 | Industry-standard Rust → Swift/Kotlin binding generator (used by Bitwarden & Proton Pass) | Replaces hand-written unsafe C ABI ([apple-ffi](file:///D:/Claude/rightpass/crates/apple-ffi/src/ffi.rs)) and manual JSON JNI glue ([android-ffi](file:///D:/Claude/rightpass/crates/android-ffi/src/jni_boundary.rs)) |
| **[bitwarden/agent-access](https://github.com/bitwarden/agent-access)** | Apache-2.0 | Emerging open wire protocol for agent credential requests | Interop with external AI agent harnesses beyond RightPass-only MCP |
| **[keepass-rs](https://github.com/sseemayer/keepass-rs)** | MIT | Actively maintained Rust `.kdbx` v3/v4 parser & writer | KeePass / KeePassXC import & export |
| **[zxcvbn-rs](https://github.com/shssoichiro/zxcvbn-rs) + EFF Diceware wordlists** | MIT / CC-BY | Standard offline entropy estimator + reviewed passphrase wordlists | Local Watchtower weak-password scoring + memorable passphrase generator |
| **[RustCrypto `ml-kem`](https://github.com/RustCrypto/KEMs) / `x-wing`** | MIT / Apache-2.0 | Audited/maintained NIST FIPS 203 RustCrypto primitives | Post-quantum hybrid KEM (`X25519 + ML-KEM-768`) in Suite 1 before wire freeze |
| **[RustCrypto `ssh-key`](https://github.com/RustCrypto/SSH) & `ssh-agent-lib`** | MIT / Apache-2.0 | Maintained SSH key/cert & agent protocol crates | Personal developer SSH agent, Git commit signing, FIDO `sk-*` keys |
| **[typeshare](https://github.com/1Password/typeshare) / `ts-rs`** | MIT / Apache-2.0 | Automated Rust → TypeScript / Swift / Kotlin type codegen | Eliminates duplicated wire structs across `engine`, `web`, `extension`, `apple`, `android` |
| **[gopass](https://github.com/gopasspw/gopass) / [rbw](https://github.com/doy/rbw) / [Infisical](https://github.com/Infisical/infisical) (non-`ee/`) / [OpenBao](https://github.com/openbao/openbao)** | MIT / MPL-2.0 | Reference/adopt CLI & machine-identity ergonomics | `rp run`/`rp inject`/`rp read`, `age` exports, GitHub Actions/K8s OIDC workload auth, optional dynamic secret leases |

### B. Clean-Room Re-Implement in `RightKit` (Copyleft Projects — Study Behavior & Specs, Own 100% of the Code)

| Reference Project | Licence | Capabilities to Clean-Room Build in `RightKit` | Exact Gap It Solves |
| :--- | :--- | :--- | :--- |
| **[Proton Pass (`WebClients` Fathom & `proton-pass-common`)](https://github.com/ProtonMail/WebClients)** | GPL-3.0 | 1) **Weighted/ML DOM form classifier** (login, signup, password-change, multi-step username, TOTP, credit card, identity across SPAs & Shadow DOM)<br>2) TOTP `otpauth://` parser, local security monitor, credit card heuristics, alias provider abstraction | Elevates `extension/src/content.ts` from a minimal selector to commercial-grade autofill while keeping `RightKit` 100% owned |
| **[Bitwarden (`clients` & `sdk-internal`)](https://github.com/bitwarden/clients)** | GPL-3.0 | 1) **Importer engine** covering 40+ formats (NordPass CSV, 1PUX, Bitwarden JSON/CSV, LastPass, Dashlane, Chrome, Firefox, Apple, KeePass)<br>2) **FIDO CXF / CXP** encrypted credential exchange (implement directly from the FIDO Alliance specs!)<br>3) Inline autofill overlay menu, SPA/XHR capture, safe iframe policy, URI match modes, and opt-in `navigator.credentials` passkey JS shim | Solves migration, FIDO passkey portability, and Linux/Firefox passkey support with clean ownership |
| **[KeePassXC](https://github.com/keepassxreboot/keepassxc)** | GPL-3.0 | 1) `org.freedesktop.secrets` (Linux Secret Service DBus provider)<br>2) Native concealed clipboard (`ExcludeClipboardContentFromMonitorProcessing` / `org.nspasteboard.ConcealedType` / Wayland)<br>3) Explicit opt-in desktop Auto-Type & YubiKey HMAC/FIDO2 unlock | Fixes clipboard history leaks on desktop, adds Linux Secret Service, native app fill, and hardware key unlock |
| **[KeePassDX](https://github.com/Kunzisoft/KeePassDX) & [KeePassium](https://github.com/keepassium/KeePassium)** | GPL-3.0 | Android OEM autofill/IME inline-suggestion handling (Samsung, Xiaomi, Firefox/Brave compat mode); Apple AutoFill low-memory cold-start & iOS 18 OTC (`ASOneTimeCodeCredential`) patterns | Prevents physical-device OEM regressions on Android & iOS |
| **[Vaultwarden](https://github.com/dani-garcia/vaultwarden) & [NodeWarden](https://github.com/shuaiplus/nodewarden)** | AGPL-3.0 / LGPL-3.0 | Single-binary/Docker Rust self-hosting DX + Cloudflare Workers/DO/R2 deployment ergonomics + zero-knowledge Send links | Makes RightPass's `RightKit`-backed server as effortless to self-host as Vaultwarden |
| **[AliasVault](https://github.com/aliasvault/aliasvault) & [Passbolt](https://github.com/passbolt/passbolt_api) / [Padloc](https://github.com/padloc/padloc)** | AGPL-3.0 | Per-site email alias UX (backed by Cloudflare Email Routing + SimpleLogin/Addy.io APIs) and shared-vault recipient key & permission UX | Privacy aliasing + family/team sharing UX without AGPL contamination |

---

## 5. Prioritized Action Plan: How to Match & Beat Everyone

### Phase 0 — Unblock & Compile What Already Exists (Immediate)
1. **Fix `crates/engine/src/owner.rs`:** Populate release signing identities and add a gated local-dev admission policy so `rp`, `rp-mcp`, `rightkit-vault-native-host`, and `win-passkey` actually connect to `rightpass-engine`.
2. **Wire Already-Built Engine Capabilities to Desktop UI:** Expose `vault.unlock_device` (Windows Hello / Touch ID), `vault.changePassword`, and `src/lib/updates.ts` in `src/`, and replace the `echo` stub in `crates/engine/src/main.rs`.
3. **Fix Concealed Clipboard:** Replace webview `navigator.clipboard` in [src/lib/clipboard.ts](file:///D:/Claude/rightpass/src/lib/clipboard.ts) with native Tauri/Rust `rightkit-clipboard` calls setting OS concealed/transient flags (`ExcludeClipboardContentFromMonitorProcessing` / `org.nspasteboard.ConcealedType`).
4. **Compile & Smoke-Test Unrun Targets:** Run actual toolchains + hardware tests for `win-passkey` (add MSIX packaging + credential metadata push + multi-passkey chooser), `android/` (fetch real `privileged_browsers.json`), `apple/` (fix `.biometryCurrentSet` + macOS engine admission), `web/` (wire `unlock_prf`, `/v2/pair/*`, `/v2/recovery/*`, and sync), and `workload-broker`.
5. **Reconcile `pack-v2` Schema Defects & Freeze Wire v1 (G0-02):** Fix the missing SQL KDF salt constraint, Argon2 lanes mismatch, Rust/SQL/MCP naming drift, and deduplicate wire types (via shared crate + `typeshare`/`ts-rs`). Consider upgrading HPKE to **X-Wing (`X25519 + ML-KEM-768`)** now before freezing Suite 1!

### Phase 1 — Daily-Driver Parity (Be Able to Leave 1Password / NordPass Today)
1. **Clean-Room Importers + FIDO CXF (in `RightKit`):** Build a clean-room `rightkit-vault-import` crate covering NordPass CSV, 1PUX, Bitwarden JSON/CSV, Chrome/Firefox, LastPass, Dashlane + `keepass-rs` (MIT) + FIDO CXF/CXP directly from the FIDO Alliance specs, with native OS file pickers and reconciliation reports.
2. **Ship TOTP Everywhere:** Wire `rightkit-crypto` TOTP + clean-room `otpauth://` parser + QR scan across Desktop, Web, Browser Extension (auto-fill & auto-copy), Android, and iOS 18 (`ASOneTimeCodeCredential`).
3. **Upgrade Browser Extension With Clean-Room Weighted Form Classifier + Apple Quirks:** Vendor `apple/password-manager-resources` (MIT: `shared-credentials.json`, `password-rules.json`), and clean-room build a weighted DOM classifier (Fathom-grade heuristics for multi-step login, signup, password-change, Shadow DOM, same-origin iframes, SPA capture), inline autofill menu, localhost/LAN opt-in toggle, inline generator, Safari Web Extension, and opt-in `navigator.credentials` passkey JS fallback.
4. **Build Real Mobile Host Apps (iOS SwiftUI + Android Compose) on UniFFI:** Replace hand-written `apple-ffi`/`android-ffi` with one **UniFFI** Rust core powering full mobile vault apps (unlock, enroll, sync, CRUD, TOTP, generator, passkey creation, QR pairing) alongside the system providers.
5. **Upgrade Desktop Vault Ergonomics:** Type-specific forms (cards, identities, SSH keys, passkeys, markdown notes, arbitrary custom secret fields), 30-day Trash/Recycle Bin, item revision/password history UI, encrypted R2 attachments, tags/favorites/sorting, and a full Settings screen (timeouts, theme, hotkeys, extension status).

### Phase 2 — Developer & Privacy Supremacy (Beat 1Password, Proton Pass & KeePassXC)
1. **Human Developer Superpowers:**
   - Expand `rp` CLI: `rp run --env-file`, `rp inject`, `rp read rp://...`, `rp totp`, shell plugins, and `age` encrypted exports.
   - Add a **Personal Human SSH Agent** (`~/.rightpass/agent.sock` + Windows OpenSSH pipe) with biometric per-use prompts, Git SSH commit signing, and in-vault key generation (resolve `PeerInfo.executable` properly in [ssh.rs](file:///D:/Claude/rightpass/crates/engine/src/ssh.rs)).
2. **Local-First Watchtower & Phishing Shield:** `zxcvbn-rs`, duplicate/weak/expiring secret audit, k-anonymity HIBP checks, `2fa.directory`/`passkeys.directory` upgrade prompts, `change-password-URLs.json` deep links, and local `.env`/SSH hygiene checks.
3. **Zero-Cost Email Aliases:** Add pluggable SimpleLogin / Addy.io / Fastmail / DuckDuckGo API support **plus** a built-in **Cloudflare Email Routing Worker** alias generator.
4. **Linux Desktop + Universal Packaging:** Ship Tauri Linux builds (`.deb`, `.rpm`, `AppImage`, Flatpak) + `org.freedesktop.secrets` DBus provider + Intel/Universal macOS + Windows ARM64 + macOS Quickfill & opt-in native desktop app autofill.
5. **Passkey Excellence & Hardware Keys:** Add Ed25519 (`-8`), RS256 (`-257`), and `prf`/`largeBlob` extensions to `rightkit-passkeys`; add FIDO2/YubiKey hardware unlock on desktop & mobile.
6. **Travel Mode & Duress Vaults:** Leverage per-vault keys to add 1-click Travel Mode (beating Bitwarden, Proton Pass, NordPass, and KeePassXC in one stroke).

### Phase 3 — Category Dominance (Agentic Era + Ecosystem & Trust)
1. **Complete the AI-Agent Vision:**
   - Build `vault.agent.browser_login` (isolated broker-owned browser profile that authenticates without exposing secrets to the agent/LLM).
   - Ship declarative user-defined connectors (JSON/TOML + OAuth 2.1 token refresh/Token Vault) beyond hardcoded `github`/`stripe`.
   - Add **GitHub Actions / K8s OIDC enrollment** and sync-worker revocation publishing to `rp-broker`, plus distinct OS-user peer support in `rightkit-daemon`.
   - Implement **Bitwarden Agent Access SDK** wire compatibility alongside MCP.
2. **Zero-Knowledge Sharing & Delegation:**
   - Ship **RightPass Send** (one-time self-destructing encrypted links with `#key` fragment).
   - Turn on the already-designed P2 E2EE Family/Team Shared Vaults and Trusted-Contact Emergency Access.
3. **One-Click Self-Hosting & External Audit:**
   - Publish the open-source Cloudflare Worker + single-binary Docker/SQLite sync server so RightPass matches Vaultwarden's self-hosting simplicity.
   - Complete Gate 0 crypto design review (G0-02) and an independent third-party security audit (Gate 5) before migrating real vaults.
