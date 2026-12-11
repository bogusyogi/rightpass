# RightPass — competitive capability and architecture review

**Date:** 2026-12-11 • **Status:** static review / proposed register, not approved canon

**Baselines:** [RightPass f158ea6](https://github.com/bogusyogi/rightpass/tree/f158ea6bfd6b24fdd10fe39f831aeb5cd9132341), [RightKit 6b34fab](https://github.com/bogusyogi/rightkit/tree/6b34fab309d69df93a9a28bf151ccc3b100468b8). The two repositories are intentionally evaluated together because RightKit owns domain logic. The published dependency pins, not HEAD alone, define what the app actually runs.

## 1. Decision summary

Keep the Rust credential core, local-first architecture, strict matching, signed conflict-preserving sync, narrow agent capabilities and shared RightKit ownership. Do not fork a complete competitor. Do not claim production parity yet. RightPass already supports storage for seven item kinds, but a typed category is not equivalent to a complete item-management workflow. Prioritize broad personal credential management (including payments, addresses, passkeys, TOTP), full native/browser experiences, data portability, recovery and assurance before expanding agent functionality or enterprise scope.

**No production secrets / migration until D15 is satisfied.** The architecture itself requires independent review and restore evidence. Existing build results do not meet that requirement.

### Evidence notation

- **CODE**: inspected source or directly corroborated source tree and contract; not proof of execution.
- **DOC**: explicit architecture or component declaration; may be stale.
- **CI**: observed run result, limited to that job.
- **OPEN**: missing, stubbed, unwired, or not evidenced by the files inspected; verify against the exact package and branch before dispatch.
- **WIRE** connect existing implementation; **QUALIFY** establish correctness or close a known limitation within existing canon; **AMEND** clarify or extend canon; **NEW** candidate new capability; **RULING** requires owner choice; **UPSTREAM** fix in shared RightKit rather than app glue. Multiple dispositions identify the principal work and dependencies.
- **P0** safety or private daily-driver / migration blocker, **P1** competitive consumer parity, **P2** advanced/public/enterprise or optional scope. These priorities are proposed, not owner-approved. Scope D1 still defers multi-user sharing until after public release unless explicitly changed.

## 2. Baseline and immediate remediation

[CI job 149712156874, 11 Dec](https://github.com/bogusyogi/rightpass/actions/runs/48704491023/job/149712156874) reports four failures: expired RUSTSEC-2024-0429 exception (reviewBy 2026-12-04); cargo-deny on desktop (yanked ecdsa and serde-family crates); cargo-deny on QA and WASM (yanked serde-family crates). Class A stops before compile. [Desktop dev build](https://github.com/bogusyogi/rightpass/actions/runs/47495329755), [extension build](https://github.com/bogusyogi/rightpass/actions/runs/47495329880) and [web build](https://github.com/bogusyogi/rightpass/actions/runs/47495329772) passed at the same SHA, but no evidence of native physical-device journeys was obtained. The [handoff](https://github.com/bogusyogi/rightpass/blob/f158ea6bfd6b24fdd10fe39f831aeb5cd9132341/docs/HANDOFF.md) and individual READMEs include older status information; CI supersedes blanket “never built” wording for those exact build jobs, not for individual platforms or audit.

## 3. Architecture: preserve strengths and reconcile drift

| Domain | Existing evidence | Required reconciliation |
|---|---|---|
| Crypto | password-vault 0.2.3: Argon2id, HKDF, XChaCha20-Poly1305, account/collection/revision keys, device Secret Key, protected unlock | Independent review of key derivation, AAD, version transitions, actual OS release semantics; avoid parallel crypto implementations. Pack specifies HPKE while sync README describes X25519/HKDF/XChaCha construction: verify interoperability and obtain reviewer ruling; do not relabel as standards-compliant HPKE without proof. |
| Storage | `vault.rs` version 2 encrypted file, revision DAG, conflicts, tombstones, atomic writes | Pack describes SQLite; assess whole-file cost and crash behavior; formalize canonical format and resource limits rather than automatically rewrite. |
| Server | RightKit `packages/sync-worker` v2 account log on shared D1-sharded worker | Pack/readiness describe Durable Object per account; actual D1 implementation is a design change, not necessarily a defect. Document concurrency, shard migration, tenant isolation, free-plan quotas, self-host parity and failure proofs. |
| Recovery | Desktop kit, recovery setup/rotation, backup/restore; web recovery types | WASM README says RecoveryNew unsupported; desktop source duplicates verifier derivation. One canonical lifecycle and shared implementation; prove lost-all-devices recovery and rollback/revocation. |
| Shared ownership | RightKit domain crates plus RightPass composition | `engine/src/sync/recovery.rs` explicitly duplicates crypto constants; app FFI/platform glue should remain glue, centralize reusable validation. Older rightkit-vault (split server/client key, last-writer-wins, no rollback detection) is not equivalent to password-vault. |
| Licence | Readiness records GPL-3.0 owner decision; password-vault Cargo.toml MIT OR Apache-2.0; RightPass legal/LICENSE.md and EULA proprietary | Make the app's actual license and generated legal artifacts consistent with the owner's decision; permissively licensed original shared crates may remain permissive if intentional. Check file-level provenance before GPL reuse. Public GitHub visibility alone does not license code. |
| Agent trust | Agent grants, typed connectors, receipts, approval binding, SSH endpoint, workload broker | Browser lockdown is not isolation proof; `browser_login` explicitly unavailable. Verify original harness/process identity and policy enforcement, not only signed adapter identity. No secret read, arbitrary HTTP or generic process injection on agent lanes. |

## 4. Platform and workflow matrix

| Surface | Observed baseline | Must close |
|---|---|---|
| Windows desktop | Desktop build green; native verified browser QuickFill code; protected unlock source; Windows COM passkey provider | Real Hello key release and signed MSIX registration, browser/app passkey ceremonies, native non-browser app fill; update/signing journeys. |
| macOS desktop | Desktop build green; Apple provider glue; protected unlock source | Native QuickFill currently no-op outside Windows; actual Xcode targets/entitlements, cold provider, save/generate, code signing/notarization, app bindings. |
| iOS | SwiftPM source and extension templates; read-only sealed vault copy, password/passkey assertion path | Host app and extension build/install; native credential creation (iOS provider currently refuses registration on read-only path), identity refresh, sync, low-memory/restore, current API save/generate. |
| Android | Credential Manager + Autofill Kotlin/JNI source; privileged browser allowlist empty in documented source | Verify API names, complete host app, enroll and sync vault, trusted browser certificates, OEM/physical tests, biometric and multi-step fill behavior. |
| Chromium/Firefox | MV3 native-host thin extension; build green; explicit popup username/password only | Store packaging and native host registration; inline chooser, passkeys, TOTP, cards, identities, multi-stage forms, safe same-origin frames, save/update. Firefox native messaging/document targeting proof. |
| Safari | Native Apple provider source; no Safari web extension surfaced | Decide native provider plus Safari extension for card/identity/custom forms; qualify supported OS combinations. |
| Web vault | WASM worker, IndexedDB encrypted data, source of PRF enrollment and sync; web build green | Confirm exact WASM pin/export compatibility, all-device-loss recovery, secure delivery threat, parity item forms, multi-tab revocation, no stale plaintext. |
| Linux | CLI/core potential; no native desktop supported build shown | Owner ruling: Linux desktop/browser native-host release, Secret Service unlock, Wayland/X11 compatibility; otherwise no Linux parity claim. |

## 5. Competitive baseline (official sources)

- [1Password item categories](https://support.1password.com/item-categories/), [card/address fill](https://support.1password.com/credit-card-address-filling/), [autofill security](https://support.1password.com/browser-autofill-security/), [Android fill](https://support.1password.com/android-filling/), [item history](https://support.1password.com/item-history/), [sharing](https://support.1password.com/share-items/), [agent sign-in](https://support.1password.com/1password-for-agents/). Particularly important: typed item templates, selectable default identity/cards, history, native fill, agent-assisted password/TOTP fill (current documented limitations include passkeys and shared vaults).
- [NordPass overview](https://support.nordpass.com/hc/en-us/articles/360002376437-What-is-NordPass), [contact items](https://support.nordpass.com/hc/en-us/articles/360011172797-How-to-use-Contact-info-items), [plan capabilities](https://support.nordpass.com/hc/en-us/articles/360006700458-Premium-vs-Free-version-of-NordPass), [email masking](https://support.nordpass.com/hc/en-us/articles/19683375522321-How-to-use-Email-Masking), [emergency access](https://support.nordpass.com/hc/en-us/articles/5691777958929-How-to-give-Emergency-Access-in-NordPass). The daily-driver migration comparator: passwords, passkeys, cards, addresses, notes, form filling, health and privacy.
- [Bitwarden vault items](https://bitwarden.com/help/managing-items/), [browser fill](https://bitwarden.com/help/auto-fill-browser/), [generator](https://bitwarden.com/help/generator/), [passkeys](https://bitwarden.com/help/storing-passkeys/), [iOS fill](https://bitwarden.com/help/auto-fill-ios/). Broad inline filling, user-configurable matching, custom fields, portable implementation and migration patterns.
- [Proton Pass](https://proton.me/pass), [attachments](https://proton.me/pass/file-attachment), [business features](https://proton.me/business/pass/features). Alias generation, identity privacy, encrypted attachments, secure links and sharing.
- [Keeper feature catalogue](https://www.keepersecurity.com/features/), [security/PAM](https://www.keepersecurity.com/security.html). Password/passphrase and generator history, record history, emergency access, one-time share, granular collaboration, secrets/workload and PAM scope.
- [Dashlane feature catalogue](https://support.dashlane.com/hc/en-us/articles/360017489860-Features-available-in-Dashlane), [browser fill](https://support.dashlane.com/hc/en-us/articles/202699151-Autofill-your-data-using-Dashlane), [recovery](https://support.dashlane.com/hc/en-us/articles/11282971791634-Account-recovery-options-for-Dashlane). Form fill, recovery, password health, passwordless account mode, fine-grained fill workflows.
- [Apple Passwords](https://support.apple.com/en-in/120758). Native passkey/password/verification code management, Wi-Fi and shared groups. Not a full cross-platform credential vault comparator, but a high standard for frictionless native UX.
- [FIDO Credential Exchange](https://fidoalliance.org/specifications-credential-exchange-specifications/). Use current normative CXF/CXP versions and interoperability tests; do not confuse a partial JSON import with secure credential exchange.

## 6. Proposed competitive gap register

Each entry is a discrete acceptance target, not a claim that a new crate is required. Verify against existing canon and pinned source; amend existing work orders where appropriate. IDs are proposed, not added to repo. P0/P1/P2 apply to the proposed personal-first product, not every enterprise capability.

| ID | Priority | Disposition | Gap / action | Acceptance evidence |
|---|---|---|---|---|
| RP-C01 | P0 | UPSTREAM | Resolve yanked dependencies and expired advisory exception | Class A green on all three workspaces, reviewed dependency diff and dated evidence |
| RP-C02 | P0 | QUALIFY | Crypto specialist review (G0-02/D15) | Signed review of design, implementation, KDF/AAD, nonce, enrollment, recovery and remediation |
| RP-C03 | P0 | AMEND | Canonical wire schema, serialization and versioning | Shared vectors across Rust, WASM, Worker, native FFI; invalid/downgrade vectors refused |
| RP-C04 | P0 | RULING | Reconcile HPKE plan versus implemented transfer construction | Reviewer-approved protocol and labels, KATs, low-order/replay/transcript tests |
| RP-C05 | P0 | QUALIFY | Real protected unlock Windows/macOS/mobile | Key release cryptographically gated; biometric change, OS lock and fallback tested |
| RP-C06 | P0 | AMEND | Remove full-secret round-trip on metadata edits (`src/lib/vault.ts:update`) | Engine patch retains untouched secrets; renderer/network traces contain none of those values; CAS rejects stale revisions |
| RP-C07 | P0 | UPSTREAM | Share recovery derivation rather than duplicate app/WASM constants | One versioned implementation, cross-platform code and verifier vectors |
| RP-C08 | P0 | WIRE | Complete web recovery (`RecoveryNew` documented unsupported) | Clean-device restore with kit/password/code; expired/replayed code refuses; old sessions revoked |
| RP-C09 | P0 | QUALIFY | Recovery versus reset, password change, root/collection rotation | Lost-all-devices and interrupted rotation drill, no rollback, documented irreversible compromise limits |
| RP-C10 | P0 | QUALIFY | Signed roster, checkpoint and conflict sync | Hostile server reorders/replays/forks/rolls back; existing clients detect; fresh-client limit documented |
| RP-C11 | P0 | AMEND | D1 versus DO architecture and shared worker auth boundary | Formal ADR, cross-account/app isolation, concurrent append/roster atomicity, sharding and quotas proven |
| RP-C12 | P0 | QUALIFY | Encrypted file reliability and scaling | Crash at every atomic-write boundary, corrupt/truncated input, large-vault memory/latency budgets |
| RP-C13 | P0 | QUALIFY | No secret leakage in logs, dumps, clipboard, accessibility, search, telemetry | Secret-canary matrix across all clients, FFI and IPC; documented limits of JS memory |
| RP-C14 | P0 | RULING | GPL app vs proprietary legal artifacts and permissive RightKit crates | Owner-approved license boundary, actual LICENSE, legal manifest, SBOM and upstream provenance |
| RP-C15 | P0 | QUALIFY | Release and update trust | Signed installers and extensions, reproducible/provenance evidence, rollback protection and compromise drill |
| RP-C16 | P0 | AMEND | Canonical typed item schema and templates | Login, password, passkey, card, identity/address, note, API/SSH, typed secret metadata round-trip |
| RP-C17 | P0 | AMEND | First-class card editor | Cardholder, PAN, expiry, CVC, billing address, optional PIN, last-four display, validation and masked values |
| RP-C18 | P0 | AMEND | First-class identity/address editor | Multiple addresses, locale-aware components, names, phone/email, default shipping/billing profiles |
| RP-C19 | P1 | AMEND | Extended record templates | Bank accounts, passports, driving licences, software licences, Wi-Fi, memberships, insurance, recovery codes, servers, databases, certificates |
| RP-C20 | P1 | AMEND | Custom sections, typed fields and sensitivity overrides | Text, secret, date, URL, OTP, multiline, reference, custom templates; no sensitive value in default summary |
| RP-C21 | P0 | WIRE | TOTP across desktop/mobile/browser (web core exposes totp) | RFC vectors, QR/otpauth intake, timer, copy and origin-bound code fill, time drift tested |
| RP-C22 | P1 | AMEND | HOTP and backup/recovery-code lists | Counter concurrency and one-time consumption, export and loss warnings |
| RP-C23 | P0 | AMEND | Generator: password, diceware passphrase, username, constraints | CSPRNG unbiased sampling, min counts, exclusions, site policy, entropy test vectors |
| RP-C24 | P1 | NEW | Protected generator history | Recover a generated password that was not saved, bounded local encrypted history and clear action |
| RP-C25 | P0 | AMEND | Inline password generation and save | Sign-up/change form generation with pending secret tied to document, confirmed save/update, failure recovery |
| RP-C26 | P0 | AMEND | Browser payment fill | Explicit user-selected card bound to tab/document/form; refuse hidden fields and unexpected submission target; no automatic submit |
| RP-C27 | P0 | AMEND | Browser address/identity fill | Explicit profile, preview field mapping, locale tests, no unrelated identity attributes or form auto-submit |
| RP-C28 | P0 | AMEND | Browser WebAuthn provider | Create/get with RP/origin/UV checks, concurrent navigation, abort, conditional mediation and native fallback |
| RP-C29 | P0 | AMEND | Multi-page login and password-change handling | Username-first, SPA rerender, multiple account selection, old/new/confirm, captured update bound to verified origin |
| RP-C30 | P1 | AMEND | Safe same-origin iframe and shadow DOM support | Verified full ancestor chain; deny cross-origin/hidden/trap fields; adversarial DOM mutation tests |
| RP-C31 | P1 | AMEND | Inline picker, keyboard, context menu and per-site controls | Accessible explicit gesture, never page-triggered; disable categories/hosts; state remains fail-closed |
| RP-C32 | P0 | QUALIFY | Browser distribution and native host registration | Signed/approved store packages on supported browsers, verified native host, correct IDs, update/uninstall cleanup |
| RP-C33 | P0 | QUALIFY | Windows native passkey provider | Signed MSIX/COM registration and actual Hello create/get in supported native apps and browsers |
| RP-C34 | P1 | WIRE | macOS native Quick Access fill | Verified frontmost PID/identity/focus with no typing into wrong app; native permission and cancel flows |
| RP-C35 | P1 | AMEND | Windows non-browser native fill | `vault.matches_app` and signed app binding; focus reproof before every secret output; no blind title matching |
| RP-C36 | P0 | AMEND | iOS credential provider write path | Single writer or transactional coordination; native passkey create, password save/update/generate and counter durability |
| RP-C37 | P0 | QUALIFY | Apple host app, provider signing and identity store | Xcode targets + signed entitlements; cold-start fill; sync/identity rebuild, constrained memory and biometric denial tests |
| RP-C38 | P0 | QUALIFY | Android native provider and Autofill | Build/physical OEM and browser matrix, allowlist with verified signing certs, Digital Asset Links, spoof denial |
| RP-C39 | P0 | WIRE | Full mobile app experience | Create/edit/search all item types, enroll, sync, recover, offline, lock; not just extension/services |
| RP-C40 | P1 | AMEND | Safari and browser/native coverage | Native password/passkey plus safe Safari card/address/custom form fill; release matrix shows limits |
| RP-C41 | P1 | RULING | Linux support and independent extension mode | Specify supported scope; if approved, secure native host/Secret Service/Wayland journeys; keyless extension requirement preserved unless threat-reviewed |
| RP-C42 | P0 | WIRE | RightKit import library into migration wizard | Preview and commit with reconciled rows, staged restartable import, duplicates and errors, no silent loss |
| RP-C43 | P1 | AMEND | Broaden imports | KDBX 4, Apple/browser, Dashlane, Keeper, LastPass, Proton, RoboForm, other relevant exports; malformed/zip-bomb/oversize tests |
| RP-C44 | P0 | AMEND | 1PUX attachments, XML history and encrypted Bitwarden exports | Explicit per-field mapping and encryption format review; reject or faithfully migrate every field |
| RP-C45 | P0 | AMEND | FIDO credential exchange (CXF/CXP) | Current normative specs, bidirectional export/import, real passkey interoperability, accurate unsupported reports |
| RP-C46 | P0 | WIRE | Portable encrypted export and restore UI | Encrypted file independent restore, no plaintext unless explicit acknowledgement, loss/field coverage report |
| RP-C47 | P0 | WIRE | Vault health library integration | Engine/UI report, opt-in breach query, unknown != safe, local no-secret output, remediate flow |
| RP-C48 | P1 | UPSTREAM | Upgrade strength, breach, 2FA and passkey recommendations | Dictionary/pattern estimator, fresh curated metadata, privacy-preserving updates, actionable advice rather than compulsory rotation |
| RP-C49 | P1 | AMEND | Favorites, tags, folders, rich search and sorting | Fast accent/locale-aware search of permitted metadata, typed filters, keyboard, 10k-item benchmark |
| RP-C50 | P1 | AMEND | User-facing history, deleted/trash and restore | Restore previous revision safely as new revision, recover deletion, permanent purge semantics across sync and backups |
| RP-C51 | P1 | WIRE | Encrypted attachments (already planned) | Bounded streaming chunk encryption, authenticated manifest, no plaintext temporary file, quota/partial transfer/restore tests |
| RP-C52 | P1 | AMEND | Multiple vaults/accounts and defaults | Isolated account switching, selectable default vault/card/identity, no cross-account search/fill or accidental writes |
| RP-C53 | P1 | NEW | Federated sign-in record and reminders | Track chosen IdP and account without storing cookies or confusing RP bindings |
| RP-C54 | P1 | NEW | Email alias integration (Proton/NordPass/AliasVault) | Provider interface, owner-approved alias creation, lifecycle/deletion, safe MailRight separation |
| RP-C55 | P1 | RULING | Travel/temporary vault hiding | Define threat model; remove local material genuinely if feature promised, not merely hide UI |
| RP-C56 | P2 | RULING | Sharing recipient encryption, D1 scope | Authenticated keys, per-item/collection grants, rotation/revoke, no retroactive recall claims |
| RP-C57 | P2 | AMEND | Secure share links with expiry/download limits | Link fragment key and explicit risk model, server cannot decrypt, expiration enforcement, recipient options |
| RP-C58 | P2 | AMEND | Trusted contact emergency access | Explicit setup, waiting period, cancellation, independent authenticated identity and recovery/audit tests |
| RP-C59 | P2 | NEW | Family/team administration and enterprise controls | RBAC, group policies, encrypted membership, SCIM/SSO boundaries, offboarding/retention, cross-tenant tests; no admin escrow by default |
| RP-C60 | P0 | QUALIFY | Agent caller and approval identity | Malicious same-user process invoking signed host cannot gain a grant simply by claiming principal; request-specific binding and replay refusal |
| RP-C61 | P0 | QUALIFY | Typed connector transport and output safety | DNS/IP/redirect/header/path bypass tests, response field and derived-secret canaries, fail-closed on unknown shape |
| RP-C62 | P0 | QUALIFY | Concurrent grant budget, expiry, idempotency and cancellation | No double effects under retry/crash; transactional reservation and terminal receipt, revocation before dispatch |
| RP-C63 | P1 | WIRE | Isolated agent browser login (explicit stub) | Broker-owned browser/process, enforce no owner cookies or debugger access, no hidden personal credential export, disclose visible authenticated sessions |
| RP-C64 | P1 | AMEND | Lockdown race and unregistered harnesses | RightKit/CodeRight/Prana enforce separate browser profiles; unknown harness cannot access owner profile; fail-closed isolation proof |
| RP-C65 | P0 | QUALIFY | Workload broker isolation, lease/revocation | No personal root/key crossing, machine key scope, expired/revoked package refusal, crash/lease tests |
| RP-C66 | P1 | AMEND | Connector breadth and OAuth lifecycle | Owner-reviewed GitHub/cloud/mail/commerce actions, refresh token inside broker, least-scope grants, no generic arbitrary HTTP |
| RP-C67 | P1 | QUALIFY | SSH signer and compatible clients | Host-bound signatures and approval, Windows/mac/Linux socket test, forwarding refusal; deliberate algorithm support policy |
| RP-C68 | P2 | NEW | Dynamic credentials / short-lived leases via external providers | OpenBao/Infisical adapter, revocation and renewal, explicit workload exposure; not a second personal vault |
| RP-C69 | P0 | QUALIFY | Cross-suite secret authority boundary | No Membrane/context/log/index copying; CodeRight/Prana use handles and receipts; migration from older split-key convenience vault |
| RP-C70 | P1 | AMEND | Self-host installation and upgrade | Repeatable deploy on Cloudflare and reviewed alternative, TLS/CORS, backups, export, operational quota/load evidence |
| RP-C71 | P0 | QUALIFY | Performance and accessibility of daily flows | Measured cold/warm unlock/fill, memory/battery, 10k items, offline and screen reader/keyboard test on actual devices |
| RP-C72 | P1 | AMEND | Security disclosures and incident response | Public threat model, disclosure policy, audit findings/remediation, signing key compromise and user notification runbooks |

## 7. Open-source absorption map

Direct repository directory inspections confirmed the named trees below for Bitwarden, KeePassXC, Proton Pass Common, KeePassDX, KeePassium, Vaultwarden, Passbolt, Infisical, gopass and AliasVault. This is a targeted entry-point inventory, not an exhaustive line-level audit of those repos; upstream refs and per-file licenses were not pinned in this review. Before copying any code, G0-01 must record exact upstream commit, file and license, tests and local destination. Prefer reusable algorithms/test fixtures or audited library interfaces, not entire app forks.

| Upstream | Entry point / status | Absorb or study |
|---|---|---|
| [Bitwarden clients](https://github.com/bitwarden/clients) | `apps/browser/src/autofill/{fido2,overlay,content,orchestration,spec}`, `libs/importer`, `libs/vault`, `libs/key-management` — tree inspected | Browser field classification, inline interactions, passkey lifecycle, import adapters, test corpus. Preserve RightPass origin policy, no broad auto-fill defaults. GPL/file-level license review. |
| [Bitwarden SDK internal](https://github.com/bitwarden/sdk-internal) | Pack reference; not re-inspected | Rust core/bindings, per-item key lifecycle and PRF; do not copy proprietary protocol or unstable internal API by default. |
| [Proton Pass Common](https://github.com/protonpass/proton-pass-common/tree/main/proton-pass-common/src) | `password`, `username`, `url_matching.rs`, `duplicate.rs`, `merge`, `passkey`, `creditcard`, `wifi.rs`, `cxf`, `cxp`, `twofa.rs`, `file` — tree inspected | Highest-value new absorption target: portable schema utilities, passphrases, identity/payment validation, dedupe, CXF/CXP, merging and attachments. Check each module's license and actual behavior. |
| [KeePassXC](https://github.com/keepassxreboot/keepassxc/tree/develop/src) | `format` (Kdbx3/4Reader, OPUXReader, ProtonPassReader, OpVaultReaderAttachments), `autotype`, `browser`, `sshagent`, `quickunlock` — inspected tree | KDBX import compatibility, migration fixtures, native auto-type ergonomics, SSH constraints, offline UX. Reimplement or port subject to GPL compatibility; never port loose window-title matching. |
| [KeePassDX](https://github.com/Kunzisoft/KeePassDX) | `app`, `database`, `crypto` — root tree inspected | Android Credential Manager and Autofill lifecycle, OEM behavior, no unnecessary Accessibility service. |
| [KeePassium](https://github.com/keepassium/KeePassium) | `KeePassium AutoFill`, `KeePassium AutoFill Confirmation`, `KeePassiumLib`, Xcode project — inspected | Cold extension lifecycle, memory budgeting, credential identity cache, app/extension target wiring and recovery UX. |
| [Vaultwarden](https://github.com/dani-garcia/vaultwarden/tree/main/src/api/core) | `ciphers.rs`, `organizations.rs`, `emergency_access.rs`, `sends.rs`, `events.rs`, `webauthn_login.rs` — inspected | Server permissions, share and lifecycle behavior, self-host operations. AGPL reference-only under current owner decision; no Bitwarden protocol clone. |
| [Passbolt](https://github.com/passbolt/passbolt_api) | `src/Service`, `src/Model`, `src/Controller` — inspected tree | Recipient permissions, audit and sharing lifecycle. AGPL reference-only unless server licensing decision changes. |
| [AliasVault](https://github.com/aliasvault/aliasvault) | `core/{rust,vault,client,models}`, `apps` — inspected | Alias + identity generation, mail integration and cross-surface profile workflow; inspect license before reuse. |
| [Infisical](https://github.com/Infisical/infisical) | `backend/src/{domains,services,keystore,ee}` — inspected | Machine identities, dynamic credentials and scoped leases; review MIT/enterprise separation. |
| [gopass](https://github.com/gopasspw/gopass) | `internal/{audit,completion,recipients,secretservice,store,tpl}` — inspected | CLI ergonomics, typed refs, encrypted portability, shell completion, Secret Service; no raw-show default for agents. |
| [OpenBao](https://github.com/openbao/openbao) | Candidate; attempted path unavailable in this session | External dynamic credentials, lease/renew/revoke, transit signing; adapter not a fork. |
| [passkey-rs](https://github.com/1Password/passkey-rs) | Candidate from existing architecture; not re-inspected | FIDO authenticator interoperability, client data and extension support. Avoid maintaining a second passkey stack. |
| [zxcvbn](https://github.com/dropbox/zxcvbn) / [zxcvbn-rs](https://github.com/shssoichiro/zxcvbn-rs) | Candidate; not re-inspected | Replace weak approximate strength heuristic with calibrated pattern estimator and benchmark resource costs. |
| [SimpleLogin](https://github.com/simple-login/app) / [addy.io](https://github.com/anonaddy/anonaddy) | Candidates; not re-inspected | Alias provider lifecycle via API; no need to create mail forwarding service. |
| [OpenSSH](https://github.com/openssh/openssh-portable) | Candidate; not re-inspected | ssh-agent protocol, session-bind and destination constraints; use standard interoperability tests. |
| [Microsoft Windows passkey sample](https://github.com/microsoft/webauthn) / Apple AuthenticationServices / Android Credential Manager docs | Platform reference candidates, not re-inspected | Native API accuracy, registration, signing, platform-supported passkey/provider behaviors; use official test fixtures and current SDK. |

## 8. What not to absorb

- Do not weaken exact-origin matching to registrable-domain autofill; allow explicit aliases and validated app bindings with understandable UI.
- Do not grant an agent unrestricted secret access simply to claim CLI or PAM parity. Keep human, trusted workload and model lanes distinct.
- Do not inherit server escrow, silent last-writer-wins, proprietary cloud dependence, browser-delivered-code trust claims, or mandatory network sign-in for local access.
- Do not bundle a VPN, payments processor or generic RPA product. For enterprise PAM/dynamic credentials, integrate narrow external capabilities first.
- Do not create a second personal vault under Membrane, Pulse/Prana or CodeRight. Existing RightKit `rightkit-vault` has a materially different trust model; decide migration and deprecation explicitly.

## 9. Qualification and dispatch sequencing

**Wave A — unblock and reconcile:** RP-C01–15 (parallel evidence/ADR work, crypto design reviewer before format freeze), reconcile stale README/readiness/pack statuses and exact crate versions. Preserve app boundary. No real secrets.

**Wave B — complete personal vault:** C16–29, C32–39, C42, C45–47. Use existing W1/W2/W3 orders where applicable. Typed schema/field policy before card/identity fill and imports. TOTP and passkey interoperability are P0, not marketing add-ons. Deliver an integrated synthetic migration from NordPass on Dell + Mac + supported phones with checkout, address, login, passkey, recovery, offline and sync journeys.

**Wave C — consumer parity:** remaining P1 usability, portable data formats, attachments, native fills, aliases, health improvements, history, search, and supported platform coverage. Set baseline of no fewer than the practical daily workflows of the chosen competitors, not identical UI.

**Wave D — agent and workload advantage:** C60–69. P0 safety tests can proceed alongside A/B, but do not use actual credentials before D15. Isolated browser login is not done until the broker can enforce isolation, not merely detect cooperative agents. Test model-visible responses, side effects, trusted workload exposure and denial/retry/approval races.

**Wave E — public and collaborative:** C56–59, C70–72 after owner-approved scope and independent audit. D1 currently explicitly defers sharing. If public parity is desired on launch day, revisit D1 rather than silently change it.

### Required acceptance gates (extend existing 0–5, do not replace)

1. Exact commit/package lock and Class A green; compile only under suite gate; native builds on approved platforms. No advisory bypass.
2. Cross-client wire/KDF/AEAD/FIDO interoperability vectors; mutation and negative fixtures, malformed files and deserialization limits, native storage and recovery.
3. Real hardware journeys across the supported matrix; browser tab/navigation/frame adversarial corpus; lock, disconnect, resume and cancellation paths; card/identity fill negative controls.
4. Adversarial sync server and concurrent-device tests (fork, rollback, replay, conflicting write/delete, revoked key, interrupted enrollment, recovery, quota, missing attachment, tenant isolation).
5. Agent isolation/identity, approval and idempotency; canaries in stdout, stderr, receipts, DOM, browser sessions, logs, crash dumps and memory indexes. Separate workload vs personal key material. A malicious same-user process is a defined threat boundary, not assumed solved by a name or signer check.
6. Independent audit, remediation re-test, signed distribution, operational backup/restore rehearsal and migration report. For a private rollout apply D15; public users require Gate 5.

### Competitive performance scorecard (measure, do not assert)

Run identical synthetic fixtures and repeat cold/warm journeys on Dell and Mac plus physical iOS/Android. Compare RightPass to installed competitor versions for: time to create/save/fill; percentage of supported checkout/address/SSO/passkey/password-change journeys; user gestures; unlock latency; 10k-record list/search latency; memory and background CPU/battery; offline success; sync convergence; restore success; import field completeness; refusal correctness on adversarial pages; agent successful typed operations versus unauthorized secret exposures. Record version/device/OS/browser and p50/p95; set targets from existing pack budgets or observed competitor baselines, not invented performance numbers.

## 10. Pinned internal references

- [Readiness and owner decisions](https://github.com/bogusyogi/rightpass/blob/f158ea6bfd6b24fdd10fe39f831aeb5cd9132341/docs/READINESS.md); [architecture](https://github.com/bogusyogi/rightpass/blob/f158ea6bfd6b24fdd10fe39f831aeb5cd9132341/docs/pack-v2/02_Architecture.md); [work orders/gates](https://github.com/bogusyogi/rightpass/blob/f158ea6bfd6b24fdd10fe39f831aeb5cd9132341/docs/pack-v2/05_Implementation.md); [research](https://github.com/bogusyogi/rightpass/blob/f158ea6bfd6b24fdd10fe39f831aeb5cd9132341/docs/pack-v2/01_Research.md); [D1–D15](https://github.com/bogusyogi/rightpass/blob/f158ea6bfd6b24fdd10fe39f831aeb5cd9132341/docs/pack-v2/06_Decisions_and_Risks.md).
- [Engine pins](https://github.com/bogusyogi/rightpass/blob/f158ea6bfd6b24fdd10fe39f831aeb5cd9132341/crates/engine/Cargo.toml), [vault UI API/secret round trip](https://github.com/bogusyogi/rightpass/blob/f158ea6bfd6b24fdd10fe39f831aeb5cd9132341/src/lib/vault.ts), [desktop item editor](https://github.com/bogusyogi/rightpass/blob/f158ea6bfd6b24fdd10fe39f831aeb5cd9132341/src/views/ItemForm.tsx), [web editor](https://github.com/bogusyogi/rightpass/blob/f158ea6bfd6b24fdd10fe39f831aeb5cd9132341/web/src/ui/ItemForm.tsx), [browser fill code](https://github.com/bogusyogi/rightpass/blob/f158ea6bfd6b24fdd10fe39f831aeb5cd9132341/extension/src/content.ts), [quickfill source](https://github.com/bogusyogi/rightpass/blob/f158ea6bfd6b24fdd10fe39f831aeb5cd9132341/src-tauri/src/quickfill.rs), [recovery source](https://github.com/bogusyogi/rightpass/blob/f158ea6bfd6b24fdd10fe39f831aeb5cd9132341/crates/engine/src/sync/recovery.rs), [agent browser limits](https://github.com/bogusyogi/rightpass/blob/f158ea6bfd6b24fdd10fe39f831aeb5cd9132341/docs/BROWSER_ISOLATION.md).
- [Apple](https://github.com/bogusyogi/rightpass/blob/f158ea6bfd6b24fdd10fe39f831aeb5cd9132341/apple/README.md), [Android](https://github.com/bogusyogi/rightpass/blob/f158ea6bfd6b24fdd10fe39f831aeb5cd9132341/android/README.md), [extension](https://github.com/bogusyogi/rightpass/blob/f158ea6bfd6b24fdd10fe39f831aeb5cd9132341/extension/README.md), [web](https://github.com/bogusyogi/rightpass/blob/f158ea6bfd6b24fdd10fe39f831aeb5cd9132341/web/README.md).
- RightKit: [password-vault](https://github.com/bogusyogi/rightkit/tree/6b34fab309d69df93a9a28bf151ccc3b100468b8/crates/rightkit-password-vault), [passkeys](https://github.com/bogusyogi/rightkit/tree/6b34fab309d69df93a9a28bf151ccc3b100468b8/crates/rightkit-passkeys), [import](https://github.com/bogusyogi/rightkit/tree/6b34fab309d69df93a9a28bf151ccc3b100468b8/crates/rightkit-vault-import), [health](https://github.com/bogusyogi/rightkit/tree/6b34fab309d69df93a9a28bf151ccc3b100468b8/crates/rightkit-vault-health), [sync](https://github.com/bogusyogi/rightkit/tree/6b34fab309d69df93a9a28bf151ccc3b100468b8/crates/rightkit-vault-sync), [Worker](https://github.com/bogusyogi/rightkit/tree/6b34fab309d69df93a9a28bf151ccc3b100468b8/packages/sync-worker), [WASM](https://github.com/bogusyogi/rightkit/tree/6b34fab309d69df93a9a28bf151ccc3b100468b8/crates/rightkit-vault-wasm), [agent](https://github.com/bogusyogi/rightkit/tree/6b34fab309d69df93a9a28bf151ccc3b100468b8/crates/rightkit-vault-agent), [connectors](https://github.com/bogusyogi/rightkit/tree/6b34fab309d69df93a9a28bf151ccc3b100468b8/crates/rightkit-vault-connectors), [MCP](https://github.com/bogusyogi/rightkit/tree/6b34fab309d69df93a9a28bf151ccc3b100468b8/crates/rightkit-vault-mcp), [SSH](https://github.com/bogusyogi/rightkit/tree/6b34fab309d69df93a9a28bf151ccc3b100468b8/crates/rightkit-vault-ssh), [native host](https://github.com/bogusyogi/rightkit/tree/6b34fab309d69df93a9a28bf151ccc3b100468b8/crates/rightkit-vault-native-host), [legacy split-key vault](https://github.com/bogusyogi/rightkit/tree/6b34fab309d69df93a9a28bf151ccc3b100468b8/crates/rightkit-vault).

## 11. Limits and owner decisions

Read-only. No source modifications, builds, local machine tests, installs or CI reruns. I inspected selected source files, repository trees, docs, dependency manifests and actual CI logs, not every line of all repositories. Public competitor feature evidence comes from official docs retrieved in this session plus the existing architecture pack; not every competitor tier/OS or historical release was independently tested. OSS directory inspection establishes candidate entry points, not confirmed reusable code or pinned file-level licenses. Open-source licensing, full crypto review, exact upstream revisions, existing work-order deduplication and physical platform performance all remain explicit work. The proposed register is not a claim of exhaustive parity, and priorities and wave sequencing are recommendations; no decisions changed in repo. Do not use this report as authorization to ingest real secrets or to dispatch unreviewed changes to security-sensitive canon.
