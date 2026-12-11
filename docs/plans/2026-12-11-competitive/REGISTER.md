# RightPass consolidated acceptance register

Status: independently reviewed (Gemini 4 Neon, 2026-12-11, against `a47ba73`) with all blocking findings (B1–B5) and non-blocking items (N1–N3) reconciled; ready for canon lock on PR merge. Owner-approved direction in [README](README.md). Original 72 stable IDs retained; 18 additions after reconciliation (90 unique targets). Dispositions are primary action, not current implementation status: WIRE, QUALIFY, AMEND, NEW, UPSTREAM; obsolete RULING rows updated to approved direction. P0 safety/private blocker, P1 competitive parity, P2 staged/advanced. Exact evidence required per atom. No acceptance is claimed.

| ID | Priority | Disposition | Requirement | Acceptance |
|---|---|---|---|---|
| RP-C01 | P0 | UPSTREAM | Resolve yanked dependencies and expired advisory exception | Class A green on all three workspaces, reviewed dependency diff and dated evidence |
| RP-C02 | P0 | QUALIFY | Crypto specialist review (G0-02/D15) | Signed review of design, implementation, KDF/AAD, nonce, enrollment, recovery and remediation |
| RP-C03 | P0 | AMEND | Canonical wire schema, serialization and versioning (including `web/src/crypto/wasm.ts` `Uint8Array`/base64 JSON boundary & `PendingOp` superseded-head payload retention) | Shared vectors across Rust, WASM, Worker, native FFI; invalid/downgrade vectors refused; web worker persists and reopens revisions without JSON byte corruption |
| RP-C04 | P0 | AMEND | Reviewer-approved transfer construction and suite decision (RP-D03); no primitive change before G0-02 | Reviewer-approved protocol and labels, KATs, low-order/replay/transcript tests |
| RP-C05 | P0 | QUALIFY | Real protected unlock Windows/macOS/mobile | Key release cryptographically gated; biometric change, OS lock and fallback tested |
| RP-C06 | P0 | AMEND | Remove full-secret round-trip on metadata edits (`src/lib/vault.ts:update`) | Engine patch retains untouched secrets; renderer/network traces contain none of those values; CAS rejects stale revisions |
| RP-C07 | P0 | UPSTREAM | Share recovery derivation rather than duplicate app/WASM constants | One versioned implementation, cross-platform code and verifier vectors |
| RP-C08 | P0 | WIRE | Complete web recovery (`RecoveryNew` documented unsupported) | Clean-device restore with kit/password/code; expired/replayed code refuses; old sessions revoked |
| RP-C09 | P0 | QUALIFY | Recovery versus reset, password change, root/collection rotation | Lost-all-devices and interrupted rotation drill, no rollback, documented irreversible compromise limits |
| RP-C10 | P0 | QUALIFY | Signed roster, checkpoint and conflict sync | Hostile server reorders/replays/forks/rolls back; existing clients detect; fresh-client limit documented; prove server `signature_verify === true` (`ed25519Available()`) on production Workers |
| RP-C11 | P0 | AMEND | D1 versus DO architecture and shared worker auth boundary | Formal ADR, cross-account/app isolation, concurrent append/roster atomicity, sharding, quotas and active production Ed25519 verification (`routes.ts:53-54`) proven |
| RP-C12 | P0 | QUALIFY | Encrypted file reliability and scaling | Crash at every atomic-write boundary, corrupt/truncated input, large-vault memory/latency budgets |
| RP-C13 | P0 | QUALIFY | No secret leakage in logs, dumps, clipboard, accessibility, search, telemetry | Secret-canary matrix across all clients, FFI and IPC; documented limits of JS memory |
| RP-C14 | P0 | AMEND | Enforce RP-D10: audit provenance and actual legal artifacts (`legal/LICENSE.md`, `legal/EULA.md`, `deny.toml` across all 3 workspaces, `rightkit-vault-*` MIT/Apache-2.0 SBOM); no GPL-family source lift; MPL conditional; current GPL app until explicit relicensing | Owner-approved license boundary, actual LICENSE/EULA alignment, legal manifest, SBOM and upstream provenance |
| RP-C15 | P0 | QUALIFY | Release and update trust | Signed installers and extensions, reproducible/provenance evidence, rollback protection and compromise drill |
| RP-C16 | P0 | AMEND | Canonical typed item schema and templates | Login, password, passkey, card, identity/address, note, API/SSH, typed secret metadata round-trip |
| RP-C17 | P0 | AMEND | First-class card editor | Cardholder, PAN, expiry, CVC, billing address, optional PIN, last-four display, validation and masked values |
| RP-C18 | P0 | AMEND | First-class identity/address editor | Multiple addresses, locale-aware components, names, phone/email, default shipping/billing profiles |
| RP-C19 | P1 | AMEND | Extended record templates | Bank accounts, passports, driving licences, software licences, Wi-Fi, memberships, insurance, recovery codes, servers, databases, certificates |
| RP-C20 | P1 | AMEND | Custom sections, typed fields and sensitivity overrides | Text, secret, date, URL, OTP, multiline, reference, custom templates; no sensitive value in default summary |
| RP-C21 | P0 | UPSTREAM | TOTP across desktop/mobile/browser (expose `vault.totp` in `rightkit-password-vault`, then wire desktop/mobile/browser; `rightkit-vault-wasm` already exposes `totp`) | RFC vectors, QR/otpauth intake, timer, copy and origin-bound code fill, time drift tested |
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
| RP-C41 | P1 | AMEND | Linux approved; native host/Secret Service/Wayland; keyless extension retained (upgrade past `glib 0.18.5` / `RUSTSEC-2024-0429` before any Linux release) | Secure native host/Secret Service/Wayland journeys, zero `RUSTSEC-2024-0429` exception reliance, and supported scope; keyless extension requirement preserved; no independent key-holding extension without new approval |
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
| RP-C55 | P1 | AMEND | Travel mode approved; destructive duress deferred; recoverable removal of local material, documented limits | Define threat model; genuine recoverable local material removal, not UI hiding; test removal and restoration, no destructive duress |
| RP-C56 | P2 | AMEND | Sharing target approved; UI after public release; signed recipient keys, grants, rotation and revocation | Authenticated keys, per-item/collection grants, rotation/revoke, no retroactive recall claims |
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
| RP-C73 | P1 | AMEND | Human CLI/SDK and controlled profile execution (RP-D06) | Separate authenticated human lane; secret refs, read/run/inject/totp, shell integrations, typed SDK; no arbitrary agent exec or leakage to logs/child processes; test cancellation, env cleanup, inherited handles |
| RP-C74 | P0 | QUALIFY | Signed external IPC admission and engine contract | Populate verified signer identities, signed dev/release admission without production bypass; rp/MCP/host/provider accepted only as authorized; deny spoofed peers; actual vault contract replaces echo/job stubs; negative tests |
| RP-C75 | P0 | WIRE | Desktop biometric/password-change/update/settings flows | Wire protected unlock and changePassword; native fallback/cancel/re-enrol; signed updater with rollback/compromise checks; settings lock/clipboard/hotkey controls, accessible native file pickers (coordinate Savant migration UI); no policy logic in app |
| RP-C76 | P1 | AMEND | Owner security event history | Content-free owner events for device, recovery, sign-in, export and lock failures; audit integrity, privacy, retention and no secret values; not duplicate agent receipts |
| RP-C77 | P1 | AMEND | Automatic encrypted backup | Owner-configured retention/rotation and destination, encrypted atomic output, last verified backup age, recovery drill, unavailable storage and failure tests; no plaintext |
| RP-C78 | P0 | WIRE | Web PRF enrollment and delivery lifecycle (wire & qualify against existing `sync-worker` `/v2/pair/*` and `/v2/recovery/*` routes; fix `wasm.ts` base64/`Uint8Array` boundary & `PendingOp` retention) | Complete disabled PRF flag, wired pair/recovery flows and device UI; capability fallback, origin-isolated CSP/no third-party scripts, signed immutable delivery/provenance, offline/revocation and XSS tests; no enable-by-flag-only |
| RP-C79 | P1 | AMEND | Hardware and passkey completeness | Review direct FIDO2 PRF/HMAC-secret unlock vs service 2FA; approved authenticator extension outputs PRF/largeBlob/credProps, algorithm matrix and discoverable multi-account chooser; hybrid/QR where supported; KATs, UV/origin and refusal |
| RP-C80 | P1 | AMEND | Human SSH agent, Git signing and key generation | Owner-authenticated separate human socket/pipe, key generation and public fingerprint, Git signing, host/session approval, supported algorithms and security-key interoperability; no agent widening |
| RP-C81 | P1 | AMEND | OIDC workload federation and revocation publishing | GitHub Actions/K8s subject/audience/expiry policy, isolated process identity, short-lived scoped grants, revocation publication; deny replay, cross-tenant and stolen token |
| RP-C82 | P2 | AMEND | Bitwarden agent access interoperability | Pin actual spec/SDK and licence; adapter to same typed policy, no protocol surface widening, interoperability/negative tests |
| RP-C83 | P0 | AMEND | Canonical item metadata/sync field completeness | Collection names/metadata remain encrypted and converge across devices; unknown fields round-trip, no name collisions or plaintext identifiers beyond contract; stale revision refusal |
| RP-C84 | P2 | QUALIFY | Vendor-hosted agent routes | Confirm vendor partner eligibility and contracting party; dedicated agent-only vault, owner-controlled personal login prohibition; no generic HTTP or model-visible secrets; synthetic end-to-end |
| RP-C85 | P1 | QUALIFY | Platform architecture/distribution matrix | Windows x64/ARM64, mac Intel/Apple Silicon, Linux desktop (upgraded past `glib 0.18.5` / `RUSTSEC-2024-0429`), full mobile and provider packages; actual supported OS matrix, signing/entitlement/install/uninstall/native journey proof; not block personal migration on Linux |
| RP-C86 | P1 | AMEND | Curated site compatibility and local development | Apple password-manager-resources and reviewed 2FA/passkey datasets; explicit alias approval, password rules/change URLs; localhost/LAN only explicit threat-reviewed opt-in with origin binding; adversarial alias/HTTP tests |
| RP-C87 | P0 | UPSTREAM | Native concealed clipboard (extend `rightkit-clipboard` with OS concealed/transient flags for Windows/macOS and Linux support, then wire into desktop replacing `navigator.clipboard`) | `rightkit-clipboard` sets concealed/transient OS flags with bounded conditional clear; test clipboard history/managers and document limits; no false promise of universal prevention |
| RP-C88 | P0 | QUALIFY | Provider enrollment, selection and cold lifecycle | Android DeviceUnlockKey enroll and verified browser allowlist, Apple host App Group write/identity registration and proven key release, Windows MSIX metadata registration and multiple-account chooser; physical device/cold/denied tests; reuse existing bindings |
| RP-C89 | P1 | AMEND | Web offline and PWA review | Offline local encrypted read/unlock with reviewed caching and lock/revoke rules; no service-worker plaintext cache or stale-code trust; installable web optional after threat review |
| RP-C90 | P1 | AMEND | Privacy-safe developer health checks | Owner-scoped local scan of expiring tokens and exposed .env/SSH files only with explicit consent; no file content/secret exfiltration or indexing; integrate existing health reports |

## Work-order crosswalk, ownership and dependency ordering

No new parallel work order for a capability already covered by G0/W1–W5. The existing orders are grouping IDs, not independent schedules. Numbers below refer to RP-Cxx. Assignments and atom priorities are review-candidate detail; RP-D14 is ratified.

| Existing order | Atom coverage / dependency |
|---|---|
| G0-01 | 14, 86, 82; all dependencies/adoption ledger |
| G0-02 | 02–04, 07, 09, 12; crypto reviewer before freeze |
| G0-03 | 05, 33, 35, 74, 79, 88; real Windows proof |
| G0-04 | 05, 34, 36–37, 88; separate mac/iOS proofs |
| G0-05 | 05, 38, 88; physical Android |
| G0-06 | 25–32, 40, 74, 86; bridge/browser proof |
| G0-07 | 10–11, 70, 77, 81, 83; Worker qualification |
| G0-08 | 08, 78–79, 89; web feasibility after G0-02 |
| G0-09 | 71; installed competitor benchmark/baseline, not fork |
| G0-10 | 69, 84; synthetic suite and partner route |
| G0-11 | 01, 03, 13–15, 60–65; existing deterministic gate |
| W1-01 | 16–20, 22–23, 83; typed record contract before clients |
| W1-02 | 02–04, 07, 09, 12; reviewer-approved vectors |
| W1-03 | 06, 10, 12, 50–52, 83; encrypted store + CAS |
| W1-04 | 05, 13, 60, 74, 87; broker/lock |
| W1-05 | 05, 75, 79, 88; per-platform key proof |
| W1-06 | 06, 16–24, 49–50, 52, 71, 75, 87; desktop experience |
| W2-01 | 26–30, 35, 86; matcher and approved aliases |
| W2-02 | 28, 33, 36, 79; passkeys |
| W2-03 | 33, 74, 85, 88; Windows provider |
| W2-04 | 36–37, 39, 85, 88; Apple provider/mobile |
| W2-05 | 38–39, 85, 88; Android |
| W2-06 | 21, 25–32, 40, 86; extension |
| W2-07 | 34–35, 41, 71; native fill |
| W3-01 | 09–11, 65; roster |
| W3-02 | 10–11, 51, 70, 81, 83; shared v2 backend |
| W3-03 | 10, 50, 52, 83; client convergence |
| W3-04 | 07–09, 46, 77, 79; recovery/backup |
| W3-05 | 42–46; Savant, existing import crate |
| W3-06 | 03, 07, 08, 78, 89; WASM |
| W3-07 | 08, 78–79; enrollment/unlock |
| W3-08 | 16–24, 46, 49–52, 78, 83, 89; web UI |
| W3-09 | 15, 78, 89; web delivery |
| W3-10 | 42–46, 09, 71; synthetic migration/reconciliation; D15 |
| W4-01 | 60–62, 65, 69; policy |
| W4-02 | 60, 69, 73–74; after W1-04/W4-01 |
| W4-03 | 61, 66, 81; connectors |
| W4-04 | 60–62, 69, 82, 84; MCP/SDK |
| W4-05 | 60, 62, 75; approval |
| W4-06 | 67, 80; SSH |
| W4-07 | 63–64; enforced isolation |
| W4-08 | 65, 68, 81, 84; workload/remote |
| W5-01 | 19–24, 47–51, 53–55, 71, 76–77, 86, 90; health (Savant), UX/privacy (Neon) |
| W5-02 | 14–15, 32–33, 37–38, 40–41, 70, 74–75, 78, 85; signed packaging |
| W5-03 | 02, 13, 15, 69–72; independent audit, staged release |
| Post-public sharing/enterprise | 56–59; D1 preserved; recipient key review before implementation |

Work package ownership (strict single-owner rule):
- **Primary WO rule:** Where an atom appears in multiple rows of the crosswalk above, the first listed non-`G0` work order (or `G0` for qualification-only gates) is the single primary implementing work order; subsequent rows are downstream verification or integration consumers only.
- **Savant owns:** `RP-C42..45`, `RP-C47..48`, `RP-C90` (`rightkit-vault-import` and `rightkit-vault-health` crates, crates.io/pin alignment with `rightkit-password-vault`, dedicated Migration & Health UI views, and the portable export/import library APIs behind `RP-C46`). Coordinate schema `C16–20`, clipboard `C87`, and native file picker `C75` contracts before touching shared boundaries.
- **Neon owns:** Phase A (`RP-C01`, `RP-C03..15`, `RP-C74..75`, `RP-C78`, `RP-C83`, `RP-C87..88`, plus internal packet coordination/tracking for `RP-C02` while the external specialist holds independent sign-off authority), `RecoveryView`/`RestoreForm` UI integration consuming Savant's `RP-C46` library APIs (eliminating file collisions on recovery screens), and all remaining non-Savant product packages in dependency order.
- **Review rule:** Neon's changes are reviewed independently by Savant (or GPT/separate reviewer); Savant's changes are reviewed independently by Neon/GPT — never self-certified. `RightKit` owns reusable behavior even if single-app; `RightPass` owns composition, configuration, copy, style, journey tests and explicitly approved platform glue. Coordinate one writer per shared module and exact package release/pin, no overlapping uncontrolled changes.

Sequence A: canonical contracts, audit, gate, signed IPC and existing unwired UI; B: structured items, TOTP/generation, migration/health, native and browser/mobile daily-use journeys; C: wider parity, attachments/backup, alias, platform and human developer tooling; D: agent isolation/workload enhancements (P0 policy safety in parallel on synthetic only); E: public qualification and subsequently sharing/enterprise. No milestone acceptance via checklist alone.

## Source reconciliation

GAP-ANALYSIS G-01 through G-32 are all mapped to atom IDs (colon separates source ID from RP-Cxx targets):
01:42–45; 02:21; 03:51; 04:45–46; 05:49–50; 06:37–39; 07:05,34,75; 08:25–32,40; 09:50; 10:02; 11:56,59; 12:58; 13:47–48; 14:54; 15:55; 16:57; 17:73; 18:76; 19:16–20; 20:34–35; 21:08,11,46,51,56,78; 22:23–24; 23:52; 24:77; 25:70; 26:05,79; 27:04; 28:84; 29:63–64; 30:68; 31:82; 32:41.

Gemini detailed report: Tier 0 signing/engine/UI/clipboard/packaging/provider/web/sync seams -> C01–15,33,37–38,60,74–75,78,83,87–88; schema duplication -> C03,07,83. Tier 1 browser edge cases -> C25–32,40,86; mobile -> C36–39,88; migration -> C42–46; TOTP -> C21–22; typed records, custom secrets, history, settings and attachments -> C16–20,49–51,75,87. Tier 2 human developer -> C73,80; connectors/OIDC -> C61,65–66,81; health -> C47–48,90; alias -> C54; equivalent domains -> C86; Linux/desktop native fill -> C34–35,41,85; passkeys and hardware -> C28,33,36,79,88; web PWA -> C89. Tier 3 PQ -> C04; travel/duress -> C55 (destructive duress deferred); encrypted sharing -> C56–59; isolation/interop/OAuth -> C63–66,82; self-host -> C70. OSS table is candidate evidence, not licence approval. Reject unverified superiority, stale claims all surfaces never built, absent shared import/health/backend, mandatory FFI rewrite, automatic PQ change, first-party email routing, unbounded plaintext tools, insecure local-dev bypass, and destructive duress. Retain explicit technical acceptance of each useful capability. Some cited code observations require revalidation before actual editing.

## OSS adoption gate

All candidates in all three provenance reports remain under G0-01: pinned upstream commit, exact files/symbols, SPDX/license verification including data and transitive dependencies, source provenance, maintainer/security assessment, depend/vendor/spec-reference/reject decision and acceptance fixture. RP-D10 overrides historical advice to port GPL code. Do not copy GPL/AGPL/LGPL. MIT/Apache/BSD candidates (Apple password-manager-resources, keepass-rs, zxcvbn-rs, passkey-rs, RustCrypto, SSH libs, typeshare/ts-rs, reviewed datasets, Bitwarden agent SDK) require actual license and source check, not assumption from research. MPL conditional; UniFFI only if binding surface proves benefit. Bitwarden clients, Proton Pass, KeePassXC/DX/ium, Vaultwarden/NodeWarden, Passbolt, AliasVault, Padloc: public specs and behavioral references; clean-room implementation, no source translation. Infisical/OpenBao/gopass/rbw: review licenses and enterprise boundaries, adopt interface/behavior or reviewed dependency; no wholesale fork. External vendor capability matrix preserved as research hypotheses; verify exact editions, OS and current docs, then measure actual comparable synthetic journeys (import completeness, fill correctness/refusal, p50/p95, sync/restore, cold/warm unlock, 10k records, resource use, accessibility and policy denial). No unsupported “beats everyone” claims.

## Review checklist (completed 2026-12-11 by Gemini 4 Neon against `a47ba73`)

- [x] Every atom has unique ID (90/90), one owning agent and primary work order, measurable acceptance and explicit deps; single-owner boundaries disambiguated for `RP-C46`, `RP-C02`, and multi-WO crosswalk consumers (B4).
- [x] Compared all three reports and verified actual `RightPass` (`f158ea6`) and `RightKit` (`474bab9e5` + `rightkit-versions.json`) source/pins; reconciled B1 (`sync-worker` `/v2/pair/*` & `/v2/recovery/*`), B2 (`wasm.ts` base64/`PendingOp` + `signature_verify`), B3 (`rightkit-clipboard` concealed/Linux gap), B5 (`vault.totp` upstream + `vault-import` pin), and N1–N3 (`glib` Linux invalidation, provenance links, `legal/*` scope).
- [x] Verified `RP-D01–14` exactly reflect owner approval and no licence or security gate weakened; `G0-02` and Gate 5 remain independently evidenced; synthetic-only until D15 conditions.
- [x] Product code, `main` branch and local installs remain unchanged on this docs PR branch. Ready for PR merge and Step 5 dispatch.
