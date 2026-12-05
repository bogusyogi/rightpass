# 05 — Implementation and release

Build your own protocol on a Rust core, sequence the work by dependency, and let six gates decide when each milestone is done. Five private milestones lead to a manager for your own devices and agents. A public release is a separate, later step.

The work orders, gates and test matrix come from the R2 pack. The build options, team and estimate come from the single guide. The dependency list and hardening checklist come from the v2 blueprint. The milestones, the migration work order and the deterministic gate suite were added in version 2 after review.

## 1. Build strategy

Option C is the recommendation, because agent access and a hostile-server design have to be in the protocol from the start. Options A and B are faster, and A is worth a week of testing first.

| Option | What you ship | Time to first use | Price you pay |
| --- | --- | --- | --- |
| A. Run a compatible server | Vaultwarden in a container, or NodeWarden on Workers, with the official Bitwarden apps | Days | Not your product or brand. Bitwarden's protocol and its open findings. No agent design of your own |
| B. Fork the clients | Rebranded Bitwarden or Proton Pass apps on your server | 2 to 4 months (estimate from the single guide) | GPL-3.0 means publishing your source. Large codebases to keep in step with upstream |
| C. Own protocol, Rust core | Everything in this pack | See section 11 | The most work. Needs an independent cryptography audit |

## 2. Stack

| Layer | Choice | Reason |
| --- | --- | --- |
| Core library | Rust, with UniFFI bindings for Swift and Kotlin and WebAssembly for the web | One audited implementation of every security-critical path. Proton Pass and Bitwarden ship this layout |
| iOS | Swift and SwiftUI, plus a credential provider extension | The extension is native-only |
| Android | Kotlin and Jetpack Compose | Credential Manager and Autofill services are native-only |
| Desktop vault UI, Windows and macOS | Tauri 2 with a bundled React UI | Shares the UI kit with the web vault |
| Desktop native surfaces | Swift on macOS for the provider extension, approval dialogs and Quick Access; a native MSIX and COM bridge on Windows for the passkey plugin | These surfaces cannot live in a webview |
| Browser extension | TypeScript, Manifest V3, connected to the desktop app by native messaging | Holds no keys |
| Web vault | TypeScript and React, with the core through WebAssembly | Standalone client |
| CLI and daemon | Rust, linking the core directly | A single static binary for macOS, Windows and Linux |
| Backend | TypeScript on Hono | Runs on Workers and on Node, so self-hosting needs only new storage adapters |

Runtimes: Tokio on desktop, platform-hosted tasks on mobile, the Worker runtime on the server. No Rust daemon on mobile.

## 3. Repository layout

One monorepo with a Cargo workspace and a pnpm workspace, so a core change reaches every client at once. Split crates only when ownership, FFI or dependencies justify it. No generic plugin framework and no separate microservices in the first release.

```text
rightpass/
  Cargo.toml
  crates/
    rp-core/           typed item model, origin matching, state machine
    rp-crypto/         key hierarchy, envelopes, backend adapters
    rp-store/          encrypted local SQLite, migrations, transactions
    rp-fido/           WebAuthn provider and validation
    rp-sync/           transport client, signed operations, conflicts
    rp-policy/         pure deterministic authorisation, grants, receipts
    rp-broker/         service execution, lock state, desktop IPC, signing
    rp-platform/       OS key storage, peer identity, lock events
    rp-wasm/           browser-safe bindings, no native IPC
    rp-ffi/            narrow UniFFI bindings for Swift and Kotlin
    rp-cli/            the rp executable, structured output
    rp-mcp/            tool facade over the broker
  apps/
    web/               standalone React + WASM vault, IndexedDB ciphertext
    desktop/           Tauri 2 + React bundled UI, native shell bridges
    apple/             SwiftUI iOS and macOS provider targets
    android/           Compose app, provider and Autofill services
    windows-provider/  MSIX and COM bridge, from the official sample
    browser/           Chromium MV3, Firefox and Safari packaging
  services/
    web-static/        static asset deployment on the vault origin
    sync-worker/       TypeScript Worker, Durable Object, R2
    workload-broker/   optional dedicated process, agent-only keys
  protocol/            versioned schemas, canonical encoding, fixtures
  schemas/             starter SQL, Rust types and MCP tools from this pack
  tests/               conformance, integration, adversarial, restore
  docs/                threat model, ADRs, licence ledger, runbooks
```

Dependency rules:

- Dependencies flow from platform and UI towards the domain. Crypto knows nothing of UI, network or database.
- `rp-policy` is pure: `authorize(context, request, policy) -> Decision`. No model in the loop.
- `rp-store` accepts ciphertext and envelopes, except for deliberately scoped client operations.
- `rp-core` exposes `unlock`, `lock`, `search`, `save`, `prepare_fill`, `prepare_assertion`, `apply_mutation` and `export`. The broker calls operation-specific APIs on an agent's behalf, never a general read.
- FFI returns narrow structures or opaque handles. It never hands a whole vault to an extension or an agent.
- `rp-mcp` and the CLI share a schema. They do not share authority.
- The web vault uses the core, crypto and sync logic with a browser storage and transport adapter. It has no SQLite, daemon, filesystem or FFI dependency.

## 4. Candidate dependencies

Candidates only. Pin and review each at work order G0-01. Version numbers in the v2 blueprint were not rechecked and are left out here.

| Area | Candidates |
| --- | --- |
| Rust cryptography | `argon2`, `chacha20poly1305`, `hkdf`, `sha2`, `ed25519-dalek`, `x25519-dalek`, `hpke`, `p256` |
| Sign-in | A reviewed WebAuthn server library for the Worker. `opaque-ke` only if the alternative under decision D3 is chosen |
| Rust hygiene | `zeroize`, `secrecy` |
| Passkeys | `passkey-rs`, or a reviewed Bitwarden FIDO component if its licence and maintenance boundary pass |
| Bindings and storage | `uniffi`, `wasm-bindgen`, `rusqlite` |
| Daemon and connectors | `tokio`, `reqwest` |
| Backend | `hono`, `zod`, `jose`, `wrangler` |

## 5. Release milestones

Private use and a public product are different targets. The milestones below lead to a private manager on your own devices and agents. They are milestones, not time estimates.

| Milestone | Scope | Main work orders | Closes when |
| --- | --- | --- | --- |
| M0 | Synthetic vault, Rust core, CLI, policy engine, security validation | G0-01, G0-02, G0-09, G0-11, W1-01 to W1-03, W4-01, W4-02 | Gate 0 for the core, and Gate 1 |
| M1 | Personal desktop vault on Windows and macOS, browser extension, native unlock, local agents through typed connectors | G0-03, G0-04 (macOS), G0-06, W1-04 to W1-06, W2-01, W2-06, W2-07, W3-04 (local parts), W4-03 to W4-05 | Gate 2 for desktop passwords, and Gate 4 for local agents |
| M2 | iOS and Android credential providers, passkeys on every platform, encrypted sync, migration | G0-04 (iOS), G0-05, G0-07, W1-05 (mobile), W2-02 to W2-05, W3-01 to W3-05, W3-10 | Gate 2 for mobile and passkeys, and Gate 3 for sync and recovery |
| M3 | Standalone web vault, remote agent approvals from a phone | G0-08, W3-06 to W3-09, W4-08 | Gate 3 for the web vault, and Gate 4 for remote agents |
| M4 | Isolated browser broker, SSH signer, vendor integrations, health checks | G0-10, W4-06, W4-07, W5-01 | Gate 4 for browser isolation |
| Public | Independent audit, distribution, optional sharing | W5-02, W5-03, the P2 features | Gate 5 |

- The review that proposed these called them R0 to R4. They are M0 to M4 here so they cannot be mistaken for the R2 and R3 source packs.
- That review left local agents unplaced. They are in M1 here, because a use-only broker for your own agents is the main reason to build. Move them if you disagree.
- The web vault stays in the intended product. It lands at M3 and does not block the desktop release.
- Feature priorities in `01_Research.md` map as follows: P0 is M0 to M3, P1 is M4, P2 follows the public release.

### When real secrets may enter

| Stage | What may be stored |
| --- | --- |
| M0 | Synthetic data only |
| M1 onward | A small set of non-critical credentials, and only after the crypto design review (G0-02) and one passed restore drill. NordPass stays the system of record |
| After M2 | Full migration and NordPass retirement (W3-10), once an independent reviewer has examined the implemented core, sync and recovery |
| Public | Other people's secrets only after the full Gate 5 audit |

This is decision D15. It is the owner's risk to accept, and the design is unreviewed until G0-02 closes.

### Standing rules

- Build the Windows proof and the CLI policy engine early. They address the hardest platform gap and the main reason to build at all.
- Do not wait for UI polish to build the agent broker.
- Do not build a temporary plaintext agent vault or any bypass to demo it.
- Left out entirely: VPN, payment integrations, general RPA.

## 6. Gates

Each gate is a demonstration. A gate can pass in parts, one milestone at a time, and a milestone closes only when its part of each gate has passed.

| Gate | Closes | Passes when |
| --- | --- | --- |
| 0 | Feasibility and design review | The upstream ledger exists, each OS proof works on real hardware, and a specialist has reviewed the crypto design. If the Windows key unwrap is not cryptographically protected, biometric-only unlock does not ship as equivalent |
| 1 | Offline core | An offline vault runs on synthetic data, with audited vectors, a crash-safe schema, no secret canaries in logs and a verified lock state |
| 2 | Native fill and passkeys | Password and passkey journeys pass on real devices and supported browsers, with negative tests and no wrong-origin fill. Unsupported paths visibly fall back or refuse |
| 3 | Sync, web vault and recovery | Cloud sync, the standalone web vault, web enrollment and lock, conflict and revocation handling and encrypted backups work. An independent recovery drill succeeds. A cloud-compromise tabletop has been run |
| 4 | Agents | Policy, isolated execution, grant and approval tests and machine separation pass, with no plaintext in MCP or model context. Any agent that can receive raw secrets is labelled a trusted workload |
| 5 | Audit and release | An independent review covers the protocol, native and web clients, web delivery, FIDO, the extension, IPC and agent isolation. Remediation is verified, releases are signed, the revocation and backup runbook exists, and a canary private deployment runs with no serious open issue |

After gate 5, import a small set of non-critical credentials and validate recovery before a full migration.

## 7. Work orders

Each work order has one owner, an evidence artefact and an acceptance test. Sequence by dependency, not by date. The OS spikes may run in parallel on synthetic data before the crypto format freezes. IDs match the R2 pack. G0-09, G0-10, G0-11 and W3-10 are new in this consolidation.

| ID | Work order | Depends on | Deliverable and acceptance |
| --- | --- | --- | --- |
| G0-01 | Upstream pinning and reuse | — | Commit SHAs, verified file and symbol map, licences, advisories, and a depend, vendor or reference decision for every project in `01_Research.md` |
| G0-02 | Crypto design review | G0-01 | Threat model, canonical format, key lifecycle, sign-in composition and known-answer vectors. Independent specialist approval before the envelope freezes |
| G0-03 | Windows native proof | — | The official Contoso sample on a supported Windows 11 build: register, create and use a passkey in a native app and a browser. Proof of a Windows Hello gated key unwrap. Compatibility report |
| G0-04 | Apple provider proof | — | A real iOS and macOS device, app not running, locked and unlocked, password and passkey. Extension entitlements and Keychain access |
| G0-05 | Android proof | — | A physical Android 14+ device and one older supported API: Credential Manager and legacy Autofill, an auth-per-use key, app signature checks |
| G0-06 | Browser bridge proof | — | Chrome, Edge, Firefox and Safari packaging; native host identity; frame and navigation abuse tests; precedence between the OS provider and the extension |
| G0-07 | Worker deployment proof | — | A test Worker, a per-account Durable Object and R2: transaction ordering, limits, restore. No real secrets |
| G0-08 | Web vault feasibility | G0-02 | WebAssembly crypto and KDF, IndexedDB, WebAuthn and PRF capability probes, a browser and device matrix, static-origin CSP, release threat review |
| G0-09 | Baseline | — | One week on Vaultwarden or NodeWarden with the Bitwarden apps, and a Windows test of Keyguard. A short note on what to beat |
| G0-10 | Agent vendor routes | — | Written answers from Instinct and SpaceXSI on connector programmes, with the contracting legal entity confirmed. A spike against CodeRight and Prana with synthetic secrets |
| G0-11 | Deterministic gate suite | — | The Class A checks in `08_Deterministic_Gates.md`, runnable before any compile, each with a failing example. Mapped to RightKit once its contract has been inspected |
| W1-01 | Core domain and schema | G0-02 | Versioned typed items, origin rules, encrypted fixtures, unknown-field preservation |
| W1-02 | Crypto envelopes | G0-02 | Reviewed primitive use, key wrap and rotation, bounds on malicious input, cross-platform vectors |
| W1-03 | Local encrypted store | W1-01, W1-02 | Atomic revisions, migration and rollback tests, crash recovery, no plaintext search on disk |
| W1-04 | Desktop broker and lock | W1-02, W1-03 | Authenticated IPC, single instance, timeout, suspend and lock handling, no secret canaries in logs |
| W1-05 | Native key protection | G0-03, G0-04, G0-05, W1-02 | OS-protected unlock, enrollment changes, password and Secret Key fallback. No security claim that rests on UI alone |
| W1-06 | Desktop vault UI | W1-04, W1-05 | Quick access, generator, edit and search, explicit reveal and copy. No arbitrary webview RPC |
| W2-01 | Credential matcher | W1-01 | URL, app and relying-party validation, explicit aliases, a phishing corpus and negative tests |
| W2-02 | FIDO provider core | W1-02, W2-01 | Standards vectors, ES256, presence and verification flags, discoverable credentials, rejection of invalid origins |
| W2-03 | Windows provider | G0-03, W2-02, W1-05 | MSIX installer, registration in OS settings, native passkey prompt, cancellation and fallback |
| W2-04 | macOS and iOS provider | G0-04, W2-02, W1-05 | A cold extension fills passwords and passkeys with native verification; identity store sync |
| W2-05 | Android provider | G0-05, W2-02, W1-05 | Credential Manager and Autofill service, verified calling app, physical-device and OEM tests |
| W2-06 | Browser extension | G0-06, W2-01, W2-02, W1-04 | Capture, save, update and fill with no persistent keys; frame-change and injection tests |
| W2-07 | Quick Access fill | W2-01, W1-04 | Native picker and hotkey, verified foreground identity, abort on focus change, no privilege bypass |
| W3-01 | Signed roster | W1-02 | Enrollment, signed revocation, rejection of replays and unknown devices |
| W3-02 | Worker sync | G0-07, W3-01, W1-03 | Bounded auth, atomic cursor, operation dedup, per-account isolation, no cloud plaintext |
| W3-03 | Client sync and conflicts | W3-02 | Offline writes, retries, conflict heads, tombstones, checkpoints, rollback tests |
| W3-04 | Recovery lifecycle and backup | W3-01, W3-03 | Every transition in `02_Architecture.md` section D.9, including stale server state. Emergency Kit, trusted transfer, encrypted export, a real restore drill |
| W3-05 | Import and export | W1-03, W2-02 | A supported subset of NordPass, 1Password and Bitwarden formats, KDBX, and FIDO Credential Exchange where available. No silent drops |
| W3-06 | Browser crypto and storage adapter | G0-08, W1-01, W1-02 | Identical cross-target vectors, ciphertext-only storage, bounded WebAssembly memory, worker lock and termination |
| W3-07 | Web enrollment and unlock | W3-01, W3-02, W3-06 | Trusted-device pairing, sign-in with an independent authenticator or an access recovery code, local unlock, PRF only after validation, lock and revoke tests |
| W3-08 | Web vault UI and sync | W3-03, W3-06, W3-07 | Standalone sign-in, create and edit, search, generator, one-time codes, reveal and copy, device management, import and export. No native app required |
| W3-09 | Web deployment security | G0-08, W3-08 | Isolated origin, restrictive CSP, no third-party scripts, immutable build hashes, deployment provenance, XSS, CSRF, session and rollback tests |
| W3-10 | NordPass migration | W3-04, W3-05 | The procedure in `09_NordPass_Migration.md`: import, reconciliation report, passkeys registered again, plaintext export destroyed, NordPass retired |
| W4-01 | Policy engine | W1-01 | Deterministic typed grants, default deny, expiry, budget and revocation, property tests |
| W4-02 | CLI and local IPC | W1-04, W4-01 | Status, request, call and receipts, bounded non-interactive output, no arbitrary plaintext read |
| W4-03 | Service connectors | W4-02 | A GitHub read and pull-request action and one business API read connector, with scope and request-forgery tests. Owner-defined custom actions with a fixed host, method and path template |
| W4-04 | MCP and SDK | W4-02, W4-03 | Typed tools only, matching `schemas/mcp-tools.json`. CodeRight and Prana integration on synthetic secrets. No vault search, generic HTTP or process tool |
| W4-05 | Approval UI | W4-01, W4-02, W1-05 | Native request details, verification bound to hash and nonce, deny, cancel and timeout |
| W4-06 | SSH signing agent | W4-01, W4-05 | Sign-only protocol, constrained key list, host and session policy tests |
| W4-07 | Isolated browser login | W2-06, W4-05 | The agent cannot reach the raw credential, DOM or cookies at the protected boundary. Extension lockdown while an agent drives the browser. Fail closed without isolation |
| W4-08 | Workload and remote broker | W3-01, W3-02, W4-03, W4-05 | An independent agent-only key, machine enrollment, an isolated user and process, expiry and revocation, defined behaviour when the owner is offline |
| W5-01 | Health and UX | W1-06, W3-03 | Local duplicate and weak-password detection, opt-in breach checks, attachments if ready |
| W5-02 | Secure packaging | All P0 work | Signed Windows MSIX, notarised macOS, signed iOS and Android, store entitlements, extension and web release provenance |
| W5-03 | Security review and release | All P0 work | Independent audit and remediation, synthetic adversarial tests, a restore exercise, a staged private release |

## 8. Verification matrix

| Category | Minimum test cases |
| --- | --- |
| Cryptography | Known-answer vectors; wrong password or Secret Key; wrong associated data; ciphertext tamper; cross-vault substitution; malformed KDF parameters; old envelope; random-generator failure; key rotation; no nonce reuse in generated fixtures |
| Native unlock | Biometric success, cancel and lockout; changed biometric enrollment; no TPM; OS sleep, lock and user switch; recovery; app reinstall; extension killed; offline device |
| Passkeys | Register and authenticate several accounts; wrong relying party or origin; invalid challenge; malformed COSE; verification required and discouraged; unsupported algorithm; backup flags; cross-device sync; refusal to export a non-exportable key; cancellation |
| Browser | Look-alike and punycode domains; public suffix; subdomain mismatch; hostile same-page script; hidden fields; cross-origin iframe; tab and frame navigation race; extension spoofing; native host restart; two browsers at once; unsupported-browser fallback |
| Desktop fill | Process identity mismatch; focus switch between picker and fill; elevated process; secure input and UAC; terminal prompt; locked broker; wrong app binding; accessibility disabled |
| Sync | Packet loss; replay; duplicate operation; conflicting edit; delete against edit; revoked device; stale key epoch; wrong signature; server rollback and the limits of fork detection; partial attachment; quotas; restore from an independent backup |
| Web vault | Standalone enrollment and recovery; PRF fallback; KDF resource bounds; XSS and CSP; CSRF and CORS; ciphertext-only IndexedDB; cross-tab lock and revoke; history and back-forward cache; no plaintext in network or telemetry; parity with native revisions |
| Recovery lifecycle | Routine and post-compromise password change; Secret Key re-issue; a recovery code used once and then replayed; authenticator added and removed; device revoked while offline; stale envelope and stale credential list from the server; a fresh device against the kit's generation floor; sessions revoked wherever section D.9 says so |
| Migration | Import of a synthetic NordPass export; duplicates and near-duplicates; URL normalisation to exact origins; notes and cards; items with no URL; unsupported passkeys reported; reconciliation totals match; plaintext export destroyed |
| Agent policy | Prompt injection; another vault's alias; wrong principal; expired or replayed grant; confused deputy; arbitrary URL; redirects; DNS rebinding and private addresses; unauthorised method or path; a path outside the granted template; a connector call with no path; cookie and header leakage; hostile response body; raw key read; denial of headless personal unlock |
| Agent isolation | A child process reaching the host broker; documented same-user compromise; blocked sandbox egress; inherited file descriptors; command and environment leaks; remote-debugging inspection; browser cookies; screenshots; untrusted plugin; kill switch during an active session |
| Release and update | Unsigned package; downgraded client; interrupted migration; wrong signing chain; compromised dependency; stale provider registration; uninstall and reinstall; Keychain permission changes |

Test approach:

1. Deterministic scans first, before compile or CI. `08_Deterministic_Gates.md` specifies them. Use the RightKit gate and RustRight workflow to run them, after inspecting their real contracts.
2. Then unit and property tests, fuzzing of parsers and protocol envelopes, cross-language vectors, hardware journeys, and end-to-end encrypted sync and recovery.
3. For the policy and sync state machines, run 100 to 500 seeded simulations per scenario with at least 30 percent negative paths. Record seeds and failures, not only counts.

The suite must include adversarial simulations, not only successful sign-in journeys. Simulations do not replace real hardware or expert review. Security errors fail closed. No broad lint suppression, and no shortcuts for flaky tests.

## 9. Performance budgets

These are engineering targets, not measurements.

- **Local broker idle:** under 30 MiB private memory, excluding UI and OS libraries. No polling loop.
- **Local IPC, warm:** under 25 ms at the 95th percentile, excluding human prompts and remote calls.
- **In-memory search of 10,000 items:** under 75 ms at the 95th percentile, warm. One decrypt per fill where practical. No cloud round trip for a local fill.
- **Biometric UI start:** under 300 ms at the 95th percentile, warm. OS completion time is outside our control.
- **Delta sync of 100 ordinary mutations:** under 2 seconds at the 95th percentile on a stable network. No lost change under disconnect, reorder or duplicate.
- **Denial to an agent:** under 100 ms at the 95th percentile, locally. No background retry of a denied policy.
- **KDF and extension memory:** benchmark on real hardware. Do not guess a universal extension memory limit.

Record baselines on representative Windows x64 (and ARM if targeted), Apple Silicon, a physical iPhone and a low-to-mid-range physical Android device. Track cold and warm, median and 95th percentile, resident memory and startup.

## 10. Hardening checklist

- [ ] Every secret, key and plaintext structure zeroises on drop. Core dumps are disabled where the OS permits.
- [ ] The clipboard clears 30 seconds after a copy if RightPass still owns it. Copies are marked concealed (`org.nspasteboard.ConcealedType` on macOS, `ExcludeClipboardContentFromMonitorProcessing` on Windows) so clipboard history tools skip them.
- [ ] Connector calls validate the target against the grant: exact host, HTTPS only, private and loopback addresses blocked.
- [ ] Fill matches the exact HTTPS origin. A registrable-domain match only suggests.
- [ ] No secret appears in logs, telemetry, crash reports, push payloads or error text. Canary tests prove it.
- [ ] Updates are signed, with downgrade protection.
- [ ] The threat model is updated at every change to a trust boundary.
- [ ] An independent audit covers the core and the sync boundary before any real secret is stored.

## 11. Team and estimate

The three packs disagree, and none of the numbers is validated.

| Source | Claim | How to read it |
| --- | --- | --- |
| Single guide | 9 to 12 months for 6 to 8 engineers to an audited public beta | The only estimate consistent with audit gates. It assumed a product for individuals and small teams and did not include a P0 web vault, so expect more |
| v2 blueprint | 15 weeks across four phases | Enough, at best, for a synthetic-data prototype of the core, CLI and desktop. Not a release |
| R2 pack | No dates. Gates only | The rule this pack adopts |

Gates govern. The 9 to 12 month figure is for an audited public beta built by a team. It is not an estimate for the private milestones M0 to M4, and no estimate for those is offered here.

A team for the product scope, from the single guide:

| Role | People | Owns |
| --- | --- | --- |
| Rust and cryptography engineers | 2 | Core library, protocol, CLI and daemon |
| Apple engineer | 1 | iOS and macOS apps, credential provider extension |
| Android engineer | 1 | App, Credential Manager and Autofill services |
| Web and desktop engineers | 2 | Extension, web vault, Windows app |
| Backend engineer | 1 | Workers, sync, operations |
| Security lead | 1, part-time at first | Threat model, audits, bug bounty |
| Product designer | 1 | Every client's unlock, fill and approval flows |

Add an outside cryptographer for the design review before gate 0 closes, and an audit firm for gate 5.

## 12. The first 30 days

- [ ] Ratify or change the decisions in `06_Decisions_and_Risks.md`, starting with scope and open source or proprietary.
- [ ] Run the baseline for a week (G0-09).
- [ ] Pin upstreams and licences (G0-01).
- [ ] Stand up the deterministic gate suite before the first line of core code (G0-11).
- [ ] Write the threat model and protocol specification, and book the outside reviewer (G0-02).
- [ ] Spike the riskiest pieces on synthetic data: the iOS credential provider on the Rust core (G0-04), the Windows passkey plugin in an MSIX package with the Hello key-unwrap proof (G0-03), Durable Object sync (G0-07), and the KDF in WebAssembly across browsers (G0-08).
- [ ] Ask Instinct and SpaceXSI how to become a listed connector (G0-10).

## 13. Deployment and release

**Initial deployment**

- An isolated static vault origin and a separate sync API origin, on a private Cloudflare account and a custom domain.
- Separate staging and production Workers and Durable Object namespaces, private R2, least-privilege deploy tokens, pinned Wrangler, versioned migrations, backup and restore scripts.
- Owner-only enrollment or bootstrap invites, rate limits, maximum batch sizes, a device registry, revocation, and alerting on abnormal failures.
- Encrypted backups stored outside the same Cloudflare account. The owner can recover with the printed kit and the encrypted archive even if the provider is unavailable.

**Release pipeline**

- Signed artefacts, reproducible where possible. An SBOM. Dependency and licence scans. Separate development and production signing credentials, with a key ownership and recovery process.
- Windows MSIX may need registration, store or package identity, so test the real deployment path. macOS needs notarisation and entitlements. iOS needs developer signing and extension provisioning. Android needs app signing and credential service registration. Browser stores need review and permission disclosures.
- Verify update signatures and downgrade protection. Use OS package installers and controlled rollout, not silent unverified self-update.
- Publish a security white paper, then run a bug bounty after release.
