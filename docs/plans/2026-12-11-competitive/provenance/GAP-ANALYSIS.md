# RightPass gap analysis

Audited 2026-12-11 against `main` at `f158ea6` (the revision the Blueprint graph was fresh for, generation
`xxh128:7f01dae79fe14885b247cbcf6bb169b5`). The planned architecture is `docs/pack-v2/`; the current code
and the plan are compared separately below.

**Method.** Read the Rust crates, the Tauri/React desktop app, the extension, the web vault, the Apple and
Android providers, and the pack-v2 design documents. Nothing was built, run on a device, or security-tested
for this review. Competitor feature claims come from `docs/pack-v2/01_Research.md`, which itself marks many
cells as unverified; treat them as documented claims, not audits.

---

## 1. Verdict

RightPass is no longer a design pack with no code. It is a working local-first vault with an unusually
strong agent-access layer, passkey providers on four platforms, encrypted sync with conflict preservation,
a web vault, and a browser extension.

It is **not yet a replacement for NordPass or 1Password for daily use**, because six ordinary password-manager
features are missing:

1. **Import** from another manager (NordPass CSV, 1PUX, Bitwarden, KDBX).
2. **Attachments** (file items).
3. **One-time codes (TOTP)** outside the web vault.
4. **Sharing** with another person.
5. **Password health / breach monitoring**.
6. **Full mobile apps** (the mobile surfaces are OS credential providers, not vault apps).

The agent surface (typed MCP tools, approvals, SSH signer, workload broker, browser lockdown, receipts) is
ahead of 1Password, NordPass and every open-source project studied. The ordinary consumer features are
behind them. The gap is breadth, not depth.

---

## 2. What exists today

### 2.1 Core and engine

| Surface | State | Evidence |
| --- | --- | --- |
| Encrypted vault file, key hierarchy, KDF, Secret Key | Built | `crates/engine/src/main.rs` (`VaultCommands`, `OsKeyStore`), `rightkit-password-vault = 0.2.3` |
| Collections, revisions, conflict heads, tombstones | Built | `vault.collections`, `vault.conflicts`, `vault.resolve` in `src/lib/vault.ts` |
| Broker (one key holder), idle lock, OS lock/suspend lock | Built | `start_broker`, `watch_session` in `crates/engine/src/main.rs` |
| Signed roster, checkpoints, rollback/fork detection | Built | `crates/engine/src/sync.rs` (2,453 lines) plus `sync/join.rs`, `sync/recovery.rs` |
| Device joining and pairing relay | Built | `crates/engine/src/sync/join.rs`, `sync/relay.rs`, `src/views/JoinView.tsx` |
| Recovery code, Emergency Kit, key rotation, encrypted backup/restore | Built | `src/views/RecoveryView.tsx`, `src/lib/recovery.ts` |
| Passkey endpoint (create/get/list) | Built | `crates/engine/src/passkey.rs`, `rightkit-passkeys` |
| SSH agent | Built | `crates/engine/src/ssh.rs`, `rightkit-vault-ssh` |
| Agent module, grants, approvals, receipts | Built | `crates/engine/src/agents.rs`, `rightkit-vault-agent` |
| Workload / machine identities and sealed shares | Built | `crates/engine/src/workload.rs`, `crates/workload-broker` |
| Browser lockdown during agent sessions | Built | `crates/engine/src/browser.rs`, `docs/BROWSER_ISOLATION.md` |

### 2.2 Clients and integrations

| Surface | State | Evidence |
| --- | --- | --- |
| Desktop app (Tauri + React) | Built: unlock/create, vault list/detail/edit, collections, generator, Quick Access copy, sync status/pairing/devices/conflicts, recovery/backup, agent approvals/principals/workloads/activity | `src/App.tsx`, `src/views/*` |
| Windows Quick Access native fill | Built, Windows only, browsers only | `src-tauri/src/quickfill.rs` (pins target, re-proves focus, no clipboard fallback, no desktop apps) |
| Browser extension | Built: MV3, exact-origin fill, save/update, popup, lockdown, native host; no keys stored | `extension/`, `extension/manifest.json` |
| Windows passkey provider | Built, not device-tested | `crates/win-passkey` (3,480 lines) |
| Apple credential provider (macOS/iOS) | Built, extension only; no app UI | `apple/Extension`, `apple/Sources/RightPassAppleGlue` |
| Android credential/Autofill provider | Built; provider activities only, no standalone vault app | `android/app/src/main/kotlin/...` |
| Web vault | Built: WASM crypto worker, ciphertext-only IndexedDB, passkey PRF enrollment, unlock, item CRUD, TOTP, generator, devices page | `web/src/` (4,112 lines) |
| CLI `rp` | Built but deliberately narrow: status, lock, list, match, generate | `crates/cli/src/main.rs` |
| MCP server `rp-mcp` | Built: typed agent tools, no plaintext read | `crates/mcp/src/main.rs` |
| Workload broker `rp-broker` | Built | `crates/workload-broker` (2,843 lines) |

### 2.3 Plan vs built (work orders from `05_Implementation.md`)

| Work order | State |
| --- | --- |
| W1-01…W1-04 core, envelopes, store, broker/lock | Built |
| W1-05 native key protection | Partial: Secret Key in OS store; Apple/Android biometric; no desktop vault biometric unlock |
| W1-06 desktop vault UI | Built, basic (no TOTP, attachments, trash, history) |
| W2-01 matcher | Built |
| W2-02 FIDO provider core | Built |
| W2-03 Windows provider | Built, untested on device |
| W2-04 macOS/iOS provider | Built, untested on device |
| W2-05 Android provider | Built, untested on device |
| W2-06 browser extension | Built for passwords; no passkeys, OTP, cards, identities, inline menu |
| W2-07 Quick Access fill | Partial: Windows browsers only |
| W3-01 signed roster | Built |
| W3-02 Worker sync | Client built; server not in this repo (RightKit `rightkit-vault-sync`) |
| W3-03 client sync and conflicts | Built |
| W3-04 recovery lifecycle and backup | Mostly built; no trusted-contact recovery |
| **W3-05 import and export** | **Not built** (only encrypted backup export/restore) |
| W3-06 web crypto and storage | Built |
| W3-07 web enrollment and unlock | Built (PRF passkey) |
| W3-08 web vault UI and sync | Partial: no import/export, attachments, sharing |
| W3-09 web deployment security | Not in `main` (deployment config absent; a `claude/web-deploy` branch exists) |
| **W3-10 NordPass migration** | **Not built** |
| W4-01 policy engine | RightKit |
| W4-02 CLI and local IPC | Partial: no `request`, `call` or receipts in `rp` |
| W4-03 connectors | RightKit |
| W4-04 MCP and SDK | Built (`rp-mcp`) |
| W4-05 approval UI | Built (`AgentsView`) |
| W4-06 SSH agent | Built |
| W4-07 browser lockdown | Built |
| W4-08 workload broker | Built |
| **W5-01 health and UX** | **Not built** (no health checks, no attachments) |
| W5-02 secure packaging | Partial; signing credentials still outstanding per `docs/HANDOFF.md` |
| W5-03 security review | Not done |

`docs/READINESS.md` is stale: it says nothing is built, which was true on 2026-12-03 and is not true at
`f158ea6`.

---

## 3. Competitive matrix

Legend: **Y** = has it, **P** = partial or plan-dependent, **N** = no.

| Capability | RightPass | 1Password | NordPass | Bitwarden | Proton Pass | KeePassXC |
| --- | --- | --- | --- | --- | --- | --- |
| Two-secret unlock (password + device key) | Y | Y | N | N | N | N (key file optional) |
| Encrypted sync | Y | Y | Y | Y | Y | P (file sync) |
| Self-hostable | Designed, server not here | N | N | Y | P | Y (local) |
| Web vault | Y (basic) | Y | Y | Y | Y | N |
| Browser extension | Y (passwords) | Y | Y | Y | Y | Y |
| Passkeys stored | Y | Y | Y | Y | Y | P |
| OS passkey provider | Windows, Apple, Android | All major | Limited | P | P | N |
| Autofill in native apps | Windows Quick Access (browsers) | Y (Mac) | P | P | P | Y (Auto-Type) |
| One-time codes (TOTP) | Web only | Y | Y | Y | Y | Y |
| Attachments | N | Y | Y | Y | Y | Y |
| Import from other managers | N | Y | Y | Y | Y | Y |
| Plaintext/portable export | N (encrypted backup only) | Y | Y | Y | Y | Y |
| Sharing / family / teams | N | Y | Y | Y | Y | N |
| Emergency access / trusted contact | N (Kit + trusted device) | Y | Y | P | P | N |
| Breach / password health | N | Y | Y | Y | Y | P |
| Email aliases | N | P | Y | P | Y | N |
| Travel mode / duress | N | Y | P | N | N | N |
| One-time share links | N | Y | P | Y | P | N |
| CLI for developers | P (`rp` narrow) | Y (`op`) | N | Y | P | P |
| Secret references / `op run` | N | Y | N | P | N | P |
| SSH agent | Y | Y | N | P | N | Y |
| Agent/MCP access with approvals | Y | P | N | P | N | N |
| Machine/workload identities | Y | Y | N | P | N | N |
| Browser lockdown during agent use | Y | P | N | N | N | N |
| Owner audit log | P (agent activity only) | Y | P | P | P | N |
| Hardware-key unlock | N (web PRF passkey) | Y | P | Y | P | Y |
| Multi-account | N | Y | P | Y | Y | P |
| Full mobile app | N (providers only) | Y | Y | Y | Y | Y |
| Open source | GPL-3.0 decision | N | N | Y | Y | Y |

Competitor cells are claims from `01_Research.md`, not independently verified.

**Where RightPass already leads**

- No personal key leaves the owner's devices, while still giving agents useful access (1Password's agent
  flow fills from an extension holding the credential).
- Signed roster, checkpoints, fork/rollback detection, and conflict heads rather than last-writer-wins.
- Exact-origin matching with a fail-closed extension.
- Passkey providers on Windows, Apple and Android from one Rust core.
- Workload broker with sealed shares and machine identities.
- Self-hostable protocol design.

---

## 4. Gap register

### P0: required to replace a commercial manager for daily use

| ID | Gap | Best example | Evidence in RightPass | Work order |
| --- | --- | --- | --- | --- |
| G-01 | Import from NordPass CSV, 1PUX, Bitwarden JSON/CSV, KDBX, with a reconciliation report | 1Password, Bitwarden | No importer; only `vault.backup.*` | W3-05, W3-10 |
| G-02 | TOTP generation in the desktop app and extension (and OTP autofill) | NordPass, 1Password | `totp` exists only in `web/src/crypto` and `web/src/ui/ItemView.tsx`; `src/` has only copy strings | W3-08, W2-06 |
| G-03 | Encrypted attachments / file items | All five products | No attachment code outside the design (`02_Architecture.md` G.5) | W5-01 |
| G-04 | Portable export (plaintext with warning) and FIDO Credential Exchange | 1Password, Bitwarden | Encrypted backup only; no CSV/JSON/1PUX export | W3-05 |
| G-05 | Trash / undo delete, favourites, tags, item history | 1Password, NordPass | `vault.delete` is a tombstone; no trash view, no favourites, no tags, no history | W5-01 |
| G-06 | Full mobile vault apps | 1Password, NordPass | Android has provider activities; Apple has the extension only; no app UI | M2/M3 |
| G-07 | Desktop biometric unlock (Windows Hello / Touch ID) for the vault itself, and Quick Access on macOS | 1Password | Windows Hello is used by the passkey provider, not the vault unlock; `quickfill.rs` is Windows-only | W1-05, W2-07 |
| G-08 | Extension parity: OTP, cards, identities, inline menu, per-site exceptions, passkey interception where no OS provider, Safari packaging | 1Password, Bitwarden | `extension/` fills and saves passwords only | W2-06 |
| G-09 | Password history / restore an earlier revision | 1Password, Bitwarden | Revisions exist for sync, but no user-facing history | W5-01 |
| G-10 | Independent cryptographic review before real secrets | ETH Zurich study rationale | `src/copy.ts` itself says "Not reviewed yet" | G0-02 |

### P1: parity with the commercial products

| ID | Gap | Best example | Notes |
| --- | --- | --- | --- |
| G-11 | Sharing with another person (family/team), recipient-wrapped keys | 1Password, Proton Pass, Passbolt | Designed in `02_Architecture.md`; no server or UI |
| G-12 | Emergency access / trusted contact | Keeper, NordPass | Only Emergency Kit and trusted device today (`D.9`) |
| G-13 | Local health checks and opt-in breach monitoring | 1Password Watchtower | Not built |
| G-14 | Email alias integration | NordPass, AliasVault | Not built |
| G-15 | Travel mode / duress mode | 1Password | Not designed in detail |
| G-16 | One-time share links and self-destructing records | Keeper, 1Password | P2 in the plan |
| G-17 | CLI secret references and `op run`-style injection, plus an SDK | 1Password `op` | `rp` is intentionally narrow (`crates/cli/src/main.rs`) |
| G-18 | Owner audit log and security events | 1Password | Agent receipts exist; owner events are not shown |
| G-19 | More item templates: Wi-Fi, software licence, document, passport | 1Password, Bitwarden | Current kinds: login, passkey, api_credential, ssh_key, card, note, identity |
| G-20 | Universal autofill into native desktop apps (macOS and Windows beyond browsers) | 1Password, KeePassXC Auto-Type | `quickfill.rs` says desktop apps need `vault.matches_app` |
| G-21 | Web vault parity: import/export, attachments, sharing, deployment hardening | Bitwarden | `web/src/ui` has CRUD, generator, TOTP, devices only |
| G-22 | Passphrase generator mode | 1Password, Bitwarden | Generator is character-class only (`GeneratorDialog.tsx`) |
| G-23 | Multi-account / account switching | 1Password, Bitwarden | Single account per install |
| G-24 | Scheduled or automatic encrypted backups | 1Password, Bitwarden | Manual export only (`RecoveryView`) |
| G-25 | Self-hosted server packaging and deployment docs | Vaultwarden | Sync server is RightKit, not this repo; no Cloudflare/container deployment in `main` |
| G-26 | Hardware security key / PRF unlock on desktop | Bitwarden, 1Password | Web vault has PRF; desktop does not |

### P2: differentiation and optional

| ID | Gap | Why it matters |
| --- | --- | --- |
| G-27 | Post-quantum key transfer (ML-KEM hybrid, suite 2) | `D7` reserves it; competitors are beginning to advertise it |
| G-28 | Vendor-hosted agent integrations (Instinct, Grok Bot) | Depends on partner programmes (`G0-10`) |
| G-29 | Full isolated browser broker for agents | Lockdown exists; isolated execution is `W4-07` in part |
| G-30 | Dynamic credentials through OpenBao or similar | Short-lived database/cloud credentials |
| G-31 | Bitwarden Agent Access SDK interoperability | Avoid a proprietary agent protocol |
| G-32 | Linux desktop | `D14` does not include it; decide explicitly |

---

## 5. What to absorb from open source

The plan already says to borrow designs, not code (`01_Research.md` section 5). This is the current ledger.

### Already absorbed

| Source | What RightPass took |
| --- | --- |
| Bitwarden (`sdk-internal`) | Rust core compiled to native and WASM, per-item keys, WASM web vault, exact frame/origin identity, passkey PRF unlock in the web vault |
| Proton Pass | Three-level hierarchy (account key, vault key, item key), encrypted metadata, scoped agent tokens |
| KeePassXC | SSH-agent behaviour, browser-bridge pattern, exact-origin matching instead of window-title matching |
| Infisical | Machine identities, short-lived sessions, credentials at the execution boundary (workload broker) |
| OpenBao | Leases, revocation and audit ideas in the workload broker |
| passkey-rs | The passkey core (`rightkit-passkeys`) |
| rbw | Daemon-held keys and a thin CLI (`rightpass-engine`, `rp`) |

### Still to absorb

| Source | What to take next | Maps to |
| --- | --- | --- |
| Bitwarden / KeePassXC / 1Password | Import formats and reconciliation: Bitwarden JSON/CSV, KDBX, 1PUX, NordPass CSV | G-01 |
| Bitwarden / Proton Pass | Export formats and FIDO Credential Exchange | G-04 |
| KeePassXC | Auto-Type / native-app fill semantics, and its browser-bridge pairing handshake | G-08, G-20 |
| Apple `password-manager-resources` | Per-site password rules, shared-login domains, change-password URLs | G-08, matching quality |
| Passbolt / Proton Pass | Recipient-wrapped sharing, permissions and audit trail | G-11 |
| KeePassDX / KeePassium | Mobile AutoFill lifecycle, cold launch, app lock vs database lock, low-memory behaviour | G-06 |
| Vaultwarden / NodeWarden | Self-hosted server layout, D1/R2 adapters, one-click deploy | G-25 |
| AliasVault | Built-in email aliases | G-14 |
| gopass | CLI ergonomics and predictable references | G-17 |
| Bitwarden `agent-access` | Agent request protocol compatibility | G-31 |
| Keyguard / OnePass | Windows/Android provider behaviour and Apple-first Rust+SwiftUI structure | G-06, G-08 |
| `opaque-ke` | Only if decision `D3` changes to OPAQUE | Sign-in alternative |

---

## 6. Architecture-level gaps

These are not feature rows; they are structural risks in the planned architecture.

1. **No independent crypto review.** `G0-02` is still open and `src/copy.ts` warns users. This is the
   largest risk and blocks `D15` (real secrets). Everything else can be built around it, but not shipped
   past it.
2. **Server code is not in this repository.** Sync is a client (`crates/engine/src/sync.rs`) against
   `rightkit-vault-sync`. The Cloudflare Worker, Durable Object, D1 and R2 side, rate limits, quotas and
   restore drills described in `02_Architecture.md` G are not auditable here. `W3-02` and `G0-07` need
   their evidence recorded in this repo or linked from it.
3. **Web deployment security is not in `main`.** `W3-09` (isolated origin, CSP, no third-party scripts,
   build provenance, rollback) has no deployment configuration in this checkout. The web client exists;
   the delivery hardening does not.
4. **Attachments have no protocol.** `02_Architecture.md` G.5 specifies chunking, ordering, hashing and
   quotas; no Rust or web code implements it.
5. **Sharing has a key model but no recipient path.** Collections and epochs exist; wrapping a vault key to
   another person's signed public key, invitations and revocation do not.
6. **Recovery is complete for one person, incomplete for a delegated contact.** Emergency Kit, trusted
   device, recovery generations and rotation exist; trusted-contact recovery does not.
7. **The owner has no audit trail.** Agent receipts exist; sign-in, device add/remove, recovery use,
   export and failed unlocks are not surfaced as an activity log.
8. **Mobile is provider-only.** There is no standalone iOS or Android vault app, so a person cannot
   manage items on a phone without a desktop or the web vault.
9. **Platform asymmetry.** Quick Access native fill is Windows-only; macOS relies on the credential
   provider and the extension. Linux is out of scope unless decided otherwise.
10. **Backups are manual.** One encrypted export at a time; no schedule, no verification of the last
    backup age, no restore reminder.
11. **Post-quantum is deferred.** Suite 1 is X25519/HPKE; suite 2 is reserved (`D7`).

---

## 7. Recommended sequence

**Next (makes it a daily driver):**

1. G-01 import, with the NordPass reconciliation report (`W3-05`, `W3-10`). This is the single feature
   that lets the owner leave NordPass.
2. G-02 TOTP in the desktop app and extension, reusing the web vault's core.
3. G-04 portable export, and G-05 trash/favourites/history.
4. G-03 attachments, after the crypto review fixes the envelope.
5. G-10 crypto design review in parallel; keep test data only until it closes.

**Then (parity):**

6. G-08 extension parity and G-07 desktop biometric unlock / macOS Quick Access.
7. G-06 full mobile apps.
8. G-11 sharing, G-12 emergency access, G-13 health, G-14 aliases.

**Keep as the differentiator:**

9. The agent surface (MCP, approvals, SSH, workloads, lockdown) is already ahead; finish
   `W4-07` isolation and the partner routes rather than widening it with generic HTTP or process tools.

---

## 8. What was and was not verified

**Verified by reading code or files at `f158ea6`:** the inventory in section 2, the absence of import,
attachments, TOTP outside the web vault, sharing, health and mobile apps, the narrow CLI, the Windows-only
Quick Access, the extension's password-only scope, and the work-order statuses in section 2.3.

**Not verified:** any build, test, device run, or security test; the sync server's behaviour; competitor
feature claims (taken from `01_Research.md`); packaging and signing state beyond what
`docs/HANDOFF.md` records.

**External to this repository:** most of the vault logic and the sync server live in RightKit
(`rightkit-password-vault`, `rightkit-vault-sync`, `rightkit-vault-agent`, `rightkit-vault-connectors`,
`rightkit-vault-ssh`, `rightkit-passkeys`). A gap listed here may already be closed in a newer RightKit
release than the pins in `Cargo.toml`.
