# RightPass readiness review

Reviewed 2026-12-03 against `docs/pack-v2/` and RightKit at `e836168b`. Nothing here was built or tested on a device.

## Verdict

The pack is a sound design and work-order pack, and RightKit already holds most of the foundation. Two things must change before code starts: the pack's repository layout conflicts with RightKit's app boundary, and five owner decisions are open.

## What was checked by running

| Check | Result |
| --- | --- |
| `schemas/account-do.sql`, `schemas/directory-d1.sql` load into SQLite | Pass (19 and 5 tables). Not run on D1 or a Durable Object |
| SQL rejects invalid writes | 24 of 25 hand-written bad inserts rejected. The one accepted is the salt case below |
| `schemas/core-types.rs` compiles, tests pass | Pass, 15 of 15, clippy clean |
| `schemas/mcp-tools.json` meets the A5 rules in `08` | Pass, 8 tools, none forbidden |
| RightKit desktop template scaffolds as RightPass | `right-release init --dry-run` rewrites 33 files cleanly |
| Template frontend installs and builds from the public registries | Pass (`pnpm install`, `tsc`, `vite build`) |
| `@rightkit/*` on npm and `rightkit-*` on crates.io reachable | Yes |

Not run: any Rust build of the template (needs Rust 1.99.1 and a Windows or macOS host), any gate, any journey.

## Pack defects

1. **Salt constraint missing.** `CHANGELOG.md` and `schemas/README.md` say a constraint rejects a server-chosen salt in `kdf_params`. `account_envelopes` accepts one.
2. **Milestone order does not match work-order dependencies.** M0 includes W4-02, which depends on W1-04 (M1). M1 includes W2-06, W3-04 (local parts) and W1-05, which depend on W2-02, W3-01, W3-03 and G0-05 (all M2).
3. **Rust, SQL and docs disagree on names.** Principal `kind` vs `type`; `device_key` vs `public_key`; `tenant` has no SQL column; the `Human` principal type is missing from the SQL `CHECK`; `Grant.id` is missing from `04` section 5; mutation payload shape differs between `02` G.2 and the Rust type. This is the pack's own A4 check failing.
4. **Operation names unreconciled.** MCP uses names like `pr.read`; the Rust `Operation` enum uses `connector_call`. No mapping exists.
5. **Smaller items.** Argon2 lanes are 4 in `02` D.1 and 1 in the Rust floor. `Aad.key_epoch` is required although root-key wraps have no epoch. `service_call.params` is an open object. `CHANGELOG.md` cites `02` G.5 where it means D.3.
6. **No wire format.** The canonical encoding and associated-data layout are deferred to G0-02. No `protocol/` content exists.
7. **No dispatches or implementation guides.** The pack has 45 work orders as table rows, a milestone table, six gates, a test matrix and one procedure (`09`, NordPass migration). It has no per-agent packets and no step-by-step build guides. R3's dispatch board was never merged.

## Where the pack and RightKit disagree

The pack was written without sight of RightKit (`08` section 4 says so). RightKit's `docs/APP-BOUNDARY.md` is a locked decision and wins.

| Pack says | RightKit says | Resolution |
| --- | --- | --- |
| Twelve `rp-*` logic crates live in the `rightpass` repo | An app repo holds theme, copy, composition and configuration. Logic lives in RightKit | The vault core, crypto envelopes, policy, sync and broker become RightKit crates. `rightpass` composes them |
| Only `rp-crypto` touches primitive crates | `rightkit-crypto` already owns AEAD, HKDF, Ed25519, P-256, TOTP and a wiped `Secret` | Build on `rightkit-crypto`. It lacks Argon2id, X25519 and HPKE, which are RightKit gaps to add |
| Desktop is "Tauri 2 with a bundled React UI", layout free | The desktop shell is the mandatory `@rightkit/react-shell` `AppShell` | Start from `desktop-app-template`. The mockup's own chrome is dropped |
| G0-11 builds a Class A suite, mapping open | `rightkit-gate check` and the Class A scans exist (`docs/GATE-CLASS-A-INVENTORY.md`) | A1 to A8 become app rules or scans in RightKit's gate |
| Backend is a new Hono Worker with a Durable Object per account | `@rightkit/sync-worker` exists (D1 and R2, ciphertext only) and names RightPass as a later consumer. `rightkit-sync` is last-writer-wins | Open. Foundation item 13 in RightKit plans a conflict-preserving adapter for vault data |

RightKit pieces already built with RightPass in mind: `rightkit-passkeys` (adapter over `passkey-rs`), `RightKitCredentialProvider` (Swift), `rightkit-credentials` `protected-key` (Secure Enclave and Windows Hello key release, answers D11), `rightkit-power` (lock on sleep), `rightkit-app-lock`, `rightkit-approvals`, `rightkit-mcp` (server host with per-tool admission), `rightkit-sync-keys`, `rightkit-clipboard`, `rightkit-hotkeys`.

The desktop template's pins are behind the published registry on every package (for example `@rightkit/release` 0.6.13 against 0.6.96, `rightkit-tauri-shell` 0.7.0 against 0.8.14). The template's own contract says pins must equal the registry, so the first job after scaffolding is a pin bump.

## Mockups

Build from the **Claude set**.

| Set | Follows pack v2 | Liquid motif | Fit with the RightKit shell |
| --- | --- | --- | --- |
| Claude | Yes | None. Keyhole glyph logo | Closest. Warm alabaster palette is near the shell's defaults |
| Gemini | No. Shows the removed `run_profile` tool, a `reveal_item` tool and a lane that may "reveal plaintext by default" | Yes. A "Liquid-Keystone" logo and a liquid hero canvas, with Prana's token block copied | Poor |
| GPT | Yes | None | Draws its own titlebar, boxed sidebar and detached selection pill, all against the fused shell. Forest-green palette is off-family |

Take from GPT its click-through flows and fuller navigation (API credentials, SSH keys, identities, security, activity). Take from Gemini only the generator panel.

Changes to the Claude set for the shell: drop its titlebar, bordered sidebar and grey selection pill, because `AppShell` supplies the merged sidebar and titlebar and the fused active row. Quick Access, lock state and the lock button go in `titlebarEnd`. The daemon and sync status strip goes in `statusFooter`. Vaults, types and account become `NavGroup[]`. The list and detail panes stay as app content.

Proposed brand tokens for `assets/brand/brand.json`: brand `#2F6B57` (celadon), soft `#DCEBE4`, ink `#1F4A3C`. The Claude set has no dark theme, so dark values need deriving.

## Owner decisions, recorded 2026-12-03

| Topic | Decision |
| --- | --- |
| Logic home | All logic lives in RightKit and is published through CI. `rightpass` holds theme, copy, composition and configuration only |
| Licence (D2) | Open source under GPL-3.0. Code may be lifted or ported from GPL projects (Bitwarden, Proton Pass, KeePassXC). AGPL sources (Vaultwarden, Padloc) stay reference-only unless the server part goes AGPL |
| Scope (D1) | The owner first, on a product-ready design: multi-user key hierarchy and per-account isolation from day one, sharing UI after the public release |
| Sign-in (D3) | Independent sign-in (device signatures, passkey, one-use recovery code). Google sign-in is an optional extra way to reach the service. It never unlocks the vault |
| Brand | Celadon `#2F6B57` for actions, ink for text, on the Claude mockup set |
| Sync backend | Cloudflare, self-hostable on the free plan. Proposed shape below, not yet confirmed |
| Bundle identifier | Proposed `com.orthiclabs.rightpass`, not yet confirmed |

Consequences to handle:

- The vault crates in RightKit carry GPL-3.0, while RightKit's crates are `MIT OR Apache-2.0` and its `deny.toml` allows only permissive licences. The GPL crates need their own licence field and a policy entry. Mandatory packages stay permissive, which GPL allows.
- A GPL app cannot ship under the suite EULA or a licence gate. The template's licence module stays disabled and the legal documents need a GPL variant.
- Every lifted file records its source project, commit and licence.

Proposed sync shape: one Worker with a SQLite-backed Durable Object per account and R2 for attachments, built in RightKit beside `@rightkit/sync-worker` as a separate vault protocol. The existing last-writer-wins engine is left alone. A Node adapter runs the same code on the owner's server. Free-plan limits are confirmed at G0-07.

Still open: the crypto design reviewer for G0-02.

## Next steps

1. Scaffold `rightpass` from `desktop-app-template` with `right-release init`, then bump every pin to the registry.
2. Apply the brand tokens and compose the Claude-set screens inside `AppShell` on synthetic data.
3. Fix the pack defects above in a v3 of the schemas, and re-order M0 and M1 to match dependencies.
4. Open RightKit issues for the gaps: Argon2id, X25519 and HPKE in `rightkit-crypto`; the vault core, policy and broker crates; the A1 to A8 gate rules.
5. Start M0 in RightKit: item model, envelopes, policy engine, on synthetic data only.
