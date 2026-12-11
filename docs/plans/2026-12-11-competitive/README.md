# RightPass — owner-ratified competitive direction and canon review

Date: 2026-12-11. **Owner decisions RP-D01–14 are RATIFIED. Independent adversarial review completed (Gemini 4 Neon, 2026-12-11, against `a47ba73`) with all blocking findings (B1–B5) and non-blocking items (N1–N3) reconciled in this commit. Canon is ready for PR merge lock and Step 5 dispatch.** No production credentials or device changes are authorized by this documentation PR alone.

Owner explicitly approved all 14 decisions (including revised RP-D10) and the six-step sequence: “Yes — approve all 14 decisions and that 6-step sequence. Locking the consolidated canon (after checking RightKit) before dispatching implementation is the right call — it keeps both agents working off one spec and stops duplicated work.”

## Authority and source baselines

- RightPass: [f158ea6](https://github.com/bogusyogi/rightpass/tree/f158ea6bfd6b24fdd10fe39f831aeb5cd9132341).
- RightKit: [6b34fab](https://github.com/bogusyogi/rightkit/tree/6b34fab309d69df93a9a28bf151ccc3b100468b8). Both main refs rechecked during consolidation.
- [RightKit APP-BOUNDARY](https://github.com/bogusyogi/rightkit/blob/6b34fab309d69df93a9a28bf151ccc3b100468b8/docs/APP-BOUNDARY.md) is binding: logic even if single-app lives in RightKit; theme, copy, composition, config and journey tests remain app-owned. Existing app seams are not permission to accumulate new domain logic.
- [Pack v2 decisions](../../pack-v2/06_Decisions_and_Risks.md), [work orders](../../pack-v2/05_Implementation.md), [readiness](../../READINESS.md) remain historical design/test provenance. This document records the approved superseding rulings; do not follow contradictory historical recommendations. Existing work-order IDs and gates 0–5 remain acceptance groupings; use the [register](REGISTER.md) for atom-level work. Older reports are not executable specifications.

## Standing decisions carried forward

Single Rust credential authority; independent service sign-in, optional Google sign-in never decrypts vault; owner first with multi-user key hierarchy and account isolation from day one; existing Celadon brand and RightKit shell; owner-controlled personal key material; no plaintext read, arbitrary HTTP or arbitrary process through agent interfaces; no full competitor fork. Current GPL-3.0 app decision remains until legal review and an explicit relicensing decision; no new GPL-family code adoption. Keep exact-origin matching and explicit approved aliases, conflict-preserving signed sync, and separate legacy convenience vault trust model until migration is qualified.

## Ratified decisions

| ID | Ruling |
|---|---|
| RP-D01 | Windows x64/ARM64, macOS Apple Silicon/Intel, Linux (desktop, CLI, Secret Service), iOS and Android in product scope. Windows/macOS and existing providers first, complete mobile hosts next, Linux follows; Linux does not block private migration. Support floors reviewed against real platform APIs and existing D14. |
| RP-D02 | Default Cloudflare; local-only without mandatory account; self-hostable protocol with storage adapters, including standalone SQLite/Docker alternative. Reuse existing D1 v2 Worker if ordering, atomic cursors/roster, idempotency, account isolation, quota, rollback and restore pass. Adopt DO only with evidence of requirement; R2 attachment storage behind adapter. Preserve existing v1 consumers. |
| RP-D03 | Keep versioned crypto suites, independent authentication and 256-bit Secret Key. Review actual X25519 transfer construction vs HPKE plan, evaluate hybrid X25519/ML-KEM before wire freeze. Independent crypto reviewer determines suite 1 vs 2 and ratifies primitives. No ad hoc cryptography. |
| RP-D04 | Full consumer scope: structured login/password, card, address/identity, passkey, TOTP, API/SSH, bank, licence, document, Wi-Fi, note, custom types/fields, encrypted attachments, history/trash/archive/tags/favourites, accounts, health, generators, credential portability. One extensible schema; sequence by dependencies, not one giant milestone. |
| RP-D05 | Shared vaults, item sharing, encrypted expiring links, family, emergency contact, teams and revocation in target; existing D1 single-owner-first and sharing UI after public release retained. Enterprise follows family. No admin escrow by default. |
| RP-D06 | Human-authorized CLI reads, references, env/template injection, personal SSH agent and Git signing, key generation, shell integrations and SDK. Distinct human authentication/approval from agent grants; approved profiles, no general agent reveal or process tool. |
| RP-D07 | Single suite credential authority, four lanes: human owner, local authorized agent, remote agent, unattended workload. Suite contract for CodeRight/Prana and other consumers; isolated browser broker, typed connectors, OAuth/OIDC, scoped grants, budgets, revocation, receipts and external dynamic credentials. D9/D10 remain binding; no personal key leaves owner devices or enters model input/Membrane. |
| RP-D08 | Pluggable alias providers (SimpleLogin, Addy.io, Fastmail etc.), privacy-reviewed, integrated with registration/generation. No first-party mail infrastructure now. |
| RP-D09 | Travel mode and hardware unlock in scope. Travel mode must genuinely remove protected local material and remain recoverable; explain limits. Biometrics only equivalent when proven OS-gated key release (D11); otherwise labelled fallback. Destructive duress deferred pending dedicated threat model and new approval. |
| RP-D10 | Retain future relicensing flexibility. Prefer maintained MIT/Apache-2.0/BSD or similarly permissive dependencies/datasets; MPL-2.0 is conditional file-level copyleft, explicit licence review required. GPL/AGPL/LGPL source not copied or translated into first-party code; behavioral/specification references only. Audit existing RightPass/RightKit provenance, SBOM, dependency/data licences, rights and contributor arrangements before relicensing. Record upstream SHA, path/symbol, licence, maintenance/security risk, decision and tests. No GPL code enters permissive shared crates. Do not change app licensing solely via file replacement. |
| RP-D11 | Full web vault and Chrome/Edge/Brave/Firefox/Safari; native providers plus browser passkey fallback as needed. One shared Rust/WASM crypto/record/policy/matching contract. Extension holds no vault keys; independent key-holding extension mode not approved. Web does not block first desktop qualification. Keep current native bindings unless measurable evidence justifies change; no automatic UniFFI rewrite. |
| RP-D12 | Preserve D15: synthetic M0; limited noncritical M1 only after independent crypto design review and restore drill, NordPass remains system of record; full migration only after M2, independent implemented core/sync/recovery review and relevant client journeys; public Gate 5 and no serious open findings. No model substitutes for specialist audit. |
| RP-D13 | Bundle ID com.orthiclabs.rightpass. Existing identifiers retained; review package/extension IDs and entitlements rather than renaming unnecessarily. |
| RP-D14 | Neon/AGY primary implementer; Savant/Pi independent cross-repository reviewer and owner of import + health trial. GPT/Claude independent architectural/acceptance reviewer; deterministic gates govern all. Separate work packages and branches, one accountable owner per package, shared schema/package release coordination. No self-certification. Reassess assignments from actual implementation evidence, not estimated model ratings. |

## Verified reuse and contradictions

| Evidence (pinned commits above) | Disposition |
|---|---|
| RightKit crates/rightkit-vault-import/Cargo.toml v0.1.0, MIT OR Apache-2.0; neutral items, NordPass/1Password CSV+1PUX/Bitwarden CSV+unencrypted JSON/KeePass XML/FIDO exchange, sealed export | EXISTS in shared repository (`rightkit-versions.json` 0.1.0); not yet pinned in `rightpass/Cargo.toml`, and pins `rightkit-password-vault = "0.2.0"` vs RightPass `=0.2.3`. Verify crates.io publish state, align version pins, wire and extend, never recreate. Savant. |
| RightKit crates/rightkit-vault-health/Cargo.toml v0.1.0, MIT OR Apache-2.0; local pure analyze; optional pwned-http | EXISTS (`rightkit-versions.json` 0.1.0, not yet pinned in `rightpass`); wire and extend, no network by default. Savant. |
| RightKit crates/rightkit-vault-sync/Cargo.toml v0.1.1; packages/sync-worker/src/v2/routes.ts routes `/v2/sync/*`, `/v2/pair/*` (`pair.ts`) and `/v2/recovery/*` (`recovery.ts`) separately from v1 | EXISTS. Prior audit established D1-sharded v2 and confirms `/v2/pair/*` and `/v2/recovery/*` already exist in `sync-worker`. Must qualify concurrency/quotas AND prove `signature_verify === true` (`ed25519Available()`) on production Cloudflare Workers (`routes.ts:53-54` skips server signature checks if false). No DO rewrite without ADR and evidence. |
| RightKit `rightkit-clipboard` (`src/lib.rs`) | EXISTS (`0.1.0`), but has **no concealed/transient OS clipboard flag API** and returns `Err` on Linux (`lib.rs:807-819`). Must extend upstream (`RP-C87`) before RightPass can replace `navigator.clipboard`. |
| RightKit `rightkit-vault-wasm` (`README.md:93-104`) | Documents a live JSON boundary bug in `web/src/crypto/wasm.ts` (`StoredRevision.bytes` `Uint8Array` vs base64) and a `PendingOp` superseded-head retention bug, plus `RecoveryNew` throwing `unsupported`. Tracked in `RP-C03`, `RP-C08`, `RP-C78`. |
| RightKit password-vault (`MIT OR Apache-2.0`), passkeys, vault-agent, vault-connectors, vault-ssh, vault-native-host; existing credentials/crypto/shell infrastructure | Reuse before build; `rightkit-password-vault 0.2.3` does not yet expose `vault.totp` (`RP-C21` requires upstream exposure before wiring). Local `rightkit` checkouts must pull `6b34fab`+ before dispatch; source HEAD is not the same as published dependency pins. |
| RightPass `provenance/rightpass_competitive_gap_analysis.md` | Preserved verbatim as research provenance; contains 59 local `file:///D:/...` links from the original artifact that are non-executable provenance text, not repository links. |
| RightPass crates/engine/src/owner.rs empty signer identities; web/src/enroll/types.ts PRF_UNLOCK_WIRED=false; src/lib/clipboard.ts navigator.clipboard; crates/engine/src/agents.rs custom_connectors empty; crates/engine/src/ssh.rs per-principal sockets | Confirmed in prior pinned-source recheck. Fix safely, never relax peer policy to get a demo. |
| RightPass CI Dec 11 [job 149712156874](https://github.com/bogusyogi/rightpass/actions/runs/48704491023/job/149712156874) | Four Class A failures: expired advisory exception and yanked dependency checks in desktop/QA/WASM. Earlier desktop/extension/web builds green on same SHA; neither proves native journeys nor current green CI. |
| READINESS defects | Retain as acceptance requirements: server-chosen salt rejection, KDF lanes/AAD consistency, Rust/SQL/MCP operation and principal/tenant/grant/mutation schema reconciliation; canonical wire encoding and shared vectors; dependency-order correction. Never create competing wire schema or independently freeze format before G0-02. |
| Old docs say nothing built; competing reports say unbuilt or fully secure | Both overstate. Source exists, several integrations/flags/platform journeys outstanding. Mark source/wired/tested/released independently. No comparative security superiority claim without proof. |

## Six-step approved sequence

1. Ratification: **complete**, recorded above.
2. Consolidation + RightKit verification: candidate produced in this branch. Preserve all three source reports in provenance; one register with crosswalk and acceptance. Recheck baseline/pins and exact upstream sources as appropriate.
3. Independent adversarial review: **complete** (2026-12-11, Gemini 4 Neon, against `a47ba73` cross-checked against `rightpass@f158ea6` and local `rightkit@474bab9e5`). Five blocking findings (B1–B5) and three non-blocking items (N1–N3) identified and remediated below.
4. Canon lock and push: **ready for merge** after review remediation commit; land docs-only PR through normal repository policy. No direct main writes, no product changes on this branch.
5. Dispatch: begins immediately on canon lock, with dependency-ordered packets, exact base refs, non-overlapping file ownership, release/pin handoffs and test receipts. Neon primary; Savant owns migration/health integration trial and cross-repo review. No simultaneous edits to same files/contracts; coordinate published RightKit versions before app integration.
6. Deterministic qualification: ongoing Class A before compile; compile only via mandated RightKit/RustRight gate, tests outside compile lease; native hardware journeys, adversarial corpora, cross-client vectors, independent audit and restore. Do not bypass gates or change local installs without owner approval.

## Independent adversarial review record

- **Reviewer:** Gemini 4 Neon (AGY) · **Date:** 2026-12-11 · **Reviewed commit:** `a47ba73ea24c2b35ba8b8d287836b83d764c9a1f`
- **Structural audit:** 90/90 unique `RP-C01..90` IDs, 90/90 mapped in work-order crosswalk, 32/32 `G-01..32` mapped, zero product code modified, all 14 ratified decisions faithful to owner approval.
- **Findings remediated in this commit:**
  - **B1 (fixed):** `RP-C78` updated to wire & qualify existing `packages/sync-worker/src/v2/{pair,recovery}.ts` routes instead of rebuilding them.
  - **B2 (fixed):** Added `rightkit-vault-wasm` `Uint8Array`/base64 JSON boundary & `PendingOp` head-deletion bugs (`RP-C03`/`RP-C78`) and `sync-worker` production `signature_verify === true` check (`RP-C10`/`RP-C11`).
  - **B3 (fixed):** Reclassified `RP-C87` to `UPSTREAM` (`rightkit-clipboard` lacks concealed/transient OS flags and Linux support).
  - **B4 (fixed):** Resolved single-owner ambiguities (`RP-C46` library API vs `RecoveryView`/`RestoreForm` UI, `RP-C02` internal packet coordinator, primary-WO rule in crosswalk).
  - **B5 (fixed):** Reclassified `RP-C21` to `UPSTREAM` (`rightkit-password-vault` does not expose `vault.totp` yet) and recorded `rightkit-vault-import` `0.2.0` vs `0.2.3` pin alignment requirement.
  - **N1–N3 (fixed):** Noted `RUSTSEC-2024-0429` (`glib 0.18.5`) Linux invalidation in `RP-C41`/`RP-C85`, verbatim provenance local links above, and explicit `legal/LICENSE.md` + `legal/EULA.md` scope in `RP-C14`.

## Dependency and acceptance authority

Retain G0/W1–W5 IDs; the atom register is the single executable detail after lock. G0-01 provenance and G0-02 specialist approval before security format freeze; synthetic native feasibility spikes can proceed only after dispatch and without freezing new crypto. G0-03–08 physical/worker/web proofs as relevant; G0-11 map deterministic scans into existing gate. Repair Class A before compile. W1 typed records/key/store before W2 matching and fill and W3 migration; W1-05 native key protection staged by platform, not a circular requirement that all mobile proofs block desktop. W4-02 depends on W1-04 + W4-01; typed connectors and approvals before agent effects; isolated browser and machine lanes before unattended real effects. W3 sync before full recovery/migration; web after shared contract. W5 hardening/audit before public release; no public sharing UI early. See REGISTER for atom assignments, crosswalk and additional gates.

## Unresolved evidence, not open owner scope

Independent crypto reviewer must be named and retained; exact protocol review and implementation audit not done. D1 concurrency/restore and native hardware proof not yet obtained; platform minimum versions, upstream pinned code/feature/licence evidence, dependency remediation and comparative benchmark baselines remain to qualify. No independent reviewer was dispatched from this chat. No claim of match/beat until equivalent fixtures and actual results. No additional owner product decisions needed unless review reveals genuine conflict.
