# 06 — Decisions, conflicts and risks

Fifteen decisions hold this design together. Each has a default taken here, and each should be ratified or changed before gate 0 closes. The largest are scope (D1), open source or proprietary (D2), the sign-in design (D3) and when real secrets may enter a private build (D15). The largest risk is trusting a home-made protocol before an outside review.

Source names used below: **Guide** is the single Markdown guide, **v2** is the blueprint zip, **R2** is the RightPass R2 zip. **Version 1** and **version 2** are the two editions of this consolidated pack.

## 1. Decisions to ratify

| ID | Decision | Default taken here | Main alternative | Who should confirm |
| --- | --- | --- | --- | --- |
| D1 | Scope | Single owner first. The key hierarchy supports sharing from day one; the product ships sharing after the public release | A product for individuals and small teams, with sharing in the first release (Guide) | You |
| D2 | Open source or proprietary | Undecided. Opening the core and clients is the lower-risk default, because trust in this category leans on open code and audits | Proprietary, borrowing only permissive code | You, with counsel |
| D3 | Sign-in to the sync service | Independent of vault decryption: device signatures, independent WebAuthn authenticators, and a one-use access recovery code in the Emergency Kit. No password-derived value on the server | OPAQUE with the password and Secret Key (Guide, and version 1 of this pack). One ceremony and no extra authenticator, but it couples sign-in to the vault secrets and puts a password-derived record on the server | Crypto reviewer, G0-02. Both designs go to review |
| D4 | Secret Key length | 256 bits, entered by QR code from the Emergency Kit | 128 bits, as 1Password uses (Guide). Shorter to type | Crypto reviewer |
| D5 | Name | RightPass, with `rp` and `rightpassd` | Any. Nothing depends on it | You |
| D6 | Web vault | In the intended product, landing at milestone M3. It does not block the desktop release | Make it block the first release (R2), or defer it past the public release to remove the web-delivery risk for longer | You |
| D7 | Post-quantum key transfer | Suite 1 uses X25519 through HPKE. The owner's own path is symmetric and already unaffected. A hybrid KEM with ML-KEM-768 is reserved for suite 2 | Hybrid from day one (Guide). Protects key-transfer messages recorded today against a future quantum attacker | Crypto reviewer |
| D8 | Where vault data lives | One Durable Object per account, with every record keyed by vault | One Durable Object per vault (Guide). Natural for sharing, more moving parts for one owner | Backend lead, at G0-07 |
| D9 | What agents can call | Typed connector actions only. No plaintext read, no generic HTTP tool and no process tool on any agent surface | A reveal-with-approval grade for agents (Guide), or the generic `http_request` and `run_profile` tools of version 1 | You |
| D10 | Where personal credentials may go | Nowhere beyond owner-controlled devices. A remote agent gets an execution capability and a result, never a key. Vendor-hosted browsers fill only from a dedicated agent vault | Send approved personal items to an extension in the vendor's hosted browser, decrypted in a server enclave, as 1Password does. More convenient, and a key that has left cannot be recalled | You, with the crypto reviewer |
| D11 | Windows biometric unlock | Ship it only if G0-03 proves an OS-gated key unwrap. Otherwise label the mode and require the password with the Secret Key | Ship a consent-prompt-only mode as equivalent. Not recommended | Gate 0 |
| D12 | Schedule | Five private milestones, M0 to M4, then a public release. Gates decide. No dates promised | Plan the public product to the Guide's 9 to 12 months with 6 to 8 engineers | You |
| D13 | Build, fork or run | Build an own protocol on a Rust core, after a one-week baseline on a compatible server | Fork the Bitwarden or Proton clients, or stay on the compatible server | You, after G0-09 |
| D14 | Minimum OS versions | iOS 17, macOS 14, Android 14 for full support with password-only Autofill on older Android, Windows 11 with the November 2025 update | Wider support, at higher test cost | Platform leads, at gate 0 |
| D15 | When real secrets may enter a private build | Synthetic data only at M0. A small non-critical set from M1, after the crypto design review and a passed restore drill. Full migration after M2 and an independent review of the implemented core, sync and recovery | Hold every real secret until the full gate 5 audit (R2). Safest, and it means running NordPass for much longer | You |

## 2. Where the three packs disagreed

| Topic | Guide | v2 | R2 | Taken here |
| --- | --- | --- | --- | --- |
| Scope | Product for individuals and small teams | Not stated | One private owner; sharing later | R2, with the Guide's sharing-ready keys (D1) |
| Schedule | 9 to 12 months, 6 to 8 engineers | 15 weeks | Gates, no dates | Milestones and gates (D12) |
| Web vault | A line in the stack table | A crate name | Mandatory, fully specified | In the product, at M3 (D6) |
| Server sign-in | OPAQUE | Password-derived hash, or a PAKE | WebAuthn and device signatures | R2's independent sign-in, with a defined recovery code. OPAQUE is the alternative (D3) |
| Secret Key | 128 bits | 256 bits | 256-bit recovery secret | 256 bits (D4) |
| Post-quantum | Hybrid ML-KEM-768 from day one | None | Not in the first release | Reserved for suite 2 (D7) |
| Vault data store | Durable Object per vault | D1 tables | Durable Object per account | Per account, vault-keyed (D8) |
| Conflicts | Keep both versions | Reject with 409, merge on the client | Conflict heads, no last-writer-wins | R2, which also matches the Guide |
| Windows unlock | "Hello releases a TPM-backed key" | `UserConsentVerifier` with DPAPI | Prove a real key unwrap first | R2 (D11) |
| Origin matching | Exact origin | Registrable domain | Exact origin plus explicit aliases | Exact. Registrable domain may only suggest |
| Agent plaintext | A "reveal with approval" grade | A `DirectRead` mode | Denied; never through MCP | Denied on every agent surface (D9) |
| Command injection | `run` is in the default grade | An MCP tool that takes any command | Approved profiles only | A CLI command for the owner only |
| API calls for agents | A local proxy attaches keys | A blind proxy with a domain allowlist | Typed connectors with method and path rules | Typed connectors, plus owner-defined custom actions (D9) |
| Remote MCP on Workers | Yes, with OAuth | Local only | A relay; a secret-injecting Worker is a separate trust domain | Relay only |
| Keys for remote agents | An item key wrapped to the agent's key | Not stated | No personal vault key on a relay; no credentials to a remote host | No personal key leaves owner devices (D10) |
| Desktop app on macOS | Swift and SwiftUI | Tauri | Tauri UI with native Swift surfaces | R2 |
| Local database | "Encrypted" | SQLCipher or encrypted blobs | Field-level encryption; SQLCipher later | R2 |
| Passkey algorithms | Not stated | P-256 or Ed25519 | ES256 first | R2 |
| SSH agent | First release | Phase 2 | P1 | M4 |
| Fifth proprietary product | LastPass | RoboForm | LastPass | LastPass |
| Open-source ten | Includes NodeWarden, Padloc, Psono | Same ten as the Guide | Swaps in KeePassium, KeePassDX, OpenBao | A merged ten, plus three more |

## 3. Positions changed in version 2

Two reviews of version 1 arrived, one of them comparing it with an R3 pack. `CHANGELOG.md` maps every change to the review item behind it.

| Topic | Version 1 | Version 2 | Why |
| --- | --- | --- | --- |
| Sign-in default | OPAQUE bootstrap | Independent sign-in; OPAQUE is the alternative | Keeps transport access and vault decryption from sharing a secret. Version 1 also overstated what OPAQUE gives after a server compromise |
| Keys for agents | One item key wrapped to the executing broker or extension | No personal key leaves owner devices | A key handed over cannot be recalled, so the grant's expiry would not hold |
| MCP surface | Included `http_request` and `run_profile` | Typed actions only | Unneeded attack surface |
| Recovery | A short table | A full lifecycle with recovery generations | Password change, code use, revocation and reset each need a defined effect on sessions and devices |
| Web vault timing | Blocks the first release | Lands at M3 | A private desktop release should not wait for it |
| Schedule | Gates only | Milestones M0 to M4, then public | The 9 to 12 month figure is for a public product, not for private use |
| Schemas | Parents as a JSON column; no sessions or generations | Normalised parents and heads, sessions, transport credentials, recovery generations, key-epoch foreign keys | Stronger integrity constraints |

## 4. Facts corrected

| Claim | Source | Finding on 2026-12-04 |
| --- | --- | --- |
| Vaultwarden is GPLv3 | v2 | AGPL-3.0 |
| NodeWarden is AGPLv3 | v2 | LGPL-3.0 |
| Padloc is GPLv3 | v2 | AGPL-3.0 |
| A password-derived hash may be sent to the server | v2 | Dropped |
| A consent prompt plus DPAPI protects the Windows key | v2 | Not a cryptographic protection. See D11 |
| An MCP tool may run an arbitrary command with a secret in its environment | v2 | Removed |
| Grok Bot's maker is "SpaceXAI" | Guide | Out of date, not wrong. The SpaceX division was named SpaceXAI from July 2026 and renamed SpaceXSI in October 2026. Version 1 of this pack called the Guide's name an error, which was too strong |
| "OPAQUE makes every password guess a server round trip" | Guide, repeated in version 1 | True only for an online attacker. After a server compromise the record can be attacked offline. Removed |
| `authorize` enforces path templates | Version 1 of this pack | It did not. Fixed, with negative tests |

## 5. Risks

| Risk | Why it matters | Handling |
| --- | --- | --- |
| Home-made cryptographic protocol | The 2026 study found flaws in four mature vendors | Outside design review before code, audit before a public release, no release with open critical findings |
| Real secrets in an unaudited private build | From M1 the owner's own credentials may sit in a design no auditor has examined | The staged rule in D15. NordPass stays the system of record until full migration |
| Web delivery | Code served from the web origin can steal secrets at unlock | Isolated origin, no third-party code, provenance, a published incident plan. The web vault waits until M3 |
| Windows packaging and unlock | The passkey plugin needs a packaged app and a COM authenticator. Microsoft's onboarding requirements were not confirmed. The Hello key unwrap is unproven | G0-03 against Microsoft's sample app. Fallback under D11 |
| Account recovery | With no server escrow, losing the password, the Secret Key and every device loses the vault | The Emergency Kit is part of setup and must be confirmed. Trusted contacts come later |
| Recovery complexity | More recovery paths mean more states to get wrong | One table of transitions, each a test case under W3-04 |
| Agent vendor access | Instinct and Grok Bot integrations depend on their connector programmes | Ship the MCP and CLI routes first. Pursue partnerships in parallel (G0-10) |
| Agent convenience | With D10, a vendor-hosted agent cannot sign in to a personal account | An owner-run browser broker at M4, or a deliberate move of that login to an agent vault |
| Agent browser sessions | An automation agent with page access can observe a login | Isolated browser broker, or an owner handoff labelled as agent-visible |
| Same-user malware | The daemon cannot contain code running as the owner | Separate OS identities for untrusted agents. State the limit |
| Autofill upkeep | Sites break form detection constantly | Start from Apple's quirks data and budget for ongoing work |
| Cloudflare dependence | Durable Objects have no drop-in equivalent elsewhere | Storage behind adapters. Test the container build in CI |
| Fork and rollback | A malicious server can show an isolated client an old or forked history | Signed checkpoints and device cross-checks. Do not claim complete prevention |
| Licence contamination | Eight of the ten studied projects are copyleft | The adoption gate (G0-01). Clean-room behavioural reference by default |
| Scope growth | Four native platforms, a web vault, an extension and an agent broker | Milestones, with the desktop release first |

## 6. Open questions

- Is this for your own use, for a team, or a commercial product? D1, D2 and D12 follow from the answer.
- What are CodeRight, Prana, RightKit, RustRight, Membrane and GraphRight, exactly? The README records how this pack uses each name. Please correct it.
- Will RightPass ever be distributed? If not, most copyleft obligations do not trigger, which widens what G0-01 may approve.
- Is an owner device or home broker always online for agent approvals? If not, plan for longer-lived grants on low-risk items.
- Who is the independent reviewer for D15, and what counts as enough review to migrate a personal vault?

## 7. Carried forward without a recheck

- Every vendor feature cell in `01_Research.md` not marked ✓.
- Cloudflare storage limits.
- iOS 26 and iOS 26.2 behaviour, including Credential Exchange.
- Rust crate versions, which this pack leaves out.
- File paths inside upstream repositories.
- The Guide's time and team estimates.
- NordPass's CSV columns and exclusions, which come from a third-party guide.

The R3 pack named in one of the reviews was not available to this consolidation. Version 2 applies what that review describes. It does not contain R3's own text or table definitions.

None of the source packs compiled upstream code, tested on an OS, or ran a security review, and neither did this consolidation. This is a design and work-order pack. Do not move a real vault into a prototype.
