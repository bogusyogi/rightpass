# Changelog

## Version 2 — 2026-12-04

Version 2 applies two reviews of version 1. One compared version 1 with an R3 pack and listed five corrections and four additions. The other listed two defects, one gap and three points of polish.

The R3 pack itself was not available. Where the first review asked for R3's structures, version 2 builds them from the review's description. It does not contain R3's own text.

### From the comparison with R3

| Item in the review | What changed | Where |
| --- | --- | --- |
| 01. Keep account authentication independent of vault decryption | The default sign-in is now device signatures, independent WebAuthn authenticators and a one-use access recovery code. Nothing password-derived reaches the server. OPAQUE is kept as the alternative for the crypto reviewer | `02` D.1, D.3; `03` 5.3, 5.4; `06` D3 |
| 01. The claim that every password guess needs a server round trip | Removed. It holds only for an online attacker. The limit after a server compromise is now stated | `02` D.3, G.5; `06` section 4 |
| 02. Never distribute personal item keys to remote agents | No personal vault key or item key is wrapped to an agent, a remote broker or a vendor-hosted extension. A grant is a capability with no key in it. Vendor-hosted browsers fill only from a dedicated agent vault | `02` D.2; `04` 11, 13; `06` D10; `account-do.sql` |
| 03. Restrict MCP execution capabilities | `http_request` and `run_profile` are gone from the agent surface. Services without a connector use owner-defined custom actions through `service_call`. `rp run` is a CLI command for the owner | `04` 4, 6, 8; `06` D9; `mcp-tools.json` |
| 04. Merge the database schemas | Added `mutation_parents`, `current_heads`, `transport_credentials`, `sessions`, `recovery_generations`, `vault_key_epochs`, foreign keys throughout. The canonical signed envelope is the authoritative record | `account-do.sql`, `directory-d1.sql`, `schemas/README.md` |
| 05. Complete the recovery lifecycle | A table of every transition: who may authorise it, what changes, the effect on sessions and devices, and the generation bump. A section on stale state from the server | `02` D.6, D.9; `05` W3-04 |
| A. RightKit integration and deterministic gates | A new file specifies the Class A checks and the adversarial simulations, in tool-neutral terms | `08`; `05` G0-11 |
| B. Credential broker as the common authentication layer | RightPass is the one credential authority for the suite. Memory and graph layers receive opaque references and receipts only | `04` 14; `08` A8 |
| C. Practical personal-use release | Five private milestones and a public release, with a rule for when real secrets may enter | `05` 5; `06` D6, D12, D15 |
| D. Explicit migration from NordPass | A new file and work order: import, reconciliation, passkeys registered again, plaintext destroyed, NordPass retired | `09`; `05` W3-10 |

### From the second review

| Item in the review | What changed | Where |
| --- | --- | --- |
| `authorize()` skips `path_templates` | Fixed. `Request` has `canonical_path`. A connector call must match host, method and path. Three negative tests added | `core-types.rs` |
| Tombstone nullability mismatch | Fixed. The log stores the canonical envelope whole, `envelope_hash` is defined for a tombstone, and a `CHECK` ties `is_tombstone` to an empty payload | `account-do.sql`, `core-types.rs`, `02` G.2 |
| Whether `server_seq` is bound into `chain_hash` | It is, and the docs and schema now say so | `02` G.3; `account-do.sql` |
| Unexplained internal names | The README has a table of names and the role each plays in this pack, marked for you to confirm | `README.md` |
| Email without case normalisation | `email_canonical` is unique and checked. The Worker must canonicalise before insert and lookup | `directory-d1.sql` |
| No server-chosen salt in `kdf_params` | Recorded in a comment and enforced by a constraint | `account-do.sql` |
| Legal entity behind Grok Bot | Checked. SpaceXSI is a division of SpaceX, named SpaceXAI until October 2026. Confirming the contracting entity is part of G0-10 | `04` 13; `05` G0-10; `06` section 4 |

### Corrections to version 1's own statements

- Version 1 listed the Guide's "SpaceXAI" as an error. It was the division's name until October 2026, so it was out of date and not wrong.
- Version 1 repeated the Guide's sentence about OPAQUE and server round trips without its limit.
- Version 1's schema notes said the Rust tests covered the policy function. They did not cover paths, which is how the `path_templates` defect went unnoticed.

### Added after the docs

- `mockups/`, holding three sets of interface mockups side by side: one made for this pack, and the two you supplied from Gemini and GPT, unchanged.

### Not done

- R3's own wording, table definitions, MCP contract and dispatch board were not merged, because R3 was not available.
- No RightKit gate or receipt names are used. The mapping waits for RightKit's contract.
- Nothing was tested on a device, on Cloudflare, or by a cryptographer.

## Version 1 — 2026-12-04

The first consolidation of the single guide, the v2 blueprint and the RightPass R2 pack. `07_Source_Review.md` describes how it was assembled.
