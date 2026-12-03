# RightPass — consolidated architecture and implementation pack

Version 2, 2026-12-04. Status: a proposed design. Nothing here is built, tested on an OS, or audited.

RightPass is a password and passkey manager for one owner first: local-first, with encrypted sync on Cloudflare, native credential providers on Windows, macOS, iOS and Android, a standalone web vault, and a separate credential broker for AI agents and workloads. Agents use credentials. They do not read them, and no personal key ever leaves the owner's devices.

Version 2 applies two reviews of version 1. `CHANGELOG.md` lists every change and the review item behind it.

## The design in eleven lines

- **Core:** one Rust library holds the cryptography, data model, matching, passkey authenticator, sync and policy. It compiles to Swift, Kotlin, WebAssembly and native code.
- **Keys:** an account password plus a device-held Secret Key. A stolen server database cannot be brute-forced. One key per vault and per item revision.
- **Sign-in:** independent of vault decryption. Device signatures, independent authenticators and a one-use recovery code reach the service. Only the password and Secret Key, on the device, unlock the vault.
- **Server:** treated as hostile. A Worker fronts one Durable Object per account that orders signed, encrypted mutations. D1 only routes, and R2 holds encrypted files.
- **Integrity:** a signed device roster, signed checkpoints and recovery generations, so the server cannot add a device, roll a vault back or serve stale recovery state unnoticed by a device that has seen newer.
- **OS integration:** system credential provider on iOS, Android and macOS, and the passkey plugin on Windows 11. A browser extension is mandatory on desktop.
- **Web vault:** a first-class client on its own origin, with its delivery risk stated plainly. It lands at milestone M3.
- **Agents:** four trust lanes, use-only by default, approval on the owner's device, typed connector actions only, and an MCP server with no tool that returns a secret, composes a URL or runs a process.
- **Recovery:** an offline Emergency Kit or a trusted device. No server escrow and no email-only reset. Every recovery step has a defined effect on sessions and devices.
- **Reuse:** borrow designs from the open-source projects, not code. Eight of the ten studied are copyleft.
- **Delivery:** five private milestones, M0 to M4, then a public release. Six gates decide when each is done.

## Reading order

| File | What it answers |
| --- | --- |
| `01_Research.md` | What do the five leading products and the open-source projects do, and what may we reuse? |
| `02_Architecture.md` | Trust model, cryptography, sign-in, recovery lifecycle, data model, platform integration and sync |
| `03_Web_Vault.md` | The browser-only client and its limits |
| `04_Agent_Access.md` | CLI, MCP, approvals, connectors, headless workloads, vendor-hosted agents and the suite |
| `05_Implementation.md` | Build options, stack, repository layout, milestones, work orders, gates, tests, team |
| `06_Decisions_and_Risks.md` | The fifteen decisions to ratify, where the sources disagreed, what changed in version 2, and the risks |
| `07_Source_Review.md` | A review of the three source packs and of the two reviews that followed |
| `08_Deterministic_Gates.md` | The checks that run before any compile, and the adversarial simulations |
| `09_NordPass_Migration.md` | How to leave NordPass completely |
| `CHANGELOG.md` | Every change in version 2, mapped to the review item behind it |
| `schemas/` | Starter SQL, Rust types and MCP tool definitions |
| `mockups/` | Three sets of interface mockups for the web vault and the four apps, from Claude, Gemini and GPT, with a short comparison |

Short on time: read this page, then `06_Decisions_and_Risks.md`.

## Decisions that need you first

1. **Scope (D1).** This pack assumes one owner first, with sharing designed in and shipped later.
2. **Open source or proprietary (D2).** It decides what code may be borrowed.
3. **Sign-in design (D3).** Independent sign-in is the default and OPAQUE is the alternative. Both go to the crypto reviewer.
4. **Where personal credentials may go (D10).** Nowhere beyond your own devices. That rules out letting a vendor-hosted agent sign in to a personal account, which 1Password allows.
5. **When real secrets may enter a private build (D15).** A staged rule is proposed. It is your risk to accept.

## Names used in this pack

The source packs and reviews use several of your project names without defining them. This table records how this pack reads each one. These are inferences from the material. Please correct any that are wrong.

| Name | How this pack uses it | Where that reading comes from |
| --- | --- | --- |
| Prana | Your personal agent app for desktop and mobile, with specialist agents such as Ledger and Scout. Each specialist is a RightPass principal with its own grants | The Prana identity file you attached |
| CodeRight | A coding agent or harness that shares a local MCP server with Prana, alongside other coding agents. A first integration target | A line in the Prana file, and the R2 pack |
| RightKit | Your tooling for deterministic gates that run before any compile or CI | The R2 pack and the comparison review |
| RustRight | A local Rust workflow used together with RightKit | The R2 pack |
| Membrane, GraphRight | Memory and graph layers in the suite. They must never ingest a secret | The comparison review |
| R2 pack, R3 pack | Earlier RightPass packs. R2 was a source for this consolidation. R3 was described in a review and was not available | — |

## Terms

| Term | Meaning |
| --- | --- |
| Secret Key | 256 random bits made on the first device and printed in the Emergency Kit. The R2 pack called it the recovery secret. The server never sees it |
| Access recovery code | A one-use code in the Emergency Kit that restores sign-in to the service. It cannot decrypt anything |
| Emergency Kit | The offline sheet holding the Secret Key, access recovery code, account ID, sync origin, signing-key fingerprint and recovery generation |
| Account Unlock Key | Derived from the password and the Secret Key. Never stored or sent |
| Account Root Key | Random. Wrapped by the Account Unlock Key, and locally by an OS-held device key |
| Roster | The signed, versioned list of devices allowed to sync |
| Recovery generation | A signed counter that rises with every change to how the account is reached or unlocked |
| Mutation | One signed, encrypted change to one item |
| `rightpassd` | The desktop daemon that holds unlocked keys and executes requests |
| `rp` | The CLI. A thin client of the daemon or the workload broker |
| Principal | An agent or machine identity with its own key pair |
| Grant | A signed, scoped, expiring permission for one principal to perform one operation on one resource. It contains no key |
| Lane | Who is asking and where the work runs. There are four |
| M0 to M4, Public | The release milestones in `05_Implementation.md` |
| P0, P1, P2 | Feature priorities: M0 to M3, M4, and after the public release |
| Gate 0 to 5 | The six demonstrations that close the milestones |

## What was and was not verified

Checked on 2026-12-04, while consolidating:

- The licences the sources disagreed on, and several they left open. Three were wrong in one source and are corrected.
- The dated claims the design leans on: the 2026 ETH Zurich study, the Windows 11 passkey plugin, WebAuthn Level 3, the Bitwarden Agent Access SDK, how 1Password for Agents works, and who makes Grok Bot.
- How NordPass exports, and that it cannot export passkeys.
- The starter schemas: both SQL files load into SQLite and reject 25 invalid writes, the Rust types compile and their 15 tests pass, and the MCP tool file parses.

Not checked by any source or by this consolidation:

- No upstream code was compiled or audited.
- Nothing was tested on a real device or OS.
- No cryptographer has reviewed the design.
- Most vendor feature claims are carried from the sources as they stood.
- The R3 pack was not seen.

`01_Research.md` section 8 and `06_Decisions_and_Risks.md` section 7 list the details. Do not move a real vault into a prototype.
