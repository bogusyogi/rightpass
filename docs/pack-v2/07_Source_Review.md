# 07 — Review of the three source packs

The R2 pack is the most rigorous and supplies the backbone. The single guide is the best written and best sourced, and supplies the research, the options and the plan. The v2 blueprint is the only one with concrete artefacts, and it also carries the most errors.

Source names: **Guide** is `Password_Manager_Architecture_and_Implementation_Guide.md`. **v2** is `password-manager-architecture-and-implementation-guide-v2.zip`. **R2** is `RightPass_R2_Architecture_and_Implementation.zip`.

## 1. Scorecard

| Dimension | Guide | v2 | R2 |
| --- | --- | --- | --- |
| Size | 1 file, about 32 KB | 7 files, about 37 KB | 6 files, about 91 KB |
| Research and sourcing | Strong. Current, linked, includes the 2026 study | Weak. No links, three licence errors | Strong. Linked entry points, marks what was not verified |
| Threat model | Thin | None | Strong, with residual risks |
| Cryptographic design | Good outline, includes OPAQUE and hybrid keys | Basic, sends a password-derived hash | Most complete: roster, HPKE enrollment, checkpoints |
| Platform integration | Strong table, explains why the extension is mandatory | Good API names, one wrong Windows claim | Strong, with honest limits |
| Web vault | One line | A crate name | Full specification |
| Agent access | Clear grades, approval flow, vendor routes | Daemon, proxy and MCP sketch, with unsafe tools | Most complete: lanes, policy objects, CLI contract, isolation limits |
| Concrete artefacts | None | SQL schema, Rust types, MCP tool JSON, crate list | None |
| Plan | Phases, team, estimate, first 30 days | 15-week roadmap | Work orders, gates, test matrix, budgets |
| Readability | Best. Leads with the answer, uses tables | Good | Hard. Dense paragraphs that pack many rules each |
| Candour about limits | Good | Low. Calls its schema production-ready | Best |

## 2. The Guide

**Strengths**

- Leads with a summary a reader can act on.
- The research is current and linked: the ETH Zurich study, 2026 product updates, the Windows passkey plugin.
- The "features to copy" table ties each feature to a product and a release.
- Build options A, B and C, with a plain licence rule.
- The clearest explanation of why a browser extension is mandatory on desktop.
- Three grades of agent access and a seven-step approval flow that a product team can build from.
- Routes for cloud-hosted agents, a team table, a first-30-days list and a risk table.

**Weaknesses**

- Its three diagrams are missing. The file holds only placeholders for the key hierarchy, the system architecture and the roadmap.
- No schemas, no code, no test plan, and no web vault design.
- The threat model is a paragraph.
- It states that Windows Hello releases a TPM-backed key without proof.
- It treats `run` injection as a safe default for agents.
- Sharing in the first release, on four platforms, is a large scope for its own estimate.
- It uses "SpaceXAI" for Grok Bot's maker. That was the division's name until October 2026, when it became SpaceXSI.

## 3. The v2 blueprint

**Strengths**

- The only pack with starter artefacts: a D1 schema, Rust types, MCP tool definitions and a crate list.
- A monorepo layout and a readable topology diagram.
- A clear biometric unlock flow.
- The blind proxy idea: the agent asks for a request to be made and never holds the key.
- Useful hardening details: concealed clipboard types, disabled core dumps.
- Deriving the KDF salt on the device, so the server supplies less before sign-in.

**Weaknesses**

- Three licence errors: Vaultwarden, NodeWarden and Padloc.
- No links or sources for any claim.
- A 15-week plan to a product with native apps on four platforms is not credible with audit gates.
- Vault items live in D1 rows with a revision counter. There are no device signatures, no ordered log and no rollback protection, so a hostile server could replace or revert items.
- It allows a password-derived hash to be sent to the server.
- It treats a Windows consent prompt with DPAPI as key protection.
- One MCP tool runs any command the agent supplies with a secret in its environment. A `DirectRead` mode returns raw secrets.
- Fill matches on the registrable domain, which fills across subdomains.
- No threat model, recovery design or tests, while the README calls the schema production-ready.
- The MCP file uses invented top-level fields that are not part of the protocol.

## 4. The R2 pack

**Strengths**

- A threat model that states what remains after each defence.
- The most complete cryptographic structure: a signed device roster, authenticated HPKE enrollment, signed checkpoints, and a plain statement that fork prevention is incomplete.
- The only web vault specification, including the trust limit of code delivered from the web.
- The most careful agent design: four lanes, policy objects, a CLI output contract with exit codes, request-forgery defences, and the limit that an automation agent with page access can observe a login.
- The Windows Hello caution that the other two packs miss.
- Work orders with dependencies, a verification matrix, six gates and performance budgets.
- An upstream adoption gate, and consistent marking of what was not verified.

**Weaknesses**

- Hard to read. Most sections are single paragraphs carrying a dozen rules each.
- No schemas or code.
- No estimate, team or first steps.
- It omits the ETH Zurich study, which is the strongest argument for its own design.
- Account-access recovery is left as "documented" without a mechanism. If the independent authenticator is lost, the path is undefined.
- No build-or-fork comparison.
- It names CodeRight, Prana, RightKit and RustRight without saying what they are.

## 5. What the consolidated pack takes from each

| Consolidated file | From the Guide | From v2 | From R2 |
| --- | --- | --- | --- |
| `01_Research.md` | Vendor matrix, 2026 study, features to adopt, licence rule, building blocks, baseline shortcut | Key-derivation row, cipher rationale | Capability rows, adopt and skip notes, entry points, extra projects, adoption gate |
| `02_Architecture.md` | Key table, OPAQUE as the alternative, study-to-rule mapping, platform table, extension rationale, backend table, sync steps, server-visible metadata | Unlock flow, salt derivation, passkey signing flow, memory hygiene details | Goals, components, threat model, suite, roster, enrollment, Windows caution, data model, extension rules, Quick Access, envelope, checkpoints, conflicts, limits, operations |
| `03_Web_Vault.md` | — | — | All of it, restructured |
| `04_Agent_Access.md` | Exposure levels, approval flow, vendor routes, remaining risks | Daemon, proxy concept, tool sketch | Lanes, operations, policy objects, CLI contract, IPC, MCP rules, connectors, browser isolation, headless, audit |
| `05_Implementation.md` | Build options, stack, team, estimate, first 30 days | Layout ideas, crate list, hardening checklist | Layout, work orders, gates, test matrix, budgets, deployment |
| `06_Decisions_and_Risks.md` | Risk table, open questions | — | Decisions to ratify |
| `schemas/` | — | The three starter files, rewritten | The envelope, roster, policy and tool shapes |

## 6. What was dropped

- The 15-week roadmap as a release plan.
- The password-derived hash sent to the server.
- Vault items stored in D1.
- The MCP tool that takes an arbitrary command, and the `DirectRead` mode.
- Fill by registrable domain.
- RoboForm as the fifth product.
- Sharing, one-time links and trusted-contact recovery in the first release.
- Hybrid post-quantum keys in suite 1. Kept as decision D7.
- OPAQUE as the default sign-in. Kept as the alternative under decision D3.
- Wrapping an item key to an agent's or broker's key, from the Guide's approval flow.
- Crate version numbers.

## 7. What is new in the consolidation

These appear in none of the three packs and deserve the same review as everything else.

- The sign-in design in decision D3. Version 1 combined OPAQUE with device signatures. Version 2 returns to R2's independent sign-in and adds an access recovery code.
- The split of the starter schema into a D1 directory and a Durable Object store, with the mutation log, roster and checkpoints as tables.
- Owner-defined custom connector actions, which replace the unsafe v2 tools. Version 1's `run_profile` and `http_request` tools were removed in version 2.
- Lanes and exposure levels presented as two separate axes.
- Work orders G0-09, G0-10, G0-11 and W3-10, and the files `08_Deterministic_Gates.md` and `09_NordPass_Migration.md`.
- The recovery lifecycle and recovery generations in `02_Architecture.md` section D.9.
- The release milestones and the real-secrets rule in `05_Implementation.md` section 5.
- Text diagrams that stand in for the three missing from the Guide. They are reconstructions, not the originals.
- The fact checks listed in `01_Research.md` section 8.

## 8. The two reviews of version 1

Two reviews arrived after version 1. Both were useful, and version 2 accepts almost everything in them.

**The comparison with an R3 pack.** It judged the two packs substantially aligned, preferred version 1 for research, schema coverage, Rust types and onboarding, and preferred R3 for cryptographic separation, sync integrity, schema constraints and agent security. Its five corrections were all sound:

- Coupling sign-in to the vault secrets through OPAQUE was a regression from R2. Version 1 also repeated a claim about OPAQUE without its limit.
- Wrapping an item key to a remote broker or extension breaks the expiry promise of a grant.
- Generic HTTP and process tools on the agent surface were more than agents need.
- The schema lacked normalised parents and heads, sessions, transport credentials, recovery generations and key-epoch constraints.
- Recovery needed explicit state transitions.

Its additions were also adopted: deterministic gates, RightPass as the suite's one credential authority, separate private milestones, and a NordPass migration.

Two limits apply. R3 was not available, so its structures are rebuilt from the review's description and may differ from R3's own. And the review proposed R3 as the foundation for the architecture, protocol, MCP contract and dispatch board. Version 2 keeps version 1's text for those and applies the review's corrections to it.

**The second review.** It found a real defect: `authorize` never read `path_templates`, so a grant for one path covered a whole host. It also found the tombstone inconsistency in the mutation log, the undefined project names, and three smaller points. All are fixed. `CHANGELOG.md` has the details.

One correction to version 1 came from neither review. Version 1 called the Guide's "SpaceXAI" an error. It was the right name until October 2026.
