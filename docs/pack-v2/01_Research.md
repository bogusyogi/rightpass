# 01 — Research: what to copy and what to avoid

1Password is the product to benchmark. Proton Pass and Bitwarden are the designs to study. Almost none of the open-source code can be copied into a closed product, so treat it as a set of textbooks.

This file merges the research in the three source packs and corrects the points where they disagreed.

## How to read this file

- Vendor documentation shows that a feature is documented. It is not a security audit.
- "N/V" means not verified. It does not mean absent.
- Availability changes by plan, OS and release. Recheck anything you plan to depend on.
- ✓ marks a fact rechecked on 2026-12-04 for this consolidation. † marks a fact carried from the source packs without a recheck. Section 8 lists both sets.

## 1. The five proprietary products

1Password leads on OS integration, developer tooling and agent access. Dashlane leads on passwordless login and phishing alerts, Keeper on secrets and workload controls, NordPass on simplicity. LastPass is mostly a lesson in what a breach costs.

### Security and platform

| Capability | 1Password | Dashlane | NordPass | Keeper | LastPass |
| --- | --- | --- | --- | --- | --- |
| Vault cipher † | AES-256-GCM, plus a 128-bit device-held Secret Key | AES-256 | XChaCha20-Poly1305 | AES-256; vendor claims quantum-resistant encryption | AES-256 |
| Key derivation † | PBKDF2-HMAC-SHA256 | Argon2d | Argon2 | PBKDF2-HMAC-SHA256 | PBKDF2-SHA256 at 600,000 iterations |
| Unlock † | Account password + Secret Key; SRP login; device or biometric unlock | Master password, or passwordless with PIN or biometrics | Master password; biometrics including Windows Hello | Master password or passkey; Windows Hello, Touch ID, Face ID | Master password; built-in MFA |
| Passkeys † | Stores and syncs; native Windows 11 passkey provider ✓ | Stores; one passkey works across linked domains | Stores and shares | Stores, uses and shares | Stores and manages, all plans |
| OS integration † | Native macOS credential provider; iOS 26.2 save and generate; Android multi-screen save | iOS 26.2 native save and generate | iOS autosave of new logins | Autofill of passwords, passkeys and 2FA codes in apps and sites | New Electron desktop apps with a QuickFill companion |
| Password fill in native desktop apps † | Universal Autofill on Mac | Limited | Limited | KeeperFill for Apps | N/V |
| One-time codes † | Yes | Yes | Yes, plan-dependent | Yes | Separate authenticator app |
| Breach monitoring † | Watchtower | Dark Web Monitoring | Data Breach Scanner | BreachWatch, sold as an add-on | Dark Web Monitoring |
| Recovery † | Emergency Kit | Recovery methods | Recovery; emergency access | Recovery; emergency access for up to five contacts | Emergency access |
| Self-hosted backend † | No | No | No | No | No |
| Free plan † | No | Discontinued | Yes, one device at a time | Yes, limited | Yes |
| Attacks shown by ETH Zurich, Feb 2026 ✓ | 3 | 6 | Not studied | Not studied | 7 |

### Developer tools and agents

| Capability | 1Password | Dashlane | NordPass | Keeper | LastPass |
| --- | --- | --- | --- | --- | --- |
| CLI and developer tools † | `op` CLI with `op run`, shell plugins, secret references | CLI for logs and member management | None listed | Open-source Commander CLI, Secrets Manager SDKs | A CLI exists, scope N/V; nothing in the 2026 announcements |
| SSH agent † | Dedicated | N/V | N/V | Through its PAM and SSH tooling | N/V |
| Workload access † | Service accounts | Limited evidence | N/V | Secrets Manager, KeeperPAM | N/V |
| AI agent support | 1Password for Agents ✓: the agent requests a login, the user approves each item, the extension fills it | MCP server exposing audit logs, read-only (beta) † | None listed † | Secrets delivery to AI coding agents; governance of agents on endpoints † | Admin discovery of AI app use † |
| Signature extras † | Phishing warnings against 50,000 verified URLs; universal sign-in (beta); Travel Mode | AI phishing alerts; VPN; Confidential SSO | Email masking; built-in authenticator | One-time share; self-destructing records; offline mode | SaaS Monitoring; photo-to-vault scanner |

### What to take from each

- **1Password:** two-secret unlock, secret references, per-item approval for agents, a sign-only SSH agent, and a native credential provider on every OS. Its CLI masks secrets in output on a best-effort basis. Do not treat redaction as a security boundary.
- **Dashlane:** field detection, save and update prompts, per-site exceptions, generator history, phishing alerts. Skip the VPN and the enterprise enclave system.
- **NordPass:** XChaCha20-Poly1305 with Argon2, simple navigation and enrollment. XChaCha20 runs in constant time in plain software, which suits WebAssembly and phones without AES acceleration, and its 192-bit nonce makes random nonces safe. Do not make a browser session or a phone approval a universal prerequisite.
- **Keeper:** the split between human access and workload access, short-lived grants, explicit desktop fill. One-time share links come later. Skip endpoint management.
- **LastPass:** emergency access and lifecycle UX. Do not take it as a cryptographic baseline.

The v2 blueprint listed RoboForm as the fifth product. The other two packs chose LastPass, and this pack follows them. RoboForm's standout, multi-page form filling, is not a goal here.

## 2. The February 2026 ETH Zurich study

Researchers at ETH Zurich and USI tested cloud password managers against a fully malicious server. They showed 12 attacks on Bitwarden, 7 on LastPass, 6 on Dashlane and 3 on 1Password ✓. The attacks fall into four classes, and each class maps to a rule in `02_Architecture.md`.

| Attack class in the study | Rule in this design |
| --- | --- |
| Key escrow and account recovery | No server-held recovery key. Recovery uses the Emergency Kit, a trusted device, or (later) a trusted contact |
| Item-level vault encryption: integrity gaps, metadata leaks, field swapping, KDF downgrade | Authenticated encryption everywhere. Each ciphertext is bound to its account, vault, item, role, key epoch and suite. Titles and URLs are encrypted. The client enforces a floor on KDF settings |
| Sharing with unauthenticated public keys | Every public key is signed and pinned. A client verifies the chain before wrapping a key to anyone |
| Backwards compatibility with legacy cryptography | One current cipher suite with a version number. No silent downgrade. Old clients must upgrade |

1Password's password plus Secret Key design gave it much stronger protection against the brute-force class ✓. That is the main reason this design uses the same two-secret pattern.

## 3. Features to adopt

Priorities follow the single-owner-first scope in `06_Decisions_and_Risks.md`. P0 is delivered across milestones M0 to M3, P1 at M4, and P2 after the public release. `05_Implementation.md` section 5 defines the milestones.

| Feature | Best example | Why it matters | Priority |
| --- | --- | --- | --- |
| Two-secret unlock: password plus a device-held key | 1Password Secret Key | A stolen server database cannot be brute-forced | P0 |
| Device-native unlock with biometrics | 1Password, Dashlane | Removes daily password typing | P0 |
| System credential provider on every OS | 1Password | The OS invokes the tool in any participating app | P0 |
| Passkeys stored and synced | 1Password, Keeper | Passkeys are replacing passwords | P0 |
| Native save and generate | 1Password, Dashlane, NordPass on iOS 26.2 | Sign-up flows never leave the app | P0 |
| Built-in one-time codes | NordPass, Keeper | One fill covers password and code | P0 |
| Exact-origin matching with phishing warnings | 1Password, Dashlane | Stops fills on look-alike sites | P0 |
| CLI with secret references and typed calls | 1Password `op` | Keeps secrets out of files and shell history | P0 |
| Use-only agent access with approval per request | 1Password for Agents | The agent works; the secret stays out of the model. Unlike 1Password, no personal credential leaves the owner's devices | P0 |
| Scoped machine vault for unattended workloads | Keeper Secrets Manager, Infisical | Bots never touch the personal vault | P0 |
| Standalone web vault | Bitwarden, Proton Pass, 1Password | Works on any browser with no install | P0 |
| Offline-first encrypted sync, with a local-only mode | KeePassXC, Bitwarden | Fill keeps working during an outage | P0 |
| Emergency Kit recovery with no server escrow | 1Password | The study's escrow attacks do not apply | P0 |
| Standards-based import and export | Bitwarden on iOS 26 (FIDO Credential Exchange) | Users can arrive and leave safely | P0 |
| SSH agent, sign-only, approval per use | 1Password, Keeper | Private keys never touch disk | P1 |
| Isolated browser login for agents, with extension lockdown while an agent drives the browser | 1Password Agentic Mode | An agent cannot browse the vault or read the fill | P1 |
| Local password health and opt-in breach checks | Watchtower, BreachWatch | Users expect it | P1 |
| Encrypted attachments | All five | Documents and recovery codes | P1 |
| Sharing with recipient encryption | Passbolt, Proton Pass | Family and team use | P2 |
| One-time share links and self-destructing records | Keeper | Safe sharing with non-users | P2 |
| Emergency access for trusted contacts | Keeper, NordPass | Recovery by delegation | P2 |
| Email aliases | NordPass, AliasVault | Privacy at sign-up | P2 |
| Dynamic credentials through an external engine | OpenBao | Short-lived database and cloud credentials | P2 |

Skip the bundles. VPNs, SaaS monitoring, privileged access management, payment integrations and general RPA are other products.

## 4. Open-source study

The three packs named 13 projects between them. Ten are ranked here by how much they teach this design. Eight of the ten are copyleft.

| # | Project | Licence | Take from it | Avoid or limit |
| --- | --- | --- | --- | --- |
| 1 | [Bitwarden](https://github.com/bitwarden/clients) | Clients GPL-3.0 plus a Bitwarden licence file †; [`sdk-internal`](https://github.com/bitwarden/sdk-internal) GPL-3.0 plus a commercial SDK licence ✓ | A Rust core shared through UniFFI and WebAssembly; per-item keys; passkey unlock through the WebAuthn PRF extension; frame identity and matching in the extension | Internal SDK APIs are unstable. Do not copy its vault format or identity protocol unless you choose compatibility. Do not send a password hash to the server |
| 2 | [Proton Pass](https://proton.me/blog/proton-pass-security-model) | GPL-3.0 † | The three-level hierarchy of user key, vault key and item key; signatures on shared keys; encrypted metadata; the core-library layout; scoped agent tokens | Do not import its account and mail dependency or its full OpenPGP protocol. The public clients are not a complete server |
| 3 | [KeePassXC](https://github.com/keepassxreboot/keepassxc) | GPL-2.0 or GPL-3.0 † | The extension-to-app bridge and pairing; Auto-Type into native apps; SSH agent behaviour; KDBX import | No blind window-title matching and no background typing. Keep private keys inside a signing service instead of loading them into a separate agent |
| 4 | [Infisical](https://github.com/Infisical/infisical) | MIT, with licensed enterprise directories † | Machine identities, short-lived sessions, credentials injected at the execution boundary | Its transparent proxy with a root certificate is not our default. The separate Agent Vault repository is a historical reference |
| 5 | [Vaultwarden](https://github.com/dani-garcia/vaultwarden) | AGPL-3.0 ✓ | A small Rust server speaking the Bitwarden API: revision handling, attachments, membership checks | A long-lived service, so not a drop-in for Workers |
| 6 | [NodeWarden](https://github.com/shuaiplus/nodewarden) | LGPL-3.0 ✓ | Proof that a vault server runs on Workers: layout, D1 schema, R2 attachments, one-click deploy ([write-up](https://recca0120.github.io/en/2026/04/07/nodewarden-bitwarden-cloudflare-workers)) | No organisations, collections or permission management ✓ |
| 7 | [KeePassDX](https://github.com/Kunzisoft/KeePassDX) | GPL-3.0 ✓ | Android 14 Credential Manager beside the legacy Autofill service; selection UI; OEM and browser compatibility | A local KDBX model. No accessibility service by default |
| 8 | [KeePassium](https://github.com/keepassium/KeePassium) | GPL-3.0 ✓ | The AutoFill extension lifecycle on Apple platforms: cold launch, app lock against database lock, low-memory behaviour | File-level sync is not enough for record sync. No master-key caching without OS-protected wrapping |
| 9 | [Passbolt](https://github.com/passbolt/passbolt_api) | AGPL-3.0 † | Per-recipient encryption, the permission model and the audit trail, for P2 sharing | Revocation cannot recall secrets already downloaded. No need to port PHP or OpenPGP |
| 10 | [gopass](https://github.com/gopasspw/gopass) | MIT ✓ | CLI ergonomics, predictable references, non-interactive failures; age for encrypted exports | Do not make plaintext `show` the default agent action. Do not use Git as the vault transport |

Three more are worth a read:

- [Psono](https://www.psono.com), Apache-2.0 †: team-vault server patterns under a permissive licence.
- [Padloc](https://github.com/padloc/padloc), AGPL-3.0 ✓: one monorepo for core, server, web, extension and Tauri packaging. Its maintenance status was not confirmed.
- [OpenBao](https://github.com/openbao/openbao), MPL-2.0 ✓: leases, renewal, revocation and audit. Its server is trusted with its secrets, so it can be an optional adapter for dynamic credentials but never the human vault backend.

### Building blocks and close references

- [passkey-rs](https://github.com/1Password/passkey-rs), from 1Password, Apache-2.0 or MIT ✓: a WebAuthn client and CTAP2 software authenticator in Rust.
- [opaque-ke](https://docs.rs/crate/opaque-ke/latest), implementing RFC 9807 †: password login where the server never sees the password. NCC Group audited it in 2021 †. Needed only if the alternative under decision D3 is chosen.
- [Bitwarden Agent Access SDK](https://bitwarden.com/blog/introducing-agent-access-sdk/) ([repository](https://github.com/bitwarden/agent-access)), Apache-2.0 ✓, early preview ✓: an open protocol for agents to request one credential at a time with human approval. Evaluate it before designing our own wire format.
- [Apple password-manager-resources](https://github.com/apple/password-manager-resources), MIT †: per-site password rules, shared-login domains and change-password URLs.
- [Microsoft's Contoso passkey provider tutorial](https://github.com/MicrosoftDocs/windows-dev-docs/blob/docs/hub/apps/develop/security/third-party.md) and [WebAuthn headers](https://github.com/microsoft/webauthn): the primary authority for the Windows plugin. Prove the official sample before writing our own bridge.
- [rbw](https://github.com/doy/rbw) †: a CLI whose background agent holds keys the way `ssh-agent` does.
- [AliasVault](https://github.com/aliasvault/aliasvault), AGPL-3.0 †: built-in email aliases.
- [Keyguard](https://github.com/AChep/keyguard-app): a Windows and Android provider, browser bridge and CLI worth testing on Windows. Its source is available for personal use only ✓, so it is not open source. Reference its behaviour and copy nothing without permission.
- [OnePass](https://github.com/soma-intelligence/onepass), AGPL †: an emerging Apple-first Rust and SwiftUI project with AutoFill, MCP, SSH and passkeys. Its claims are self-reported. Compare its extension lifecycle and do not inherit its key architecture.

### Entry points already identified

The R2 pack inspected selected files. These paths are starting points, not a completed audit.

- **Bitwarden `sdk-internal`:** `crates/bitwarden-core`, `bitwarden-crypto`, `bitwarden-fido`, `bitwarden-uniffi`, `bitwarden-wasm-internal`; the [FIDO extension design note](https://github.com/bitwarden/contributing-docs/blob/main/docs/architecture/deep-dives/passkeys/implementations/provider/browser-extension.md); the iOS `BitwardenAutoFillExtension` target in [bitwarden/ios](https://github.com/bitwarden/ios); [bitwarden/android](https://github.com/bitwarden/android).
- **KeePassXC:** the [browser integration](https://github.com/keepassxreboot/keepassxc/blob/develop/docs/topics/BrowserIntegration.adoc), [Auto-Type](https://github.com/keepassxreboot/keepassxc/blob/develop/docs/topics/AutoType.adoc) and [SSH agent](https://github.com/keepassxreboot/keepassxc/blob/develop/docs/topics/SSHAgent.adoc) documents, and the [browser extension](https://github.com/keepassxreboot/keepassxc-browser).
- **Proton Pass:** [ios-pass](https://github.com/protonpass/ios-pass) (main app and AutoFill targets, with a Rust interface), [android-pass](https://github.com/protonpass/android-pass), [WebClients](https://github.com/ProtonMail/WebClients), the [common core](https://github.com/protonpass/proton-pass-common), [developer tooling](https://proton.me/pass/developer-features) and [access tokens](https://proton.me/pass/access-tokens).
- **Infisical:** [machine identities](https://github.com/Infisical/infisical/blob/main/docs/documentation/platform/identities/machine-identities.mdx), the [CLI](https://github.com/Infisical/cli), and the [Agent Vault proxy protocol](https://github.com/infisical/agent-vault/blob/main/docs/agents/protocol.mdx).
- **Vaultwarden:** the [cipher routes](https://github.com/dani-garcia/vaultwarden/blob/main/src/api/core/ciphers.rs).
- **KeePassDX:** the [AutoFill](https://github.com/Kunzisoft/KeePassDX/wiki/AutoFill) and [Passkeys](https://github.com/Kunzisoft/KeePassDX/wiki/Passkeys) wiki pages.
- **OpenBao:** the [architecture](https://github.com/openbao/openbao/blob/main/website/content/docs/internals/architecture.mdx) and [lease](https://github.com/openbao/openbao/blob/main/website/content/docs/concepts/lease.mdx) documents.
- **Web vault references:** the web application and browser extension entry points in [bitwarden/clients](https://github.com/bitwarden/clients), and the Pass application in Proton's WebClients.

## 5. The licence rule

- Copyleft code (GPL, AGPL, LGPL) may be read and learned from. Copying it into a closed product obliges you to open yours.
- Permissive code (MIT, Apache-2.0) may be reused with attribution.
- MPL-2.0 is file-level copyleft: changes to its files must be published, and your own files stay yours.
- "Source-available" is not a licence to reuse.
- If RightPass stays private and is never distributed, most copyleft obligations do not trigger. Hosting AGPL code as a network service does trigger them. Never assume copyleft disappears.

This is not legal advice. Have counsel confirm before shipping anything that includes third-party code.

## 6. Upstream adoption gate

Work order G0-01 in `05_Implementation.md` requires this evidence for every candidate before any code is ported:

1. The repository at an immutable commit SHA, with the file paths and symbols to be used.
2. The licence and SPDX identifier, including directory exceptions such as `ee/` folders.
3. Test vectors, vulnerability history and transitive dependencies.
4. Maintenance status.
5. The reuse mode: depend, vendor, or clean-room behavioural reference.
6. A named reviewer.

No unlicensed copying, no wholesale repository merge, and no cryptographic implementation chosen by star count.

## 7. The baseline to beat

Vaultwarden in a container, or NodeWarden on Workers, with the official Bitwarden apps gives a working self-hosted manager in days. Run one for a week before building anything. It sets the usability bar, and it tells you whether agent-first design, your own protocol and your own brand are worth the work. `05_Implementation.md` compares this path with forking and with building.

## 8. What was rechecked for this consolidation

Rechecked on 2026-12-04:

- The ETH Zurich attack counts and the four attack classes.
- Windows 11 third-party passkey plugin: generally available with the November 2025 security update, enabled under Settings, Accounts, Passkeys, Advanced options, and delivered through a packaged (MSIX) app.
- 1Password for Agents: launched 22 October 2026; support pages exist for Grok Bot and Instinct; the mechanism is described in `04_Agent_Access.md`.
- Bitwarden Agent Access SDK: announced 24 March 2026, Apache-2.0, early preview.
- WebAuthn Level 3: a W3C Recommendation since 25 August 2026.
- Licences of Vaultwarden, NodeWarden, Padloc, KeePassDX, KeePassium, OpenBao, gopass, passkey-rs, Keyguard, Bitwarden `sdk-internal` and Bitwarden `agent-access`, read from each repository page.
- Who makes Grok Bot: SpaceXSI, a division of SpaceX that was named SpaceXAI from July to October 2026.
- NordPass: export is a CSV file from Settings, and passkeys cannot be exported. `09_NordPass_Migration.md` marks what is still unconfirmed.

Not rechecked, and carried from the source packs:

- Every other cell in the two vendor tables.
- Licences of the Bitwarden clients, Proton Pass, KeePassXC, Passbolt, Psono, Infisical, AliasVault, OnePass, Apple's resources and opaque-ke. Where more than one pack stated them, the packs agree.
- All file paths under "Entry points already identified".

Licence labels on a repository page are not a substitute for step 2 of the adoption gate.

## Sources

- **Proprietary products:** 1Password on [its security model](https://support.1password.com/1password-security/), [product update](https://1password.com/blog/1password-product-enhancements-smarter-autofill-phishing-prevention), [April 2026 updates](https://www.1password.community/announcements-52/april-2026-at-1password-post-quantum-protection-external-checks-close-the-access-gap-and-ai-era-security-24508), [system requirements](https://support.1password.com/system-requirements/), [Universal Autofill](https://support.1password.com/mac-universal-autofill/), [developer secrets](https://1password.com/resources/guides/managing-developer-secrets-with-1password), [CLI releases](https://releases.1password.com/developers/cli/), [agent browser fill](https://support.1password.com/1password-for-agents/), [agent security](https://support.1password.com/1password-for-agents-security/) and [ETH response](https://1password.com/blog/eth-zurich-zero-knowledge-malicious-server-review). Dashlane [Feb 2026 update](https://www.dashlane.com/blog/feb-2026-whats-new), [feature matrix](https://support.dashlane.com/hc/en-us/articles/360017489860-Features-available-in-Dashlane), [autofill FAQ](https://support.dashlane.com/hc/en-us/articles/360014230539-Autofill-FAQ), [architecture](https://support.dashlane.com/hc/en-us/articles/32877446916498-3-Architecture-overview) and [review](https://cybernews.com/password-managers/dashlane-review/). NordPass [features](https://nordpass.com/features/), [plans](https://nordpass.com/plans/), [passkeys](https://nordpass.com/passkeys/), [autofill](https://support.nordpass.com/hc/en-us/articles/360003613497-What-is-autofill-and-how-does-it-work) and [review](https://www.safetydetectives.com/best-password-managers/nordpass/). Keeper [features](https://www.keepersecurity.com/features/), [desktop](https://docs.keeper.io/enterprise-guide/deploying-keeper-to-end-users/desktop-application), [browser](https://docs.keeper.io/user-guides/browser-extensions) and [PAM](https://docs.keeper.io/keeperpam). LastPass [2026 announcement](https://www.businesswire.com/news/home/20260428870491/en/) and [features](https://www.lastpass.com/features).
- **Security research:** [ETH Zurich paper](https://eprint.iacr.org/2026/058); [Help Net Security summary](https://www.helpnetsecurity.com/2026/02/17/password-managers-weaknesses-vault-attacks/); [RFC 9807](https://www.rfc-editor.org/rfc/rfc9807.html); [Bitwarden security white paper](https://bitwarden.com/help/bitwarden-security-white-paper/); [1Password on why it cannot read vault data](https://1password.com/blog/the-architectural-reason-1password-cant-read-your-vault-data).
- **Platform and standards sources** are listed at the end of `02_Architecture.md`.
