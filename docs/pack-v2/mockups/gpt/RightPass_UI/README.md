# RightPass — interactive UI prototype

Open `index.html` in a current browser. No build, Node, package installation, network connection, font download or external assets needed. The top platform switcher previews the public website, standalone web vault, Windows, macOS, iOS and Android. Scroll horizontally in the switcher on small screens. The moon/sun changes appearance and the circular-arrow resets fictional data. Ctrl/Cmd+K focuses vault search; Escape dismisses dialogs or closes a selected mobile item.

The reference is `RightPass_Consolidated_Architecture_Pack.zip` (`02_Architecture.md`, `03_Web_Vault.md`, `04_Agent_Access.md`), with the earlier R3 review's conservative agent boundary applied. The attachment does not contain visual assets; the visual design, naming and fictional data are new proposals, not extracted designs.

## Try these journeys

1. Website → Open web vault → search for Cloudflare → edit a fictional item → save.
2. Web vault → Agent access → View on native device → iOS → review and simulate approval. Web cannot approve personal-secret use.
3. Windows → Settings → passkey plugin → preview the passkey ceremony. Password use instead follows Quick Access or the browser extension.
4. macOS → Quick Access → confirm verified target → simulate fill.
5. iOS or Android → Autofill picker → select a login or passkey → simulate verification.
6. Any client → lock → simulate native verification or pair/recover web access. Web service sign-in does not unlock the vault.
7. Devices → revoke a fictional device; Agent access → revoke a fictional grant; Activity shows redacted receipts.
8. Settings → import → migration report; export and recovery kit are illustrated without exposing real material.
9. Generator → length/symbol controls → regenerate. Copy uses the browser clipboard when supported.

## Design and behavior

- Desktop: three-pane vault, compact navigation, contextual actions and item-level permissions; browser vault uses the same vocabulary but has distinct session and approval boundaries. Windows uses a compact title bar; macOS uses a traffic-light title bar and softer sidebar. Mobile: a stacked list/detail experience, bottom navigation, horizontal category filters, mobile settings and simulated system sheets. Android adds a Material-inspired selected navigation indicator. Actual OS-owned sheets should use platform components in implementation, not cloned HTML.
- Palette: ink `#20312e`, accent `#176b55`, accent surface `#e4f1e9`, background `#f5f7f4`, border `#e1e6e1`; dark palette in the CSS. A neutral system font stack, 8–12px control radii, accessible labelled icons, consistent title hierarchy and visible focus states. The shield/check mark and forest-green branding are provisional.
- The mockup models a private single-owner workspace. Team sharing, trusted-contact recovery, production breach checks, attachments, actual passkey enrollment, and vendor-hosted agent integration are not implemented. The shown approvals follow the stricter R3 model: personal keys stay at the owner-controlled broker; agents receive bounded execution, never raw credentials through MCP.
- No real OS API, cryptography, passkey, authentication, sync, extension, broker, network, persistent storage or credential file import is implemented. All records are fictional; state is in memory and resets on reload. Do not enter real credentials. Simulated verification deliberately does not claim security. The prototype is not a password manager.
- The standalone HTML is the editable design artifact. A preview environment that disables JavaScript may not work; open the downloaded file in a regular browser. System clipboard access may be denied by a viewer or browser policy.

## Implementation handoff

| Surface | Production owner | Reference |
|---|---|---|
| Public site | Separate marketing origin | 03 Web Vault §3 (origin separation) |
| Web vault | React/TS + Rust/WASM worker | 03 §§2–7 |
| Windows | Tauri desktop, native Hello/passkey plugin and broker | 02 §§D.5, F |
| macOS | SwiftUI/native provider or selected native desktop shell; OS verification native | 02 §§D.5, F |
| iOS | SwiftUI + AuthenticationServices provider | 02 §F |
| Android | Kotlin + Credential Manager / Autofill | 02 §F |
| Agent access | Native trusted approval and deterministic broker | 04 §§1–5, 10–12; R3 review |
| Settings/recovery | Core state machine, platform secure storage | 02 §§D.3–D.6, F.4; 03 §5 |

Verification: Chromium browser smoke testing exercised six platform selections, search, item edit, web-to-native approval, Windows lock/unlock, generator controls, macOS Quick Access, Android passkey simulation, device revocation, web sign-in/pairing, theme and narrow viewport navigation. No JavaScript runtime errors were detected in those paths. Native platform, Safari, Android WebView, accessibility audits and production security testing are not performed.
