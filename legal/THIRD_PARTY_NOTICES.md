# RightPass Third-Party Notices

Build provenance: RightPass 0.1.0, effective 2026-10-24.
inputs: pnpm-lock.yaml sha256 b7c0cf5044f4f38dbfb5a04f6bbf73b791e24b6607c4b68f2332a78629040f52; Cargo.lock sha256 478da81260aef8e62b64f62468a86fa86d4dd3e3b6b309deca37146bdfb18e9b; legal/THIRD_PARTY_NPM_LICENSES.html sha256 5422cfffcad99899e6a416713bd5a24b777b74c20c991e78904b520331485144.
generated-by=@rightkit/legal legal-snapshot from legal/NOTICES.template.md

RightPass includes third-party software that stays under its own licences. This notice does not reduce any permission those licences grant.

## npm packages

The production npm packages bundled into the RightPass interface, with their licence texts, are in the appendix THIRD_PARTY_NPM_LICENSES.html (sha256 above). RightKit packages (`@rightkit/*`) are Damned Ventures LLC software under the Right Suite licence documents and are not listed there.

## Rust crates

The Rust crates linked into the RightPass program are exactly those locked by Cargo.lock (sha256 above); each crate's licence is declared in its manifest on crates.io.
