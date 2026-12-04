# RightPass Third-Party Notices

Build provenance: RightPass 0.1.0, effective 2026-10-24.
inputs: pnpm-lock.yaml sha256 888bdb81e36528d8b468e9cccb8eaa8028a38b545dfcafec5f6fb1b9d7658044; Cargo.lock sha256 cd1ddad960b4aa39800e9905106bf9124b053906ea6044ac7bdfe3b8da19fd9f; legal/THIRD_PARTY_NPM_LICENSES.html sha256 e7bf33adb1eb6201d46fe6fe0d3ddde1baea5e7869dfc1c328bdba811c2bca2b.
generated-by=@rightkit/legal legal-snapshot from legal/NOTICES.template.md

RightPass includes third-party software that stays under its own licences. This notice does not reduce any permission those licences grant.

## npm packages

The production npm packages bundled into the RightPass interface, with their licence texts, are in the appendix THIRD_PARTY_NPM_LICENSES.html (sha256 above). RightKit packages (`@rightkit/*`) are Damned Ventures LLC software under the Right Suite licence documents and are not listed there.

## Rust crates

The Rust crates linked into the RightPass program are exactly those locked by Cargo.lock (sha256 above); each crate's licence is declared in its manifest on crates.io.
