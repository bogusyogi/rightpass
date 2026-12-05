# RightPass Third-Party Notices

Build provenance: RightPass 0.1.0, effective 2026-10-24.
inputs: pnpm-lock.yaml sha256 a3318eae50f3ed960734c023fb9c078cf679ab4b0303e151ad891e281ce6533f; Cargo.lock sha256 dde941bfb57c43dcf74a62a223b94473b0fb3d66bda95b6ed84267efa1234c5c; legal/THIRD_PARTY_NPM_LICENSES.html sha256 1bfbf46d42c7051a91040c5236e43bc25e10f4b8830e4a46936cabc2a7f68f23.
generated-by=@rightkit/legal legal-snapshot from legal/NOTICES.template.md

RightPass includes third-party software that stays under its own licences. This notice does not reduce any permission those licences grant.

## npm packages

The production npm packages bundled into the RightPass interface, with their licence texts, are in the appendix THIRD_PARTY_NPM_LICENSES.html (sha256 above). RightKit packages (`@rightkit/*`) are Damned Ventures LLC software under the Right Suite licence documents and are not listed there.

## Rust crates

The Rust crates linked into the RightPass program are exactly those locked by Cargo.lock (sha256 above); each crate's licence is declared in its manifest on crates.io.
