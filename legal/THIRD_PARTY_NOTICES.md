# RightPass Third-Party Notices

Build provenance: RightPass 0.1.0, effective 2026-10-24.
inputs: pnpm-lock.yaml sha256 90ea1cd19e51057a9f42f59094e0db4c9e6bef409a2572a846a8c6e420c4e0d4; Cargo.lock sha256 cd1ddad960b4aa39800e9905106bf9124b053906ea6044ac7bdfe3b8da19fd9f; legal/THIRD_PARTY_NPM_LICENSES.html sha256 d3c77ea5687582b08f4c366099cb8df02f0d33998bc993b5aaed579c96b77fe5.
generated-by=@rightkit/legal legal-snapshot from legal/NOTICES.template.md

RightPass includes third-party software that stays under its own licences. This notice does not reduce any permission those licences grant.

## npm packages

The production npm packages bundled into the RightPass interface, with their licence texts, are in the appendix THIRD_PARTY_NPM_LICENSES.html (sha256 above). RightKit packages (`@rightkit/*`) are Damned Ventures LLC software under the Right Suite licence documents and are not listed there.

## Rust crates

The Rust crates linked into the RightPass program are exactly those locked by Cargo.lock (sha256 above); each crate's licence is declared in its manifest on crates.io.
