# 08 — Deterministic gates before any compile

Every change passes a set of fast, deterministic checks before any compile or CI run. They catch a broken security boundary by reading files, not by running the product. This is the Class A model the R2 pack names, written out for RightPass.

This file is new in version 2. It specifies the checks in tool-neutral terms. It does not describe RightKit, because no RightKit contract was available to this pack. Work order G0-11 maps each check to a RightKit gate once that contract has been inspected. Do not assume gate or receipt names.

## 1. The order of checks

| Stage | What runs | Needs a build? |
| --- | --- | --- |
| A. Deterministic gates | The checks in section 2 | No |
| B. Compile and unit tests | Unit and property tests, cross-language vectors | Yes |
| C. Fuzzing | Parsers, protocol envelopes, canonical encoding | Yes |
| D. Hardware journeys | Real devices, each OS, each supported browser | Yes |
| E. Adversarial simulations | Section 3 | Yes |

A failure in stage A stops the run. Nothing compiles and nothing is tested until it is fixed. Security errors fail closed, with no broad suppression and no skip list for flaky checks.

## 2. Class A checks

Each check is a pure function of the repository contents. Each ships with one deliberately failing example, so the check itself is tested.

### A1. Cryptographic boundaries

- Only `rp-crypto` may depend on primitive crates such as `argon2`, `chacha20poly1305`, `hkdf`, `ed25519-dalek`, `x25519-dalek`, `hpke` and `p256`.
- `rp-policy` depends on no I/O, network, clock or async crate. Its `authorize` function stays pure.
- Dependencies flow from platform and UI towards the domain. No crate under `crates/` depends on anything under `apps/`.
- `unsafe` appears only in `rp-ffi` and `rp-platform`, and every block carries a reviewed justification comment.
- `rp-wasm` pulls in no native IPC, filesystem or SQLite dependency.

### A2. Dependency licences

- Every Rust and npm dependency carries a licence on the approved list for decision D2.
- No copyleft dependency enters a closed component.
- Every upstream named in the reuse ledger is pinned to a commit SHA, with its reuse mode recorded.
- An SBOM is produced from lockfiles and matches them.

### A3. Secret handling

- No type that holds secret material derives `Debug`, `Display`, `Serialize` or `Clone`, except through the redacting wrappers in `rp-crypto`.
- No call to a logging, printing or formatting macro takes a secret type as an argument.
- `expose()` on a secret wrapper is called only from an allow-listed set of modules.
- No secret type is converted to `String` or passed across FFI by value.
- Error types carry no secret field.
- No file under `apps/` or `services/` writes to `localStorage`, `sessionStorage` or a cache API outside the approved ciphertext store.

### A4. Protocol compatibility

- The canonical encoding, the associated-data layout and the mutation envelope match their versioned schemas in `protocol/`.
- A change to any of them requires a `protocol_version` or suite bump in the same change.
- Generated fixtures are byte-identical to the committed ones.
- SQL migrations are append-only and numbered without gaps.
- The Rust types, the SQL schemas and the wire schemas agree on field names and nullability. This is the check that would have caught the tombstone mismatch fixed in version 2.

### A5. Agent surface

- The MCP tool list equals `schemas/mcp-tools.json`, name for name.
- No tool name contains `password`, `secret`, `totp`, `search`, `export`, `clipboard`, `http` or `exec`.
- The CLI defines no `read` command and no `--show-secrets` flag.
- `rp run` is reachable from the CLI entry point only, never from `rp-mcp` or the SDK.
- Every connector action declares one host, one method, one path template and a response allow-list.

### A6. Platform API use

- **Windows:** no code path releases a vault key on the result of `UserConsentVerifier` alone.
- **Android:** the manifest declares no accessibility service for fill.
- **Apple:** the extension's entitlements match the approved list, and no App Group file is written unencrypted.
- **Browser extension:** manifest permissions match the approved list. No remote code, no `eval`, no content script with access to native messaging.
- **Desktop webview:** no remote navigation and no generic shell or filesystem command exposed to the page.

### A7. Web delivery

- Built assets reference no third-party origin.
- The CSP in the deployment config equals the approved policy string.
- No service worker is registered.
- Every asset hash in the release manifest matches the built file.

### A8. Suite boundaries

- The ingestion schemas for Membrane, GraphRight and any agent memory accept only opaque `rp://` references and receipt fields.
- No app in the suite declares its own secret store.

## 3. Adversarial simulations

Stage E must include attacks, not only successful journeys.

- For the policy and sync state machines, run 100 to 500 seeded simulations per scenario.
- At least 30 percent of paths in each scenario are negative: a denial, a replay, a forged signature, a stale state.
- Record the seeds and the failures, not only the counts, so any failure can be replayed.
- Plant canary secrets in every run and assert that none appears in logs, IPC metadata, MCP responses, memory, graph or model context.
- Cover every row of the verification matrix in `05_Implementation.md` section 8 that names an attacker.

Minimum scenarios:

| Area | Simulated attacker |
| --- | --- |
| Sync | A server that replays, reorders, drops, forks or rolls back mutations |
| Recovery | A server that presents a stale envelope, a stale credential list or a replayed recovery code |
| Enrollment | A server that substitutes a public key during pairing |
| Policy | An agent that asks for another vault's alias, an ungranted host, a path outside its template, or plaintext |
| Connectors | A service that redirects, rebinds DNS or returns a secret or an injected instruction in its response |
| Extension | A page that spoofs an origin, swaps a frame after approval, or hides a field |
| Lock state | A request that arrives during lock, suspend or revocation |

Simulations do not replace real hardware or an expert review.

## 4. What this file does not claim

- None of these checks exists yet. This is a specification.
- No check here proves the cryptography correct. That is the reviewer's job at G0-02 and the auditor's at gate 5.
- The mapping to RightKit and RustRight is open until their contracts are read.
