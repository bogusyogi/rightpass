# RightPass web vault (W3-06, W3-08)

Standalone browser client for the RightPass vault. Source only: nothing here has been installed, built or run, and no
test has been executed. Design basis: `docs/pack-v2/03_Web_Vault.md`, work orders W3-06 to W3-09.

## Architecture

```text
UI thread (React)                     crypto + storage worker (web/src/crypto/worker.ts)
  ui/*  ---- typed messages ---->      wasm vault core (keys live in wasm memory)
  no key bytes, no ciphertext          decrypted search index (titles, user names, origins)
  crypto/client.ts (Worker handle)     IndexedDB store, ciphertext only (storage/store.ts)
```

- `src/crypto/types.ts` names the record format of `rightkit-password-vault/2`: Argon2id bounds, the HKDF label
  (`rightkit-password-vault/1 account-unlock-key`, salt = Secret Key, info adds the account id), XChaCha20-Poly1305
  envelopes (24-byte nonce, hex), and the AAD tuple (domain `rightkit-password-vault/2 revision`, vault id, purpose,
  collection id, item id, revision id, epoch). These are constants for validation and documentation. The Rust core
  builds and checks every AAD; the browser never seals or opens anything itself.
- `src/crypto/wasm.ts` is the JS to WebAssembly boundary and the typed `VaultCoreAdapter`. It imports `rp-wasm`, loads it
  once per worker, checks `WASM_ABI_VERSION`, refuses a KDF cost the browser cannot allocate (never lowers it), and
  traps on a heap above `WASM_HEAP_CEILING_BYTES` (256 MiB) or more than `MAX_REVISIONS` records.
- `src/crypto/pkg.d.ts` is the exact surface the wasm package must export. Strings cross as JSON, bytes as `Uint8Array`,
  and no function returns key material.
- `src/crypto/worker.ts` owns the session. Commands (`protocol.ts`): `status`, `enroll`, `unlock`, `lock`,
  `query_metadata`, `get_item`, `collections`, `save_item`, `delete_item`, `prepare_reveal`, `totp`, `generate`,
  `sync_pull`, `sync_push`. A write is persisted before the UI hears success; if storage fails the session is dropped.
- Lock = `VaultClient.lock()` terminates the worker (keys, index and wasm heap go with the thread) after the clipboard
  is cleared if still ours. Locks fire on the Lock button, 5 minutes idle (rechecked on resume and visibility change),
  `pagehide`, back-forward restore, and a `BroadcastChannel` message that carries only the word `lock`.
- `src/storage/store.ts`: IndexedDB with five stores (vault header, collections, revisions, pending ops, sync cursors).
  Every record is shape-checked on write and read against an allowlist of fields, so a plaintext field is refused.
  No search index, title, user name or secret is ever stored. No `localStorage` or `sessionStorage` use.
- `src/ui/*`: unlock or enroll with a one-time Emergency Kit screen, list and search (ids and row text from the worker),
  item view with explicit reveal (20 s) and copy (30 s verified clear, same code and numbers as the desktop), create and
  edit (untouched secrets are carried over inside the worker), generator (runs in the worker), lock button and a
  devices page stub. Text is rendered as text; origins are never links.
- Wording is shared from the desktop `src/copy.ts` (a plain object with no imports) through the `@desktop/copy` alias.
  `clipboard.ts` and `reveal.ts` are copies of the desktop files, not imports: importing `../src/lib/reveal.ts` would
  resolve a second copy of React from the desktop `node_modules`. `@rightkit/react-shell` and `platform-ui` are not
  used (react-shell has Tauri peer dependencies); the UI is plain HTML and bundled CSS using the desktop `--rk-*` names.
  `@rightkit/theme` is a dev dependency only for `pnpm run brand:sync`.

A temporary session never stores the Secret Key, so every unlock asks for it as well as the password
(03_Web_Vault.md section 5.5). The remembered-browser path (PRF) is not built.

## Producing the wasm package (`web/pkg`)

The package is built from the Rust vault core, not written in TypeScript. The integration owner produces it:

1. Add a thin `rp-wasm` crate (`crate-type = ["cdylib"]`) that depends on `rightkit-password-vault` and exposes exactly
   the surface in `src/crypto/pkg.d.ts` with `wasm-bindgen`: `abi_version` (returns 1), `kdf_capacity_kib`,
   `generate_password`, and the `VaultCore` class (`create`, `open`, `list`, `get`, `reveal`, `totp`, `save`, `remove`,
   `collections`, `importRevision`, `exportRevision`, `heapBytes`, `free`). JSON keys are camelCase; errors are thrown as
   `code: message` using the codes in `CoreErrorCode`.
2. The core must build for `wasm32-unknown-unknown` with a JS entropy source (`getrandom` `js` feature) and a
   no-filesystem, no-clock-read variant: callers pass `nowSeconds`.
3. `wasm-pack build --target web --release --out-dir ../../web/pkg` (or `wasm-bindgen --target web`), linked with
   `--max-memory` at or below `WASM_HEAP_CEILING_BYTES` rounded to 64 KiB pages, no threads, no `SharedArrayBuffer`.
4. Output `web/pkg/rp_wasm.js` plus `rp_wasm_bg.wasm`; `vite.config.ts` aliases `rp-wasm` to it. Vite emits the `.wasm` as
   a hashed asset served from the same origin; the CSP needs only `'wasm-unsafe-eval'`.
5. Gate (G0-08 / W3-06): the shared fixtures must give identical ciphertexts, key wraps and encodings on native and
   wasm targets, and the Argon2id benchmark must pass on supported browsers at the recorded parameters.

## Security headers

`vite.config.ts` injects a CSP meta tag in dev and build; `public/_headers` is the authoritative production header set
(frame-ancestors only works as a header). Policy: `default-src 'none'`, `script-src 'self' 'wasm-unsafe-eval'`,
`connect-src 'self'` plus the sync worker origin from `VITE_SYNC_ORIGIN` (a bare https origin; empty means no network),
`worker-src 'self'`, `style-src 'self'`, `img-src 'self' data:`, `base-uri 'none'`, `object-src 'none'`,
`frame-ancestors 'none'`. No inline script or style, no third-party origin, no eval. Replace `https://api.example.com`
in `public/_headers` before deploying and keep it equal to `productionCsp()`. In dev the same policy adds only the Vite
HMR websocket; if the React refresh preamble is blocked by it, use `pnpm run build` then `pnpm run preview`, which is the
CSP-faithful path. Real response headers must be checked in staging and production (W3-09).

## Threat notes

- XSS, a malicious update, a hostile extension or a compromised origin is total compromise after unlock. The worker
  boundary limits accidental exposure only; it is not a defence against code running in the page.
- Hence: dedicated origin, strict CSP, no third-party script, no remote fonts or icons, bundled CSS, text-only rendering,
  and (W3-09) immutable hashes and provenance. No zero-knowledge claim is made against compromised client code.
- JavaScript strings cannot be wiped; revealed values and copied passwords are best effort. Termination of the worker
  frees the wasm heap, which the core zeroes, but the browser may keep pages until reuse.
- Clipboard clear only wipes if the clipboard still holds what this page copied; a refused read leaves it alone.
- Storage eviction means re-enroll or recover. The worker refuses to enroll when a header already exists.

## W3-07 enrollment and unlock (`src/enroll/`, source only, unrun)

A second worker (`enroll/worker.ts`, `rightpass-enroll`) holds pairing and recovery sessions, the roster check and the
passkey record. It is terminated on lock, page hide and leaving a flow. The vault worker is untouched except the one
`unlock_prf` command below. The UI thread never loads wasm (`messages.ts` and `types.ts` are wasm-free).

**Pairing, browser = new device** (`NewDeviceSession` of rightkit-vault-sync). Invitation `RPI1~account~slot~secret` from the
desktop only keeps strangers out of a relay mailbox. 1 keys generated in wasm, `request` (with commitment) posted. 2 `offer`
(approver, root device id, nonce) in, `reveal` out, six-digit code shown. 3 the person TYPES the other device's code
(never pre-filled, never yes/no), three tries, the core burns the session on the third miss. 4 only then is the approver's
`draft` countersigned; an early draft is held, any other out-of-order message ends the session. 5 `bundle` = signed roster +
sealed keys; the core replays the roster from the root pinned by the confirmed offer, requires this device enrolled by the
paired approver with the countersigned proof, and opens the bundle bound to the transcript. 6 password + Secret Key: the core
unwraps the header's root key and requires it to equal the sealed one; only then device record (sealed device keys, roster
pin) and the vault header are written, then the vault worker unlocks with the same inputs. Nothing from the relay is trusted
before step 5; a relay can stall, not steer.

**Recovery**: the code is a derivation input only. The core derives a lookup id and an Ed25519 key; the browser signs a
server challenge bound to account, audience and expiry (`recovery_failed` is uniform, lookups rate-limited server-side). Or a
WebAuthn assertion (UV required, origin, challenge and flags checked locally too). Bundle is verified against the kit's anchor
and generation floor. A NEW recovery code is shown first; only after "saved" is the old one consumed (`recover_commit`: server
enrollment first, local write second).

**Passkey (PRF)**: offered only while unlocked and after a fresh password + Secret Key entry that opens a core inside the
enroll worker (the only core that may `sealForPrf`). Create credential (`prf: {}`, UV required), real assertion, seal root key
+ device keys and a canary under HKDF(PRF output, salt, account/device/credential/purpose/version), then a SECOND ceremony must
open the canary and the real envelope against the stored vault. Nothing is stored before both pass. Only credential id, two
salts and the envelope are stored; the PRF output is zeroed on every path. `PRF_UNLOCK_WIRED` in `enroll/types.ts` is false
until the vault worker has `unlock_prf`; the UI offers neither enabling nor using it before then.

**Lock and revoke**: `enroll/revocation.ts` (`reconcileRoster`, `serverSaysRevoked`) is for the sync layer. A revocation is
believed only from the signed roster replayed against the pin. Order: marker, then device material, then vault ciphertext;
`RevokedGate` refuses to render unlock while the marker exists and finishes an interrupted wipe. A roster missing this device
or older than the pin is refused with no wipe.

### W3-07 wiring still needed in files outside the enroll scope

1. `crypto/worker.ts` + `protocol.ts`: command `unlock_prf` `{ output: Uint8Array }` -> `WorkerStatus`: read vault, read
   `EnrollStore.readPrf()`, `vault_open_with_prf(...)` with `prfContextOf(account, deviceId, credentialId, "vault")`, zero
   `output`, `rebuildIndex`, set `core`/`account`. `crypto/wasm.ts`: export a `openVaultWithPrf` that wraps the raw core with
   `wrap()` and add `stale_prf` to `CoreErrorCode`. Then set `PRF_UNLOCK_WIRED = true`.
2. Sync client (W3-03) calls `reconcileRoster` after each roster read and `serverSaysRevoked` on `device_revoked`.
3. Worker routes `/v2/pair/*` and `/v2/recovery/*` (contract in `enroll/transport.ts`) do not exist yet.
4. wasm additions: see `enroll/pkg-enroll.d.ts` (`PairingNew`, `RecoveryProof`, `RecoveryNew`, `roster_verify`,
   `VaultCore.sealForPrf/accountId`, `prf_canary_seal/open`, `vault_open_with_prf`).

## Wired and pending

Wired in source (unrun): worker and protocol, storage adapter, wasm boundary types, UI screens, lock handling, CSP.

Pending:

- The wasm package itself (section above), and its cross-target vectors. Without `web/pkg` the build does not resolve `rp-wasm`.
- Sync client and transport: `sync_pull` and `sync_push` return `not_configured`; the cursor and pending-op stores exist
  but nothing writes them yet (W3-03 client, W3-02 worker). `export_encrypted`, import and conflict UI are not built.
- Enrollment and sign-in (W3-07): paired transfer, recovery, independent authenticator, PRF remembered browser, signed
  roster. The devices page is a stub. Today a vault can only be created fresh in the browser; there is no way to join an
  existing account.
- Fresh verification for export, high-risk reveal and enrollment; `totp` depends on the core exposing it.
- W3-09 deployment hardening: header tests, provenance, XSS, CSRF and session tests, browser matrix and KDF benchmarks.
- Brand tokens: `styles.css` holds fallbacks; `brand:sync` output is not imported yet.
