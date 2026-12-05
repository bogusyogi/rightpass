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

`web/pkg` is generated and gitignored. `pnpm run wasm:build` (`scripts/build-wasm.sh`) builds it from the published crate
`rightkit-vault-wasm`; `pnpm run build:release` does that and then the web app. The import `rp-wasm` is resolved by the alias in
`vite.config.ts` to `pkg/rp_wasm.js` (the declared types are `src/crypto/pkg.d.ts` and `src/enroll/pkg-enroll.d.ts`); there is
no npm dependency named `rp-wasm`, so no lockfile entry depends on generated files.

Pinning (script, not a workspace member: a pin crate fixes versions without touching the desktop workspace, its lockfile or
its dependency audit, and a script alone cannot lock transitive crates):

- `wasm/Cargo.toml` is its own workspace root and depends on `rightkit-vault-wasm = "=0.1.0"` and `wasm-bindgen = "=0.2.130"`.
  `wasm/Cargo.lock` (committed) fixes every transitive crate; the build uses `--locked`. Moving to 0.1.1 is a reviewed edit
  of that one line plus the lockfile.
- rustc comes from the root `rust-toolchain.toml` (1.98.0). Target `wasm32-unknown-unknown`, `--release`, link argument
  `--max-memory=268435456` (256 MiB = `WASM_HEAP_CEILING_BYTES`), no threads, no `SharedArrayBuffer`. Home and checkout paths
  are remapped out of the binary.
- The `wasm-bindgen` CLI must be exactly 0.2.130 (the crate's dependency). The script refuses a different CLI, a lockfile
  whose `rightkit-vault-wasm` differs from the pin, and a lockfile whose `wasm-bindgen` is not 0.2.130. It installs nothing.
- Output: `rp_wasm.js`, `rp_wasm_bg.wasm`, `.d.ts`, and `wasm-build.json` (crate, version, CLI, memory cap, wasm SHA-256).
  Vite emits the `.wasm` as a content-hashed asset on the same origin; the CSP needs only `'wasm-unsafe-eval'`.
- Needs a human once: `web/wasm/Cargo.lock` has to be generated by an allowed lockfile run and committed. The build fails
  with a message until it exists. The script and the crate are unbuilt; the `cargo build -p` of a registry dependency from the
  pin workspace is the one step to confirm on the first CI run.

Gate (G0-08 / W3-06): the shared fixtures must give identical ciphertexts, key wraps and encodings on native and wasm
targets, and the Argon2id benchmark must pass on supported browsers at the recorded parameters.

## Security headers

`vite.config.ts` has one function, `productionCsp()`, that feeds both the meta tag and the generated `dist/_headers`. The
header policy is the meta policy plus `frame-ancestors 'none'`, which a meta tag cannot carry.

```text
default-src 'none'; base-uri 'none'; object-src 'none'; form-action 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self' <VITE_SYNC_ORIGIN>; worker-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; manifest-src 'self'; require-trusted-types-for 'script'; trusted-types 'none'; frame-ancestors 'none'
```

- No inline script or style (so no hashes are needed), no eval, no third-party origin. `form-action 'none'`: every form is
  handled in script with `preventDefault`.
- Trusted Types: `require-trusted-types-for 'script'` with `trusted-types 'none'` means no DOM script sink accepts a string
  and no policy can be created. The app uses no `innerHTML`. It is defence in depth only, unverified in a browser: if staging
  shows a break (for example a Worker constructor sink in some browser), fix the sink, do not drop the rest of the policy.
- `connect-src` has the sync worker origin only from the build environment variable `VITE_SYNC_ORIGIN` (a bare https origin;
  empty means no network). Nothing at runtime, from storage, URL or user input, can change it.
- In dev the same policy adds only the Vite HMR websocket and omits Trusted Types. For a CSP-faithful run use `pnpm run build`
  then `pnpm run preview`. The real response headers must be probed in staging and production.

## Deployment (W3-09)

Source and build only; nothing here has been deployed or tested against a live host.

**Origin.** Serve from a dedicated origin, for example `https://vault.<owned-domain>`: not a path, not a shared parent with
other apps, no other site on the same registrable origin or on a subdomain that can set cookies for it. IndexedDB, the worker
and the CSP all assume the origin holds only this app. The sync worker lives on a different origin (`api.<owned-domain>`) and
is the only cross-origin `connect-src`.

**Build.** `VITE_SYNC_ORIGIN=https://api.<owned-domain> pnpm run build:release` (CI: repository variable `RP_WEB_SYNC_ORIGIN`,
workflow `.github/workflows/web.yml`). Output in `dist/`: `index.html` (CSP meta tag, SHA-384 `integrity` on every script and
stylesheet tag), `assets/*` (content-hashed names, immutable), `_headers`, and `build-manifest.json`. `publicDir` is off, so
every shipped file is a build output.

**Provenance.** `build-manifest.json` lists every file in `dist/` except itself with SHA-256 and size, plus the source commit,
sync origin, CSP and package version. It has no timestamp. CI verifies it against `dist/` and stores the manifest's own SHA-256
beside it. Before a release, compare the manifest hash from the reviewed commit's CI run with what the host serves
(`curl` each `path`, `sha256sum`, compare). Signed provenance (attestation of the artifact) is not added yet.

**Required response headers** on every response (the generated `dist/_headers` is the Cloudflare Workers Static Assets form;
copy the same names and values to any other host):

| Header | Value |
| --- | --- |
| `Content-Security-Policy` | the header policy above (from `_headers`; never hand-edited) |
| `Cross-Origin-Opener-Policy` | `same-origin` |
| `Cross-Origin-Embedder-Policy` | `require-corp`. Not needed for wasm memory (no threads, no `SharedArrayBuffer`); it makes the page cross-origin isolated and the app loads nothing cross-origin that it would break. Drop it only if a measured problem appears |
| `Cross-Origin-Resource-Policy` | `same-origin` |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `no-referrer` |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=(), payment=(), usb=(), clipboard-read=(self), clipboard-write=(self)` (open camera only for a deliberate QR pairing path) |
| `Strict-Transport-Security` | `max-age=63072000; includeSubDomains` |
| `X-Frame-Options` | `DENY` (older browsers; `frame-ancestors` is the real control) |
| `Cache-Control` | `no-cache` for HTML, `public, max-age=31536000, immutable` for `/assets/*` |

The `.wasm` must be served as `application/wasm`. No CDN feature that rewrites HTML or script (minify, injected analytics,
email obfuscation) may be on.

**Rollback.** Every release is a manifest plus its `dist/`. To roll back, redeploy the previous release's artifact (same
manifest, same hashes) from CI, not a rebuild; then run the manifest comparison above against the live origin. Hashed asset
names mean old and new assets never collide, and HTML is revalidated, so clients move on their next load. Keep at least the
previous two artifacts. The worker API must stay compatible with the previous web release, or the API is rolled back first.

**Session and CSRF model** (a rule the sync client, not yet wired, must keep). The web app has no cookies and no server session: `document.cookie` is never used, no request sets
`credentials: "include"`, and the vault origin sets none. A sync bearer token is obtained by the enroll or sign-in flow, held in
worker memory only (never `localStorage`, `sessionStorage`, IndexedDB or the URL), and lost on lock, page hide or worker
termination. Requests carry it in an `Authorization` header from script, which a cross-site page cannot cause the browser to
add, so classic CSRF has nothing to ride on. The sync worker must therefore accept bearer tokens only (no cookie
authentication), answer CORS with an explicit allow-list of this one origin, and never reflect `Origin`.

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

- The wasm package build is scripted but unrun, and its cross-target vectors are not run. Without `web/pkg` the build does not resolve `rp-wasm`. Lockfiles `web/pnpm-lock.yaml` and `web/wasm/Cargo.lock` do not exist yet.
- Sync client and transport: `sync_pull` and `sync_push` return `not_configured`; the cursor and pending-op stores exist
  but nothing writes them yet (W3-03 client, W3-02 worker). `export_encrypted`, import and conflict UI are not built.
- Enrollment and sign-in (W3-07): paired transfer, recovery, independent authenticator, PRF remembered browser, signed
  roster. The devices page is a stub. Today a vault can only be created fresh in the browser; there is no way to join an
  existing account.
- Fresh verification for export, high-risk reveal and enrollment; `totp` depends on the core exposing it.
- W3-09 tests: header tests against a live host, XSS, CSRF and session tests, browser matrix and KDF benchmarks, signed provenance (the manifest and headers are built, see Deployment).
- Brand tokens: `styles.css` holds fallbacks; `brand:sync` output is not imported yet.
