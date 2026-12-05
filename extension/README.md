# RightPass browser extension

MV3 extension for Chromium (Chrome, Edge) and Firefox. Work orders W2-06 (capture, save, update, fill) and W4-07 (lockdown while an agent drives the browser). It holds no key and no vault and runs no remote code. It talks only to the native messaging host `com.rightpass.vault` (crate `rightkit-vault-native-host`), which asks the engine. What a fill may do is decided by the engine and the host (the `rightkit-password-vault` origin rules); the extension only proposes an origin and refuses more, never less.

Read `docs/BROWSER_ISOLATION.md` first for what the extension protects and, as important, what it does not.

## Layout

| Path | What |
| --- | --- |
| `manifest.json` | The manifest, as built (file names are those of `dist/`) |
| `src/background.ts` | The service worker: host port, lockdown checks, fill, capture, save |
| `src/content.ts` | The content script (classic script, isolated world, top frame): submit capture, fill, lock banner |
| `src/popup.ts`, `popup.html`, `popup.css` | The user's gesture. Summaries only |
| `src/frames.ts` | Pure: origin proposal, fill-frame rule, frame-change guard, update proposal, capture limits |
| `src/lockdown.ts` | Pure: the lockdown state machine |
| `src/pending.ts` | Pure: the one in-memory pending capture store |
| `test/` | Plain TypeScript tests, no framework: `pnpm run test` (Node 24 strips the types) |
| `native-host-manifests/` | Samples for the host. Placeholders fail closed; the installer fills the path and the ids |
| `scripts/build.mjs` | Copies the manifest and popup into `dist/` and refuses a `dist/` that would not load |

`extension/` is its own pnpm workspace (`pnpm-workspace.yaml`) and is excluded from the root `tsconfig.json`, as `web/` is. **`extension/pnpm-lock.yaml` is not committed here: the integrator generates it** (`pnpm install` in `extension/`). The CI job `.github/workflows/extension.yml` fails until it exists. Commands: `pnpm run typecheck`, `pnpm run test`, `pnpm run build` (output `dist/`, the folder to load unpacked or to package).

## Rules as built

* **Content script.** `https://*/*`, top frame only (`all_frames: false`, re-checked in code), isolated world only (no `world` key; nothing is injected into the page's world), no `scripting` permission. It never reaches native messaging. It reports trusted `submit` events and fills when the background tells it to.
* **Fill starts only from the popup** (a user gesture). Never on load, never from a page, no auto-submit.
* **Where a fill goes.** The top frame, active, `https`, with a document id, agreeing with the tab. `checkFillFrame` also implements "a same-origin frame whose whole ancestor chain is the same origin", but the background offers only frame 0 to the host because host 0.1.0 refuses any other `frame_id`. A cross-origin frame, `about:blank`, `srcdoc`, an inactive or errored document, a missing document id: refused.
* **Frame-change defence.** Origin, tab, frame and document id come from `webNavigation.getFrame` and `tabs.get`, never from a message body. The target is read before the host is asked and read again after it answers, immediately before delivery. Any difference in tab, frame, document id or origin cancels the fill (`frameChanged`). The content script then checks `location.origin`, visibility, one visible password field and a same-origin form `action` once more. The message to the page names the document id (never a frame id beside it: Chromium refuses both).
* **Hidden, zero-size, transparent or overlaid fields** are never filled or read. No iframe is entered.
* **Nothing is persisted.** No `storage` permission, no `chrome.storage`, no web storage, no IndexedDB, no cookies (the policy test fails if any appears). The only secret held is one pending captured login in the worker's memory (`pending.ts`): bound to a tab and an origin, dropped after 2 minutes, on navigation to another origin, on tab close, on any lockdown or unconfirmed state, and when the host disconnects. If settings are ever added they go in `chrome.storage.local`, non-secret keys only, with the test extended to pin the allowed keys.
* **Save and update are two confirmations:** the popup, then the app. Nothing is written by the extension or host. An update is proposed only when exactly one offered login for the site has that exact user name.
* **CSP** `default-src 'none'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'`. No `externally_connectable`, no web-accessible resources, no host permissions beyond the content script match, `incognito: not_allowed`.

## Lockdown (W4-07)

While an agent session is active, the extension refuses every list, fill (which includes the reveal), capture and save, in the profile it is installed in, and shows a lock banner. It fails closed.

Protocol (extension, host, engine):

```text
extension -> host     {"v":1,"id":"<random>","method":"lockdown","params":{}}
host      -> engine   service "rightpass-browser", app "rp-browser", method "vault.browser.lockdown"   (engine: crates/engine/src/browser.rs)
engine    -> host     {"locked": bool, "agent_sessions": u32, "epoch": u64}
host      -> extension{"v":1,"id":...,"ok":true,"result":{"locked":false,"agent_sessions":0,"epoch":4}}
```

* The extension accepts exactly those three fields, with `locked` agreeing with `agent_sessions > 0`. Anything else is not a confirmation.
* The engine counts an agent-channel connection that completed `vault.agent.hello` (until it closes or the vault locks) and every `vault.agent.browser_login` call, for 15 minutes from the latest call per session id, whether or not the agent module accepted it. `epoch` changes whenever that set changes.
* **State machine** (`lockdown.ts`): `unconfirmed` (initial), `open`, `locked`. Only a well-formed `locked:false` reply makes `open`; a failure, a timeout, an error code, a host that does not know the method, a malformed reply or a lost host makes `unconfirmed`. A reply is stamped with the time its request was SENT, so an agent that starts while a request is in flight is not missed, and a late reply never overwrites a newer state. An `open` state permits an operation only within 2 seconds, and every operation takes its own fresh confirmation first; nothing is cached across operations.
* **Fill** is confirmed before the host is asked and again after it answers; the epoch must be unchanged and still `open`, or the secret is dropped. **Capture** is kept only after a fresh `open`; **save** needs a fresh `open`. Entering any state but `open` drops the pending capture.
* **Signals to the person.** Toolbar badge `LOCK` (confirmed agent session) or `!` (cannot confirm); the popup says which. The page banner is shown only for a confirmed agent session, so a person who is not running the app is not shown a banner on every page. The banner is a notice, not a boundary: a page can remove it; the refusal does not depend on it.
* The extension asks the engine twice a minute (`alarms`) so the badge and banner follow the engine while nobody clicks.

**Host change required.** Host 0.1.0 has no `lockdown` method: it answers `unknown_method`, and this extension then stays in `unconfirmed` and fills nothing. That is the fail-closed behaviour, and it means the extension does not work end to end until the host adds the method. The host change is small: dispatch `lockdown` (no params) to a second upstream (service `rightpass-browser`, app `rp-browser`, the single method `vault.browser.lockdown`), return the three fields unchanged, and map any upstream error to an error code (never to `locked:false`). The constants are in `crates/protocol/src/lib.rs` (`BROWSER_*`). The engine admits only a caller signed by the RightPass identity AND running the executable `rightkit-vault-native-host` beside the engine.

Also not wired yet, and not part of this change: the vault broker has no `rp-extension` app label serving `vault.matches`, `vault.reveal` and `vault.capture` (host 0.1.0 README, "Limits"). Until it does, `matches`, `fill` and `capture` fail with `engine_refused` and nothing fills.

## Tests

Run without a browser (`pnpm run test`):

* `frames.test.ts`: origin proposal (https only, no userinfo, no IP literal, look-alikes differ), the fill-frame rule (top, same-origin chain, cross-origin frame or ancestor, `about:blank`, inactive, errored, no document id, other tab), the frame-change guard, tab and top agreement, update proposal, capture limits.
* `lockdown.test.ts`: strict reply parsing, the state machine (initial refuses, fail closed on every failure kind, late replies, send-time stamping, freshness, clock going backwards, before/after epoch).
* `pending.test.ts`: TTL, origin binding, tab binding, navigation, purge.
* `policy.test.ts`: static checks over the manifest and sources (permissions, CSP, isolated world, no persistence, no dynamic code, no network from the extension, the lockdown check ahead of every vault call, fill checked before and after the host, frame re-read before delivery).

The engine side has its own unit tests in `crates/engine/src/browser.rs` (sessions, leases, epoch, lock).

**Browser tests still needed** (a real Chromium and a real Firefox, with a test native host or a stub port; none has been run):

1. *Frame change.* (a) Navigate the tab, same origin, during the host call (delay the stub reply): nothing is filled. (b) Navigate to another origin during the call: nothing is filled. (c) Replace the document (`location.reload()` from the page) during the call: nothing is filled. (d) Switch tab or window during the call: `focus_changed`. (e) bfcache and prerender: a document that is not `active` is refused.
2. *Injection.* A hostile page that: (a) puts a visible decoy and a hidden real password field; (b) overlays the field with a transparent element; (c) names a form control `action`; (d) posts to another origin; (e) embeds a cross-origin iframe with a password field; (f) dispatches synthetic `submit` events (no capture, `isTrusted`); (g) overrides `HTMLInputElement.prototype.value` and `Event`, `MutationObserver`, `postMessage` listeners in its own world (the content script's world is separate, and the page must not read the secret before the fill event); (h) sends `window.postMessage` and `runtime.sendMessage` lookalikes (ignored: pages cannot reach the listener, and senders are checked); (i) has a CSP that blocks inline style (the banner uses the style object only).
3. *Lockdown.* With the stub host: reply `locked:true` (banner, `LOCK`, popup refuses, submit is not kept, an existing pending capture is dropped); reply `unknown_method`, a timeout, a malformed reply, a closed port (all refuse); an agent session that starts between the pre-fill and post-fill checks (the secret is not delivered); recovery after the agent ends.
4. *Persistence.* After a capture and a fill, inspect the profile directory and `chrome.storage` for the synthetic secret (none).
5. *Service worker.* Kill the worker between capture and save: the capture is gone and save says `nothing_to_save`.
6. *Manifest.* Load unpacked in both browsers: no manifest warnings beyond the known `service_worker` and `scripts` pair; the Chromium host manifest with the real extension id, the Firefox one with `rightpass@rightpass.example`.

## Known limits and decisions to review

* `https://*/*` content script means the broad "read site data" install prompt. The alternative is capture off and `activeTab` injection on the fill gesture only.
* One manifest carries both `service_worker` (Chromium) and `scripts` (Firefox); Chromium warns about `browser_specific_settings`. Split into two manifests at packaging if the stores object.
* Forms submitted by script without a `submit` event are not captured.
* Safari needs a Safari web extension inside the macOS app, with its own native messaging to the app. Not built here.
* Page JS can observe the `input` events and read the value once filled; that is inherent to every filler.
* `@types` for the extension API are not used: `src/env.d.ts` declares the slice that is used.
* Lockdown counts every agent the engine can see, not only those that drive a browser (the engine cannot tell which do). An agent that connects, for example an MCP client, locks the extension while its connection is open. The narrower rule (count only `browser_login` leases) leaves a browser-driving agent that never calls it undetected. This is a decision for the owner; see `docs/BROWSER_ISOLATION.md`.
