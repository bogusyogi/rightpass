# RightPass for Android: Credential Manager provider and Autofill service (W2-05)

Status: **written without a toolchain.** Nothing here has been compiled, linted, packaged, installed or run: no `cargo`, no
Gradle, no emulator, no device. Every Android API name below is from the author's knowledge of androidx and the framework,
and each Kotlin file marks the names it is least sure of with `API NAME TO CONFIRM`. The test matrix at the end is the work
this order still owes before it can be called done.

Requirement (`docs/pack-v2/05_Implementation.md`, W2-05): "Credential Manager and Autofill service, verified calling app,
physical-device and OEM tests."

## What it is

```
 Chrome / Samsung Internet / any app
        |  Credential Manager (Android 14+)            |  Autofill framework (Android 8+)
        v                                              v
 RightPassCredentialProviderService               RightPassAutofillService
   get    -> one "Unlock RightPass" action          fill -> one authenticated "RightPass" dataset
   create -> one "Save to RightPass" entry         save -> confirm dialog (SaveLoginActivity)
        |                                              |
        v                                              v
 UnlockActivity -> GetCredentialActivity           AutofillAuthActivity
 CreateCredentialActivity                                |
        |   BiometricPrompt + Keystore key (auth per use, strong biometric, StrongBox first)
        |   releases the 32-byte root key for this one call
        v
 NativeVault (JNI, 8 functions)  ->  crates/android-ffi  ->  rightkit-passkeys, rightkit-password-vault
                                                 |
                                       <files>/vault/vault.rkpv   (the engine's file name and passkey item layout)
```

* **Rust holds every decision; Kotlin passes facts.** Who is calling, whether an origin is believed, whether an app is bound
  to a relying party, what may be offered and what is signed are all in `crates/android-ffi` and, for passkeys, again in
  `rightkit-passkeys`. Kotlin collects what the OS verified and runs the prompts.
* **No resident state.** Each native call opens the vault file, unlocks it with the root key it was handed, works, persists
  what changed, and drops everything. There is no unlocked singleton, no key cache and no handle across the boundary.
* **Auth per use.** The root key is wrapped by an AES-GCM key in the Android Keystore that needs a strong biometric for
  every use (`DeviceUnlockKey`). A get request therefore prompts twice (once to list, once to sign); see "Decisions".
* **No accessibility service** is declared or used (gate A6). `verifyNoAccessibilityService` in `app/build.gradle.kts`
  fails the build if the manifest ever declares one.

## Layout

| Path | What |
| --- | --- |
| `settings.gradle.kts`, `build.gradle.kts`, `gradle.properties` | Gradle root. Includes `:app` and the `:rightkit-android` module from the pinned crate. |
| `app/build.gradle.kts` | The app module, the pins, and the two gate tasks (accessibility, placeholder allowlist). |
| `app/src/main/AndroidManifest.xml` | The provider service (`BIND_CREDENTIAL_PROVIDER_SERVICE`), the Autofill service (`BIND_AUTOFILL_SERVICE`), five unexported activities, `INTERNET` and `USE_BIOMETRIC` only. |
| `app/src/main/res/xml/provider.xml` | Provider capabilities: `androidx.credentials.TYPE_PUBLIC_KEY_CREDENTIAL`, `android.credentials.TYPE_PASSWORD_CREDENTIAL`. |
| `app/src/main/res/xml/{backup_rules,data_extraction_rules}.xml` | Keeps the device-unlock blob and the Keystore-backed store out of backup and device transfer. |
| `app/src/main/assets/privileged_browsers.json` | **Placeholder** (`{"apps": []}`) for the privileged-browser allowlist. Fetch before a release (below). |
| `app/src/main/kotlin/.../provider/` | `RightPassCredentialProviderService`, `UnlockActivity`, `GetCredentialActivity`, `CreateCredentialActivity`, `CallerPreparation`. |
| `app/src/main/kotlin/.../autofill/` | `RightPassAutofillService`, `FormParser`, `AutofillAuthActivity`, `SaveLoginActivity`, `PendingSave`. |
| `app/src/main/kotlin/.../` | `RightPassApplication`, `NativeVault` (the JNI object), `CallerFacts`, `AssetLinks` (and `PrivilegedAllowlist`), `DeviceUnlockKey`, `PromptActivity`. |
| `../crates/android-ffi` | The Rust half. Library `rightpass_android_ffi`, a `cdylib` plus `rlib`. |

## Reuse of rightkit-android

The JNI context capture, the app-private paths and the Keystore bridge for `rightkit-credentials` come from `rightkit-android`
(capability `android-bridge`); this work order writes none of that. `RightPassApplication` calls
`RightKit.init(this, libraryName = "rightpass_android_ffi")`; `crates/android-ffi` re-exports the bridge's
`Java_com_orthiclabs_rightkit_android_RightKitNative_nativeInit` so the one `.so` carries both, and reads the files directory
from `rightkit_android::handle()`. What `rightkit-android` does **not** give is an auth-per-use key (its Keystore key needs
no user authentication so background callers never prompt), which is why `DeviceUnlockKey` is this app's own.

Version note: the work order names `rightkit-android` 0.2.0 and `Cargo.toml` pins `=0.2.0`. The source tree at
`D:\Claude\rightkit` is at 0.3.5. 0.2.0 takes `rightkit-credentials` 0.2.1, so the lockfile will carry a second copy next to
the 0.5.12 the engine uses. Bumping is the integration owner's call; the surface used here (`handle`, `ContextHandle::paths`,
`jni_entry`, `RightKit.init(libraryName)`) is the same in 0.2.0 and 0.3.5.

## The JNI surface (`crates/android-ffi/src/jni_boundary.rs`)

Kotlin object `com.orthiclabs.rightpass.android.NativeVault`, symbols `Java_com_orthiclabs_rightpass_android_NativeVault_*`.
Every function returns a JSON string (`{"ok":true,...}` or `{"ok":false,"error":<code>,"detail":<fixed text>}`) or `null` if
the native side itself failed; none throws. Errors carry a code and a fixed detail naming a rule, never a value.

| Function | Root key | Does |
| --- | --- | --- |
| `nativeRelyingParty(purpose, requestJson)` | no | The relying party a WebAuthn request names, so Kotlin knows whose assetlinks to fetch. |
| `nativeDecideAppBinding(assetLinksJson, package, certSha256Hex)` | no | Whether the assetlinks text binds that package and certificate (the matcher's `decide_app`). Used to refuse before a prompt. |
| `nativeListPasskeys(rootKey, callerJson, requestJson)` | yes | The passkeys that may answer a get request (identities only: id, user name, display name). |
| `nativeCreatePasskey(rootKey, callerJson, requestJson, userProof)` | yes | Create, store, then return the `RegistrationResponseJSON`. |
| `nativeGetAssertion(rootKey, callerJson, requestJson, credentialId, userProof)` | yes | Sign; return the `AuthenticationResponseJSON`. |
| `nativeListLogins(rootKey, targetJson)` | yes | Logins that may be offered to a page or an app (identities only). |
| `nativeRevealLogin(rootKey, itemId, targetJson)` | yes | The one secret read: a login's username and password, after the target is decided again. |
| `nativeSaveLogin(rootKey, targetJson, title, username, password)` | yes | Save a new login (never an overwrite). |

`userProof` must be `2` (verification) for create and sign; anything else is refused before the vault file is opened. The root
key is copied into a zeroizing buffer in Rust and wiped when the call returns; Kotlin wipes its array. A revealed password
crosses as a Java `String`, which cannot be wiped (a limit of JNI and of the Autofill framework).

Unsafe code: the workspace says `unsafe_code = "forbid"`, which cannot be lifted for one module, and `#[no_mangle]` counts as
unsafe. So `crates/android-ffi` has a lint table of its own (the workspace's minus that line, plus `indexing_slicing`, as
`crates/win-passkey` does), every module file but `jni_boundary.rs` opens with `#![forbid(unsafe_code)]`, and
`jni_boundary.rs` contains **no `unsafe` block**: jni 0.22's `EnvUnowned::with_env` is the safe way to write a native method and
catches a panic instead of unwinding into the JVM. The workspace `[profile.release] panic = "unwind"` is therefore required.

## Verified calling app (the part where a mistake looks right)

Collected by Kotlin (`CallerFacts`), decided by Rust (`caller.rs`, `assetlinks.rs`, `logins.rs`), decided again by the passkey
core before any key is read.

| Caller | Believed as | How |
| --- | --- | --- |
| A privileged browser (Chrome, Samsung Internet) | Its web origin and the client data hash it supplied | `CallingAppInfo.getOrigin(allowlist)` returns an origin only for a package and signing certificate on the allowlist. The core then runs the origin, relying-party and public-suffix rules. |
| Any other app | Package name plus exactly one signing certificate SHA-256 | The relying party's `https://<rp id>/.well-known/assetlinks.json` (relation `delegate_permission/common.get_login_creds`, namespace `android_app`) must list both, compared by the matcher's `decide_app` (package case-sensitive, certificate exact). Rust builds `clientDataJSON` with `origin = android:apk-key-hash:<base64url SHA-256 of the certificate>` and `androidPackageName`. |

Rules that a wrong implementation would still pass ordinary tests under (each has a Rust unit test in `caller.rs` or `logins.rs`):

1. A privileged origin without a client data hash is refused when signing or creating (a listing, which has no hash by
   construction, is allowed and signs nothing).
2. A client data hash from a caller that is **not** privileged is refused: it would let an app make this provider sign over
   client data naming any origin.
3. More than one signing certificate is refused, not "any of them". The signing-certificate history (rotation) is never read.
   A rotated key is listed by the relying party as a second fingerprint, which the matcher handles ("android certificate
   rotation lists both").
4. The assetlinks file is fetched only for a lower-case ASCII host, over https, with no redirect, a 5 s timeout, a 256 KiB cap,
   and is only read by Rust, which skips anything not exactly the documented shape. `include` statements are not followed.
5. For Autofill, the page an app reports (`ViewNode.getWebDomain`) is **a claim by the app**. Rust believes it only if that app
   (package plus signing certificate, read from `PackageManager`) is on the privileged-browser allowlist, and only for an
   `https` scheme. An empty allowlist trusts no browser, so a browser then fills nothing: the safe direction.
6. A native-app login matches only an item that lists that package and certificate in its `app_bindings` field.
7. Nothing is signed, created or revealed without `userProof = 2`, and a refused caller never causes the vault file to be read.

`rightkit_password_vault::corpus_check()` runs inside the Rust test suite, so a registry bump that breaks the matcher fails here.

## Build

None of this has been run. Prerequisites a person installs once (the rightkit-android scripts check them):
JDK 17, Android SDK platform 35 and build-tools 35.0.0, NDK `27.2.12479018`, `rustup target add aarch64-linux-android
x86_64-linux-android`, `cargo install cargo-ndk --version 3.5.4 --locked`. `TOOLCHAIN.md` and `scripts/bootstrap-android.*` in
the `rightkit-android` crate list the pins; they are the same pins used in `app/build.gradle.kts` and `settings.gradle.kts`.

1. **Native libraries**, from the repository root (run `cargo` through the owner's gate wrapper where one applies). One
   build output: the root `[profile.release]`.

   ```sh
   cargo ndk -t arm64-v8a -t x86_64 --platform 28 -o android/app/src/main/jniLibs build --release -p rightpass-android-ffi
   ```

   This writes `android/app/src/main/jniLibs/<abi>/librightpass_android_ffi.so` (git-ignored). Add `Cargo.lock` entries first:
   the new crate and `rightkit-android` are not in the lockfile yet (integration owner).
2. **The rightkit-android Gradle module.** Settings need the crate's `android/` directory. From the pinned source:

   ```sh
   RK_ANDROID_DIR="$(cargo metadata --format-version 1 --locked \
     | python -c "import json,sys,os;m=json.load(sys.stdin);print(os.path.join(os.path.dirname(next(p['manifest_path'] for p in m['packages'] if p['name']=='rightkit-android')),'android'))")"
   ```
3. **Gradle** (the wrapper is not committed; AGP 8.7.3 needs Gradle 8.9 or newer):

   ```sh
   cd android
   gradle wrapper --gradle-version 8.9      # once
   ./gradlew -Prightkit.android.dir="$RK_ANDROID_DIR" :app:assembleDebug
   ```

   `gradle.properties` already sets `rightkit.skipNativeCheck=true` (the module would otherwise look for its own `.so`).

### Pins that are guesses

`androidx.credentials:credentials:1.5.0`, `androidx.biometric:biometric:1.1.0`, `androidx.appcompat:appcompat:1.7.0`, AGP
8.7.3, Kotlin 2.0.21, compileSdk and targetSdk 35, minSdk 28. The provider guide's current artifact version may be newer;
bump it and re-read each `API NAME TO CONFIRM`. minSdk 28 is the floor of the rightkit-android module, not a choice made here.

## Signing

* **Debug**: the default debug keystore. The debug certificate's SHA-256 is what a test relying party's assetlinks must list
  for a debug build of a test app (`apksigner verify --print-certs app-debug.apk`). RightPass's own debug build is not a
  caller of itself.
* **Release**: signed by the release pipeline (W5-02), never in this repository (`*.jks`, `*.keystore` and
  `keystore.properties` are git-ignored). Use Play App Signing with an upload key, or the pipeline's own key; either way the
  **signing certificate** (not the upload key) is what third parties pin, and rotation must be planned with them.
* **The privileged-browser allowlist is a release input.** `verifyPrivilegedAllowlist` fails every release build while
  `privileged_browsers.json` is still the placeholder. Fetch Google's published list (the URL below is from the Credential
  Manager provider guide, from memory: confirm it), pin the SHA-256 of what was fetched in the release record, and commit it:

  ```sh
  curl --fail --proto '=https' --tlsv1.2 -o android/app/src/main/assets/privileged_browsers.json \
    https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json
  sha256sum android/app/src/main/assets/privileged_browsers.json
  ```

  Rust reads `{"apps":[{"type":"android","info":{"package_name":...,"signatures":[{"build":"release",
  "cert_fingerprint_sha256":"AA:BB:..."}]}}]}` for Autofill and only believes `build = "release"` signatures. The same text is
  passed unchanged to `CallingAppInfo.getOrigin`. The format is from memory; if the published file differs, `assetlinks.rs`
  (`privileged_browsers`) is the one place to change, with a test.
* **Digital Asset Links for RightPass's own relying parties** are a server matter (the Worker origin and the web vault), not
  an app one: no RightPass site needs to list this app unless the web vault ever hands credentials to it by origin.

## Decisions and seams this order leaves open

* **Enrolment of device unlock.** `DeviceUnlockKey.enroll(activity, rootKey, ...)` exists but nothing calls it: the main app
  (W1-05) unlocks the vault with the password and Secret Key, exports the root key (`Vault::export_root_key`, feature
  `root-key`) and calls it. Until then every service answers "not set up" (a toast and a refusal). Enrolment, re-enrolment
  after `KeyPermanentlyInvalidatedException`, and "turn off device unlock" are that order's screens.
* **Two prompts per get.** The unlock that lists is a different `BiometricPrompt` from the one that signs, because a listing
  proves nothing about the choice made afterwards and UV must be per use. Accepting the first prompt as the proof for a
  signature within a short window would remove one prompt; that is a product tradeoff (D.7: "sensitive operations need fresh
  verification per use") left to the owner.
* **Locked listing.** The service lists nothing without a prompt, so the chooser always shows "Unlock RightPass" first, even
  for a site RightPass has nothing for. A non-secret identity index readable while locked (as iOS's identity store is) would
  remove that; it keeps site and user names in a file readable without a prompt. Not decided here.
* **`app_bindings` item field** (`android:<package>:<64 hex>` per line, other platforms' lines ignored) is the convention this
  code invented for "which apps may an item fill into". The item model (`02_Architecture.md` section E, `app_bindings` in
  `core-types.rs`) has no format for it yet. The desktop and Apple clients must read the same one.
* **Vault convention copied.** `store.rs` copies the engine's passkey item layout (kind `passkey`, fields `rp_id` and
  `credential_id`, secret `passkey_record`, the reserved agent collection name) from `crates/engine/src/passkey.rs` because it
  is behind the engine binary. A shared home for it is wanted; until then a change in one is a change in the other.
* **Concurrent writers.** One lock per process serialises the services and activities. If the main app's sync ever runs in a
  second Android process, two processes could write `vault.rkpv` at once; the vault crate has no cross-process lock.
* **New passkeys are backup eligible** (BE=1, BS=0, counter 0), as the engine does. A device-bound mode is a product decision.
* **Not supported yet:** passkey extensions (PRF, largeBlob), RS256 and other algorithms (ES256 only, as the core), compat-mode
  browsers for Autofill, `DAL include` statements, a settings activity for Autofill, inline suggestions, remote entries
  (cross-device), TOTP codes, the brand icon.

## Unverified: what needs a device, signing, or a build

Needs a physical device (emulators cannot prove these): StrongBox and TEE key behaviour, `setInvalidatedByBiometricEnrollment`,
the strong-biometric prompt with a `CryptoObject` on every OEM, Credential Manager entry rendering and the account selector,
PendingIntents to unexported activities, `getOrigin` for Chrome and Samsung Internet against the real allowlist, the Autofill
dropdown and dataset authentication in Chrome and in native apps, OEM behaviour (below).

Needs signing: a release-signed build for the real certificate digest; a test app signed with a known key and a test relying
party serving its assetlinks, for the app-binding tests.

Needs a build: all of it. Specific risks, most likely first:

1. Kotlin API names for the provider (`PendingIntentHandler.*`, entry builders, `CallingAppInfo.getOrigin` and `signingInfo`).
2. jni 0.22.4 call shapes in `jni_boundary.rs` (`EnvUnowned::with_env`, `JByteArray` as a native argument, `JObject::from(JString)`,
   returning `JObject`), read from the crate source, never compiled; and the `pub use` of the bridge's `nativeInit` keeping its
   symbol in this `.so` (rightkit-android's README lists the same doubt).
3. The `rightkit-passkeys`, `rightkit-password-vault` and `rightkit-android` APIs as read from source, with the `root-key`
   feature of the vault crate enabled together with `rightkit-android` 0.2.0's older `rightkit-credentials`.
4. Gradle: plugin pins, the dependency lock of the included module, and `-Prightkit.android.dir`.

## Test matrix

Run on **physical devices**. The three OEM rows are the minimum; add more as they are found to differ. Record device, OS build,
RightPass build and result for each cell; a pass on an emulator counts for nothing here.

| Row | Device and OS | Why it is in the matrix |
| --- | --- | --- |
| Pixel | A Pixel on the current stable Android (15 or 16) and one on Android 14 | The reference Credential Manager and Autofill implementation; Android 14 is the floor of D14. |
| Samsung | A Galaxy on One UI 6 or 7 | Samsung ships its own provider and Samsung Pass, picks a preferred service on its own, and has its own Autofill settings; Samsung Internet is a privileged browser. |
| Third OEM | A Xiaomi (HyperOS), OnePlus or Oppo (ColorOS/OxygenOS) | Aggressive background process limits, a different settings path for the provider, and biometric prompt differences. Pick the one the target market uses. |
| Older API | Any device on Android 9 to 13 (a Pixel or a Samsung) | Autofill only (D14: password-only Autofill on older Android); no Credential Manager. |
| Low-end | One low-to-mid-range device (05_Implementation, performance baselines) | Cold-start time of the service and the prompt. |

Browsers on each row: **Chrome** (stable) and **Samsung Internet** (privileged: passkeys through Credential Manager; passwords
through Autofill or Credential Manager), plus Firefox and one Chromium variant (Brave or Edge) for Autofill behaviour. Native
test app: a small app signed with a known test key calling `CredentialManager` for a passkey and a password against a test
relying party that serves an assetlinks file listing that app's certificate.

### Functional (every row)

1. Turn the provider on (Settings > Passwords, passkeys & accounts) and the Autofill service; the person does this, no program
   can.
2. Create a passkey from `webauthn.io` in Chrome and in Samsung Internet; sign in with it; sign in again after force-stop and
   after a reboot (cold start with no main app).
3. Create and use a passkey from the native test app (app binding, `android:apk-key-hash` origin accepted by the test relying
   party).
4. Discoverable list, and an `allowCredentials` list with one match, none and only unsupported types (must list nothing, never
   "any").
5. Password: save from a web form through Autofill and through Credential Manager, fill it back, choose among several logins.
6. Locked at cold start; vault not enrolled (clean message, no crash); cancel at every prompt (the relying party sees a
   cancellation, not a hang).
7. Enrolment reset: add a fingerprint or face, then try again (the key is invalidated, the blob retired, password and Secret Key
   are the way back); remove all biometrics; change the screen lock; reinstall the app (the Keystore key does not survive, the
   blob must not be restored: check backup exclusion with `adb shell bmgr`); device-to-device transfer; work profile.
8. Process death between the unlock and the signature (kill the app at each step); two requests at once; the screen turned off at
   the prompt.
9. The signature verifies at the relying party (WebAuthn conformance with FIDO tools, not a self-made check), and a synced
   credential reports counter 0 with BE=1.
10. No accessibility service in the installed APK (`aapt2 dump xmltree`); no cleartext traffic; `INTERNET` used only for assetlinks
    (check with a proxy on a test relying party).

### App-binding negative tests (from the phishing corpus)

Each must end with **no RightPass entry for the caller, or a refusal, and no biometric prompt that ends in a signature**. The
Rust unit tests prove the logic; these prove the OS facts are the ones Rust was given. The "corpus case" is the name in
`rightkit_password_vault::APP_CORPUS` and `RP_CORPUS` (`corpus_check()` runs them on every Rust test run).

| Case | Corpus case | Setup on device | Expected |
| --- | --- | --- | --- |
| Repackaged app | "android other certificate" | The test app re-signed with a second key; the relying party lists only the first | Refused at list and at sign. |
| Look-alike package | "android other package" | `com.example.app2` signed with the listed key; the relying party lists `com.example.app` | Refused. |
| Package case | "android package is case-sensitive" | `com.Example.app` with the listed key | Refused. |
| Wrong site | "unrelated rp id" | The listed app asks for a different relying party that does not list it | Refused. |
| Not listed at all | "empty saved list never fills" | A relying party with no assetlinks, with `404`, and with `{}` | Refused. |
| Redirected assetlinks | (fetch rules) | The relying party redirects `/.well-known/assetlinks.json` with a 301 | Refused (no redirect is followed). |
| Plain-http assetlinks | "http origin" | assetlinks only on `http://`, and a relying party id with a port or a path | Refused; no fetch. |
| Two signers | (rule 3) | A test app co-signed by two keys, one of them listed | Refused. |
| Rotation | "android certificate rotation lists both" | An app signed with the new key after rotation; the relying party lists old and new | **Accepted** (the one positive case; the old key alone, on a re-signed older build, is the negative one if the file lists only the new). |
| Privileged browser, look-alike origin | "origin is a suffix trick", "rp id ends the origin host without a dot" | A page on `example.com.evil.test` asking for rp id `example.com` (Chrome and Samsung Internet) | Refused: no entry, and no assertion. |
| Browser, sibling or parent | "rp id is a sibling", "rp id is a child of the origin host" | The same with sibling and child relying-party ids | Refused. |
| Public suffix | "tld as rp id", "multi-label public suffix", "private-section public suffix" | A page asking for rp id `com`, `co.uk` or `github.io` | Refused. |
| IP and http | "ip origin", "ip rp id", "http origin" | A page on a bare IP, and on plain http | Refused. |
| Homograph | "mixed-script origin", "idn rp id" | A mixed-script look-alike of a saved site (Cyrillic `a`), and the punycode form | Refused. |
| Port and downgrade | web corpus | A saved `https://example.com` against `:8443` and `http://` for Autofill | No dataset content (Autofill) and no passkey entry. |
| Unprivileged claims a domain | (rule 5) | A test app that sets `webDomain` to a saved site in its own view structure and shows a password field | Autofill offers the dataset; after unlock the chooser lists **nothing**, and no value is filled. |
| Hash from an unprivileged app | (rule 2) | An instrumented provider test passing a `clientDataHash` with no privileged origin (a normal app cannot, so this is a unit-level test on the device build) | Refused. |
| Placeholder allowlist | (rule 5) | A build with the placeholder `privileged_browsers.json` | Chrome and Samsung Internet are refused for passkeys and fill nothing: confirms the safe failure and that the release gate is needed. |

### Reporting

For each device row: the OS build, whether Credential Manager showed the provider, which browser, which cell failed, the
`adb logcat` lines under tag `RightPass` (they carry codes and fixed details, never a value) and the screenshot of the account
selector. Anything that differs between OEMs goes into a "known OEM differences" table here, with the workaround.
