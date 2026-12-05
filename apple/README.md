# RightPass for Apple: AutoFill credential provider (W2-04)

macOS 14+ and iOS 17+. A cold app extension fills passwords and passkeys with native verification, and the host app keeps the
system identity store in step with the vault.

**Nothing here has been built or run.** It was written without Xcode, a Swift toolchain or a device. The Swift is in an
Xcode-free SwiftPM package (`Package.swift`); the app and extension themselves are Xcode targets you create from the templates.
Every Apple API name below is listed with how sure I am of it; where I was not sure, there is a marked seam instead of a guess.

## Layout

| Path | What |
| --- | --- |
| `../crates/apple-ffi` | Rust static library: the minimal C ABI the iOS path links (workspace member `rightpass-apple-ffi`) |
| `Sources/CRightPassApple` | The C header of that ABI (`rightpass_apple.h`), written by hand; SwiftPM C target |
| `Sources/RightPassProviderCore` | Platform-neutral Swift (Foundation, CryptoKit): models, identity-store sync plan, native verification of every answer, the engine passkey backend, the attestation object, configuration |
| `Sources/RightPassAppleGlue` | Apple-framework code: Keychain through RightKitSwift, LocalAuthentication, `ASCredentialIdentityStore`, the C ABI wrapper, the shared `ASCredentialProviderViewController`, host enrolment and sync |
| `Extension/Shared` | The extension's principal class (one file, both platforms) |
| `Extension/iOS`, `Extension/macOS` | `Info.plist` and entitlement templates for the extension targets |
| `App/iOS`, `App/macOS` | Entitlement templates (and an Info.plist fragment) for the host app targets |
| `Tests/RightPassProviderCoreTests` | XCTest for everything in `RightPassProviderCore` (synthetic data) |

## Design

### Why two paths, and why the vault copy exists at all

An app extension is launched by the system, cold, in its own process, for one request. On iOS there is no engine, and no other
process of ours is running. A fill needs the person verified, a key, the vault and a decision, inside a memory limit of a few
tens of megabytes. So:

* **iOS (and the fallback on macOS): the vault copy.** The host app writes the sealed vault file (`Vault::to_bytes`, ciphertext
  only) into the App Group container and keeps the Account Root Key (`Vault::export_root_key`) in the Keychain behind biometry.
  The extension reads the key (that read verifies the person, now, with a fresh `LAContext` that cannot reuse an earlier check),
  passes it to the Rust static library, which opens the file and answers. Every call opens the vault, does one thing and closes
  it. **No password KDF runs in the extension**: Argon2id would exceed the memory limit, which is why the key is the unwrapped
  *root* key and not the password plus Secret Key; the app does the Argon2id once, at unlock.
* **macOS: the engine first.** The engine already holds the unlocked vault and the keys; asking it means no second copy of
  the key is needed for that request, and a new passkey is written by the vault's one writer. The extension verifies the person
  (Touch ID or the account password), then calls the same `rightpass-passkey` service the Windows provider uses
  (`vault.passkey.status`, `.get`, `.create`), and checks every answer itself before releasing it. When the engine is not
  running or is locked, the request falls to the vault copy, so the extension still works cold on a Mac. A refusal is never
  retried on the other path (`FallbackBackend`).
* **One writer.** The vault copy is read-only for the extension and the C ABI never writes the file; the app writes it
  atomically. So a passkey is *created* only where the writer is: on a Mac through the engine; on iOS the extension answers
  "open RightPass" (`registrationOnThisPath`). A second writer would lose updates to a stale copy. For the same reason a
  device-bound passkey (signature counter must be stored) is refused by the vault copy; RightPass creates synced passkeys
  (backup eligible, counter always 0), which is what the vault copy can sign.

### What happens on a fill

1. The system calls `prepareInterfaceToProvideCredential(for:)`. (`provideCredentialWithoutUserInteraction(for:)` always answers
   `userInteractionRequired`: a fill needs a fresh biometric, which needs UI.)
2. The backend verifies the person: iOS vault copy, the biometric read of the root key; macOS engine, `LocalAuthenticationVerifier`.
   Nothing is prompted when there is nothing to open (no vault copy, no key: "open RightPass").
3. **Native verification in Rust** (`crates/apple-ffi/src/session.rs`):
   * password: the item is a login, not in the reserved agent collection, its saved origins contain the requested service
     **exactly** (`rightkit-password-vault` `fills_on`: https only, no subdomain, suffix or registrable-domain match), and its
     user name equals the identity's. Otherwise nothing is released.
   * passkey: `rightkit-passkeys` validates the relying party (syntax, no IP, no single label, no public suffix), compares it
     with the credential's own, and sets UP and UV only from the proof; the C ABI refuses unless `user_verified == 1`, which the
     Swift side passes only after the biometric read in that same call.
4. **Native verification in Swift** (`VerifiedBackend`, wraps every backend; the controller holds nothing else): the authenticator
   data must bind to the relying party the system named (SHA-256 of the RP ID), report UP and UV, and carry credential data
   exactly for a creation; the credential and user handle must be the ones chosen; the signature must be DER ECDSA. A wrong
   answer that looks right is a refusal. Same rules as the Windows provider's `check_auth_data`.
5. Only then `completeRequest` / `completeAssertionRequest` / `completeRegistrationRequest`.

### Identity-store sync (`IdentitySync.swift`, `ProviderSyncHost.swift`)

The host calls `ProviderSyncHost` when the vault unlocks, saves, deletes or syncs: it refreshes the vault copy and the Keychain
key, then **replaces** the whole `ASCredentialIdentityStore` content with the current listing (atomic; no diff state). Rules:

* source unreadable: the store is left alone (stale entries fail closed at fill, because the vault refuses an unknown record);
* extension switched off in Settings: nothing is written;
* sign-out, vault removal, invalidated root key: **clear** (and a failed clear is reported, not swallowed);
* lock: clears only under `IdentityClearPolicy.onEveryLock`. Default keeps them: on iOS every fill carries its own biometric
  check and the app is "locked" almost always, so clearing on lock would empty the QuickType bar. The store holds names,
  domains, relying parties, credential ids and user handles; never a password or a private key. Choose `onEveryLock` if account
  names must not be visible to the system while locked;
* a passkey the vault copy cannot sign (device-bound) is not offered;
* the extension removes an identity it found stale (`credentialIdentityNotFound`).

## Build steps (not run)

1. Rust static library. From the repository root:
   * `rustup target add aarch64-apple-ios aarch64-apple-ios-sim aarch64-apple-darwin x86_64-apple-darwin`
   * build `-p rightpass-apple-ffi --release` for each target (`--target aarch64-apple-ios` for devices,
     `aarch64-apple-ios-sim` for the simulator, `*-apple-darwin` for the Mac extension). Output:
     `target/<triple>/release/librightpass_apple_ffi.a`.
   * Combine into an XCFramework: `xcodebuild -create-xcframework -library <ios .a> -headers apple/Sources/CRightPassApple/include
     -library <sim .a> -headers ... -output RightPassFFI.xcframework`, or add each `.a` per configuration with *Library Search
     Paths* and `-lrightpass_apple_ffi` in *Other Linker Flags*.
   * The workspace's `Cargo.lock` must be refreshed first: `rightkit-passkeys 0.2.0` and `psl` are new to the lock for this crate.
2. Swift package: edit the `RightKitSwift` dependency in `Package.swift` (placeholder path), then `swift build` / `swift test`
   on a Mac (`RightPassProviderCore` and its tests need no framework beyond Foundation and CryptoKit).
3. Xcode targets (create by hand, then use the templates):
   * iOS app, macOS app (the Tauri shell is the macOS host; see "Decisions"), iOS AutoFill extension (*Credential Provider
     Extension* template), macOS AutoFill extension.
   * Add `RightPassAppleGlue` and the XCFramework to both extensions and to the apps that call `ProviderSyncHost`.
   * Principal class: `Extension/Shared/CredentialProviderViewController.swift` in both extension targets.
   * Info.plist and entitlements: copy from `Extension/<platform>` and `App/<platform>`; replace every placeholder (`TEAMID1234`,
     `com.example.rightpass`, `group.com.example.rightpass`) here **and** in `ProviderConfiguration.placeholder`.
   * Deployment targets iOS 17.0, macOS 14.0.

## Signing and entitlements

| Need | Where | Notes |
| --- | --- | --- |
| `com.apple.developer.authentication-services.autofill-credential-provider` = true | extension and host app (templates have it on both) | Which target strictly needs it, I am not certain; having it on both is harmless. It is a capability granted by the developer portal. |
| App Group | app and extension | iOS `group.<id>`; macOS `<TEAMID>.group.<id>`. Must be the same string as `ProviderConfiguration.appGroupID`. |
| Keychain access group | app and extension | `$(AppIdentifierPrefix)<shared name>`; resolved form in `ProviderConfiguration.keychainAccessGroup` (`<TEAMID>.<shared name>`). |
| App Sandbox | macOS extension (required for extensions) | The macOS app may be sandboxed or Developer ID; an unsandboxed app still needs the group and keychain entitlements from a provisioning profile. |
| `NSFaceIDUsageDescription` | iOS extension and app Info.plist | Without it Face ID evaluation fails. |
| Signed with one team | app, extension, engine, helper | The engine admits a caller only if it is signed by the RightPass owner identity (`crates/engine/src/owner.rs`, still unset). |

## C ABI (`rightpass_apple.h`, ABI version 1)

All return a status `i32` (0 ok); on non-zero the output is empty. Rust allocates outputs; `rpa_buffer_free` zeroes and frees.

| Function | Does |
| --- | --- |
| `rpa_abi_version()` | the ABI version; Swift refuses another |
| `rpa_vault_open(path, root_key, len, &vault)` | open the sealed file from the App Group with the 32-byte root key |
| `rpa_vault_close(vault)` | drop the keys |
| `rpa_vault_identities(vault, &buf)` | JSON: password logins (record id, user, origins) and passkeys (rp id, credential id, user handle, `fillable`); no secret |
| `rpa_password_fill(vault, record, service_url, expected_user, &buf)` | `{user, password}` only after the exact-origin and user check |
| `rpa_passkey_assert(vault, &request, &buf)` | ES256 assertion through `rightkit-passkeys`; refuses unless `user_verified == 1` and the credential's counter is fixed at 0 |
| `rpa_buffer_free(&buf)` | zero and free |

Status codes (never renumbered): 1 invalid argument, 2 no file, 3 unlock failed, 4 locked, 5 bad vault, 6 no record,
7 origin mismatch, 8 user mismatch, 9 no credential, 10 denied, 11 counter not persistable, 12 not verified, 99 internal.

Unsafe code is in `crates/apple-ffi/src/ffi.rs` only. The crate has its own lint table (the workspace's, without
`unsafe_code = "forbid"`, plus `undocumented_unsafe_blocks` and `missing_safety_doc`), every other module opens with
`#![forbid(unsafe_code)]`, and no lint is waived. As with `crates/win-passkey`, the ownership scanner may want an exception for
the missing `[lints] workspace = true`.

## Apple APIs used, and how sure I am

High: written from memory of the documented signature, and (marked R) also used by RightKitSwift's own
`RightKitCredentialProvider`. Medium: believed right, check at first build. Low: not used; marked as a seam instead.

| API | Confidence |
| --- | --- |
| `ASCredentialProviderViewController`, `extensionContext`, `cancelRequest(withError:)`, `ASExtensionErrorDomain`, `ASExtensionError.Code` `.failed .userCanceled .userInteractionRequired .credentialIdentityNotFound` | High (R for the first four) |
| `provideCredentialWithoutUserInteraction(for: any ASCredentialRequest)`, `prepareInterfaceToProvideCredential(for:)`, `prepareInterface(forPasskeyRegistration:)` (iOS 17, macOS 14) | High (R) |
| `prepareCredentialList(for: [ASCredentialServiceIdentifier])` (iOS 12) | High |
| `ASPasskeyCredentialRequest` (`clientDataHash`, `credentialIdentity`, `supportedAlgorithms`), `ASPasskeyCredentialIdentity` (`relyingPartyIdentifier`, `userName`, `credentialID`, `userHandle`, `recordIdentifier`) | High (R for the first two members) |
| `ASPasskeyAssertionCredential(userHandle:relyingParty:signature:clientDataHash:authenticatorData:credentialID:)`, `ASPasskeyRegistrationCredential(relyingParty:clientDataHash:credentialID:attestationObject:)`, `completeAssertionRequest(using:)`, `completeRegistrationRequest(using:)` | High (R) |
| `ASPasswordCredential(user:password:)`, `completeRequest(withSelectedCredential:completionHandler:)`, `ASPasswordCredentialIdentity(serviceIdentifier:user:recordIdentifier:)`, `ASCredentialServiceIdentifier(identifier:type:)` with `.domain` / `.URL` | High |
| `ASCredentialIdentityStore.shared`, `getState(_:)` / `isEnabled`, `removeAllCredentialIdentities(_:)` | High |
| `replaceCredentialIdentityEntries(_:completion:)`, `removeCredentialIdentityEntries(_:completion:)` over `[any ASCredentialIdentity]` (iOS 17 / macOS 14) | Medium: the iOS 17 names that accept passkey identities; the completion-handler forms are used on purpose |
| `ASCOSEAlgorithmIdentifier.rawValue` as the COSE number | Medium |
| `credentialRequest.credentialIdentity` on the `ASCredentialRequest` protocol | Medium-high |
| Info.plist: `NSExtensionPointIdentifier` `com.apple.authentication-services-credential-provider-ui`, `ASCredentialProviderExtensionCapabilities` `ProvidesPasswords` / `ProvidesPasskeys` | High |
| Entitlement `com.apple.developer.authentication-services.autofill-credential-provider` | High that it exists; target placement unsure |
| `LAContext` (`canEvaluatePolicy`, `evaluatePolicy`, `.deviceOwnerAuthenticationWithBiometrics`, `LAError.userCancel`), `kSecUseAuthenticationContext` use through `SecretsStore.get(_:context:)` | High |
| `SecretsStore`, `OwnerKey.makeContext`, `UserVerification.verify`, `AppGroupConfiguration`: RightKitSwift 0.9.8 | Read from source |
| `AttachedEngine(...)` as a client of the `rightpass-passkey` service | **Seam**, unverified |
| `prepareCredentialList(for:requestParameters:)` (passkey list, iOS 17) | **Not used**: unsure of the exact signature. Passkeys are offered from the identity store |
| `ASSettingsHelper`, `prepareInterfaceForExtensionConfiguration`, exclude list on `ASPasskeyCredentialRequest`, iOS 18 one-time-code requests | **Not used** |

## Decisions for the integration owner

1. **`.biometryCurrentSet` is not achievable through RightKitCredentials today.** Its presence-gated Keychain item
   (`SecretsStore.set(_:_:requiringPresence:)`) attaches `.userPresence` (biometry *or* passcode); the ownership scanner flags
   `SecItem*` calls written in an app (`os-credential-store`), so I did not write the `SecAccessControl` item here.
   `RightKitRootKeyStore` evaluates a biometrics-only `LAContext` first and hands that authenticated context to the read
   (protection level `userPresenceWithBiometricGate`). `VaultCopyEnrollment` **refuses to enrol** unless the store reports
   `.biometryCurrentSet`, so nothing ships weaker by accident: either ask the RightKitCredentials owner for a
   `.biometryCurrentSet` requirement (then change one line in `RootKeyStore.swift`), or pass `minimumProtection:
   .userPresenceWithBiometricGate` deliberately.
2. **macOS engine path needs engine changes I may not make here.** (a) `admit()` in `crates/engine/src/passkey.rs` accepts only
   the owner-signed `rightpass-passkey-provider` executable beside the engine; the AutoFill extension is another executable, so
   today the engine refuses it. Either a bundled helper with that name relays for the extension (XPC), or `admit` learns an
   Apple team-id rule. (b) The service has no password method, and `vault.passkey.list` withholds the user handle, so a Mac
   cannot list identities or fill passwords through it. Until methods exist, the Mac uses the vault copy for those, and
   `CredentialProviderViewController.engineLocation` is nil (engine path off).
3. **Sandbox.** A sandboxed Mac extension may not reach the engine's Unix socket outside its container. Options: a Mach service
   named under the App Group (needs verifying), a temporary-exception entitlement, or the helper in 2(a).
4. **The host writes the vault copy.** `ProviderSyncHost` needs `Vault::to_bytes` and `Vault::export_root_key` from the app's own
   core, and on a Mac with a Tauri host, a small native helper to run it; neither is written. The C ABI is read-only on purpose.
5. **Lint table.** `crates/apple-ffi` has a table of its own (see above); the scanner may require an exception.
6. `Package.swift` points at RightKitSwift by a placeholder path, and builds in Swift 5 language mode because strict
   concurrency could not be checked without a compiler.

## What must be verified on real devices

In the order a first test should look at it.

1. The Rust library builds for `aarch64-apple-ios`, links into the extension and stays under the extension's memory limit with a
   realistic vault (thousands of items). `rightkit-fs` and `getrandom` on iOS targets are assumed, not checked.
2. The extension is offered in Settings > Passwords > AutoFill, and a login suggestion appears in Safari and in a native app
   after `ProviderSyncHost.vaultUnlocked`. Whether the system matches a `.domain` identity to a page on a subdomain, and a
   `.URL` identity with a port, the way the exact-origin rule expects.
3. A fill end to end: Face ID prompt shows over the extension UI, the password is filled, a wrong origin or user is refused.
4. A passkey sign-in on a test site (webauthn.io): the identity sheet lists the RightPass passkey, the assertion verifies at
   the relying party (authenticator data, flags UP/UV/BE, DER signature, user handle).
5. **Biometric behaviour:** the root-key read prompts every time (`reuseDuration 0`), a cancelled prompt cancels the request, a
   changed enrolled biometry or a removed passcode ends in "open RightPass", and a device with no biometrics gets a clear message.
6. The shared Keychain item is readable by the extension and not by anything else; the App Group container holds only the
   sealed file; backup exclusion works.
7. Identity-store behaviour: replace is atomic, `isEnabled` is false until the person turns the extension on, clear on
   sign-out empties the system list, a stale identity is removed after a failed fill.
8. macOS: the passkey path through the engine (once 2 and 3 above are decided), the fallback to the vault copy when the engine is
   down, passkey creation through the engine, and Touch ID / password prompts inside the extension popover.
9. The embedded SwiftUI interface (status, candidate list, "open RightPass") lays out in the iOS sheet and the macOS popover.
10. Release builds: hardened runtime, notarisation, and that the extension is launched from the installed app bundle.

## Known gaps

* Passkey creation on iOS is not supported (answers "open RightPass"); on macOS it needs the engine path.
* No passkey picker for requests the identity store did not narrow; no excluded-credential list; no one-time codes.
* Device-bound passkeys cannot be used on the vault copy.
* `userVerification: discouraged` is not honoured: verification is always required.
* The password and passkey secrets pass through Swift `String`/`Data` values the runtime does not zero; the Rust buffers are zeroed.
