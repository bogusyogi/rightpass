# rightpass-win-passkey

The RightPass Windows 11 passkey provider (W2-03). Binary `rightpass-passkey-provider`, library `rightpass_win_passkey`.

Windows 11 lets a password manager register as a passkey provider through the WebAuthn plugin authenticator API. The OS
then activates the provider's COM server for passkey requests from browsers and apps and calls `MakeCredential`,
`GetAssertion` and `CancelOperation` with the CTAP2 request. This crate is that COM server.

Nothing here has been built or run. It was written against the Windows SDK 10.0.26100.0 headers and Microsoft's
PasskeyManager sample, and has never run on a device.

## How it fits

```
browser or app -> Windows -> IPluginAuthenticator (this crate, COM server)
                                   |  OS signature check, CBOR decode, Windows Hello (OS prompt)
                                   v
                       rightpass-passkey service of the engine  (rightkit-passkeys runs here)
                                   |
                                   v
                          the vault (the one holder of keys)
```

* The provider holds no key and no passkey. The engine does, and runs `rightkit-passkeys` (origin, relying-party and
  public-suffix checks, exact authenticator data and flags). AAGUID is all zero until RightPass registers one; synced
  credentials report sign counter 0.
* Every operation, in order: transaction id is new, the OS signature over the request verifies, the request decodes and
  asks for nothing unsupported, the engine is unlocked and has exactly one matching passkey, Windows verifies the person
  (the plugin API's user-verification path), and only then the engine creates or signs.
* A locked vault, an engine that is not running, a refusal and a cancellation all come back as failures the OS names
  `NotAllowedError` (`NTE_DEVICE_NOT_FOUND`, `NTE_NOT_FOUND`, `NTE_USER_CANCELLED`, from `WebAuthNGetErrorName` in
  webauthn.h), so the page and the OS fall back to their other providers.
* `CancelOperation` trips the operation's cancel switch. The OS ends its own Windows Hello prompt for a cancelled
  transaction; the ceremony checks the switch again before anything is signed.

### The engine endpoint

The engine hosts a second local service, `rightpass-passkey` (`crates/engine/src/passkey.rs`), next to the vault
broker. It is not a label on the broker: the broker's method lists belong to the published vault crate, and the window
list includes `reveal`. The endpoint serves four methods for the app label `rp-passkey` only, and admits a caller only if
it is signed by the RightPass owner identity (`crates/engine/src/owner.rs`, still unset, so nothing is admitted yet) and
is the `rightpass-passkey-provider` executable installed beside the engine.

| Method | Needs | Answer |
| --- | --- | --- |
| `vault.passkey.status` | | `{unlocked}` |
| `vault.passkey.list` | `rp_id`, `allow` | names and credential ids, no key and no user handle |
| `vault.passkey.create` | `user_proof = "verification"` | `{credential_id, authenticator_data}`, after the passkey is stored |
| `vault.passkey.get` | `user_proof = "verification"` | `{credential_id, authenticator_data, signature, user_handle}` |

## Register the provider in Windows Settings

Needs Windows 11 24H2 or 25H2 at build 26100.6725 or 26200.6725 or later (the Microsoft sample's requirement), and the
signed MSIX of RightPass built from `packaging/windows/AppxManifest.passkey-provider.fragment.xml`. A loose copy of the
program cannot register: the registration call needs the package identity.

1. Install the MSIX. It puts `rightpass-engine.exe` and `rightpass-passkey-provider.exe` in the same folder.
2. Open a terminal and run `rightpass-passkey-provider` (the package's app execution alias; `--register` is the same).
   A message box says RightPass is registered and whether it is switched on. Running it twice fails the second time:
   run `rightpass-passkey-provider --unregister` first.
3. Open **Settings > Accounts > Passkeys > Advanced options**, switch **RightPass** on, and pass the Windows Hello check.
   No program can do this step for the person.
4. Start RightPass and unlock the vault. A locked vault makes the provider decline every request.
5. Try it on a test site such as webauthn.io: create a passkey, choose RightPass, pass Windows Hello; then sign in.
   `rightpass-passkey-provider --status` says whether the provider is switched on.

To remove it: `rightpass-passkey-provider --unregister`, then uninstall the package.

## The Windows API surface, and how each name was confirmed

All of it is declared by hand in `src/win/ffi.rs`, because the `windows` crate 0.62.2 in Cargo.lock has no plugin API.
The functions are looked up in `webauthn.dll` at run time, so an older build gives a clean "unsupported". Confirmed
against `webauthnplugin.h` and `pluginauthenticator.h` of Windows SDK 10.0.26100.0 on this machine, and against the
sample's source where noted.

| Name | Confirmed by |
| --- | --- |
| `WebAuthNPluginAddAuthenticator`, `WebAuthNPluginFreeAddAuthenticatorResponse`, `WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_OPTIONS` and `_RESPONSE` | header, struct layout and field order; sample's registration |
| `WebAuthNPluginRemoveAuthenticator`, `WebAuthNPluginGetAuthenticatorState` (`AUTHENTICATOR_STATE` 0 disabled, 1 enabled) | header; sample |
| `WebAuthNPluginGetOperationSigningPublicKey`, `WebAuthNPluginGetUserVerificationPublicKey`, `WebAuthNPluginFreePublicKeyResponse` | header; sample |
| `WebAuthNPluginPerformUserVerification`, `WebAuthNPluginFreeUserVerificationResponse`, `WEBAUTHN_PLUGIN_USER_VERIFICATION_REQUEST` (version 1) | header; sample |
| `IPluginAuthenticator` IID `d26bcf6f-b54c-43ff-9f06-d5bf148625f7`, methods `MakeCredential`, `GetAssertion`, `CancelOperation`, `GetLockStatus` in that order, `WEBAUTHN_PLUGIN_OPERATION_REQUEST`, `_RESPONSE`, `WEBAUTHN_PLUGIN_CANCEL_OPERATION_REQUEST`, `PLUGIN_LOCK_STATUS` | `pluginauthenticator.h` |
| COM server registration, `runFullTrust`, `-PluginActivated` | sample's `Package.appxmanifest` |
| `BCrypt*` verification, RSA PSS with SHA-256 and a 32-byte salt | sample's `VerifySignatureHelper`; `windows` 0.62.2 source for the Rust signatures |
| HRESULT to DOM error mapping | `WebAuthNGetErrorName` comment in webauthn.h |
| `windows.appExecutionAlias` in the manifest | documented schema, not in the sample; not verified |

Not used: the `_2` functions (`WebAuthNPluginAddAuthenticator2` and others) need OS build 26100.8524 or later
(microsoft/webauthn README); `EXPERIMENTAL_` names (a different, older interface IID); `WebAuthNPluginAuthenticator*Credentials`
(autofill metadata, see below); `WebAuthNDecode*`/`WebAuthNEncode*` (the CBOR is read and written by `src/cbor.rs`).

## What needs a signed MSIX and a Windows 11 device

None of this can be checked here. In the order a first device test should look at it:

* **A1** the request in `pbEncodedRequest` is the CTAP2 CBOR map; a leading command byte is also accepted.
* **A2** the response is the bare CTAP2 CBOR map with no status byte (`response::FRAMING` flips it).
* **A5** the OS signature is RSA-PSS (or ECDSA P-256) over SHA-256 of `pbEncodedRequest`, under the key
  `WebAuthNPluginGetOperationSigningPublicKey` returns. Any other key shape is refused, so a P-384 key would refuse every
  request.
* **A6** the user-verification result verifies over SHA-256 of the same request bytes under the user-verification key. The
  sample records but does not enforce this; this build refuses a result that does not verify.
* Registration without a plugin RP ID, without a logo, with an all-zero AAGUID and with the `authenticatorGetInfo` in
  `response::authenticator_info`: the sample registers with an AAGUID and a logo. Whether the OS accepts these is unknown.
* The hand-written struct layouts and vtable order against a real call (a wrong layout fails closed at the signature check).
* `GetLockStatus` answers locked when the engine says so; what the OS does with "locked" is untested.
* The provider and the engine finding each other: the engine admits only the signed, sibling provider, and the release
  signing identities in `owner.rs` are not filled in.
* Packaging: the manifest template, the app execution alias, signing, and install.
* `CoInitializeSecurity` with a restrictive access list is not called (U10).

## Known gaps

* **R1** a cancel that arrives after the engine stored a new passkey leaves an unused passkey in the vault.
* No credential metadata is pushed to Windows (`WebAuthNPluginAuthenticatorAddCredentials`), so browser passkey autofill
  does not list RightPass passkeys. Sign-in through the account chooser works.
* A request with more than one matching passkey is declined (`NTE_NOT_FOUND`), because the provider has no chooser yet.
* Extensions (PRF, hmac-secret, credProtect) are not supported and not claimed. Attestation is `none`.
* A new passkey reaches sync on the next pass, not at once; calls do not reset the vault's idle lock clock (both in
  `crates/engine/src/passkey.rs`).
* Internationalised RP IDs are refused (the plugin and the engine accept plain ASCII host names only).

## Lints and unsafe code

The workspace table forbids unsafe code and `forbid` cannot be lifted for one module, so this crate keeps a lint table of
its own (the workspace's, without that line), the way `crates/env` does. Unsafe code is confined by structure: every module
file outside `src/win` (and `main.rs`) opens with `#![forbid(unsafe_code)]`, `lib.rs` holds only declarations, and
`src/win/hello.rs` and `register.rs` hold none either. No
lint is waived with `allow` or `expect`. If the ownership scanner insists on `[lints] workspace = true`, this crate needs
a scanner exception.
