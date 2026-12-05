//! RightPass Windows 11 passkey provider (W2-03): a third-party passkey plugin authenticator.
//!
//! Windows 11 lets a password manager register as a passkey provider. The OS then activates the provider's
//! out-of-process COM server and calls `IPluginAuthenticator::MakeCredential`, `GetAssertion` and
//! `CancelOperation` with CTAP2 CBOR requests the OS has already matched to the calling site or app.
//!
//! What this crate is, and is not:
//!
//! * It holds **no vault key, no passkey private key and no stored credential**. Listing, creation and signing happen
//!   in the engine, over the engine's passkey endpoint (service `rightpass-passkey`, app label `rp-passkey`, see
//!   `engine.rs` for the wire contract), where `rightkit-passkeys` runs the origin, relying-party and flag rules.
//! * It decides, in order: is this request really the OS's (signature), is it well formed and supported, does the
//!   engine have exactly one matching credential, did Windows verify the person for this very request. Only then
//!   does it ask the engine to create or sign, and it checks the engine's answer against the request before
//!   returning it.
//! * Everything that decides is in the portable modules below and is unit-tested without Windows. `win` is the glue:
//!   COM, CNG signature verification, the run-time bound plugin API, registration. On other platforms the crate
//!   builds without it and the binary is a stub.
//!
//! Compile status: written without a toolchain. Nothing here has been built or run. The README lists every API shape
//! and platform behaviour that must be confirmed on a Windows 11 device with a signed MSIX.

pub mod cbor;
pub mod ceremony;
pub mod engine;
pub mod request;
pub mod response;
pub mod verify;

/// The plugin's COM class id. Generated for this crate. It must be the same in the MSIX manifest
/// (`packaging/windows/AppxManifest.passkey-provider.fragment.xml`), in the registration call and in
/// `CoRegisterClassObject`. Never reuse it for another component.
pub const CLSID_TEXT: &str = "7c3e9a52-5b1d-4f0e-9a64-3d2b8e1f6c07";
/// The numeric form of [`CLSID_TEXT`].
pub const CLSID_U128: u128 = 0x7c3e_9a52_5b1d_4f0e_9a64_3d2b_8e1f_6c07;

#[cfg(windows)]
pub mod win;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_class_id_text_and_number_agree() {
        let digits: String = CLSID_TEXT.chars().filter(|c| *c != '-').collect();
        assert_eq!(u128::from_str_radix(&digits, 16), Ok(CLSID_U128));
    }
}
