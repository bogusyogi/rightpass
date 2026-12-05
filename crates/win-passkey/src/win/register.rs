//! Registration of the plugin with Windows: what makes RightPass appear under Settings > Accounts > Passkeys > Advanced
//! options. Run from the packaged app (`rightpass-passkey-provider.exe --register`, through its app execution alias): the
//! call needs the package identity of the MSIX that declares the COM server, so it fails when run from an unpackaged
//! build.
//!
//! The person must still switch the provider on in Settings; no code can do that for them, by design. [`status`] reports
//! whether they have.

#![forbid(unsafe_code)]

use crate::response::{authenticator_info, AAGUID};
use crate::win::ffi::{api, ApiError};
use crate::win::server::clsid;

/// The name shown in Settings and in the passkey chooser.
pub const DISPLAY_NAME: &str = "RightPass";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterError {
    /// The OS does not expose the plugin API (an older Windows 11 build, or the feature is off).
    Unsupported,
    /// The OS refused. The value is the HRESULT; a missing package identity and a second registration are the likely
    /// causes.
    Refused(i32),
    BadResult,
}

impl From<ApiError> for RegisterError {
    fn from(e: ApiError) -> Self {
        match e {
            ApiError::Missing => RegisterError::Unsupported,
            ApiError::Hresult(hr) => RegisterError::Refused(hr),
            ApiError::BadResult => RegisterError::BadResult,
        }
    }
}

/// Registers the plugin and returns the size of the operation-signing public key the OS issued.
pub fn register() -> Result<usize, RegisterError> {
    let info = authenticator_info(&AAGUID);
    Ok(api().add_authenticator(DISPLAY_NAME, &clsid(), &info)?)
}

/// Removes the registration.
pub fn unregister() -> Result<(), RegisterError> {
    Ok(api().remove_authenticator(&clsid())?)
}

/// The plugin state: [`PluginState::Enabled`] once the person switched it on in Settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluginState {
    Disabled,
    Enabled,
}

pub fn status() -> Result<PluginState, RegisterError> {
    // `AUTHENTICATOR_STATE`: `AuthenticatorState_Disabled = 0`, `AuthenticatorState_Enabled = 1` (webauthnplugin.h).
    match api().state(&clsid())? {
        1 => Ok(PluginState::Enabled),
        0 => Ok(PluginState::Disabled),
        _ => Err(RegisterError::BadResult),
    }
}
