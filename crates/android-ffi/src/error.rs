//! The one error type of the crate: a stable code the Kotlin side branches on and a fixed detail text that names a field
//! or a rule, never a value. No secret, no key and no request content is ever put in either.

#![forbid(unsafe_code)]

use rightkit_passkeys::PasskeyError;
use rightkit_password_vault::Error as VaultError;

/// Why an operation was refused. Every variant of every dependency error collapses into one of these codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Failure {
    pub code: &'static str,
    pub detail: &'static str,
}

impl Failure {
    pub const fn new(code: &'static str, detail: &'static str) -> Failure {
        Failure { code, detail }
    }

    /// The request JSON or an argument is malformed or out of bounds.
    pub const fn malformed(detail: &'static str) -> Failure {
        Failure::new("malformed", detail)
    }

    /// Well formed, but asks for something this provider does not do.
    pub const fn unsupported(detail: &'static str) -> Failure {
        Failure::new("unsupported", detail)
    }

    /// The calling app or origin is not one this provider may answer.
    pub const fn caller_refused(detail: &'static str) -> Failure {
        Failure::new("caller_refused", detail)
    }

    /// The vault side failed in a way that is not the caller's fault.
    pub const fn internal(detail: &'static str) -> Failure {
        Failure::new("internal", detail)
    }
}

impl From<PasskeyError> for Failure {
    fn from(error: PasskeyError) -> Failure {
        match error {
            // The matcher's own reason (`rp_id_mismatch`, `public_suffix`, `ip_literal`, ...) is a fixed name.
            PasskeyError::Origin(reason) => Failure::new("origin_refused", reason.as_str()),
            other => Failure::new(other.as_str(), "passkey core"),
        }
    }
}

impl From<VaultError> for Failure {
    fn from(error: VaultError) -> Failure {
        match error {
            // A wrong root key and an altered file are deliberately the same answer.
            VaultError::UnlockFailed | VaultError::Authentication => {
                Failure::new("unlock_failed", "the vault did not open with this key")
            }
            VaultError::Locked => Failure::new("locked", "the vault is locked"),
            VaultError::NotFound => Failure::new("no_vault", "no vault file in app storage"),
            VaultError::Format(_) => Failure::new("vault_format", "the vault file is not readable"),
            VaultError::Unknown(_) => Failure::new("not_found", "no such item"),
            _ => Failure::new("vault_error", "the vault refused the operation"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wrong_key_and_an_altered_file_answer_alike() {
        assert_eq!(
            Failure::from(VaultError::UnlockFailed),
            Failure::from(VaultError::Authentication)
        );
    }

    #[test]
    fn an_origin_refusal_keeps_the_matchers_name() {
        let failure = Failure::from(PasskeyError::Origin(
            rightkit_password_vault::Refusal::RpIdMismatch,
        ));
        assert_eq!(failure.code, "origin_refused");
        assert_eq!(failure.detail, "rp_id_mismatch");
    }
}
