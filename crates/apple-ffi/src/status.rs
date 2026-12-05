//! The result codes of the C ABI. They are part of the ABI: a value is never renumbered or reused.
//!
//! `0` is success; everything else is a refusal or a failure and no output was produced. The codes name the cause
//! at the granularity the extension needs to decide what to tell the system and the person. No code ever carries a
//! value from the vault.

#![forbid(unsafe_code)]

use rightkit_passkeys::PasskeyError;
use rightkit_password_vault::Error as VaultError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum Status {
    Ok = 0,
    /// A null pointer, a length that does not fit, text that is not UTF-8, or a value that is not well formed.
    InvalidArgument = 1,
    /// There is no vault file at the path.
    NotFound = 2,
    /// The root key does not open this vault, or the file was altered. Never told apart.
    UnlockFailed = 3,
    /// The session is not unlocked.
    Locked = 4,
    /// The file is not a vault this build reads, or a sealed record failed authentication.
    VaultFormat = 5,
    /// There is no such item, it is not a login, or it holds no password.
    NoRecord = 6,
    /// The saved origins of the item do not include the requested service exactly.
    OriginMismatch = 7,
    /// The item's user name is not the user name the identity named.
    UserMismatch = 8,
    /// No passkey with that credential id for that relying party.
    NoCredential = 9,
    /// The passkey core refused: origin, relying party, or user verification.
    Denied = 10,
    /// The credential is device-bound (its signature counter would move) and a read-only vault copy cannot store the
    /// new count, so nothing is signed.
    CounterNotPersistable = 11,
    /// The caller did not pass proof that the person was verified for this request.
    NotVerified = 12,
    /// A bug, a failed random source or signing call, or a panic caught at the boundary.
    Internal = 99,
}

impl Status {
    pub const fn code(self) -> i32 {
        self as i32
    }

    pub fn from_vault(error: &VaultError) -> Status {
        match error {
            VaultError::NotFound => Status::NotFound,
            VaultError::UnlockFailed => Status::UnlockFailed,
            VaultError::Locked => Status::Locked,
            VaultError::Format(_) | VaultError::Authentication => Status::VaultFormat,
            VaultError::Invalid { .. } => Status::InvalidArgument,
            VaultError::Unknown(_) => Status::NoRecord,
            _ => Status::Internal,
        }
    }

    pub fn from_passkey(error: &PasskeyError) -> Status {
        match error {
            PasskeyError::NoCredential => Status::NoCredential,
            PasskeyError::Origin(_)
            | PasskeyError::AppNotBound
            | PasskeyError::RpIdRequired
            | PasskeyError::UserPresenceRequired
            | PasskeyError::UserVerificationRequired
            | PasskeyError::UnsupportedAlgorithm
            | PasskeyError::CredentialExcluded => Status::Denied,
            PasskeyError::InvalidUserHandle
            | PasskeyError::InvalidChallenge
            | PasskeyError::ClientDataUnavailable
            | PasskeyError::InvalidRecord(_)
            | PasskeyError::UnsupportedVersion(_) => Status::InvalidArgument,
            _ => Status::Internal,
        }
    }
}

impl std::fmt::Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "apple provider status {}", self.code())
    }
}

impl std::error::Error for Status {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_codes_are_the_published_numbers() {
        assert_eq!(Status::Ok.code(), 0);
        assert_eq!(Status::InvalidArgument.code(), 1);
        assert_eq!(Status::NotFound.code(), 2);
        assert_eq!(Status::UnlockFailed.code(), 3);
        assert_eq!(Status::Locked.code(), 4);
        assert_eq!(Status::VaultFormat.code(), 5);
        assert_eq!(Status::NoRecord.code(), 6);
        assert_eq!(Status::OriginMismatch.code(), 7);
        assert_eq!(Status::UserMismatch.code(), 8);
        assert_eq!(Status::NoCredential.code(), 9);
        assert_eq!(Status::Denied.code(), 10);
        assert_eq!(Status::CounterNotPersistable.code(), 11);
        assert_eq!(Status::NotVerified.code(), 12);
        assert_eq!(Status::Internal.code(), 99);
    }

    #[test]
    fn a_wrong_key_and_a_damaged_file_are_not_the_same_status_as_a_missing_file() {
        assert_eq!(Status::from_vault(&VaultError::NotFound), Status::NotFound);
        assert_eq!(
            Status::from_vault(&VaultError::UnlockFailed),
            Status::UnlockFailed
        );
        assert_eq!(
            Status::from_vault(&VaultError::Authentication),
            Status::VaultFormat
        );
    }
}
