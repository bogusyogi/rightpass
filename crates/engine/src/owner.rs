//! Who owns the vault broker: the code-signing identity every caller of the engine's broker must carry, and the
//! names the broker is published under. This is the ONE place these appear.
//!
//! The broker (rightkit-password-vault `broker`) checks, on every call, that the process on the other end of the
//! connection is signed by [`policy`]. A value that is empty or malformed never matches, so until the release
//! identities are filled in the broker refuses every caller (fail closed). The window is not affected: it reaches
//! the vault through the engine's stdio, which is the supervised child's own pipe.
//!
//! Where the identities come from (both are the release certificates' own, not a development identity):
//! * `MAC_TEAM_ID`: the Apple Developer team identifier (ten upper-case letters or digits) of the Developer ID
//!   Application certificate that signs RightPass. The `release` environment of bogusyogi/rightpass holds
//!   `APPLE_DEVELOPER_ID`; the team id is the parenthesised part of that identity string.
//! * `WINDOWS_SIGNER_COMMON_NAME`: the common name of the Authenticode leaf signer certificate that signs the
//!   Windows installer and binaries, compared exactly and case-sensitively. Read it from a signed release build
//!   (`Get-AuthenticodeSignature`, `SignerCertificate.GetNameInfo(SimpleName)`), not from the release environment.
use rightkit_daemon::{PeerPolicy, SigningIdentity};

/// The service name clients discover (`rightkit_daemon` service record).
pub const SERVICE: &str = "rightpass-vault";
/// The `hello` app label of the RightPass window: every `vault.*` method.
pub const WINDOW_APP: &str = "rightpass";
/// The `hello` app label of the `rp` command line: status, lock, list, match and generate only.
pub const CLI_APP: &str = "rp";

/// Apple team identifier of the RightPass release signing identity. UNSET: fill in from the release environment.
pub const MAC_TEAM_ID: &str = "";
/// Common name of the Authenticode leaf signer of the RightPass release. UNSET: fill in from a signed release.
pub const WINDOWS_SIGNER_COMMON_NAME: &str = "";

/// The signers the broker admits: the macOS team and the Windows Authenticode signer of the same product.
pub fn policy() -> PeerPolicy {
    PeerPolicy::signed_by(SigningIdentity::MacTeamId(MAC_TEAM_ID.to_string()))
        .or_signed_by(SigningIdentity::WindowsCommonName(
            WINDOWS_SIGNER_COMMON_NAME.to_string(),
        ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_names_both_platforms() {
        assert_eq!(policy().signers().len(), 2);
    }
}
