//! The user-verification step: Windows Hello through the plugin API's own path, `WebAuthNPluginPerformUserVerification`
//! (the Microsoft sample's `PerformUserVerification`), not a prompt the plugin draws or a Windows Hello call of its own.
//!
//! What a `Verified` here is: the OS showed its Windows Hello prompt for this transaction, with the account and the
//! relying party on it, the person passed it, and the signature the OS returned verifies, under the user-verification
//! key the OS keeps for this plugin, over the SHA-256 of this operation's encoded request. A result that does not
//! verify, a key that cannot be fetched and any API failure are all [`Verdict::NotVerified`]: nothing was proved.
//!
//! Cancellation: the call blocks the COM thread while the OS shows the prompt. `CancelOperation` arrives on another
//! thread and trips the token; the OS ends its own prompt for a cancelled transaction, the call returns, and the token is
//! looked at again here and by the ceremony before anything is signed.
//!
//! ASSUMPTION A6 (verify on device): the signature is over `SHA-256(pbEncodedRequest)`, which is what the sample checks
//! (it records the check's result in its own status and carries on). This build refuses a result that does not verify.
//! If every operation ends as "not verified" on a device while Windows Hello itself succeeds, that is the first thing to
//! look at.

#![forbid(unsafe_code)]

use windows::core::GUID;

use crate::ceremony::{CancelToken, Operation, Prompt, Prompter, Verdict, NTE_USER_CANCELLED};
use crate::verify::request_digest;
use crate::win::bcrypt::verify_digest;
use crate::win::ffi::{api, ApiError};

/// `HRESULT_FROM_WIN32(ERROR_CANCELLED)`.
const ERROR_CANCELLED_HRESULT: i32 = 0x8007_04C7_u32 as i32;

pub struct HelloPrompter {
    clsid: GUID,
}

impl HelloPrompter {
    pub fn new(clsid: GUID) -> Self {
        HelloPrompter { clsid }
    }
}

impl Prompter for HelloPrompter {
    fn verify_user(&self, op: &Operation, prompt: &Prompt, cancel: &CancelToken) -> Verdict {
        if cancel.is_cancelled() {
            return Verdict::Cancelled;
        }
        let api = api();
        // Fetched before the prompt, as the sample does: with no key to check the result against, there is no prompt.
        let Ok(key) = api.user_verification_key(&self.clsid) else {
            return Verdict::NotVerified;
        };
        let transaction = GUID::from_u128(u128::from_be_bytes(op.transaction));
        let result = match api.perform_user_verification(
            op.window,
            &transaction,
            &prompt.username,
            &prompt.hint,
        ) {
            Ok(result) => result,
            Err(ApiError::Hresult(hr))
                if hr == NTE_USER_CANCELLED || hr == ERROR_CANCELLED_HRESULT =>
            {
                return Verdict::Cancelled;
            }
            Err(_) => return Verdict::NotVerified,
        };
        if cancel.is_cancelled() {
            return Verdict::Cancelled;
        }
        if verify_digest(&key, &request_digest(&op.encoded_request), &result) {
            Verdict::Verified
        } else {
            Verdict::NotVerified
        }
    }
}
