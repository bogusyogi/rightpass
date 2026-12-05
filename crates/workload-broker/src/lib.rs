//! What the desktop engine and the workload broker share (RightPass W4-08).
//!
//! A workload is an unattended machine that runs agents. The owner enrolls it from the desktop and gives it a
//! [`credential::Body`]: which agents may run there, which shared credentials they may use through which typed actions,
//! and until when. Nothing here is a vault key.
//!
//! * [`signed`]: the signed envelope every owner document travels in (Ed25519, domain separated, pinned signer).
//! * [`credential`]: the workload credential (scope, expiry, revocation id) and its structural checks.
//! * [`revocation`]: the owner's signed revocation list (monotonic sequence number).
//! * [`seal`]: a secret sealed to the workload's X25519 key, and the local key derivations of the broker.
//! * [`package`]: what the owner carries to the machine: the signed credential and the sealed shares.
//! * [`gate`]: the pure admission rule the broker applies to every agent call.
//! * [`text`]: hex, hashing, randomness and the canonical encoding.
//!
//! Every function here is pure or takes the time as an argument: the crate reads no clock, no environment and no file.

pub mod credential;
pub mod gate;
pub mod package;
pub mod revocation;
pub mod seal;
pub mod signed;
pub mod text;

/// The account name the enrollment pairing is bound to. It is not an account id, so a pairing request made for a roster
/// device can never be taken for a workload's, and the other way round.
pub const PAIRING_ACCOUNT: &str = "rightpass-workload";
