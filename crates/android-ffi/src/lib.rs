//! RightPass Android provider core (W2-05).
//!
//! The Android app has two system entry points that must work on a cold start, without the main app: a Credential
//! Manager provider service (passkeys and passwords) and an Autofill service (passwords, older systems and apps that have
//! not adopted Credential Manager). Both are Kotlin. This crate is the Rust side they call over JNI.
//!
//! What it is, and is not:
//!
//! * It keeps **no state between calls**: no unlocked vault, no key, no cache. Every call that touches the vault opens
//!   the file, unlocks it with the 32-byte root key the Kotlin side was given by the Android Keystore after a
//!   `BiometricPrompt` (auth-per-use key), does its work, persists what changed, and drops everything. The root key is a
//!   per-call argument and is zeroed here when the call ends.
//! * It decides **who is calling** (see `caller`): a privileged browser's origin only when the Android framework
//!   resolved it against the privileged-browser allowlist, and for any other app only when its package name and signing
//!   certificate digest are listed by the relying party's Digital Asset Links file (see `assetlinks`), through the
//!   credential matcher of `rightkit-password-vault`. Kotlin passes facts; every decision is here, and the passkey core
//!   decides it again before it signs.
//! * It signs and registers passkeys only through `rightkit-passkeys`, and stores a new passkey in the vault before its
//!   response is returned.
//! * Everything that decides is in portable modules, unit-testable on a host. `jni_boundary` is the only file with
//!   JNI exports.
//!
//! Compile status: written without a toolchain. Nothing here has been built or run. `android/README.md` lists what
//! needs a device.

pub mod assetlinks;
pub mod caller;
pub mod error;
pub mod jni_boundary;
pub mod logins;
pub mod ops;
pub mod store;
pub mod webauthn;
