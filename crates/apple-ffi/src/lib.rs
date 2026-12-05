//! RightPass Apple credential provider core (W2-04): the Rust half of the iOS AutoFill extension.
//!
//! The extension is a cold, out-of-process app extension with no engine. It links this crate as a static library and
//! calls the C ABI in `ffi` (declared in `apple/Sources/CRightPassApple/include/rightpass_apple.h`). All the decisions
//! are in `session`, which holds no unsafe code and is unit-tested without a device.
//!
//! * `status`: the stable result codes of the ABI.
//! * `session`: open the sealed vault copy with a root key the host already unwrapped, list identities, fill a password
//!   after an exact-origin and user check, sign a passkey assertion through `rightkit-passkeys`.
//! * `ffi`: the only module with unsafe code, a thin pointer-and-buffer layer over `session`.
//!
//! Nothing here has been built or run on a device. `apple/README.md` lists what must be checked on one.

pub mod ffi;
pub mod session;
pub mod status;
