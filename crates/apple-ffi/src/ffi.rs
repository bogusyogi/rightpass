//! The C ABI the iOS AutoFill extension links. This is the only module of the crate with unsafe code; every unsafe
//! block says why it holds. The header is `apple/Sources/CRightPassApple/include/rightpass_apple.h` and is written by
//! hand: a change here is a change there, and `RPA_ABI_VERSION` moves when either does.
//!
//! ## Rules of the boundary
//!
//! * Every function returns a [`Status`] code as `i32` (`0` is success). On any non-zero code the output is empty:
//!   `RpaBuffer { data: NULL, len: 0 }` and `*out_vault == NULL`.
//! * Rust allocates every output buffer and the caller returns it with `rpa_buffer_free`, which zeroes it first. A
//!   buffer is never freed by the caller's allocator.
//! * Text is NUL-terminated UTF-8. Byte inputs are a pointer and a length. Nothing the caller passes is kept after the
//!   call returns, except that the vault handle keeps what it read from the file.
//! * A panic is caught at the boundary and answers `Status::Internal`; it never unwinds into Swift. (No code in this
//!   crate panics on purpose: `unwrap`, `expect`, `panic!` and indexing are denied by lint.)
//! * A vault handle is used by one thread at a time; the caller serialises. The ABI never writes the vault file.
//! * Every length is bounded ([`MAX_INPUT_BYTES`]) before a slice is made from it.

use std::ffi::{c_char, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;

use zeroize::{Zeroize, Zeroizing};

use crate::session::Session;
use crate::status::Status;

/// The ABI version. `rpa_abi_version` returns it, and the Swift side refuses to run against another value.
pub const RPA_ABI_VERSION: i32 = 1;
/// Largest byte input or text accepted: a vault path, an id, a URL or a client data hash is far below this.
const MAX_INPUT_BYTES: usize = 1 << 20;

/// An opaque vault handle: a [`Session`] behind a pointer. C sees only the name.
#[repr(C)]
pub struct RpaVault {
    _opaque: [u8; 0],
}

/// A buffer Rust allocated. Return it with `rpa_buffer_free`.
#[repr(C)]
pub struct RpaBuffer {
    pub data: *mut u8,
    pub len: usize,
}

impl RpaBuffer {
    const EMPTY: RpaBuffer = RpaBuffer {
        data: std::ptr::null_mut(),
        len: 0,
    };
}

/// Runs `body`, turning a panic into `Status::Internal`, and returns the code.
fn run<F: FnOnce() -> Result<(), Status>>(body: F) -> i32 {
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(Ok(())) => Status::Ok.code(),
        Ok(Err(status)) => status.code(),
        Err(_) => Status::Internal.code(),
    }
}

/// A NUL-terminated UTF-8 string from the caller.
///
/// # Safety
///
/// `pointer` is null or points to a NUL-terminated string that stays valid and unchanged for `'a`.
unsafe fn text<'a>(pointer: *const c_char) -> Result<&'a str, Status> {
    if pointer.is_null() {
        return Err(Status::InvalidArgument);
    }
    // SAFETY: not null (checked above); the caller promises a NUL-terminated string valid for `'a`.
    let c_text = unsafe { CStr::from_ptr(pointer) };
    let text = c_text.to_str().map_err(|_| Status::InvalidArgument)?;
    if text.len() > MAX_INPUT_BYTES {
        return Err(Status::InvalidArgument);
    }
    Ok(text)
}

/// Bytes from the caller. A zero length is the empty slice, whatever the pointer is.
///
/// # Safety
///
/// When `len` is not zero, `pointer` points to `len` readable bytes that stay valid and unchanged for `'a`.
unsafe fn bytes<'a>(pointer: *const u8, len: usize) -> Result<&'a [u8], Status> {
    if len == 0 {
        return Ok(&[]);
    }
    if pointer.is_null() || len > MAX_INPUT_BYTES {
        return Err(Status::InvalidArgument);
    }
    // SAFETY: not null and `len` is at most 1 MiB, far below `isize::MAX`; the caller promises `len` readable bytes
    // valid for `'a`.
    Ok(unsafe { std::slice::from_raw_parts(pointer, len) })
}

/// The session behind a handle.
///
/// # Safety
///
/// `vault` is null or a handle `rpa_vault_open` returned and `rpa_vault_close` has not yet been called on, and no
/// other thread is closing it during the call.
unsafe fn session<'a>(vault: *const RpaVault) -> Result<&'a Session, Status> {
    if vault.is_null() {
        return Err(Status::InvalidArgument);
    }
    // SAFETY: not null; by the caller's promise it came from `Box::into_raw(Box<Session>)` in `rpa_vault_open` and is
    // still alive, so the cast pointer is aligned and points to a live `Session`. Only shared access is made.
    Ok(unsafe { &*vault.cast::<Session>() })
}

/// Hands `data` to the caller in a buffer of exactly its length (so no spare capacity holds a stale copy), then zeroes
/// the original.
///
/// # Safety
///
/// `out` is null or points to writable memory for one `RpaBuffer`.
unsafe fn publish(out: *mut RpaBuffer, data: Zeroizing<Vec<u8>>) -> Result<(), Status> {
    if out.is_null() {
        return Err(Status::InvalidArgument);
    }
    let boxed: Box<[u8]> = Box::from(data.as_slice());
    let len = boxed.len();
    let data = Box::into_raw(boxed).cast::<u8>();
    // SAFETY: `out` is not null and, by the caller's promise, writable for one `RpaBuffer`.
    unsafe { out.write(RpaBuffer { data, len }) };
    Ok(())
}

/// Clears an output slot before any work, so a failure leaves a defined empty value.
///
/// # Safety
///
/// `out` is null or points to writable memory for one `RpaBuffer`.
unsafe fn clear(out: *mut RpaBuffer) {
    if !out.is_null() {
        // SAFETY: not null; writable for one `RpaBuffer` by the caller's promise.
        unsafe { out.write(RpaBuffer::EMPTY) };
    }
}

/// The ABI version of this library.
#[no_mangle]
pub extern "C" fn rpa_abi_version() -> i32 {
    RPA_ABI_VERSION
}

/// Opens the sealed vault file at `path` and unlocks it with the 32-byte Account Root Key the host unwrapped. On
/// success `*out_vault` is a handle for the other calls; on failure it is NULL. The root key is copied and zeroed
/// inside; the caller zeroes its own copy.
///
/// # Safety
///
/// `path` is a NUL-terminated UTF-8 string; `root_key` points to `root_key_len` readable bytes; `out_vault` points to
/// writable memory for one pointer. All stay valid for the call.
#[no_mangle]
pub unsafe extern "C" fn rpa_vault_open(
    path: *const c_char,
    root_key: *const u8,
    root_key_len: usize,
    out_vault: *mut *mut RpaVault,
) -> i32 {
    if !out_vault.is_null() {
        // SAFETY: not null; writable for one pointer by the caller's promise.
        unsafe { out_vault.write(std::ptr::null_mut()) };
    }
    run(|| {
        if out_vault.is_null() {
            return Err(Status::InvalidArgument);
        }
        // SAFETY: the caller promises a NUL-terminated string valid for the call.
        let path = unsafe { text(path) }?;
        // SAFETY: the caller promises `root_key_len` readable bytes at `root_key` valid for the call.
        let key = unsafe { bytes(root_key, root_key_len) }?;
        let opened = Session::open(Path::new(path), key)?;
        let handle = Box::into_raw(Box::new(opened)).cast::<RpaVault>();
        // SAFETY: `out_vault` is not null (checked above) and writable by the caller's promise.
        unsafe { out_vault.write(handle) };
        Ok(())
    })
}

/// Closes a handle and drops the keys it holds. NULL is ignored. The handle must not be used again.
///
/// # Safety
///
/// `vault` is NULL or a handle `rpa_vault_open` returned that has not been closed, and no other call uses it at the
/// same time.
#[no_mangle]
pub unsafe extern "C" fn rpa_vault_close(vault: *mut RpaVault) {
    if vault.is_null() {
        return;
    }
    // A panic while dropping must not unwind into the caller.
    let _dropped = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: not null; by the caller's promise it came from `Box::into_raw(Box<Session>)` in `rpa_vault_open`,
        // has not been closed and is not in use, so this is the one owner reclaiming the box.
        drop(unsafe { Box::from_raw(vault.cast::<Session>()) });
    }));
}

/// The AutoFill identities as JSON (see `Session::identities_json`): record ids, user names, origins, relying party,
/// credential ids and user handles; never a password or a private key.
///
/// # Safety
///
/// `vault` is a live handle (see `rpa_vault_close`); `out` points to writable memory for one `RpaBuffer`.
#[no_mangle]
pub unsafe extern "C" fn rpa_vault_identities(vault: *const RpaVault, out: *mut RpaBuffer) -> i32 {
    // SAFETY: `out` is null or writable for one `RpaBuffer` by the caller's promise.
    unsafe { clear(out) };
    run(|| {
        // SAFETY: the caller promises a live handle.
        let session = unsafe { session(vault) }?;
        let json = Zeroizing::new(session.identities_json()?);
        // SAFETY: `out` is null or writable for one `RpaBuffer` by the caller's promise.
        unsafe { publish(out, json) }
    })
}

/// One password as JSON `{"user", "password"}`, only when the item is a login saved for exactly `service_url` and, if
/// `expected_user` is not NULL, for that user. The buffer holds the password; `rpa_buffer_free` zeroes it.
///
/// # Safety
///
/// `vault` is a live handle; `record_id` and `service_url` are NUL-terminated UTF-8 strings; `expected_user` is NULL
/// or such a string; `out` points to writable memory for one `RpaBuffer`.
#[no_mangle]
pub unsafe extern "C" fn rpa_password_fill(
    vault: *const RpaVault,
    record_id: *const c_char,
    service_url: *const c_char,
    expected_user: *const c_char,
    out: *mut RpaBuffer,
) -> i32 {
    // SAFETY: `out` is null or writable for one `RpaBuffer` by the caller's promise.
    unsafe { clear(out) };
    run(|| {
        // SAFETY: the caller promises a live handle.
        let session = unsafe { session(vault) }?;
        // SAFETY: the caller promises NUL-terminated strings valid for the call.
        let record_id = unsafe { text(record_id) }?;
        // SAFETY: as above.
        let service_url = unsafe { text(service_url) }?;
        let expected = if expected_user.is_null() {
            None
        } else {
            // SAFETY: not null; the caller promises a NUL-terminated string valid for the call.
            Some(unsafe { text(expected_user) }?)
        };
        let json = session.password_fill_json(record_id, service_url, expected)?;
        // SAFETY: `out` is null or writable for one `RpaBuffer` by the caller's promise.
        unsafe { publish(out, json) }
    })
}

/// What the extension asks a passkey assertion for. A struct, so the call stays short and a field is never swapped
/// for another of the same type.
#[repr(C)]
pub struct RpaAssertRequest {
    /// The relying party ID, NUL-terminated UTF-8.
    pub rp_id: *const c_char,
    /// The 32-byte client data hash the system gave the extension.
    pub client_data_hash: *const u8,
    pub client_data_hash_len: usize,
    /// The credential id of the passkey the system chose.
    pub credential_id: *const u8,
    pub credential_id_len: usize,
    /// Must be 1: the caller's word that the person was verified for this very request (the biometric read of the root
    /// key). Any other value signs nothing.
    pub user_verified: u8,
}

/// One passkey assertion as JSON `{"credential_id", "authenticator_data", "signature", "user_handle"}` (base64url, no
/// padding), signed by `rightkit-passkeys`.
///
/// # Safety
///
/// `vault` is a live handle; `request` points to a readable `RpaAssertRequest` whose `rp_id` is a NUL-terminated UTF-8
/// string and whose byte pointers point to their stated number of readable bytes; `out` points to writable memory for
/// one `RpaBuffer`. All stay valid for the call.
#[no_mangle]
pub unsafe extern "C" fn rpa_passkey_assert(
    vault: *const RpaVault,
    request: *const RpaAssertRequest,
    out: *mut RpaBuffer,
) -> i32 {
    // SAFETY: `out` is null or writable for one `RpaBuffer` by the caller's promise.
    unsafe { clear(out) };
    run(|| {
        // SAFETY: the caller promises a live handle.
        let session = unsafe { session(vault) }?;
        if request.is_null() {
            return Err(Status::InvalidArgument);
        }
        // SAFETY: not null (checked above); the caller promises a readable `RpaAssertRequest` valid for the call.
        let request = unsafe { &*request };
        // SAFETY: the caller promises a NUL-terminated string valid for the call.
        let rp_id = unsafe { text(request.rp_id) }?;
        // SAFETY: the caller promises the stated number of readable bytes, valid for the call.
        let hash = unsafe { bytes(request.client_data_hash, request.client_data_hash_len) }?;
        // SAFETY: as above.
        let credential = unsafe { bytes(request.credential_id, request.credential_id_len) }?;
        let json = Zeroizing::new(session.passkey_assert_json(
            rp_id,
            hash,
            credential,
            request.user_verified == 1,
        )?);
        // SAFETY: `out` is null or writable for one `RpaBuffer` by the caller's promise.
        unsafe { publish(out, json) }
    })
}

/// Zeroes and frees a buffer Rust returned, and sets it back to empty. NULL and an already-empty buffer are ignored.
///
/// # Safety
///
/// `buffer` is NULL or points to an `RpaBuffer` that a function of this library filled and that has not been freed,
/// and the caller has not changed `data` or `len`.
#[no_mangle]
pub unsafe extern "C" fn rpa_buffer_free(buffer: *mut RpaBuffer) {
    if buffer.is_null() {
        return;
    }
    // SAFETY: not null; the caller promises it points to a live `RpaBuffer`.
    let slot = unsafe { &mut *buffer };
    if !slot.data.is_null() {
        let raw = std::ptr::slice_from_raw_parts_mut(slot.data, slot.len);
        // SAFETY: by the caller's promise `data` and `len` are what `publish` made from a `Box<[u8]>` of exactly this
        // length, not yet freed, so `raw` is that allocation and this call is its single owner.
        let mut owned = unsafe { Box::from_raw(raw) };
        owned.zeroize();
    }
    *slot = RpaBuffer::EMPTY;
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn empty() -> RpaBuffer {
        RpaBuffer::EMPTY
    }

    #[test]
    fn the_abi_version_is_one() {
        assert_eq!(rpa_abi_version(), 1);
    }

    #[test]
    fn null_arguments_are_refused_not_followed() {
        let mut out = empty();
        let mut handle: *mut RpaVault = std::ptr::null_mut();
        // SAFETY: a null path and a null key with length 0 are the refusals under test; `handle` and `out` are valid.
        let status = unsafe { rpa_vault_open(std::ptr::null(), std::ptr::null(), 0, &mut handle) };
        assert_eq!(status, Status::InvalidArgument.code());
        assert!(handle.is_null());
        // SAFETY: a null handle is refused before use; `out` is valid for one buffer.
        let status = unsafe { rpa_vault_identities(std::ptr::null(), &mut out) };
        assert_eq!(status, Status::InvalidArgument.code());
        assert!(out.data.is_null() && out.len == 0);
        // SAFETY: NULL is documented as ignored.
        unsafe { rpa_vault_close(std::ptr::null_mut()) };
        // SAFETY: NULL is documented as ignored.
        unsafe { rpa_buffer_free(std::ptr::null_mut()) };
    }

    #[test]
    fn a_missing_vault_file_answers_not_found_and_leaves_no_handle() -> TestResult {
        let path = CString::new("/nonexistent/rightpass-apple-ffi-test.vault")?;
        let key = [3u8; 32];
        let mut handle: *mut RpaVault = std::ptr::null_mut();
        // SAFETY: `path` is NUL-terminated, `key` is 32 readable bytes and `handle` is writable; all outlive the call.
        let status = unsafe { rpa_vault_open(path.as_ptr(), key.as_ptr(), key.len(), &mut handle) };
        assert_eq!(status, Status::NotFound.code());
        assert!(handle.is_null());
        Ok(())
    }

    #[test]
    fn a_published_buffer_is_returned_empty_and_a_second_free_is_harmless() -> TestResult {
        let mut out = empty();
        // SAFETY: `out` is valid for one buffer.
        unsafe { publish(&mut out, Zeroizing::new(b"synthetic".to_vec())) }?;
        assert_eq!(out.len, 9);
        assert!(!out.data.is_null());
        // SAFETY: `out` was filled by `publish` and not freed.
        unsafe { rpa_buffer_free(&mut out) };
        assert!(out.data.is_null() && out.len == 0);
        // SAFETY: an emptied buffer is documented as ignored.
        unsafe { rpa_buffer_free(&mut out) };
        Ok(())
    }

    #[test]
    fn text_refuses_invalid_utf8() {
        let bad = [0xffu8, 0xfe, 0x00];
        // SAFETY: `bad` is NUL-terminated and outlives the call.
        let result = unsafe { text(bad.as_ptr().cast::<c_char>()) };
        assert_eq!(result.err(), Some(Status::InvalidArgument));
    }
}
