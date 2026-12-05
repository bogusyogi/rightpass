//! Verification of a signature the OS made, with CNG (`bcrypt.dll`): the signature over a plugin request, against the
//! key the OS gave at registration, and the signature over a user-verification result, against the key the OS keeps
//! for that. Both keys are fetched from the OS by CLSID ([`crate::win::ffi::Api`]), never from a request: a request that
//! carries its own key is not a thing this code can be tricked into using.
//!
//! Padding follows the Microsoft sample's `VerifySignatureHelper`: an RSA key verifies with PSS, SHA-256 and a 32-byte
//! salt (`BCRYPT_PSS_PADDING_INFO`, [`PSS_SALT_BYTES`]); an ECDSA key verifies the digest as it is. The sample reaches
//! this through `NCryptImportKey`/`NCryptVerifySignature`; this uses the equivalent CNG calls (`BCryptImportKeyPair`
//! with the RSA or ECC public blob type, `BCryptVerifySignature`).
//!
//! Fail closed: no key, an unrecognised key blob, an oversize signature, any CNG error and any bad signature are all
//! "not verified". There is no "unknown, allow".

use core::ffi::c_void;
use std::sync::Mutex;

use windows::core::{GUID, PCWSTR};
use windows::Win32::Security::Cryptography::{
    BCryptCloseAlgorithmProvider, BCryptDestroyKey, BCryptImportKeyPair,
    BCryptOpenAlgorithmProvider, BCryptVerifySignature, BCRYPT_ALG_HANDLE, BCRYPT_ECCPUBLIC_BLOB,
    BCRYPT_ECDSA_P256_ALGORITHM, BCRYPT_FLAGS, BCRYPT_KEY_HANDLE,
    BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS, BCRYPT_PAD_PSS, BCRYPT_PSS_PADDING_INFO,
    BCRYPT_RSAPUBLIC_BLOB, BCRYPT_RSA_ALGORITHM, BCRYPT_SHA256_ALGORITHM,
};

use crate::ceremony::RequestVerifier;
use crate::verify::{key_kind, request_digest, signature_in_bounds, KeyKind, PSS_SALT_BYTES};
use crate::win::ffi::api;

struct AlgGuard(BCRYPT_ALG_HANDLE);

impl Drop for AlgGuard {
    fn drop(&mut self) {
        // SAFETY: the handle was opened by BCryptOpenAlgorithmProvider and is closed exactly once.
        let _closed = unsafe { BCryptCloseAlgorithmProvider(self.0, 0) };
    }
}

struct KeyGuard(BCRYPT_KEY_HANDLE);

impl Drop for KeyGuard {
    fn drop(&mut self) {
        // SAFETY: the handle was imported by BCryptImportKeyPair and is destroyed exactly once.
        let _destroyed = unsafe { BCryptDestroyKey(self.0) };
    }
}

/// `true` only if `signature` is a valid signature of `digest` under the public key `key_blob`.
pub fn verify_digest(key_blob: &[u8], digest: &[u8; 32], signature: &[u8]) -> bool {
    if !signature_in_bounds(signature) {
        return false;
    }
    let Some(kind) = key_kind(key_blob) else {
        return false;
    };
    let (algorithm, blob_type): (PCWSTR, PCWSTR) = match kind {
        KeyKind::RsaPublic => (BCRYPT_RSA_ALGORITHM, BCRYPT_RSAPUBLIC_BLOB),
        KeyKind::EcdsaP256Public => (BCRYPT_ECDSA_P256_ALGORITHM, BCRYPT_ECCPUBLIC_BLOB),
    };
    let mut alg = BCRYPT_ALG_HANDLE::default();
    // SAFETY: `alg` is a live local and the strings are static; the handle is released by the guard below.
    let opened = unsafe {
        BCryptOpenAlgorithmProvider(
            &mut alg,
            algorithm,
            PCWSTR::null(),
            BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS(0),
        )
    };
    if opened.0 != 0 {
        return false;
    }
    let _alg_guard = AlgGuard(alg);
    let mut key = BCRYPT_KEY_HANDLE::default();
    // SAFETY: `alg` is the open handle above, `key` a live local, `key_blob` a live slice; the imported key is
    // destroyed by the guard below.
    let imported = unsafe { BCryptImportKeyPair(alg, None, blob_type, &mut key, key_blob, 0) };
    if imported.0 != 0 {
        return false;
    }
    let _key_guard = KeyGuard(key);
    let status = match kind {
        KeyKind::RsaPublic => {
            let padding = BCRYPT_PSS_PADDING_INFO {
                pszAlgId: BCRYPT_SHA256_ALGORITHM,
                cbSalt: PSS_SALT_BYTES,
            };
            let padding_ptr: *const c_void = core::ptr::from_ref(&padding).cast();
            // SAFETY: `key` is the imported key, `padding_ptr` points at `padding`, which outlives the call, and the
            // digest and signature are live slices.
            unsafe {
                BCryptVerifySignature(key, Some(padding_ptr), digest, signature, BCRYPT_PAD_PSS)
            }
        }
        // SAFETY: `key` is the imported key and the digest and signature are live slices.
        KeyKind::EcdsaP256Public => unsafe {
            BCryptVerifySignature(key, None, digest, signature, BCRYPT_FLAGS(0))
        },
    };
    // STATUS_SUCCESS is exactly 0. STATUS_INVALID_SIGNATURE and every other value are a refusal.
    status.0 == 0
}

/// The OS verifier: the signing key is fetched from the OS on first use and again once if a signature fails (the person
/// may have re-registered the plugin, which changes the key).
pub struct OsVerifier {
    clsid: GUID,
    key: Mutex<Option<Vec<u8>>>,
}

impl OsVerifier {
    pub fn new(clsid: GUID) -> Self {
        OsVerifier {
            clsid,
            key: Mutex::new(None),
        }
    }

    fn fetch(&self) -> Option<Vec<u8>> {
        api().operation_signing_key(&self.clsid).ok()
    }
}

impl RequestVerifier for OsVerifier {
    fn verify(&self, encoded_request: &[u8], signature: &[u8]) -> bool {
        let digest = request_digest(encoded_request);
        let cached = self.key.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(key) = &cached {
            if verify_digest(key, &digest, signature) {
                return true;
            }
        }
        // One refetch. If the OS gives the same key, the signature is simply bad.
        let Some(fresh) = self.fetch() else {
            return false;
        };
        if cached.as_ref() == Some(&fresh) {
            return false;
        }
        let ok = verify_digest(&fresh, &digest, signature);
        if ok {
            *self.key.lock().unwrap_or_else(|e| e.into_inner()) = Some(fresh);
        }
        ok
    }
}
