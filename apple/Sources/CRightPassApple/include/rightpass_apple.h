// RightPass Apple credential provider: the C ABI of librightpass_apple_ffi.a (crate rightpass-apple-ffi).
//
// Written by hand to match crates/apple-ffi/src/ffi.rs. A change in either file is a change in both, and
// RPA_ABI_VERSION moves with it; the Swift side checks rpa_abi_version() before it calls anything else.
//
// Rules:
//  * Every function returns a status code (0 is success). On a non-zero code the output is empty
//    (RpaBuffer {NULL, 0}, *out_vault == NULL).
//  * Rust allocates every output buffer; return it with rpa_buffer_free, which zeroes it first.
//  * Text is NUL-terminated UTF-8. Nothing passed in is kept after the call returns.
//  * A vault handle is used by one thread at a time. The ABI never writes the vault file.

#ifndef RIGHTPASS_APPLE_H
#define RIGHTPASS_APPLE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RPA_ABI_VERSION 1

// Status codes. Never renumbered or reused (crates/apple-ffi/src/status.rs).
enum {
    RPA_OK = 0,
    RPA_INVALID_ARGUMENT = 1,
    RPA_NOT_FOUND = 2,              // no vault file at the path
    RPA_UNLOCK_FAILED = 3,          // the root key does not open this vault
    RPA_LOCKED = 4,
    RPA_VAULT_FORMAT = 5,           // not a vault this build reads, or a record failed authentication
    RPA_NO_RECORD = 6,              // no such login, or it holds no password
    RPA_ORIGIN_MISMATCH = 7,        // the saved origins do not include the requested service exactly
    RPA_USER_MISMATCH = 8,          // the user name is not the one the identity named
    RPA_NO_CREDENTIAL = 9,          // no passkey with that credential id for that relying party
    RPA_DENIED = 10,                // the passkey core refused (origin, relying party, verification)
    RPA_COUNTER_NOT_PERSISTABLE = 11, // device-bound passkey: the new counter cannot be stored read-only
    RPA_NOT_VERIFIED = 12,          // no proof the person was verified for this request
    RPA_INTERNAL = 99
};

// An opaque vault handle.
typedef struct RpaVault RpaVault;

// A buffer Rust allocated. Return it with rpa_buffer_free.
typedef struct RpaBuffer {
    uint8_t *data;
    size_t len;
} RpaBuffer;

// What a passkey assertion is asked for.
typedef struct RpaAssertRequest {
    const char *rp_id;                  // NUL-terminated UTF-8
    const uint8_t *client_data_hash;    // 32 bytes
    size_t client_data_hash_len;
    const uint8_t *credential_id;       // the passkey the system chose
    size_t credential_id_len;
    uint8_t user_verified;              // must be 1: the person was verified for this very request
} RpaAssertRequest;

int32_t rpa_abi_version(void);

// Opens the sealed vault file at `path` and unlocks it with the 32-byte Account Root Key the host unwrapped.
int32_t rpa_vault_open(const char *path, const uint8_t *root_key, size_t root_key_len, RpaVault **out_vault);

// Closes a handle and drops its keys. NULL is ignored.
void rpa_vault_close(RpaVault *vault);

// The AutoFill identities as JSON {version, passwords:[...], passkeys:[...]}. Never a password or a private key.
int32_t rpa_vault_identities(const RpaVault *vault, RpaBuffer *out);

// One password as JSON {"user","password"}, only when the item is a login saved for exactly `service_url` and, if
// `expected_user` is not NULL, for that user. The buffer holds the password.
int32_t rpa_password_fill(const RpaVault *vault, const char *record_id, const char *service_url,
                          const char *expected_user, RpaBuffer *out);

// One passkey assertion as JSON {"credential_id","authenticator_data","signature","user_handle"} (base64url, no padding).
int32_t rpa_passkey_assert(const RpaVault *vault, const RpaAssertRequest *request, RpaBuffer *out);

// Zeroes and frees a buffer Rust returned, and sets it back to empty. NULL is ignored.
void rpa_buffer_free(RpaBuffer *buffer);

#ifdef __cplusplus
}
#endif

#endif
