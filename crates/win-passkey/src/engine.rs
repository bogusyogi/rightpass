//! The plugin's link to the RightPass engine: the wire contract of the passkey endpoint, strict parsing of the
//! engine's answers, and the verified connection.
//!
//! The plugin holds no vault key, no private key and no stored credential. It sends what the OS asked for plus the
//! proof it gathered (`user_proof`), and receives authenticator data and a signature, or a list of names.
//!
//! ## Where it connects
//!
//! The engine hosts the endpoint as a second local service, [`rightpass_protocol::PASSKEY_SERVICE`], beside the vault
//! broker. It is not a label on the broker: the broker's window, CLI and agent method lists belong to the published
//! vault crate and have no place for a provider, and giving the provider the window label would hand it `reveal`.
//! The engine admits only a caller signed by the RightPass owner identity that is also the provider executable
//! installed beside it, and only the four methods below.
//!
//! ## Wire contract (the engine side is `crates/engine/src/passkey.rs`)
//!
//! `hello` app label [`PASSKEY_APP`]; the endpoint may be asked exactly [`PASSKEY_METHODS`].
//!
//! * `vault.passkey.status` params `null` result `{unlocked: bool}`. No credential data.
//! * `vault.passkey.list`   params `{rp_id: string, allow: [b64url], limit: number|null}`
//!   result `{candidates: [{credential_id, user_name, user_display_name}]}`. No key material, no user handle.
//! * `vault.passkey.create` params `{rp_id, client_data_hash, user: {id, name, display_name}, algorithms: [i64],
//!   exclude: [b64url], user_proof, transaction_id}` result `{credential_id, authenticator_data}`.
//! * `vault.passkey.get`    params `{rp_id, client_data_hash, allow: [b64url], credential_id, user_proof,
//!   transaction_id}` result `{credential_id, authenticator_data, signature, user_handle: b64url|null}`.
//!
//! Binary values are base64url without padding. `user_proof` is always `"verification"` from this plugin, and the
//! engine refuses a create or get that carries anything else.

#![forbid(unsafe_code)]

use std::sync::Mutex;
use std::time::Duration;

use base64ct::{Base64UrlUnpadded, Encoding};
use rightkit_daemon::{
    Client, ClientConfig, ConnectError, HostExpectation, ServiceError, ERROR_CONNECTION_CLOSED,
    ERROR_FORBIDDEN, ERROR_NOT_ALLOWED, ERROR_UNAUTHENTICATED, ERROR_UNAVAILABLE,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::request::UserEntity;

/// The `hello` app label of the passkey endpoint (from `rightpass-protocol`, where the engine reads it too).
pub const PASSKEY_APP: &str = rightpass_protocol::PASSKEY_APP;
pub const METHOD_STATUS: &str = rightpass_protocol::PASSKEY_METHOD_STATUS;
pub const METHOD_LIST: &str = rightpass_protocol::PASSKEY_METHOD_LIST;
pub const METHOD_CREATE: &str = rightpass_protocol::PASSKEY_METHOD_CREATE;
pub const METHOD_GET: &str = rightpass_protocol::PASSKEY_METHOD_GET;
/// Every method this crate can send. A method outside the list is refused before it reaches the wire.
pub const PASSKEY_METHODS: &[&str] = rightpass_protocol::PASSKEY_METHODS;
/// The only proof the plugin ever sends: Windows Hello verified the user for this operation.
pub const PROOF_VERIFICATION: &str = "verification";
/// Bound on connecting and on each call.
pub const CALL_DEADLINE: Duration = Duration::from_secs(30);

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;
/// `rpIdHash (32) || flags (1) || signCount (4)`.
const AUTH_DATA_MIN: usize = 37;

/// Why the engine did not give an answer. The engine's own message is dropped, never shown or logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineFailure {
    /// The vault is locked or does not exist. The person must unlock RightPass; the plugin cannot.
    Locked,
    Excluded,
    NoCredential,
    UnsupportedAlgorithm,
    /// The engine refused this caller, method or request.
    Refused,
    Invalid,
    /// The engine is not running or the connection closed.
    Unavailable,
    /// Something answered at the endpoint and it was not the engine executable. Nothing was sent.
    HostIdentity,
    Transport,
    /// The engine answered, but the answer is not consistent with the request. Nothing is released.
    BadAnswer,
}

pub fn classify(error: &ServiceError) -> EngineFailure {
    match error.code.as_str() {
        "locked" | "no_vault" => EngineFailure::Locked,
        "credential_excluded" => EngineFailure::Excluded,
        "no_credential" => EngineFailure::NoCredential,
        "unsupported_algorithm" => EngineFailure::UnsupportedAlgorithm,
        "denied" | ERROR_FORBIDDEN | ERROR_NOT_ALLOWED | ERROR_UNAUTHENTICATED => {
            EngineFailure::Refused
        }
        "invalid" => EngineFailure::Invalid,
        ERROR_UNAVAILABLE | ERROR_CONNECTION_CLOSED => EngineFailure::Unavailable,
        _ => EngineFailure::Transport,
    }
}

/// The engine as the ceremonies see it.
pub trait Engine: Send + Sync {
    fn call(&self, method: &str, params: Value) -> Result<Value, EngineFailure>;
}

// --- requests -----------------------------------------------------------------------------------------------

fn b64(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

fn unb64(text: &str) -> Result<Vec<u8>, EngineFailure> {
    Base64UrlUnpadded::decode_vec(text).map_err(|_| EngineFailure::BadAnswer)
}

/// A transaction id as a lower-case hex string (the OS's GUID bytes, in the order the plugin received them).
pub fn transaction_hex(id: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for b in id {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// `{unlocked: bool}` from `vault.passkey.status`. Anything else is a bad answer, never "unlocked".
pub fn parse_status(answer: &Value) -> Result<bool, EngineFailure> {
    answer
        .get("unlocked")
        .and_then(Value::as_bool)
        .ok_or(EngineFailure::BadAnswer)
}

pub fn list_params(rp_id: Option<&str>, allow: &[Vec<u8>], limit: Option<u32>) -> Value {
    json!({
        "rp_id": rp_id,
        "allow": allow.iter().map(|id| b64(id)).collect::<Vec<_>>(),
        "limit": limit,
    })
}

pub fn create_params(
    rp_id: &str,
    client_data_hash: &[u8; 32],
    user: &UserEntity,
    algorithms: &[i64],
    exclude: &[Vec<u8>],
    transaction: &[u8; 16],
) -> Value {
    json!({
        "rp_id": rp_id,
        "client_data_hash": b64(client_data_hash),
        "user": {
            "id": b64(&user.id),
            "name": user.name,
            "display_name": user.display_name,
        },
        "algorithms": algorithms,
        "exclude": exclude.iter().map(|id| b64(id)).collect::<Vec<_>>(),
        "user_proof": PROOF_VERIFICATION,
        "transaction_id": transaction_hex(transaction),
    })
}

pub fn get_params(
    rp_id: &str,
    client_data_hash: &[u8; 32],
    allow: &[Vec<u8>],
    credential_id: &[u8],
    transaction: &[u8; 16],
) -> Value {
    json!({
        "rp_id": rp_id,
        "client_data_hash": b64(client_data_hash),
        "allow": allow.iter().map(|id| b64(id)).collect::<Vec<_>>(),
        "credential_id": b64(credential_id),
        "user_proof": PROOF_VERIFICATION,
        "transaction_id": transaction_hex(transaction),
    })
}

// --- answers ------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub credential_id: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
}

/// At most this many candidates are read from an answer; more is a bad answer.
pub const MAX_CANDIDATES: usize = 256;

pub fn parse_candidates(answer: &Value) -> Result<Vec<Candidate>, EngineFailure> {
    let items = answer
        .get("candidates")
        .and_then(Value::as_array)
        .ok_or(EngineFailure::BadAnswer)?;
    if items.len() > MAX_CANDIDATES {
        return Err(EngineFailure::BadAnswer);
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let id = item
            .get("credential_id")
            .and_then(Value::as_str)
            .ok_or(EngineFailure::BadAnswer)?;
        let text = |key: &str| {
            item.get(key)
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_default()
        };
        out.push(Candidate {
            credential_id: unb64(id)?,
            user_name: text("user_name"),
            user_display_name: text("user_display_name"),
        });
    }
    Ok(out)
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    for (slot, byte) in out.iter_mut().zip(digest.as_slice().iter()) {
        *slot = *byte;
    }
    out
}

/// The cross-check that stops a wrong answer from looking right: the authenticator data must bind to the RP ID the
/// OS signed (an ASCII RP ID is compared lower-cased, the form the core stores), report UP and UV (the plugin did
/// verify the user, and an engine that says otherwise is not released), and carry the attested credential data
/// exactly when this is a creation. Returns the data it checked.
fn check_auth_data(data: Vec<u8>, rp_id: &str, creation: bool) -> Result<Vec<u8>, EngineFailure> {
    if data.len() < AUTH_DATA_MIN {
        return Err(EngineFailure::BadAnswer);
    }
    if !rp_id.is_ascii() {
        // An internationalised RP ID reaches the plugin as punycode; anything else cannot be checked here.
        return Err(EngineFailure::BadAnswer);
    }
    let expected = sha256(rp_id.to_ascii_lowercase().as_bytes());
    if data.get(..32) != Some(expected.as_slice()) {
        return Err(EngineFailure::BadAnswer);
    }
    let flags = data.get(32).copied().ok_or(EngineFailure::BadAnswer)?;
    if flags & FLAG_UP == 0 || flags & FLAG_UV == 0 {
        return Err(EngineFailure::BadAnswer);
    }
    if (flags & FLAG_AT != 0) != creation {
        return Err(EngineFailure::BadAnswer);
    }
    Ok(data)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Created {
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
}

pub fn parse_created(answer: &Value, rp_id: &str) -> Result<Created, EngineFailure> {
    let credential_id = unb64(
        answer
            .get("credential_id")
            .and_then(Value::as_str)
            .ok_or(EngineFailure::BadAnswer)?,
    )?;
    let data = unb64(
        answer
            .get("authenticator_data")
            .and_then(Value::as_str)
            .ok_or(EngineFailure::BadAnswer)?,
    )?;
    let data = check_auth_data(data, rp_id, true)?;
    // The attested credential data must name the credential the engine says it created:
    // rpIdHash(32) flags(1) counter(4) aaguid(16) idLen(2) id(...).
    // The AAGUID must be the one this plugin registered with the OS (`response::AAGUID`).
    if data.get(37..53) != Some(crate::response::AAGUID.as_slice()) {
        return Err(EngineFailure::BadAnswer);
    }
    let len_bytes = data.get(53..55).ok_or(EngineFailure::BadAnswer)?;
    let id_len = usize::from(u16::from_be_bytes([
        len_bytes.first().copied().unwrap_or(0),
        len_bytes.get(1).copied().unwrap_or(0),
    ]));
    let attested = data.get(55..55 + id_len).ok_or(EngineFailure::BadAnswer)?;
    if id_len == 0 || attested != credential_id.as_slice() {
        return Err(EngineFailure::BadAnswer);
    }
    Ok(Created {
        credential_id,
        authenticator_data: data,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assertion {
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    /// ASN.1 DER ECDSA signature.
    pub signature: Vec<u8>,
    pub user_handle: Option<Vec<u8>>,
}

pub fn parse_assertion(
    answer: &Value,
    rp_id: &str,
    requested_credential: &[u8],
) -> Result<Assertion, EngineFailure> {
    let field = |key: &str| -> Result<Vec<u8>, EngineFailure> {
        unb64(
            answer
                .get(key)
                .and_then(Value::as_str)
                .ok_or(EngineFailure::BadAnswer)?,
        )
    };
    let credential_id = field("credential_id")?;
    // The engine signed with the credential the plugin asked for, or nothing is released.
    if credential_id.as_slice() != requested_credential {
        return Err(EngineFailure::BadAnswer);
    }
    let authenticator_data = check_auth_data(field("authenticator_data")?, rp_id, false)?;
    let signature = field("signature")?;
    // A DER ECDSA-Sig-Value for P-256 is a SEQUENCE of at most 72 bytes.
    if signature.first() != Some(&0x30) || signature.len() < 8 || signature.len() > 72 {
        return Err(EngineFailure::BadAnswer);
    }
    let user_handle = match answer.get("user_handle") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(unb64(s)?),
        Some(_) => return Err(EngineFailure::BadAnswer),
    };
    Ok(Assertion {
        credential_id,
        authenticator_data,
        signature,
        user_handle,
    })
}

// --- the verified connection --------------------------------------------------------------------------------

/// One verified `rightkit-daemon` connection to the engine, one call at a time, reconnected on demand.
pub struct DaemonEngine {
    config: ClientConfig,
    expect: HostExpectation,
    client: Mutex<Option<Client>>,
}

fn engine_file() -> String {
    if cfg!(windows) {
        format!("{}.exe", rightpass_protocol::ENGINE_NAME)
    } else {
        rightpass_protocol::ENGINE_NAME.to_string()
    }
}

impl DaemonEngine {
    /// Nothing connects until the first call. The host must be the `rightpass-engine` executable installed beside
    /// this one: the OS identifies it before any byte is sent.
    pub fn new() -> Result<Self, EngineFailure> {
        let suite = rightpass_protocol::app_suite().map_err(|_| EngineFailure::Unavailable)?;
        let expect = HostExpectation::sibling_executable(engine_file())
            .map_err(|_| EngineFailure::HostIdentity)?;
        let config = ClientConfig::new(
            rightpass_protocol::PASSKEY_SERVICE.to_string(),
            PASSKEY_APP.to_string(),
        )
        .deadline(Some(CALL_DEADLINE))
        .ignore_env_overrides(true)
        .suite(suite);
        Ok(DaemonEngine {
            config,
            expect,
            client: Mutex::new(None),
        })
    }
}

impl Engine for DaemonEngine {
    fn call(&self, method: &str, params: Value) -> Result<Value, EngineFailure> {
        if !PASSKEY_METHODS.contains(&method) {
            return Err(EngineFailure::Refused);
        }
        let mut slot = self.client.lock().unwrap_or_else(|e| e.into_inner());
        let live = slot.as_ref().is_some_and(|client| !client.is_closed());
        if !live {
            *slot = None;
            match Client::connect_expecting(&self.config, &self.expect) {
                Ok(client) => *slot = Some(client),
                Err(ConnectError::Service(error)) => return Err(classify(&error)),
                // Something answered and it was the wrong program: never reported as "unavailable".
                Err(_) => return Err(EngineFailure::HostIdentity),
            }
        }
        match slot.as_ref() {
            Some(client) => client.call(method, params).map_err(|e| classify(&e)),
            None => Err(EngineFailure::Unavailable),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth_data(rp: &str, flags: u8, attested: Option<&[u8]>) -> Vec<u8> {
        let mut out = sha256(rp.as_bytes()).to_vec();
        out.push(flags);
        out.extend_from_slice(&[0, 0, 0, 0]);
        if let Some(id) = attested {
            out.extend_from_slice(&[0u8; 16]);
            out.extend_from_slice(&(id.len() as u16).to_be_bytes());
            out.extend_from_slice(id);
            out.extend_from_slice(&[0xa5]);
        }
        out
    }

    #[test]
    fn creation_answer_must_bind_to_rp_flags_and_credential() {
        let id = [7u8; 32];
        let good = json!({
            "credential_id": b64(&id),
            "authenticator_data": b64(&auth_data("example.com", 0x45, Some(&id))),
        });
        assert!(parse_created(&good, "Example.com").is_ok());
        // Wrong RP.
        assert_eq!(
            parse_created(&good, "evil.example"),
            Err(EngineFailure::BadAnswer)
        );
        // No UV flag.
        let no_uv = json!({
            "credential_id": b64(&id),
            "authenticator_data": b64(&auth_data("example.com", 0x41, Some(&id))),
        });
        assert_eq!(
            parse_created(&no_uv, "example.com"),
            Err(EngineFailure::BadAnswer)
        );
        // The attested id differs from the one reported.
        let other = json!({
            "credential_id": b64(&[8u8; 32]),
            "authenticator_data": b64(&auth_data("example.com", 0x45, Some(&id))),
        });
        assert_eq!(
            parse_created(&other, "example.com"),
            Err(EngineFailure::BadAnswer)
        );
    }

    #[test]
    fn assertion_answer_must_name_the_requested_credential() {
        let id = [7u8; 32];
        let mut sig = vec![0x30, 0x44];
        sig.extend_from_slice(&[0x02; 68]);
        let answer = json!({
            "credential_id": b64(&id),
            "authenticator_data": b64(&auth_data("example.com", 0x05, None)),
            "signature": b64(&sig),
            "user_handle": null,
        });
        assert!(parse_assertion(&answer, "example.com", &id).is_ok());
        assert_eq!(
            parse_assertion(&answer, "example.com", &[9u8; 32]),
            Err(EngineFailure::BadAnswer)
        );
        // An attested-credential flag on an assertion is wrong.
        let with_at = json!({
            "credential_id": b64(&id),
            "authenticator_data": b64(&auth_data("example.com", 0x45, None)),
            "signature": b64(&sig),
        });
        assert_eq!(
            parse_assertion(&with_at, "example.com", &id),
            Err(EngineFailure::BadAnswer)
        );
    }

    #[test]
    fn methods_are_the_four_and_only_the_four() {
        assert_eq!(PASSKEY_METHODS.len(), 4);
        assert!(PASSKEY_METHODS
            .iter()
            .all(|m| m.starts_with("vault.passkey.")));
        assert!(PASSKEY_METHODS.contains(&METHOD_STATUS));
    }

    #[test]
    fn status_must_say_unlocked_in_so_many_words() {
        assert_eq!(parse_status(&json!({"unlocked": true})), Ok(true));
        assert_eq!(parse_status(&json!({"unlocked": false})), Ok(false));
        assert_eq!(parse_status(&json!({})), Err(EngineFailure::BadAnswer));
        assert_eq!(
            parse_status(&json!({"unlocked": "yes"})),
            Err(EngineFailure::BadAnswer)
        );
    }
}
