//! The operations the JNI surface exposes, as plain functions over plain arguments. Every one returns a JSON text the
//! Kotlin side parses: `{"ok":true, ...}` or `{"ok":false,"error":<code>,"detail":<fixed text>}`. Nothing here panics
//! and nothing carries a key or a request value in an error.
//!
//! Order of every passkey operation, and why:
//!
//! 1. Parse the request and the caller facts (bounded, strict).
//! 2. Establish the caller (`caller::establish`) and let the passkey core validate it (origin, relying party, public
//!    suffix, app binding) **before the vault file is opened**. A caller that fails never makes the file be read.
//! 3. For a creation or an assertion, require `user_proof = verification` (2): the Kotlin side passes it only after a
//!    `BiometricPrompt` with the auth-per-use Keystore key succeeded, which is also what released the root key. Anything
//!    else is refused before the file is opened.
//! 4. Open the vault with the root key, do the work, store what changed **before** the response is returned (a relying
//!    party is never given a credential the vault does not hold, and a device-bound counter is saved before a signature is
//!    released).

#![forbid(unsafe_code)]

use std::path::Path;

use base64ct::{Base64UrlUnpadded, Encoding};
use rightkit_passkeys as pk;
use serde_json::{json, Value};

use crate::assetlinks;
use crate::caller::{self, CallerFacts, Stage};
use crate::error::Failure;
use crate::logins;
use crate::store;
use crate::webauthn::{self, Purpose};

/// The proof code the Kotlin side passes after the person was verified.
pub const PROOF_VERIFICATION: i32 = 2;

/// Wraps a result as the JSON text the boundary returns.
pub fn envelope(result: Result<Value, Failure>) -> String {
    let value = match result {
        Ok(Value::Object(mut map)) => {
            map.insert("ok".to_string(), Value::Bool(true));
            Value::Object(map)
        }
        Ok(other) => json!({ "ok": true, "value": other }),
        Err(failure) => failure_value(failure),
    };
    value.to_string()
}

pub fn failure_value(failure: Failure) -> Value {
    json!({ "ok": false, "error": failure.code, "detail": failure.detail })
}

fn require_verification(code: i32) -> Result<(), Failure> {
    if code == PROOF_VERIFICATION {
        Ok(())
    } else {
        Err(Failure::new(
            "verification_required",
            "a passkey operation needs user verification",
        ))
    }
}

fn response_text(value: &Value) -> Result<Value, Failure> {
    let text = serde_json::to_string(value).map_err(|_| Failure::internal("response json"))?;
    Ok(json!({ "response_json": text }))
}

/// The relying party a request names, for the Kotlin side to fetch its Digital Asset Links file from. Pure.
/// `{rp_id}`; `rp_id` is `null` when the request names none (a web caller's default, refused for an app later).
pub fn relying_party(purpose_code: i32, request_json: &str) -> Result<Value, Failure> {
    let purpose = Purpose::from_code(purpose_code).ok_or(Failure::malformed("purpose"))?;
    let rp_id = match purpose {
        Purpose::Get => webauthn::parse_get(request_json)?.rp_id,
        Purpose::Create => webauthn::parse_create(request_json)?.rp_id,
    };
    Ok(json!({ "rp_id": rp_id }))
}

/// Does the relying party's assetlinks text bind this package and certificate. Pure. `{bound, reason}`.
pub fn decide_app_binding(
    assetlinks_json: &str,
    package: &str,
    cert_sha256_hex: &str,
) -> Result<Value, Failure> {
    let listed = assetlinks::bound_apps(assetlinks_json)?;
    Ok(match assetlinks::observed_app(package, cert_sha256_hex) {
        Err(reason) => json!({ "bound": false, "reason": reason.as_str() }),
        Ok(app) if assetlinks::is_listed(&listed, &app) => {
            json!({ "bound": true, "reason": "match" })
        }
        Ok(_) => json!({ "bound": false, "reason": "no_match" }),
    })
}

/// The passkeys that may answer a get request: `{candidates: [{credential_id, user_name, user_display_name, rp_id}]}`.
/// No key and no user handle. Needs the vault open, so the person was verified to get here; it proves no UV for signing.
pub fn list_passkeys(
    files_dir: &Path,
    root_key: &[u8],
    caller_json: &str,
    request_json: &str,
) -> Result<Value, Failure> {
    let facts = CallerFacts::parse(caller_json)?;
    let request = webauthn::parse_get(request_json)?;
    let established = caller::establish(
        &facts,
        Purpose::Get,
        Stage::Listing,
        request.rp_id.as_deref(),
        &request.challenge,
    )?;
    let options = pk::RequestOptions {
        rp_id: request.rp_id.clone(),
        allow_credentials: request.allow.clone(),
        user_verification: pk::UserVerification::Required,
    };
    let context = caller::context(&established, pk::UserProof::None);
    // The core validates the caller against an empty store first: a bad caller never makes the file be read.
    pk::candidates(&options, &context, &[])?;
    if request.allow_requested && request.allow.is_empty() {
        return Ok(json!({ "candidates": [] }));
    }
    let _guard = store::lock_process()?;
    let vault = store::open_unlocked(files_dir, root_key)?;
    let credentials: Vec<pk::PasskeyCredential> = store::load_passkeys(&vault)?
        .into_iter()
        .map(|stored| stored.credential)
        .collect();
    let found = pk::candidates(&options, &context, &credentials)?;
    let candidates: Vec<Value> = found
        .into_iter()
        .map(|c| {
            json!({
                "credential_id": Base64UrlUnpadded::encode_string(c.credential_id()),
                "user_name": c.user_name(),
                "user_display_name": c.user_display_name(),
                "rp_id": c.rp_id(),
            })
        })
        .collect();
    Ok(json!({ "candidates": candidates }))
}

/// Creates and stores a passkey: `{response_json}` is the `RegistrationResponseJSON` for `CreatePublicKeyCredentialResponse`.
pub fn create_passkey(
    files_dir: &Path,
    root_key: &[u8],
    caller_json: &str,
    request_json: &str,
    user_proof: i32,
) -> Result<Value, Failure> {
    let facts = CallerFacts::parse(caller_json)?;
    let request = webauthn::parse_create(request_json)?;
    let established = caller::establish(
        &facts,
        Purpose::Create,
        Stage::Signing,
        request.rp_id.as_deref(),
        &request.challenge,
    )?;
    require_verification(user_proof)?;
    let options = pk::CreationOptions {
        rp_id: request.rp_id.clone(),
        user_handle: request.user_handle.clone(),
        user_name: request.user_name.clone(),
        user_display_name: request.user_display_name.clone(),
        algorithms: request.algorithms.clone(),
        exclude_credentials: request.exclude.clone(),
        user_verification: pk::UserVerification::Required,
        // New credentials are backup eligible (BE=1, BS=0) with a signature counter of 0, as the engine does: the vault
        // syncs them, and the core reports what is true.
        backup: pk::Backup::Synced { backed_up: false },
    };
    let context = caller::context(&established, pk::UserProof::Verification);
    // Validate the caller before the file is read, with the same check as a listing; `create` does it again before it
    // draws a secret.
    let probe = pk::RequestOptions {
        rp_id: request.rp_id.clone(),
        allow_credentials: Vec::new(),
        user_verification: pk::UserVerification::Required,
    };
    pk::candidates(&probe, &context, &[])?;
    let _guard = store::lock_process()?;
    let mut vault = store::open_unlocked(files_dir, root_key)?;
    let existing: Vec<pk::PasskeyCredential> = store::load_passkeys(&vault)?
        .into_iter()
        .map(|stored| stored.credential)
        .collect();
    let creation = pk::create(&options, &context, &existing)?;
    store::store_new(&mut vault, &creation.credential, caller::now_unix())?;
    response_text(&webauthn::registration_json(
        &creation.attestation,
        established.client_data_json.as_deref(),
    ))
}

/// Signs an assertion with the credential the person chose: `{response_json}` is the `AuthenticationResponseJSON` for
/// `PublicKeyCredential`. The core checks the caller, the relying party against the credential's own and the allow list
/// again, whatever the chooser did.
pub fn get_assertion(
    files_dir: &Path,
    root_key: &[u8],
    caller_json: &str,
    request_json: &str,
    credential_id_b64: &str,
    user_proof: i32,
) -> Result<Value, Failure> {
    let facts = CallerFacts::parse(caller_json)?;
    let request = webauthn::parse_get(request_json)?;
    let established = caller::establish(
        &facts,
        Purpose::Get,
        Stage::Signing,
        request.rp_id.as_deref(),
        &request.challenge,
    )?;
    require_verification(user_proof)?;
    if request.allow_requested && request.allow.is_empty() {
        return Err(Failure::new(
            "no_credential",
            "no usable allowed credential",
        ));
    }
    let chosen = Base64UrlUnpadded::decode_vec(credential_id_b64)
        .map_err(|_| Failure::malformed("credential id"))?;
    let options = pk::RequestOptions {
        rp_id: request.rp_id.clone(),
        allow_credentials: request.allow.clone(),
        user_verification: pk::UserVerification::Required,
    };
    let context = caller::context(&established, pk::UserProof::Verification);
    pk::candidates(&options, &context, &[])?;

    let _guard = store::lock_process()?;
    let mut vault = store::open_unlocked(files_dir, root_key)?;
    let mut stored = store::load_passkeys(&vault)?;
    let entry = stored
        .iter_mut()
        .find(|s| s.credential.credential_id() == chosen.as_slice())
        .ok_or(Failure::new("no_credential", "no_credential"))?;
    let counter_before = entry.credential.sign_count();
    let assertion = pk::get(&options, &context, &mut entry.credential)?;
    // A device-bound credential's counter moved: store it before the signature is released, or a replay of the counter
    // would look like a cloned authenticator. Synced credentials report 0 and never get here.
    if entry.credential.sign_count() != counter_before {
        store::store_update(
            &mut vault,
            &entry.item,
            &entry.credential,
            caller::now_unix(),
        )?;
    }
    response_text(&webauthn::assertion_json(
        &assertion,
        established.client_data_json.as_deref(),
    ))
}

/// Logins that may be offered to the target (Autofill and Credential Manager passwords). See `logins`.
pub fn list_logins(files_dir: &Path, root_key: &[u8], target_json: &str) -> Result<Value, Failure> {
    logins::list(files_dir, root_key, target_json)
}

/// One login's username and password, after the target is decided again. See `logins::reveal`.
pub fn reveal_login(
    files_dir: &Path,
    root_key: &[u8],
    item_id: &str,
    target_json: &str,
) -> Result<Value, Failure> {
    logins::reveal(files_dir, root_key, item_id, target_json)
}

/// Saves a new login for the target. See `logins::save`.
pub fn save_login(
    files_dir: &Path,
    root_key: &[u8],
    target_json: &str,
    title: &str,
    username: &str,
    password: &str,
) -> Result<Value, Failure> {
    logins::save(
        files_dir,
        root_key,
        target_json,
        title,
        username,
        password,
        caller::now_unix(),
    )
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use rightkit_password_vault::{KdfParams, Vault};

    use super::*;

    // Synthetic values only: repeated patterns, example.com, no real certificate or person.
    const CERT: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const CERT_OTHER: &str = "ff23456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const CHALLENGE: &str = "AAECAwQFBgcICQoLDA0ODw";

    fn at<'a>(value: &'a Value, path: &str) -> &'a Value {
        value.pointer(path).unwrap_or(&Value::Null)
    }

    fn temp_files_dir(name: &str) -> PathBuf {
        // Unique per process, per test and per run. Not removed afterwards: `std::fs::remove_dir_all` is a disallowed
        // method in this workspace, and the files are synthetic and live under the OS temp directory.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "rightpass-android-ffi-{}-{nanos}-{name}",
            std::process::id()
        ))
    }

    fn make_vault(files_dir: &Path) -> Vec<u8> {
        let path = store::vault_path(files_dir);
        let (vault, _kit) = Vault::create(
            &path,
            "correct horse battery staple",
            "Personal",
            KdfParams::minimum(),
        )
        .unwrap();
        vault.export_root_key().unwrap().expose().to_vec()
    }

    fn browser_caller(origin: &str) -> String {
        json!({
            "package": "com.example.browser",
            "signer_cert_sha256": [CERT],
            "privileged_origin": origin,
            "client_data_hash": Base64UrlUnpadded::encode_string(&[9u8; 32]),
        })
        .to_string()
    }

    fn create_request(rp: &str) -> String {
        json!({
            "challenge": CHALLENGE,
            "rp": { "id": rp, "name": "Example" },
            "user": { "id": "AQID", "name": "person@example.com", "displayName": "Person" },
            "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }],
        })
        .to_string()
    }

    fn get_request(rp: &str, allow: &str) -> String {
        format!(r#"{{"challenge":"{CHALLENGE}","rpId":"{rp}"{allow}}}"#)
    }

    #[test]
    fn a_passkey_made_in_a_privileged_browser_lists_and_signs_in_the_same_browser_only() {
        let dir = temp_files_dir("roundtrip");
        let key = make_vault(&dir);
        let caller = browser_caller("https://example.com");

        let created =
            create_passkey(&dir, &key, &caller, &create_request("example.com"), 2).unwrap();
        let registration: Value =
            serde_json::from_str(at(&created, "/response_json").as_str().unwrap()).unwrap();
        let id = at(&registration, "/id").as_str().unwrap().to_string();
        // A privileged browser builds its own clientDataJSON: the provider leaves it out.
        assert!(at(&registration, "/response")
            .get("clientDataJSON")
            .is_none());

        let listed = list_passkeys(&dir, &key, &caller, &get_request("example.com", "")).unwrap();
        assert_eq!(at(&listed, "/candidates").as_array().map(Vec::len), Some(1));

        let signed =
            get_assertion(&dir, &key, &caller, &get_request("example.com", ""), &id, 2).unwrap();
        assert!(at(&signed, "/response_json").as_str().is_some());

        // The same passkey is not offered to a look-alike origin, and an assertion for it is refused.
        let phish = browser_caller("https://example.com.evil.test");
        let phish_list = list_passkeys(&dir, &key, &phish, &get_request("example.com", ""));
        assert_eq!(phish_list.err().map(|f| f.code), Some("origin_refused"));
        let phish_sign = get_assertion(&dir, &key, &phish, &get_request("example.com", ""), &id, 2);
        assert!(phish_sign.is_err());
    }

    #[test]
    fn an_app_gets_a_passkey_only_when_the_relying_party_lists_it() {
        let dir = temp_files_dir("app");
        let key = make_vault(&dir);
        let links = |cert: &str| {
            format!(
                r#"[{{"relation":["delegate_permission/common.get_login_creds"],"target":{{"namespace":"android_app","package_name":"com.example.app","sha256_cert_fingerprints":["{cert}"]}}}}]"#
            )
        };
        let app = |cert: &str, listed: &str| {
            json!({
                "package": "com.example.app",
                "signer_cert_sha256": [cert],
                "asset_links": links(listed),
            })
            .to_string()
        };
        let good = app(CERT, CERT);
        let created = create_passkey(&dir, &key, &good, &create_request("example.com"), 2).unwrap();
        let registration: Value =
            serde_json::from_str(at(&created, "/response_json").as_str().unwrap()).unwrap();
        // An app caller gets a clientDataJSON built here, naming the apk key hash and the package.
        let client_data = at(&registration, "/response/clientDataJSON")
            .as_str()
            .unwrap();
        let client_data = Base64UrlUnpadded::decode_vec(client_data).unwrap();
        let client_data = String::from_utf8(client_data).unwrap();
        assert!(client_data.contains(r#""type":"webauthn.create""#));
        assert!(client_data.contains(r#""androidPackageName":"com.example.app""#));
        assert!(client_data.contains("android:apk-key-hash:"));

        // A repackaged app (same package, other certificate) is refused for the listing and the signature alike.
        let repackaged = app(CERT_OTHER, CERT);
        let listed = list_passkeys(&dir, &key, &repackaged, &get_request("example.com", ""));
        assert_eq!(listed.err().map(|f| f.code), Some("app_not_bound"));
        let id = at(&registration, "/id").as_str().unwrap();
        let signed = get_assertion(
            &dir,
            &key,
            &repackaged,
            &get_request("example.com", ""),
            id,
            2,
        );
        assert_eq!(signed.err().map(|f| f.code), Some("app_not_bound"));
    }

    #[test]
    fn nothing_is_signed_or_created_without_user_verification() {
        let dir = temp_files_dir("proof");
        let key = make_vault(&dir);
        let caller = browser_caller("https://example.com");
        for proof in [0, 1, 3, -1] {
            let created =
                create_passkey(&dir, &key, &caller, &create_request("example.com"), proof);
            assert_eq!(created.err().map(|f| f.code), Some("verification_required"));
            let signed = get_assertion(
                &dir,
                &key,
                &caller,
                &get_request("example.com", ""),
                "AQIDBAUGBwgJCgsMDQ4PEA",
                proof,
            );
            assert_eq!(signed.err().map(|f| f.code), Some("verification_required"));
        }
    }

    #[test]
    fn a_refused_caller_never_makes_the_vault_be_read() {
        // No vault exists here: a read would answer `no_vault`. The caller is refused first.
        let missing = Path::new("/nonexistent-rightpass-ffi-dir");
        let phish = browser_caller("https://evil.test");
        let result = list_passkeys(missing, &[0u8; 32], &phish, &get_request("example.com", ""));
        assert_eq!(result.err().map(|f| f.code), Some("origin_refused"));
    }

    #[test]
    fn a_refused_caller_never_makes_the_vault_be_read_on_creation_either() {
        let missing = Path::new("/nonexistent-rightpass-ffi-dir");
        let phish = browser_caller("https://example.com.evil.test");
        let result = create_passkey(
            missing,
            &[0u8; 32],
            &phish,
            &create_request("example.com"),
            2,
        );
        assert_eq!(result.err().map(|f| f.code), Some("origin_refused"));
    }

    #[test]
    fn an_allow_list_of_unusable_entries_lists_nothing() {
        let missing = Path::new("/nonexistent-rightpass-ffi-dir");
        let caller = browser_caller("https://example.com");
        let request = get_request(
            "example.com",
            r#","allowCredentials":[{"type":"other","id":"AQID"}]"#,
        );
        let listed = list_passkeys(missing, &[0u8; 32], &caller, &request).unwrap();
        assert_eq!(at(&listed, "/candidates").as_array().map(Vec::len), Some(0));
    }

    #[test]
    fn the_wrong_root_key_opens_nothing() {
        let dir = temp_files_dir("wrongkey");
        let _ = make_vault(&dir);
        let caller = browser_caller("https://example.com");
        let result = list_passkeys(&dir, &[1u8; 32], &caller, &get_request("example.com", ""));
        assert_eq!(result.err().map(|f| f.code), Some("unlock_failed"));
    }

    #[test]
    fn the_envelope_names_ok_and_never_carries_a_value_in_an_error() {
        let ok: Value = serde_json::from_str(&envelope(Ok(json!({"a": 1})))).unwrap();
        assert_eq!(*at(&ok, "/ok"), json!(true));
        let err: Value =
            serde_json::from_str(&envelope(Err(Failure::malformed("challenge")))).unwrap();
        assert_eq!(*at(&err, "/ok"), json!(false));
        assert_eq!(*at(&err, "/error"), json!("malformed"));
    }

    #[test]
    fn the_binding_decision_reports_a_reason() {
        let links = format!(
            r#"[{{"relation":["delegate_permission/common.get_login_creds"],"target":{{"namespace":"android_app","package_name":"com.example.app","sha256_cert_fingerprints":["{CERT}"]}}}}]"#
        );
        let yes = decide_app_binding(&links, "com.example.app", CERT).unwrap();
        assert_eq!(*at(&yes, "/bound"), json!(true));
        let no = decide_app_binding(&links, "com.example.app", CERT_OTHER).unwrap();
        assert_eq!(*at(&no, "/reason"), json!("no_match"));
        let bad = decide_app_binding(&links, "example", CERT).unwrap();
        assert_eq!(*at(&bad, "/reason"), json!("bad_app_id"));
    }

    #[test]
    fn the_relying_party_is_read_from_either_request() {
        let get = relying_party(0, &get_request("example.com", "")).unwrap();
        assert_eq!(*at(&get, "/rp_id"), json!("example.com"));
        let create = relying_party(1, &create_request("example.com")).unwrap();
        assert_eq!(*at(&create, "/rp_id"), json!("example.com"));
        assert!(relying_party(7, "{}").is_err());
    }
}
