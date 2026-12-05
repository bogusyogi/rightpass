//! The decisions behind the C ABI, in safe Rust: an unlocked, read-only view of the sealed vault copy and the three
//! things the AutoFill extension may ask of it.
//!
//! ## What the extension holds and what it asks
//!
//! The host app writes the sealed vault file into the App Group container and keeps the Account Root Key in the
//! Keychain behind biometry. The extension reads the key (the person is verified by that read), hands it to
//! [`Session::open`], and asks:
//!
//! * [`Session::identities_json`]: the metadata AutoFill needs (record id, user name, origins, relying party,
//!   credential id, user handle). No password, no private key.
//! * [`Session::password_fill_json`]: one password, only after the saved origins of that item equal the requested
//!   service exactly (`rightkit-password-vault` `fills_on`, https only, no suffix or subdomain match) and the user name
//!   is the one the identity named.
//! * [`Session::passkey_assert_json`]: one ES256 assertion through `rightkit-passkeys`, which validates the relying
//!   party (syntax, no IP address, no single label, no public suffix), compares it with the credential's own, and sets
//!   UP and UV from the proof alone.
//!
//! ## What this never does
//!
//! * It never writes the vault file. The vault is opened through `Vault::open`, which remembers the path, but no method
//!   that saves is called. A device-bound passkey would need a new signature counter written back, so such a credential
//!   is refused with [`Status::CounterNotPersistable`] before anything is signed. Synced passkeys (backup eligible,
//!   counter always 0) are the ones RightPass creates.
//! * It never creates a passkey. Registration needs a single writer for the vault; on iOS the app is that writer, and
//!   on macOS the engine is. See `apple/README.md`.
//! * It never derives a key. Argon2id runs in the app, not in an extension with a memory limit of a few tens of MB.
//!
//! ## Same rules as the engine
//!
//! The reserved agent collection is never listed or filled, the passkey item layout is the engine's
//! (`crates/engine/src/passkey.rs`: kind `passkey`, one secret field `passkey_record`), and the web caller is
//! `https://<rp_id>` because the OS has already matched the calling site or app to the relying party and the request
//! carries no origin.

#![forbid(unsafe_code)]

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use base64ct::{Base64UrlUnpadded, Encoding};
use rightkit_passkeys as pk;
use rightkit_password_vault::{fills_on, ItemKind, ItemSummary, Origin, RootKey, Vault};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::status::Status;

/// The reserved collection of the engine's agent module. Its items are never offered to AutoFill. The same text as
/// `rightkit_password_vault::engine::AGENT_COLLECTION`, which is behind the `engine` feature this crate does not link.
const AGENT_COLLECTION: &str = "RightPass Agent Access (managed)";
/// The secret field of a login that holds the password.
const PASSWORD_FIELD: &str = "password";
/// The secret field of a passkey item that holds the credential record.
const RECORD_FIELD: &str = "passkey_record";
/// The Account Root Key is 32 bytes.
const ROOT_KEY_LEN: usize = 32;
/// Longest relying-party ID: a DNS name.
const MAX_RP_ID: usize = 253;
/// Most identities one listing returns of each kind.
const MAX_IDENTITIES: usize = 20_000;

/// An unlocked, read-only view of one vault file.
pub struct Session {
    vault: Vault,
}

#[derive(Serialize)]
struct PasswordIdentity {
    record_id: String,
    title: String,
    user: String,
    origins: Vec<String>,
}

#[derive(Serialize)]
struct PasskeyIdentity {
    record_id: String,
    rp_id: String,
    user_name: String,
    user_display_name: String,
    credential_id: String,
    user_handle: String,
    /// False for a device-bound credential: this build cannot sign it, so AutoFill must not offer it.
    fillable: bool,
}

#[derive(Serialize)]
struct Identities {
    version: u32,
    passwords: Vec<PasswordIdentity>,
    passkeys: Vec<PasskeyIdentity>,
}

#[derive(Serialize)]
struct PasswordFill<'a> {
    user: &'a str,
    password: &'a str,
}

#[derive(Serialize)]
struct Assertion {
    credential_id: String,
    authenticator_data: String,
    signature: String,
    user_handle: String,
}

fn root_key_from(bytes: &[u8]) -> Result<RootKey, Status> {
    let array =
        Zeroizing::new(<[u8; ROOT_KEY_LEN]>::try_from(bytes).map_err(|_| Status::InvalidArgument)?);
    Ok(RootKey::from_bytes(&array))
}

/// The relying-party ID as plain ASCII host characters, the same rule the engine applies before the core sees it: an RP
/// ID with a path or user-info in it must never change which host is judged.
fn plain_rp_id(rp_id: &str) -> Result<&str, Status> {
    let plain = !rp_id.is_empty()
        && rp_id.len() <= MAX_RP_ID
        && rp_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    if plain {
        Ok(rp_id)
    } else {
        Err(Status::InvalidArgument)
    }
}

/// The public suffix list `rightkit-passkeys` asks its host for. When unsure it says yes, so the relying party is
/// refused rather than trusted (the same list and rule as the engine).
struct Suffixes;

impl pk::PublicSuffixList for Suffixes {
    fn is_public_suffix(&self, domain: &str) -> bool {
        psl::suffix_str(domain).is_none_or(|suffix| suffix == domain)
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Session {
    /// Opens the vault file at `path` and unlocks it with `root_key` (32 bytes, unwrapped by the host). A key that is
    /// not this vault's root, and a file that was altered, both answer [`Status::UnlockFailed`] or
    /// [`Status::VaultFormat`] and nothing is kept.
    pub fn open(path: &Path, root_key: &[u8]) -> Result<Session, Status> {
        let key = root_key_from(root_key)?;
        let mut vault = Vault::open(path).map_err(|e| Status::from_vault(&e))?;
        vault
            .unlock_with_root_key(key)
            .map_err(|e| Status::from_vault(&e))?;
        Ok(Session { vault })
    }

    /// [`Session::open`] over the bytes of a vault file already read. Nothing is ever written.
    pub fn open_from_bytes(bytes: &[u8], root_key: &[u8]) -> Result<Session, Status> {
        let key = root_key_from(root_key)?;
        let mut vault = Vault::open_from_bytes(bytes).map_err(|e| Status::from_vault(&e))?;
        vault
            .unlock_with_root_key(key)
            .map_err(|e| Status::from_vault(&e))?;
        Ok(Session { vault })
    }

    /// Every item outside the reserved agent collection.
    fn visible_items(&self) -> Result<Vec<ItemSummary>, Status> {
        if !self.vault.is_unlocked() {
            return Err(Status::Locked);
        }
        let hidden = self
            .vault
            .collections()
            .map_err(|e| Status::from_vault(&e))?
            .into_iter()
            .find(|c| c.name == AGENT_COLLECTION)
            .map(|c| c.id);
        Ok(self
            .vault
            .list()
            .map_err(|e| Status::from_vault(&e))?
            .into_iter()
            .filter(|item| hidden.as_deref() != Some(item.collection.as_str()))
            .collect())
    }

    /// The readable passkeys. A record this build cannot read (a newer version, a damaged one) is skipped, not guessed at.
    fn passkeys(&self) -> Result<Vec<(ItemSummary, pk::PasskeyCredential)>, Status> {
        let mut out = Vec::new();
        for item in self.visible_items()? {
            if item.kind != ItemKind::Passkey {
                continue;
            }
            let Ok(record) = self.vault.reveal(&item.id, RECORD_FIELD) else {
                continue;
            };
            let Ok(credential) = pk::PasskeyCredential::from_json_bytes(record.expose().as_bytes())
            else {
                continue;
            };
            out.push((item, credential));
        }
        Ok(out)
    }

    /// The AutoFill identities as JSON: `{version, passwords: [{record_id, title, user, origins}], passkeys:
    /// [{record_id, rp_id, user_name, user_display_name, credential_id, user_handle, fillable}]}`. Binary values are
    /// base64url without padding. A login is listed only when it has a user name, a password and at least one valid https origin.
    pub fn identities_json(&self) -> Result<Vec<u8>, Status> {
        let mut passwords = Vec::new();
        for item in self.visible_items()? {
            if item.kind != ItemKind::Login || passwords.len() >= MAX_IDENTITIES {
                continue;
            }
            let user = item.username.clone().unwrap_or_default();
            let origins: Vec<String> = item
                .origins
                .iter()
                .filter_map(|o| Origin::parse(o).ok())
                .map(|o| o.to_string())
                .collect();
            let has_password = item.secret_fields.iter().any(|f| f == PASSWORD_FIELD);
            if user.is_empty() || origins.is_empty() || !has_password {
                continue;
            }
            passwords.push(PasswordIdentity {
                record_id: item.id,
                title: item.title,
                user,
                origins,
            });
        }
        let passkeys = self
            .passkeys()?
            .into_iter()
            .take(MAX_IDENTITIES)
            .map(|(item, credential)| PasskeyIdentity {
                record_id: item.id,
                rp_id: credential.rp_id().to_string(),
                user_name: credential.user_name().to_string(),
                user_display_name: credential.user_display_name().to_string(),
                credential_id: Base64UrlUnpadded::encode_string(credential.credential_id()),
                user_handle: Base64UrlUnpadded::encode_string(credential.user_handle()),
                fillable: credential.counter_policy() == pk::CounterPolicy::Zero,
            })
            .collect();
        serde_json::to_vec(&Identities {
            version: 1,
            passwords,
            passkeys,
        })
        .map_err(|_| Status::Internal)
    }

    /// One password as JSON `{user, password}`, released only when item `record_id` is a login whose saved origins
    /// include `service_url` exactly (https only; no registrable-domain, suffix or subdomain match) and, when
    /// `expected_user` is given, whose user name equals it. The output holds the password: the caller zeroes it.
    pub fn password_fill_json(
        &self,
        record_id: &str,
        service_url: &str,
        expected_user: Option<&str>,
    ) -> Result<Zeroizing<Vec<u8>>, Status> {
        // A service that is not a plain https origin cannot be matched exactly, so it matches nothing.
        let page = Origin::parse(service_url).map_err(|_| Status::OriginMismatch)?;
        let item = self
            .visible_items()?
            .into_iter()
            .find(|item| item.id == record_id)
            .ok_or(Status::NoRecord)?;
        if item.kind != ItemKind::Login {
            return Err(Status::NoRecord);
        }
        let saved: Vec<Origin> = item
            .origins
            .iter()
            .filter_map(|o| Origin::parse(o).ok())
            .collect();
        if !fills_on(&saved, &page) {
            return Err(Status::OriginMismatch);
        }
        let user = item.username.as_deref().unwrap_or_default();
        if expected_user.is_some_and(|expected| expected != user) {
            return Err(Status::UserMismatch);
        }
        let password = self
            .vault
            .reveal(&item.id, PASSWORD_FIELD)
            .map_err(|_| Status::NoRecord)?;
        let out = serde_json::to_vec(&PasswordFill {
            user,
            password: password.expose(),
        })
        .map_err(|_| Status::Internal)?;
        Ok(Zeroizing::new(out))
    }

    /// One passkey assertion as JSON `{credential_id, authenticator_data, signature, user_handle}` (base64url, no
    /// padding; the signature is ASN.1 DER ECDSA). `user_verified` must be true: it is the caller's word that the
    /// person was verified for this very request, and without it nothing is signed ([`Status::NotVerified`]).
    pub fn passkey_assert_json(
        &self,
        rp_id: &str,
        client_data_hash: &[u8],
        credential_id: &[u8],
        user_verified: bool,
    ) -> Result<Vec<u8>, Status> {
        if !user_verified {
            return Err(Status::NotVerified);
        }
        let rp = plain_rp_id(rp_id)?;
        let hash = <[u8; 32]>::try_from(client_data_hash).map_err(|_| Status::InvalidArgument)?;
        let (_item, mut credential) = self
            .passkeys()?
            .into_iter()
            .find(|(_, c)| c.credential_id() == credential_id)
            .ok_or(Status::NoCredential)?;
        // The signature counter of a device-bound credential moves on every assertion and the new value must be stored
        // before the signature is released. This vault copy is read-only, so such a credential is refused up front.
        if credential.counter_policy() != pk::CounterPolicy::Zero {
            return Err(Status::CounterNotPersistable);
        }
        let user_handle = credential.user_handle().to_vec();
        let options = pk::RequestOptions {
            rp_id: Some(rp.to_string()),
            // The credential is chosen by id above; the core still compares its relying party with the validated one.
            allow_credentials: Vec::new(),
            user_verification: pk::UserVerification::Required,
        };
        let context = pk::ClientContext {
            caller: pk::Caller::Web {
                origin: format!("https://{rp}"),
            },
            psl: &Suffixes,
            policy: pk::MatchPolicy::default(),
            client_data: pk::ClientData::Hash(hash),
            user: pk::UserProof::Verification,
            now_unix: unix_now(),
        };
        let assertion =
            pk::get(&options, &context, &mut credential).map_err(|e| Status::from_passkey(&e))?;
        // The core signed with the credential asked for and a counter that did not move, or nothing is released.
        if assertion.credential_id.as_slice() != credential_id || assertion.sign_count != 0 {
            return Err(Status::Internal);
        }
        serde_json::to_vec(&Assertion {
            credential_id: Base64UrlUnpadded::encode_string(&assertion.credential_id),
            authenticator_data: Base64UrlUnpadded::encode_string(&assertion.authenticator_data),
            signature: Base64UrlUnpadded::encode_string(&assertion.signature),
            user_handle: Base64UrlUnpadded::encode_string(
                assertion
                    .user_handle
                    .as_deref()
                    .unwrap_or(user_handle.as_slice()),
            ),
        })
        .map_err(|_| Status::Internal)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use rightkit_password_vault::{ItemDraft, KdfParams, SecretString};
    use serde_json::Value;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const NOW: u64 = 1_700_000_000;
    const PASSWORD: &str = "synthetic-pass-1";

    struct Fixture {
        bytes: Vec<u8>,
        root: [u8; 32],
        login_id: String,
        synced_credential: Vec<u8>,
        bound_credential: Vec<u8>,
    }

    fn passkey_context<'a>(rp: &str) -> pk::ClientContext<'a> {
        pk::ClientContext {
            caller: pk::Caller::Web {
                origin: format!("https://{rp}"),
            },
            psl: &Suffixes,
            policy: pk::MatchPolicy::default(),
            client_data: pk::ClientData::Hash([7u8; 32]),
            user: pk::UserProof::Verification,
            now_unix: NOW,
        }
    }

    fn passkey_credential(rp: &str, backup: pk::Backup) -> Result<pk::PasskeyCredential, String> {
        let options = pk::CreationOptions {
            rp_id: Some(rp.to_string()),
            user_handle: vec![9u8; 16],
            user_name: "alice@example.com".to_string(),
            user_display_name: "Alice".to_string(),
            algorithms: vec![pk::ALG_ES256],
            exclude_credentials: Vec::new(),
            user_verification: pk::UserVerification::Required,
            backup,
        };
        pk::create(&options, &passkey_context(rp), &[])
            .map(|c| c.credential)
            .map_err(|e| e.to_string())
    }

    fn draft(collection: &str, kind: ItemKind, user: &str, origins: &[&str]) -> ItemDraft {
        ItemDraft {
            id: None,
            collection: collection.to_string(),
            kind,
            title: "Example".to_string(),
            username: Some(user.to_string()),
            origins: origins.iter().map(|o| (*o).to_string()).collect(),
            fields: BTreeMap::new(),
            secrets: BTreeMap::new(),
        }
    }

    fn fixture() -> Result<Fixture, Box<dyn std::error::Error>> {
        let (mut vault, _kit) =
            Vault::create_in_memory("correct horse battery", "Personal", KdfParams::minimum())?;
        let collection = vault
            .collections()?
            .first()
            .map(|c| c.id.clone())
            .ok_or("no collection")?;
        let mut login = draft(
            &collection,
            ItemKind::Login,
            "alice@example.com",
            &["https://example.com"],
        );
        login.secrets.insert(
            PASSWORD_FIELD.to_string(),
            SecretString::new(PASSWORD.to_string()),
        );
        let login_id = vault.save(login, NOW)?.id;
        let mut ids = Vec::new();
        for (rp, backup) in [
            ("example.com", pk::Backup::Synced { backed_up: false }),
            ("bound.example.org", pk::Backup::DeviceBound),
        ] {
            let credential = passkey_credential(rp, backup)?;
            let mut item = draft(&collection, ItemKind::Passkey, "alice@example.com", &[]);
            let record = credential.to_json_bytes()?;
            item.secrets.insert(
                RECORD_FIELD.to_string(),
                SecretString::new(String::from_utf8(record.to_vec())?),
            );
            vault.save(item, NOW)?;
            ids.push(credential.credential_id().to_vec());
        }
        let root = *vault.export_root_key()?.expose();
        let mut ids = ids.into_iter();
        Ok(Fixture {
            bytes: vault.to_bytes()?,
            root,
            login_id,
            synced_credential: ids.next().ok_or("no credential")?,
            bound_credential: ids.next().ok_or("no credential")?,
        })
    }

    fn open(f: &Fixture) -> Result<Session, Status> {
        Session::open_from_bytes(&f.bytes, &f.root)
    }

    /// A JSON value at a pointer path, or null: no indexing that could panic.
    fn at<'a>(value: &'a serde_json::Value, path: &str) -> &'a serde_json::Value {
        value.pointer(path).unwrap_or(&serde_json::Value::Null)
    }

    #[test]
    fn a_key_of_the_wrong_length_or_value_opens_nothing() -> TestResult {
        let f = fixture()?;
        assert_eq!(
            Session::open_from_bytes(&f.bytes, f.root.get(..31).unwrap_or(&[])).err(),
            Some(Status::InvalidArgument)
        );
        assert_eq!(
            Session::open_from_bytes(&f.bytes, &[1u8; 32]).err(),
            Some(Status::UnlockFailed)
        );
        assert_eq!(
            Session::open_from_bytes(b"not a vault", &f.root).err(),
            Some(Status::VaultFormat)
        );
        Ok(())
    }

    #[test]
    fn identities_name_logins_and_passkeys_and_hold_no_secret() -> TestResult {
        let f = fixture()?;
        let json = open(&f)?.identities_json()?;
        let text = String::from_utf8(json.clone())?;
        assert!(!text.contains(PASSWORD));
        let value: Value = serde_json::from_slice(&json)?;
        assert_eq!(at(&value, "/passwords").as_array().map(Vec::len), Some(1));
        assert_eq!(*at(&value, "/passwords/0/origins/0"), "https://example.com");
        assert_eq!(at(&value, "/passkeys").as_array().map(Vec::len), Some(2));
        let fillable: Vec<bool> = at(&value, "/passkeys")
            .as_array()
            .map(|list| list.iter().map(|p| *at(&p, "/fillable") == true).collect())
            .unwrap_or_default();
        assert_eq!(fillable.iter().filter(|b| **b).count(), 1);
        Ok(())
    }

    #[test]
    fn a_password_is_released_only_to_the_exact_origin_and_user() -> TestResult {
        let f = fixture()?;
        let session = open(&f)?;
        let filled = session.password_fill_json(
            &f.login_id,
            "https://example.com/login",
            Some("alice@example.com"),
        )?;
        let value: Value = serde_json::from_slice(&filled)?;
        assert_eq!(*at(&value, "/password"), PASSWORD);
        for (url, status) in [
            ("https://evil.example.com", Status::OriginMismatch),
            ("https://example.com.evil.net", Status::OriginMismatch),
            ("https://example.com:8443", Status::OriginMismatch),
            ("http://example.com", Status::OriginMismatch),
            ("example.com", Status::OriginMismatch),
            ("https://user@example.com", Status::OriginMismatch),
        ] {
            assert_eq!(
                session.password_fill_json(&f.login_id, url, None).err(),
                Some(status),
                "{url}"
            );
        }
        assert_eq!(
            session
                .password_fill_json(
                    &f.login_id,
                    "https://example.com",
                    Some("mallory@example.com")
                )
                .err(),
            Some(Status::UserMismatch)
        );
        assert_eq!(
            session
                .password_fill_json("item_missing", "https://example.com", None)
                .err(),
            Some(Status::NoRecord)
        );
        Ok(())
    }

    #[test]
    fn a_passkey_item_is_not_a_password_record() -> TestResult {
        let f = fixture()?;
        let session = open(&f)?;
        let listing: Value = serde_json::from_slice(&session.identities_json()?)?;
        let passkey_record = at(&listing, "/passkeys/0/record_id")
            .as_str()
            .ok_or("no id")?
            .to_string();
        assert_eq!(
            session
                .password_fill_json(&passkey_record, "https://example.com", None)
                .err(),
            Some(Status::NoRecord)
        );
        Ok(())
    }

    #[test]
    fn a_synced_passkey_signs_with_user_verification_and_a_zero_counter() -> TestResult {
        let f = fixture()?;
        let json =
            open(&f)?.passkey_assert_json("example.com", &[7u8; 32], &f.synced_credential, true)?;
        let value: Value = serde_json::from_slice(&json)?;
        let data = Base64UrlUnpadded::decode_vec(
            at(&value, "/authenticator_data")
                .as_str()
                .ok_or("no data")?,
        )?;
        // UP | UV | BE, no BS, no AT; the counter bytes are zero.
        assert_eq!(data.get(32), Some(&0x0D));
        assert_eq!(data.get(33..37), Some(&[0u8; 4][..]));
        let signature = Base64UrlUnpadded::decode_vec(
            at(&value, "/signature").as_str().ok_or("no signature")?,
        )?;
        assert_eq!(signature.first(), Some(&0x30));
        assert_eq!(
            Base64UrlUnpadded::decode_vec(at(&value, "/user_handle").as_str().ok_or("no handle")?)?,
            vec![9u8; 16]
        );
        Ok(())
    }

    #[test]
    fn nothing_is_signed_without_verification_or_for_the_wrong_relying_party() -> TestResult {
        let f = fixture()?;
        let session = open(&f)?;
        assert_eq!(
            session
                .passkey_assert_json("example.com", &[7u8; 32], &f.synced_credential, false)
                .err(),
            Some(Status::NotVerified)
        );
        // The credential belongs to example.com; another relying party is refused by the core.
        assert_eq!(
            session
                .passkey_assert_json("other.example.net", &[7u8; 32], &f.synced_credential, true)
                .err(),
            Some(Status::NoCredential)
        );
        for bad in [
            "example.com/@evil.com",
            "",
            "user@example.com",
            "example.com:443",
            "com",
        ] {
            assert!(
                session
                    .passkey_assert_json(bad, &[7u8; 32], &f.synced_credential, true)
                    .is_err(),
                "{bad}"
            );
        }
        assert_eq!(
            session
                .passkey_assert_json("example.com", &[7u8; 31], &f.synced_credential, true)
                .err(),
            Some(Status::InvalidArgument)
        );
        assert_eq!(
            session
                .passkey_assert_json("example.com", &[7u8; 32], &[1u8; 32], true)
                .err(),
            Some(Status::NoCredential)
        );
        Ok(())
    }

    #[test]
    fn a_device_bound_passkey_is_refused_because_its_counter_cannot_be_stored() -> TestResult {
        let f = fixture()?;
        assert_eq!(
            open(&f)?
                .passkey_assert_json("bound.example.org", &[7u8; 32], &f.bound_credential, true)
                .err(),
            Some(Status::CounterNotPersistable)
        );
        Ok(())
    }
}
