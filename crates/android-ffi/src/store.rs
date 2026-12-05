//! The vault file in app storage, opened for one call.
//!
//! * **Where**: `<files dir>/vault/vault.rkpv`, the same file name as the desktop engine. The files directory is the
//!   app-private one `RightKit.init` captured (`rightkit_android::handle()`); the Kotlin side never passes a vault path.
//! * **How it opens**: read the file, unlock it with the 32-byte root key the Android Keystore released after a
//!   `BiometricPrompt`, and nothing else. There is no password path here and no cached key: the caller owns the key and
//!   zeroes its copy, this module zeroes the one it makes, and the vault drops its keys when the call ends.
//! * **Serialised**: one lock per process, so the provider service, the Autofill service and the unlock activity (all in
//!   the app's one process) never read-modify-write the file at once. Another process writing the same file (the main
//!   app's sync, if it is given its own process) is not excluded; see the README.
//! * **How a passkey is stored**: the engine's convention, so a passkey made here opens on the desktop: a vault item of
//!   kind `passkey`, in the first collection that is not the reserved agent collection, title the relying party, non-secret
//!   fields `rp_id` and `credential_id`, and one secret field `passkey_record` holding the versioned JSON record of
//!   `rightkit_passkeys::PasskeyCredential`. This is a copy of the logic in `crates/engine/src/passkey.rs`; the shared
//!   place for it does not exist yet (reported to the integration owner).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use base64ct::{Base64UrlUnpadded, Encoding};
use rightkit_passkeys as pk;
use rightkit_password_vault::{ItemDraft, ItemKind, ItemSummary, RootKey, SecretString, Vault};
use zeroize::Zeroizing;

use crate::error::Failure;

pub const VAULT_DIR: &str = "vault";
pub const VAULT_FILE: &str = "vault.rkpv";
/// The secret field that holds the credential record.
pub const RECORD_FIELD: &str = "passkey_record";
pub const FIELD_RP_ID: &str = "rp_id";
pub const FIELD_CREDENTIAL_ID: &str = "credential_id";
/// The name of the reserved collection the agent module keeps its sealed state in
/// (`rightkit_password_vault::engine::AGENT_COLLECTION`, which is behind the `engine` feature). Passkeys and logins are
/// never read from or written to it. A copy: if the published constant changes, this must.
const AGENT_COLLECTION: &str = "RightPass Agent Access (managed)";

static VAULT_LOCK: Mutex<()> = Mutex::new(());

/// Holds the process-wide vault lock for the life of one call.
pub struct Guard {
    _lock: MutexGuard<'static, ()>,
}

pub fn lock_process() -> Result<Guard, Failure> {
    VAULT_LOCK
        .lock()
        .map(|lock| Guard { _lock: lock })
        .map_err(|_| Failure::internal("vault lock poisoned"))
}

pub fn vault_path(files_dir: &Path) -> PathBuf {
    files_dir.join(VAULT_DIR).join(VAULT_FILE)
}

/// Opens the vault under `files_dir` and unlocks it with `root_key`. A key that is not 32 bytes, or is not this vault's
/// root, answers `unlock_failed` and leaves nothing open.
pub fn open_unlocked(files_dir: &Path, root_key: &[u8]) -> Result<Vault, Failure> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    if root_key.len() != bytes.len() {
        return Err(Failure::new(
            "unlock_failed",
            "the root key is not 32 bytes",
        ));
    }
    bytes.copy_from_slice(root_key);
    let mut vault = Vault::open(&vault_path(files_dir))?;
    vault.unlock_with_root_key(RootKey::from_bytes(&bytes))?;
    Ok(vault)
}

/// A passkey item and its decoded record.
pub struct Stored {
    pub item: ItemSummary,
    pub credential: pk::PasskeyCredential,
}

fn agent_collection(vault: &Vault) -> Result<Option<String>, Failure> {
    Ok(vault
        .collections()?
        .into_iter()
        .find(|c| c.name == AGENT_COLLECTION)
        .map(|c| c.id))
}

/// Every readable passkey of an unlocked vault, outside the reserved agent collection. A record this build cannot read (a
/// newer version, a damaged one) is skipped, not guessed at.
pub fn load_passkeys(vault: &Vault) -> Result<Vec<Stored>, Failure> {
    if !vault.is_unlocked() {
        return Err(Failure::new("locked", "the vault is locked"));
    }
    let hidden = agent_collection(vault)?;
    let mut out = Vec::new();
    for item in vault.list()? {
        if item.kind != ItemKind::Passkey || hidden.as_deref() == Some(item.collection.as_str()) {
            continue;
        }
        let Ok(record) = vault.reveal(&item.id, RECORD_FIELD) else {
            continue;
        };
        let Ok(credential) = pk::PasskeyCredential::from_json_bytes(record.expose().as_bytes())
        else {
            continue;
        };
        out.push(Stored { item, credential });
    }
    Ok(out)
}

fn record_secret(credential: &pk::PasskeyCredential) -> Result<SecretString, Failure> {
    let json = credential.to_json_bytes()?;
    let text = String::from_utf8(json.to_vec())
        .map_err(|_| Failure::internal("the passkey record is not text"))?;
    Ok(SecretString::new(text))
}

/// The collection a new item goes into: the first one that is not the reserved agent collection.
pub fn target_collection(vault: &Vault) -> Result<String, Failure> {
    vault
        .collections()?
        .into_iter()
        .find(|c| c.name != AGENT_COLLECTION)
        .map(|c| c.id)
        .ok_or(Failure::new(
            "no_collection",
            "the vault has no collection to keep an item in",
        ))
}

/// Writes a new passkey item. The credential exists for the relying party only after this returns.
pub fn store_new(
    vault: &mut Vault,
    credential: &pk::PasskeyCredential,
    now: u64,
) -> Result<(), Failure> {
    let collection = target_collection(vault)?;
    let user = if credential.user_name().is_empty() {
        credential.user_display_name()
    } else {
        credential.user_name()
    };
    let mut fields = BTreeMap::new();
    fields.insert(FIELD_RP_ID.to_string(), credential.rp_id().to_string());
    fields.insert(
        FIELD_CREDENTIAL_ID.to_string(),
        Base64UrlUnpadded::encode_string(credential.credential_id()),
    );
    let mut secrets = BTreeMap::new();
    secrets.insert(RECORD_FIELD.to_string(), record_secret(credential)?);
    vault.save(
        ItemDraft {
            id: None,
            collection,
            kind: ItemKind::Passkey,
            title: credential.rp_id().to_string(),
            username: Some(user.to_string()),
            origins: Vec::new(),
            fields,
            secrets,
        },
        now,
    )?;
    Ok(())
}

/// Writes a new revision of an existing passkey item with its record replaced (a device-bound credential's signature
/// counter moved). Every other secret field of the item is read and written back: a field left out of a save is removed.
pub fn store_update(
    vault: &mut Vault,
    item: &ItemSummary,
    credential: &pk::PasskeyCredential,
    now: u64,
) -> Result<(), Failure> {
    let mut secrets = BTreeMap::new();
    for name in &item.secret_fields {
        if name != RECORD_FIELD {
            secrets.insert(name.clone(), vault.reveal(&item.id, name)?);
        }
    }
    secrets.insert(RECORD_FIELD.to_string(), record_secret(credential)?);
    vault.save(
        ItemDraft {
            id: Some(item.id.clone()),
            collection: item.collection.clone(),
            kind: item.kind,
            title: item.title.clone(),
            username: item.username.clone(),
            origins: item.origins.clone(),
            fields: item.fields.clone(),
            secrets,
        },
        now,
    )?;
    Ok(())
}

/// Every readable item of an unlocked vault outside the reserved agent collection.
pub fn visible_items(vault: &Vault) -> Result<Vec<ItemSummary>, Failure> {
    if !vault.is_unlocked() {
        return Err(Failure::new("locked", "the vault is locked"));
    }
    let hidden = agent_collection(vault)?;
    Ok(vault
        .list()?
        .into_iter()
        .filter(|item| hidden.as_deref() != Some(item.collection.as_str()))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_vault_file_is_under_the_app_files_dir() {
        let path = vault_path(Path::new("/data/user/0/app/files"));
        assert!(path.ends_with(Path::new("vault").join("vault.rkpv")));
    }

    #[test]
    fn a_root_key_of_the_wrong_length_is_refused_before_the_file_is_read() {
        let failure = open_unlocked(Path::new("/nonexistent"), &[0u8; 31]).err();
        assert_eq!(failure.map(|f| f.code), Some("unlock_failed"));
    }

    #[test]
    fn a_missing_vault_is_named() {
        let failure = open_unlocked(Path::new("/nonexistent-rightpass-test"), &[0u8; 32]).err();
        assert_eq!(failure.map(|f| f.code), Some("no_vault"));
    }
}
