//! The broker's files, all under one state directory the operator names (`--state-dir`, absolute). Nothing is read from the
//! environment and nothing is written anywhere else.
//!
//! ```text
//! <state>/workload.key        the workload's two seeds (Ed25519, X25519), owner-only; `--key-file` moves it
//! <state>/issuer.json         the owner issuer's public keys, pinned by the short code at enrollment
//! <state>/package.json        the enrollment package: the signed credential and the sealed shares (its presence = enrolled)
//! <state>/revocations.json    the last revocation list that verified, and when
//! <state>/vault/              the agent-only vault file and the wrapped Secret Key
//! <state>/suite/              the local service endpoint agents connect to
//! ```
use std::path::{Path, PathBuf};

use rightkit_vault_sync::{DeviceId, DeviceKeys};
use rightpass_workload::package::Package;
use rightpass_workload::text::{hex_array, hex_encode};
use serde_json::{json, Value};
use zeroize::Zeroizing;

const KEY_FORMAT: &str = "rightpass-workload-key/1";
const ISSUER_FORMAT: &str = "rightpass-workload-issuer/1";

/// The most any state file may be.
const MAX_FILE_BYTES: u64 = 1024 * 1024;

pub struct StateDir {
    root: PathBuf,
}

impl StateDir {
    /// `path` must be absolute: the broker runs as a service, where a relative path means nothing stable.
    pub fn new(path: &str) -> Result<StateDir, String> {
        let root = PathBuf::from(path);
        if !root.is_absolute() {
            return Err("--state-dir must be an absolute path".to_string());
        }
        Ok(StateDir { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Creates the state directory and the vault directory owner-only.
    pub fn ensure(&self) -> Result<(), String> {
        rightpass_protocol::ensure_private_dir(&self.root)?;
        rightpass_protocol::ensure_private_dir(&self.vault_dir())
    }

    pub fn default_key_file(&self) -> PathBuf {
        self.root.join("workload.key")
    }

    pub fn issuer_file(&self) -> PathBuf {
        self.root.join("issuer.json")
    }

    pub fn package_file(&self) -> PathBuf {
        self.root.join("package.json")
    }

    pub fn revocations_file(&self) -> PathBuf {
        self.root.join("revocations.json")
    }

    pub fn vault_dir(&self) -> PathBuf {
        self.root.join("vault")
    }

    pub fn vault_file(&self) -> PathBuf {
        self.vault_dir().join("workload.rkpv")
    }

    pub fn wrapped_key_file(&self) -> PathBuf {
        self.vault_dir().join("secret-key.sealed")
    }

    pub fn suite_dir(&self) -> PathBuf {
        self.root.join("suite")
    }
}

/// Owner-only, whole-file, atomic.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    rightkit_fs::atomic::atomic_write_private(path, bytes)
        .map_err(|e| format!("{} could not be written: {e}", path.display()))
}

/// A state file's text, bounded. `None` when it does not exist.
pub fn read_optional(path: &Path) -> Result<Option<String>, String> {
    match std::fs::metadata(path) {
        Ok(meta) if meta.len() > MAX_FILE_BYTES => Err(format!(
            "{} is too large to be a state file",
            path.display()
        )),
        Ok(_) => std::fs::read_to_string(path)
            .map(Some)
            .map_err(|e| format!("{} could not be read: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{} could not be read: {e}", path.display())),
    }
}

/// The workload's keys. The seeds are zeroed on drop.
pub struct Keys {
    pub sign_seed: Zeroizing<[u8; 32]>,
    pub enc_seed: Zeroizing<[u8; 32]>,
    pub device: DeviceKeys,
}

impl Keys {
    pub fn from_seeds(
        sign_seed: Zeroizing<[u8; 32]>,
        enc_seed: Zeroizing<[u8; 32]>,
    ) -> Result<Keys, String> {
        let device = DeviceKeys::from_seeds(&sign_seed, &enc_seed).map_err(|e| e.to_string())?;
        Ok(Keys {
            sign_seed,
            enc_seed,
            device,
        })
    }
}

pub fn save_keys(path: &Path, keys: &Keys) -> Result<(), String> {
    let text = Zeroizing::new(format!(
        "{KEY_FORMAT}\n{}\n{}\n",
        hex_encode(keys.sign_seed.as_slice()),
        hex_encode(keys.enc_seed.as_slice())
    ));
    write_private(path, text.as_bytes())
}

pub fn load_keys(path: &Path) -> Result<Keys, String> {
    let text = Zeroizing::new(read_optional(path)?.ok_or_else(|| {
        format!(
            "{} does not exist: this machine is not enrolled (run `rp-broker enroll`)",
            path.display()
        )
    })?);
    let mut lines = text.lines();
    let bad = || format!("{} is not a workload key file", path.display());
    if lines.next() != Some(KEY_FORMAT) {
        return Err(bad());
    }
    let sign = lines.next().and_then(hex_array::<32>).ok_or_else(bad)?;
    let enc = lines.next().and_then(hex_array::<32>).ok_or_else(bad)?;
    Keys::from_seeds(Zeroizing::new(sign), Zeroizing::new(enc))
}

/// The owner issuer this machine pinned at enrollment.
pub struct Issuer {
    pub sign_key: [u8; 32],
    pub enc_key: [u8; 32],
    pub id: DeviceId,
}

impl Issuer {
    pub fn new(sign_key: [u8; 32], enc_key: [u8; 32]) -> Issuer {
        let id = DeviceId::derive(&sign_key, &enc_key);
        Issuer {
            sign_key,
            enc_key,
            id,
        }
    }
}

pub fn save_issuer(path: &Path, issuer: &Issuer) -> Result<(), String> {
    let value = json!({
        "format": ISSUER_FORMAT,
        "sign_key": hex_encode(&issuer.sign_key),
        "enc_key": hex_encode(&issuer.enc_key),
    });
    write_private(path, value.to_string().as_bytes())
}

pub fn load_issuer(path: &Path) -> Result<Issuer, String> {
    let text = read_optional(path)?.ok_or_else(|| {
        format!(
            "{} does not exist: this machine is not enrolled",
            path.display()
        )
    })?;
    let bad = || format!("{} is not an issuer pin", path.display());
    let value: Value = serde_json::from_str(&text).map_err(|_| bad())?;
    if value.get("format").and_then(Value::as_str) != Some(ISSUER_FORMAT) {
        return Err(bad());
    }
    let key = |name: &str| {
        value
            .get(name)
            .and_then(Value::as_str)
            .and_then(hex_array::<32>)
    };
    match (key("sign_key"), key("enc_key")) {
        (Some(sign), Some(enc)) => Ok(Issuer::new(sign, enc)),
        _ => Err(bad()),
    }
}

pub fn load_package(path: &Path) -> Result<Package, String> {
    let text = read_optional(path)?.ok_or_else(|| {
        format!(
            "{} does not exist: this machine is not enrolled",
            path.display()
        )
    })?;
    Package::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
}
