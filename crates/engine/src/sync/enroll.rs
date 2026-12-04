//! The bytes of an enrollment, exactly as the web vault builds and reads them, so a desktop and a browser can approve
//! and join one another. The layouts are a copy of `rightkit-vault-wasm` (`pairing.rs`, `crypt.rs`, `wire.rs`): neither
//! vault crate exposes them and the wasm crate is not published, so they are duplicated here with the same constants.
//! Change one side and the other must change with it.
//!
//! ```text
//! transcript = SHA-256(Enc("rightpass-web/enroll-transcript/1", str slot, str account, str approver id,
//!              str new device id, str root device id, bytes nonce_new (16), bytes nonce_approver (16),
//!              u64 roster head seq, bytes roster head hash (32)))
//! Enc        = a field is an 8-byte big-endian length then the bytes; a u64 is 8 bytes big-endian; the domain is the first str
//! sealed     = ephemeral X25519 public key (32) | nonce (24) | XChaCha20-Poly1305 ciphertext and tag
//! key        = HKDF-SHA256(salt = transcript, ikm = X25519(ephemeral secret, new device enc key),
//!                          info = "rightpass-web/enroll-bundle/1 key")
//! aad        = transcript
//! plaintext  = Account Root Key (32) | recovery generation (u64 big-endian) | the public vault header as JSON
//!              {format, vaultId, kdf {memoryKib, iterations, lanes}, saltHex, rootKey {n, c}}
//! ```
//!
//! The roster head in the transcript is the head of the roster sent with the bundle, so a bundle opens only against the
//! roster it was sealed for. Nothing here holds a key past its call except the `Zeroizing` values it returns.
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const TRANSCRIPT_DOMAIN: &str = "rightpass-web/enroll-transcript/1";
const BUNDLE_INFO: &[u8] = b"rightpass-web/enroll-bundle/1 key";
const NONCE_LEN: usize = 24;
/// The vault file format the header carries (`VAULT_FORMAT` in `rightkit-vault-wasm`).
const VAULT_FORMAT: &str = "rightkit-password-vault/2";
/// The longest sealed bundle either side accepts (`MAX_BUNDLE_BYTES`).
pub const MAX_BUNDLE_BYTES: usize = 64 * 1024;
/// The longest offer either side accepts (`MAX_OFFER_BYTES`).
pub const MAX_OFFER_BYTES: usize = 4096;
/// The most roster entries a bundle may carry (`MAX_ROSTER_ENTRIES`).
pub const MAX_ROSTER_ENTRIES: usize = 4096;
/// A wrapped 32-byte key: the key and the 16-byte tag.
const WRAPPED_KEY_BYTES: usize = 48;
const SALT_BYTES: usize = 16;

// ---- small byte helpers -----------------------------------------------------------------------------------------

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        for nibble in [byte >> 4, byte & 0x0f] {
            out.push(char::from_digit(u32::from(nibble), 16).unwrap_or('0'));
        }
    }
    out
}

/// Lower-case hex only: `from_str_radix` alone would also take upper case and a leading `+`.
pub fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let lower = text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !lower || !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| {
            text.get(i..i + 2)
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
        })
        .collect()
}

pub fn hex_array<const N: usize>(text: &str) -> Option<[u8; N]> {
    hex_decode(text).and_then(|bytes| <[u8; N]>::try_from(bytes).ok())
}

/// Comparison that does not stop at the first differing byte. Lengths are public.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn random_array<const N: usize>() -> Result<[u8; N], &'static str> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|_| "the system random source failed")?;
    Ok(out)
}

/// A 16-byte pairing nonce: lower-case hex (the web form) or an array of sixteen numbers (what the crate writes).
pub fn nonce16(value: &Value) -> Option<[u8; 16]> {
    match value {
        Value::String(hex) => hex_array(hex),
        Value::Array(items) => {
            let bytes: Vec<u8> = items
                .iter()
                .map(|n| n.as_u64().and_then(|n| u8::try_from(n).ok()))
                .collect::<Option<Vec<u8>>>()?;
            <[u8; 16]>::try_from(bytes).ok()
        }
        _ => None,
    }
}

/// Whether a device encryption key can take part in the key agreement: a low-order point gives an all-zero shared
/// secret for any private key, and `seal_bundle` refuses it. Asked before a device is enrolled, so the bundle that
/// follows cannot fail for this reason.
pub fn usable_enc_key(key: &[u8; 32]) -> bool {
    StaticSecret::from([1u8; 32])
        .diffie_hellman(&PublicKey::from(*key))
        .was_contributory()
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Canonical encoding: a domain label, then length-prefixed fields (8-byte big-endian length), `u64` as 8 bytes
/// big-endian. The same rules as `rightkit-vault-sync`'s `Enc`.
struct Enc(Vec<u8>);

impl Enc {
    fn new(domain: &str) -> Enc {
        let mut e = Enc(Vec::new());
        e.str(domain);
        e
    }

    fn bytes(&mut self, field: &[u8]) {
        self.0
            .extend_from_slice(&u64::try_from(field.len()).unwrap_or(u64::MAX).to_be_bytes());
        self.0.extend_from_slice(field);
    }

    fn str(&mut self, field: &str) {
        self.bytes(field.as_bytes());
    }

    fn u64(&mut self, value: u64) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    fn finish(self) -> Vec<u8> {
        self.0
    }
}

// ---- the transcript and the sealed bundle -----------------------------------------------------------------------

/// What the two devices agreed in the pairing and the roster head the approver signed. Both sides hash it.
#[derive(Debug, Clone, Copy)]
pub struct Transcript<'a> {
    pub slot: &'a str,
    pub account: &'a str,
    pub approver: &'a str,
    pub new_device: &'a str,
    pub root_device: &'a str,
    pub nonce_new: [u8; 16],
    pub nonce_approver: [u8; 16],
    pub roster_seq: u64,
    pub roster_head: [u8; 32],
}

impl Transcript<'_> {
    /// The hash that salts the bundle key and is its associated data.
    pub fn hash(&self) -> [u8; 32] {
        let mut e = Enc::new(TRANSCRIPT_DOMAIN);
        e.str(self.slot);
        e.str(self.account);
        e.str(self.approver);
        e.str(self.new_device);
        e.str(self.root_device);
        e.bytes(&self.nonce_new);
        e.bytes(&self.nonce_approver);
        e.u64(self.roster_seq);
        e.bytes(&self.roster_head);
        sha256(&e.finish())
    }
}

fn bundle_key(
    shared: &[u8; 32],
    transcript: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(transcript.as_slice()), shared.as_slice())
        .expand(BUNDLE_INFO, out.as_mut_slice())
        .map_err(|_| "the bundle key could not be derived")?;
    Ok(out)
}

/// The approver's side: seal the root key, the recovery generation and the public header to the new device's
/// encryption key. `header` is the JSON of [`Header::to_value`].
pub fn seal_bundle(
    transcript: &[u8; 32],
    new_enc_key: &[u8; 32],
    generation: u64,
    root: &[u8; 32],
    header: &Value,
) -> Result<Vec<u8>, &'static str> {
    let seed = Zeroizing::new(random_array::<32>()?);
    let ephemeral = StaticSecret::from(*seed);
    let ephemeral_public = PublicKey::from(&ephemeral).to_bytes();
    let shared = ephemeral.diffie_hellman(&PublicKey::from(*new_enc_key));
    if !shared.was_contributory() {
        return Err("the new device's key is not usable");
    }
    let key = bundle_key(shared.as_bytes(), transcript)?;
    let header_json =
        serde_json::to_vec(header).map_err(|_| "the vault header could not be encoded")?;
    let mut plain: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(40 + header_json.len()));
    plain.extend_from_slice(root.as_slice());
    plain.extend_from_slice(&generation.to_be_bytes());
    plain.extend_from_slice(&header_json);
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_slice())
        .map_err(|_| "the bundle key is not usable")?;
    let nonce = random_array::<NONCE_LEN>()?;
    let sealed = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plain.as_slice(),
                aad: transcript.as_slice(),
            },
        )
        .map_err(|_| "the bundle could not be sealed")?;
    let mut out = Vec::with_capacity(32 + NONCE_LEN + sealed.len());
    out.extend_from_slice(&ephemeral_public);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// What the bundle held. The recovery generation travels in it for the web vault's pin; this device keeps no
/// recovery state, so it is read (the layout is fixed) and not kept.
pub struct Opened {
    pub root: Zeroizing<[u8; 32]>,
    pub header: Header,
}

/// The new device's side: open the bundle for this transcript with the device's encryption seed.
pub fn open_bundle(
    enc_seed: &[u8; 32],
    transcript: &[u8; 32],
    sealed: &[u8],
) -> Result<Opened, &'static str> {
    const BAD: &str = "the sealed keys do not open for this device";
    let (ephemeral, rest) = sealed.split_at_checked(32).ok_or(BAD)?;
    let (nonce, ciphertext) = rest.split_at_checked(NONCE_LEN).ok_or(BAD)?;
    let ephemeral = <[u8; 32]>::try_from(ephemeral).map_err(|_| BAD)?;
    let nonce = <[u8; NONCE_LEN]>::try_from(nonce).map_err(|_| BAD)?;
    let secret = StaticSecret::from(*enc_seed);
    let shared = secret.diffie_hellman(&PublicKey::from(ephemeral));
    if !shared.was_contributory() {
        return Err(BAD);
    }
    let key = bundle_key(shared.as_bytes(), transcript)?;
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_slice()).map_err(|_| BAD)?;
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: ciphertext,
                    aad: transcript.as_slice(),
                },
            )
            .map_err(|_| BAD)?,
    );
    let (root, rest) = plain.split_at_checked(32).ok_or(BAD)?;
    let (_generation, header) = rest.split_at_checked(8).ok_or(BAD)?;
    let root = Zeroizing::new(<[u8; 32]>::try_from(root).map_err(|_| BAD)?);
    let header: Value = serde_json::from_slice(header).map_err(|_| BAD)?;
    let header = Header::from_value(&header).ok_or(BAD)?;
    Ok(Opened { root, header })
}

// ---- the vault header ---------------------------------------------------------------------------------------------

/// The public part of a vault file: everything the new device needs, with the root key still wrapped under the
/// password and Secret Key. `HeaderWire` in `rightkit-vault-wasm`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub vault_id: String,
    memory_kib: u32,
    iterations: u32,
    lanes: u32,
    salt_hex: String,
    root_n: String,
    root_c: String,
}

/// An object with exactly these keys (the wasm wire types deny unknown fields).
fn exactly<'a>(value: &'a Value, keys: &[&str]) -> Option<&'a Map<String, Value>> {
    let map = value.as_object()?;
    (map.len() == keys.len() && keys.iter().all(|k| map.contains_key(*k))).then_some(map)
}

fn text_of(map: &Map<String, Value>, key: &str) -> Option<String> {
    map.get(key).and_then(Value::as_str).map(str::to_string)
}

fn number_of(map: &Map<String, Value>, key: &str) -> Option<u32> {
    map.get(key)
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
}

impl Header {
    /// The header of a vault file's bytes (`Vault::to_bytes`): the same fields the wasm skeleton file reads.
    pub fn from_file(bytes: &[u8]) -> Option<Header> {
        let file: Value = serde_json::from_slice(bytes).ok()?;
        let kdf = file.get("kdf")?.as_object()?;
        let root = file.get("root_key")?.as_object()?;
        (file.get("format")?.as_str()? == VAULT_FORMAT).then_some(())?;
        Some(Header {
            vault_id: file.get("account")?.as_str()?.to_string(),
            memory_kib: number_of(kdf, "memory_kib")?,
            iterations: number_of(kdf, "iterations")?,
            lanes: number_of(kdf, "lanes")?,
            salt_hex: file.get("salt")?.as_str()?.to_string(),
            root_n: text_of(root, "n")?,
            root_c: text_of(root, "c")?,
        })
    }

    /// The bundle's JSON form (camelCase, exactly these keys).
    pub fn to_value(&self) -> Value {
        json!({
            "format": VAULT_FORMAT,
            "vaultId": self.vault_id,
            "kdf": {
                "memoryKib": self.memory_kib,
                "iterations": self.iterations,
                "lanes": self.lanes,
            },
            "saltHex": self.salt_hex,
            "rootKey": { "n": self.root_n, "c": self.root_c },
        })
    }

    /// Read the bundle's JSON form. Any key that is missing or extra refuses the whole header.
    fn from_value(value: &Value) -> Option<Header> {
        let top = exactly(value, &["format", "vaultId", "kdf", "saltHex", "rootKey"])?;
        let kdf = exactly(top.get("kdf")?, &["memoryKib", "iterations", "lanes"])?;
        let root = exactly(top.get("rootKey")?, &["n", "c"])?;
        (text_of(top, "format")? == VAULT_FORMAT).then_some(())?;
        Some(Header {
            vault_id: text_of(top, "vaultId")?,
            memory_kib: number_of(kdf, "memoryKib")?,
            iterations: number_of(kdf, "iterations")?,
            lanes: number_of(kdf, "lanes")?,
            salt_hex: text_of(top, "saltHex")?,
            root_n: text_of(root, "n")?,
            root_c: text_of(root, "c")?,
        })
    }

    /// The vault file with this header and no collections or items (`FileSkeleton` in `rightkit-vault-wasm`): the vault
    /// opens it, and the collections arrive by sync.
    pub fn to_file(&self) -> Vec<u8> {
        let file = json!({
            "format": VAULT_FORMAT,
            "account": self.vault_id,
            "kdf": {
                "memory_kib": self.memory_kib,
                "iterations": self.iterations,
                "lanes": self.lanes,
            },
            "salt": self.salt_hex,
            "root_key": { "n": self.root_n, "c": self.root_c },
            "collections": [],
            "items": [],
        });
        file.to_string().into_bytes()
    }

    /// This account's header, with a wrapped root key of the right shape. The key derivation cost is checked by the
    /// vault when it opens the file.
    pub fn check(&self, account: &str) -> bool {
        self.vault_id == account
            && hex_decode(&self.salt_hex).is_some_and(|s| s.len() == SALT_BYTES)
            && hex_decode(&self.root_n).is_some_and(|n| n.len() == NONCE_LEN)
            && hex_decode(&self.root_c).is_some_and(|c| c.len() == WRAPPED_KEY_BYTES)
    }

    pub fn kdf_value(&self) -> Value {
        json!({ "memory_kib": self.memory_kib, "iterations": self.iterations, "lanes": self.lanes })
    }
}
