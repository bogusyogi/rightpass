//! `rp-broker enroll`: the machine's half of enrolling it from the owner's desktop.
//!
//! One process, one terminal. Four messages cross between this terminal and the desktop's Workloads view, by copy and
//! paste (or any channel the owner trusts to deliver them whole):
//!
//! ```text
//!   this machine                                              owner's desktop
//!   new keys (Ed25519 + X25519), a secret nonce
//!   1. request  { label, request: {account, keys, commit} } ---------->
//!                              <-----------  2. offer { approver id, root id, nonce }
//!   3. reveal   { reveal: {nonce} } ---------------------------------->  checks the commitment
//!   both sides show the same six digits; the owner types this machine's digits on the desktop, and types the
//!   desktop's digits here (three tries each)
//!                              <-----------  4. package { signed credential, sealed shares }
//! ```
//!
//! This is the `rk-pair/1` short-code ceremony `rightkit-vault-sync` runs for a new device, used for what it proves and
//! nothing more: that the keys the desktop is about to give a credential to are the keys on this machine, and that the
//! owner key this machine pins is the one the owner's desktop holds. It adds no roster entry and shares no vault key; the
//! account name is `rightpass-workload`, which no roster account has.
//!
//! The keys are generated here and are never derived from anything of the owner's. They are written only after the package
//! has been checked, and the package last: a half-finished enrollment leaves no package, so the machine is not enrolled.
use std::io::{BufRead, Read};
use std::time::{SystemTime, UNIX_EPOCH};

use rightkit_vault_sync::{DeviceId, NewDeviceSession, PairingOffer, MAX_WRONG_CODES};
use rightpass_workload::credential::{Body, CLOCK_SKEW_SECS};
use rightpass_workload::package::Package;
use rightpass_workload::text::{hex_array, is_display_name, random_array};
use rightpass_workload::PAIRING_ACCOUNT;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::state::{self, Issuer, Keys, StateDir};

const REQUEST_FORMAT: &str = "rightpass-workload-request/1";
const OFFER_FORMAT: &str = "rightpass-workload-offer/1";
const REVEAL_FORMAT: &str = "rightpass-workload-reveal/1";

/// The longest line read from the terminal (a package is one line).
const MAX_LINE_BYTES: u64 = 300 * 1024;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// One line from standard input, trimmed. An end of input is an error: the ceremony needs a person.
fn read_line(prompt: &str) -> Result<String, String> {
    println!("{prompt}");
    let mut line = String::new();
    let stdin = std::io::stdin();
    let read = stdin
        .lock()
        .take(MAX_LINE_BYTES)
        .read_line(&mut line)
        .map_err(|e| format!("standard input could not be read: {e}"))?;
    if read == 0 {
        return Err("standard input ended before the enrollment was finished".to_string());
    }
    Ok(line.trim().to_string())
}

fn fresh_keys() -> Result<Keys, String> {
    let sign = Zeroizing::new(random_array::<32>().map_err(str::to_string)?);
    let enc = Zeroizing::new(random_array::<32>().map_err(str::to_string)?);
    Keys::from_seeds(sign, enc)
}

/// Parses the desktop's offer message.
fn read_offer(line: &str) -> Result<PairingOffer, String> {
    let value: Value =
        serde_json::from_str(line).map_err(|_| "the offer is not readable".to_string())?;
    if value.get("format").and_then(Value::as_str) != Some(OFFER_FORMAT) {
        return Err("that is not an offer from RightPass".to_string());
    }
    value
        .get("offer")
        .cloned()
        .and_then(|offer| serde_json::from_value::<PairingOffer>(offer).ok())
        .ok_or_else(|| "the offer is not readable".to_string())
}

/// Asks for the desktop's digits until they match, within the pairing's attempt budget.
fn confirm_code(session: &mut NewDeviceSession) -> Result<(), String> {
    for _ in 0..MAX_WRONG_CODES {
        let typed = read_line("Type the six digits RightPass shows:")?;
        match session.confirm_code(&typed) {
            Ok(()) => return Ok(()),
            Err(_) => println!("Those digits do not match."),
        }
    }
    Err("the digits did not match three times: nothing was enrolled, start again".to_string())
}

/// Checks the package against everything this machine knows, and returns the credential's body.
fn check_package(
    package: &Package,
    keys: &Keys,
    offer: &PairingOffer,
    root: &DeviceId,
    now: u64,
) -> Result<(Body, Issuer), String> {
    let sign_key = hex_array::<32>(&package.issuer_sign_key)
        .ok_or_else(|| "the package names no valid owner key".to_string())?;
    let enc_key = hex_array::<32>(&package.issuer_enc_key)
        .ok_or_else(|| "the package names no valid owner key".to_string())?;
    let issuer = Issuer::new(sign_key, enc_key);
    // The short code authenticated the approver's device id. The keys must be the ones that id was made from.
    if issuer.id != offer.approver || &issuer.id != root {
        return Err(
            "the package is not from the owner device the codes were compared with".to_string(),
        );
    }
    let body = Body::open(&package.credential, &issuer.sign_key).map_err(str::to_string)?;
    if body.issuer != issuer.id.as_str() {
        return Err("the credential names another owner".to_string());
    }
    if body.workload != keys.device.id().as_str()
        || hex_array::<32>(&body.workload_sign_key) != Some(keys.device.sign_public())
        || hex_array::<32>(&body.workload_enc_key) != Some(keys.device.enc_public())
    {
        return Err("the credential is for another machine".to_string());
    }
    if body.issued_at > now.saturating_add(CLOCK_SKEW_SECS) {
        return Err(
            "the credential was issued in the future: check this machine's clock".to_string(),
        );
    }
    if now >= body.expires_at {
        return Err("the credential has already expired".to_string());
    }
    // Every share must be the exact blob the signature covers and must open for this machine.
    for spec in &body.shares {
        package
            .open_share(&body, spec, &keys.enc_seed)
            .map_err(str::to_string)?;
    }
    Ok((body, issuer))
}

/// Removes a file; one that is not there is fine.
fn remove_if_present(path: &std::path::Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{} could not be removed: {e}", path.display())),
    }
}

pub fn run(dir: &StateDir, key_file: &std::path::Path, label: &str) -> Result<(), String> {
    if !is_display_name(label, 80) {
        return Err("--label must be 1 to 80 letters, digits, spaces or . _ : @ -".to_string());
    }
    dir.ensure()?;
    if dir.package_file().exists() {
        return Err(format!(
            "{} exists: this machine is already enrolled. Remove the state directory to enroll again.",
            dir.package_file().display()
        ));
    }
    let keys = fresh_keys()?;
    let (mut session, request) =
        NewDeviceSession::start(&keys.device, PAIRING_ACCOUNT).map_err(|e| e.to_string())?;
    let message = json!({ "format": REQUEST_FORMAT, "label": label, "request": request });
    println!("Paste this request into RightPass (Agents, Workloads, Enroll a machine):");
    println!("{message}");

    let offer = read_offer(&read_line("Paste the offer RightPass shows:")?)?;
    let (reveal, code) = session.receive_offer(&offer).map_err(|e| e.to_string())?;
    let reveal_message = json!({ "format": REVEAL_FORMAT, "reveal": reveal });
    println!("Paste this reveal into RightPass:");
    println!("{reveal_message}");
    println!("This machine shows these six digits: {code}");
    println!("RightPass shows six digits too. The owner types the ones above into RightPass.");
    confirm_code(&mut session)?;
    // Only after the codes matched is the approver's root device available (it is what the codes authenticated).
    let root = session.root().map_err(|e| e.to_string())?.clone();

    let text = read_line("Paste the enrollment package RightPass produced:")?;
    let package = Package::parse(&text).map_err(str::to_string)?;
    let now = unix_now();
    let (body, issuer) = check_package(&package, &keys, &offer, &root, now)?;

    // The vault of an earlier enrollment cannot be opened with the new keys; its files go with it.
    remove_if_present(&dir.vault_file())?;
    remove_if_present(&dir.wrapped_key_file())?;
    remove_if_present(&dir.revocations_file())?;
    state::save_keys(key_file, &keys)?;
    state::save_issuer(&dir.issuer_file(), &issuer)?;
    state::write_private(&dir.package_file(), text.as_bytes())?;

    println!(
        "Enrolled as \"{}\". Credential {} expires at unix time {}. Start the broker with `rp-broker run`.",
        body.label, body.id, body.expires_at
    );
    Ok(())
}
