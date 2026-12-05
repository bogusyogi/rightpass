//! `rp-broker`: the RightPass broker for an unattended workload machine (W4-08). It runs under a dedicated, unprivileged
//! operating system user, holds only a key generated on this machine and the credentials the owner chose to share with it,
//! and serves the same agent methods the desktop's local broker serves, to agents on this machine.
//!
//!   rp-broker enroll --state-dir <dir> --label <name> [--key-file <path>]
//!   rp-broker run --state-dir <dir> [--key-file <path>] [--revocation-url <https url>]
//!   rp-broker status --state-dir <dir>
//!   rp-broker apply-revocations --state-dir <dir> [--file <path>]
//!
//! The environment is never read: every setting is an argument, so a unit file or a service definition is the whole
//! configuration. See `docs/WORKLOAD_BROKER.md` for the threat model, the per-system setup and the offline behaviour.
use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use rightpass_workload::credential::Body;
use rightpass_workload::signed::MAX_DOCUMENT_BYTES;

mod enroll;
mod revocations;
mod runtime;
mod state;

use runtime::Failure;
use state::StateDir;

const USAGE: &str = "usage: rp-broker enroll --state-dir <dir> --label <name> [--key-file <path>]\n       rp-broker run --state-dir <dir> [--key-file <path>] [--revocation-url <https url>]\n       rp-broker status --state-dir <dir>\n       rp-broker apply-revocations --state-dir <dir> [--file <path>]";

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `--name value` pairs, each name allowed and given once.
fn flags(rest: &[String], allowed: &[&str]) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    let mut items = rest.iter();
    while let Some(name) = items.next() {
        let key = name.strip_prefix("--").ok_or(USAGE)?;
        if !allowed.contains(&key) {
            return Err(USAGE.to_string());
        }
        let value = items.next().ok_or(USAGE)?;
        if out.insert(key.to_string(), value.clone()).is_some() {
            return Err(USAGE.to_string());
        }
    }
    Ok(out)
}

fn required(map: &BTreeMap<String, String>, name: &str) -> Result<String, String> {
    map.get(name)
        .cloned()
        .ok_or_else(|| format!("--{name} is required\n{USAGE}"))
}

fn key_file(map: &BTreeMap<String, String>, dir: &StateDir) -> PathBuf {
    match map.get("key-file") {
        Some(path) => PathBuf::from(path),
        None => dir.default_key_file(),
    }
}

/// What this machine is enrolled for, from its own files. Reads no secret.
fn status(dir: &StateDir) -> Result<(), String> {
    let issuer = state::load_issuer(&dir.issuer_file())?;
    let package = state::load_package(&dir.package_file())?;
    let body = Body::open(&package.credential, &issuer.sign_key).map_err(str::to_string)?;
    let now = unix_now();
    let revocations = revocations::Revocations::load(
        dir.revocations_file(),
        issuer.sign_key,
        issuer.id.as_str().to_string(),
        None,
        body.issued_at,
    );
    let (revoked, _check) = revocations.standing(&body.id, body.offline_grace_secs, now);
    let verdict = if revoked {
        "revoked"
    } else if now >= body.expires_at {
        "expired"
    } else {
        "valid"
    };
    println!("machine: {}", body.label);
    println!("credential: {} ({verdict})", body.id);
    println!(
        "issued at unix time {}, expires at unix time {}",
        body.issued_at, body.expires_at
    );
    println!("offline grace: {} seconds", body.offline_grace_secs);
    match revocations.held_seq() {
        Some(seq) => println!("revocation list held: sequence {seq}"),
        None => println!("revocation list held: none"),
    }
    for principal in &body.principals {
        println!(
            "agent \"{}\": {} service(s), {} standing grant(s), program {}",
            principal.name,
            principal.aliases.len(),
            principal.grants.len(),
            principal.executable
        );
    }
    Ok(())
}

/// Takes a signed revocation list from a file or standard input and keeps it if it verifies and is not older.
fn apply_revocations(dir: &StateDir, file: Option<&String>) -> Result<(), String> {
    let issuer = state::load_issuer(&dir.issuer_file())?;
    let package = state::load_package(&dir.package_file())?;
    let body = Body::open(&package.credential, &issuer.sign_key).map_err(str::to_string)?;
    let limit = u64::try_from(MAX_DOCUMENT_BYTES).unwrap_or(u64::MAX);
    let mut text = String::new();
    match file {
        Some(path) => {
            let opened =
                std::fs::File::open(path).map_err(|e| format!("{path} could not be read: {e}"))?;
            opened
                .take(limit)
                .read_to_string(&mut text)
                .map_err(|e| format!("{path} could not be read: {e}"))?;
        }
        None => {
            std::io::stdin()
                .lock()
                .take(limit)
                .read_to_string(&mut text)
                .map_err(|e| format!("standard input could not be read: {e}"))?;
        }
    }
    let revocations = revocations::Revocations::load(
        dir.revocations_file(),
        issuer.sign_key,
        issuer.id.as_str().to_string(),
        None,
        body.issued_at,
    );
    let seq = revocations.apply(&text, unix_now())?;
    println!("revocation list kept: sequence {seq}");
    Ok(())
}

fn run() -> Result<(), Failure> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (command, rest) = args
        .split_first()
        .ok_or_else(|| Failure::Retry(USAGE.to_string()))?;
    match command.as_str() {
        "enroll" => {
            let map = flags(rest, &["state-dir", "label", "key-file"])?;
            let dir = StateDir::new(&required(&map, "state-dir")?)?;
            let label = required(&map, "label")?;
            Ok(enroll::run(&dir, &key_file(&map, &dir), &label)?)
        }
        "run" => {
            let map = flags(rest, &["state-dir", "key-file", "revocation-url"])?;
            let dir = StateDir::new(&required(&map, "state-dir")?)?;
            let options = runtime::Options {
                key_file: key_file(&map, &dir),
                revocation_url: map.get("revocation-url").cloned(),
                state: dir,
            };
            runtime::run(options)
        }
        "status" => {
            let map = flags(rest, &["state-dir"])?;
            Ok(status(&StateDir::new(&required(&map, "state-dir")?)?)?)
        }
        "apply-revocations" => {
            let map = flags(rest, &["state-dir", "file"])?;
            let dir = StateDir::new(&required(&map, "state-dir")?)?;
            Ok(apply_revocations(&dir, map.get("file"))?)
        }
        _ => Err(Failure::Retry(USAGE.to_string())),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure::Retry(message)) => {
            eprintln!("rp-broker: {message}");
            ExitCode::from(2)
        }
        // Starting again would not help: the unit file should not restart it (RestartPreventExitStatus=3).
        Err(Failure::Final(message)) => {
            eprintln!("rp-broker: {message}");
            ExitCode::from(3)
        }
    }
}
