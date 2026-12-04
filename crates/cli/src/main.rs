//! `rp`: the RightPass command line. A thin client of the vault broker that `rightpass-engine` hosts.
//!
//!   rp status
//!   rp lock
//!   rp list [--query Q]
//!   rp match <url-or-origin>
//!   rp generate [--length N] [--no-symbols]
//!
//! Every run prints exactly one JSON object on stdout, the CLI output contract of `04_Agent_Access.md` section 6
//! (`rightkit_password_vault::client::Outcome`), and exits with that outcome's code: ok 0, approval_required 10,
//! denied 11, unavailable 12, expired 13, invalid_request 14, transport_failure 15.
//!
//! Only the broker's CLI methods are reachable: there is no reveal, unlock, save or delete. The one secret a run can
//! print is the password `generate` makes, which is the command's purpose. The environment is never read.
use std::io::{self, Write};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use rightkit_daemon::HostExpectation;
use rightkit_password_vault::client::{ClientOptions, Outcome, Status, VaultClient};
use rightkit_password_vault::PasswordOptions;
use rightpass_protocol::{
    app_suite, ENGINE_NAME, VAULT_CLI_APP as CLI_APP, VAULT_SERVICE as SERVICE,
};
use serde_json::Value;

/// Printed only if an outcome cannot be serialised, which its field types rule out. It keeps the one-line contract
/// without a panic. Its exit code is transport_failure (15).
const FALLBACK_LINE: &str =
    r#"{"version":1,"request_id":"0","status":"transport_failure","error_code":"host_error"}"#;

/// One parsed command line.
enum Command {
    Status,
    Lock,
    List { query: Option<String> },
    Match { target: String },
    Generate { options: PasswordOptions },
}

fn main() -> ExitCode {
    emit(&run())
}

/// Parse the arguments, reach the engine, and make the one call. Every path returns an [`Outcome`].
fn run() -> Outcome {
    let Some(args) = arguments() else {
        return local(Status::InvalidRequest, "invalid");
    };
    let Some(command) = parse(&args) else {
        return local(Status::InvalidRequest, "invalid");
    };
    let Ok(suite) = app_suite() else {
        return local(Status::TransportFailure, "suite_unresolved");
    };
    // The engine is the program installed beside `rp`. The OS must identify that executable before any byte is sent.
    let Ok(expect) = HostExpectation::sibling_executable(engine_file()) else {
        return local(Status::TransportFailure, "host_error");
    };
    let options = ClientOptions::new(SERVICE, CLI_APP, expect).suite(suite);
    let client = match VaultClient::connect(&options) {
        Ok(client) => client,
        Err(outcome) => return *outcome,
    };
    match command {
        Command::Status => client.status(),
        Command::Lock => client.lock(),
        Command::List { query } => filter_list(client.list(), query.as_deref()),
        Command::Match { target } => client.matches(&target),
        Command::Generate { options } => client.generate(options),
    }
}

/// The process arguments after the program name. `None` if any is not valid Unicode.
fn arguments() -> Option<Vec<String>> {
    std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string().ok())
        .collect()
}

/// The engine's file name: the protocol's `ENGINE_NAME`, with the Windows executable suffix on Windows.
fn engine_file() -> String {
    if cfg!(windows) {
        format!("{ENGINE_NAME}.exe")
    } else {
        ENGINE_NAME.to_string()
    }
}

/// A failure decided here, before any call. Its request id is local, for correlating log lines only.
fn local(status: Status, code: &str) -> Outcome {
    Outcome::failure(local_request_id(), status, code)
}

fn local_request_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("{nanos:x}-{:x}", std::process::id())
}

/// Print the outcome as the single JSON line and return its exit code. A write failure means the caller never saw
/// the answer, so it is a transport failure.
fn emit(outcome: &Outcome) -> ExitCode {
    let (line, code) = match outcome.to_json() {
        Some(line) => (line, outcome.exit_code()),
        None => (
            FALLBACK_LINE.to_string(),
            Status::TransportFailure.exit_code(),
        ),
    };
    let mut out = io::stdout().lock();
    let written = writeln!(out, "{line}").and_then(|()| out.flush());
    match written {
        Ok(()) => ExitCode::from(code),
        Err(_) => ExitCode::from(Status::TransportFailure.exit_code()),
    }
}

/// Parse the words after the program name. `None` for an unknown command, an unknown or repeated flag, or a missing
/// or malformed value.
fn parse(args: &[String]) -> Option<Command> {
    let (name, rest) = args.split_first()?;
    match name.as_str() {
        "status" => rest.is_empty().then_some(Command::Status),
        "lock" => rest.is_empty().then_some(Command::Lock),
        "list" => parse_list(rest),
        "match" => parse_match(rest),
        "generate" => parse_generate(rest),
        _ => None,
    }
}

fn parse_list(rest: &[String]) -> Option<Command> {
    let mut query: Option<String> = None;
    let mut iter = rest.iter();
    while let Some(arg) = iter.next() {
        if let Some(value) = arg.strip_prefix("--query=") {
            set_once(&mut query, value.to_string())?;
        } else if arg == "--query" {
            set_once(&mut query, iter.next()?.clone())?;
        } else {
            return None;
        }
    }
    Some(Command::List { query })
}

fn parse_match(rest: &[String]) -> Option<Command> {
    match rest {
        [target] if !target.starts_with('-') => Some(Command::Match {
            target: target.clone(),
        }),
        _ => None,
    }
}

fn parse_generate(rest: &[String]) -> Option<Command> {
    let mut length: Option<usize> = None;
    let mut no_symbols = false;
    let mut iter = rest.iter();
    while let Some(arg) = iter.next() {
        if let Some(value) = arg.strip_prefix("--length=") {
            set_once(&mut length, parse_length(value)?)?;
        } else if arg == "--length" {
            set_once(&mut length, parse_length(iter.next()?)?)?;
        } else if arg == "--no-symbols" && !no_symbols {
            no_symbols = true;
        } else {
            return None;
        }
    }
    let mut options = PasswordOptions::default();
    if let Some(length) = length {
        options.length = length;
    }
    options.symbols = !no_symbols;
    Some(Command::Generate { options })
}

fn parse_length(text: &str) -> Option<usize> {
    text.parse().ok()
}

/// Store a flag's value, refusing a second occurrence.
fn set_once<T>(slot: &mut Option<T>, value: T) -> Option<()> {
    if slot.is_some() {
        return None;
    }
    *slot = Some(value);
    Some(())
}

/// `vault.list` takes no parameters, so `--query` filters its items here. The match is case-insensitive over the
/// item's title, username, collection and origins: metadata, never a secret field. Only a successful list is filtered.
fn filter_list(mut outcome: Outcome, query: Option<&str>) -> Outcome {
    let (Some(needle), Status::Ok) = (query, outcome.status) else {
        return outcome;
    };
    let needle = needle.to_lowercase();
    if let Some(Value::Array(items)) = outcome.result.as_mut().and_then(|r| r.get_mut("items")) {
        items.retain(|item| matches_query(item, &needle));
    }
    outcome
}

/// `needle` is already lower case.
fn matches_query(item: &Value, needle: &str) -> bool {
    let text_hit = |key: &str| {
        item.get(key)
            .and_then(Value::as_str)
            .is_some_and(|text| text.to_lowercase().contains(needle))
    };
    let origin_hit = item
        .get("origins")
        .and_then(Value::as_array)
        .is_some_and(|origins| {
            origins
                .iter()
                .filter_map(Value::as_str)
                .any(|origin| origin.to_lowercase().contains(needle))
        });
    text_hit("title") || text_hit("username") || text_hit("collection") || origin_hit
}
