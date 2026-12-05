//! The native-messaging host executable. The browser starts it; it speaks frames on stdin and stdout and nothing else.
//! Stdout carries frames only: any other byte there would corrupt the stream, so diagnostics go to stderr and never
//! contain a request or a secret.
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use rightkit_vault_native_host::frame::{
    read_frame, write_frame, FrameError, MAX_INBOUND_BYTES, MAX_OUTBOUND_BYTES,
};
use rightkit_vault_native_host::identity::{admit, load_allowlist, load_lockdown};
use rightkit_vault_native_host::protocol::Host;
use rightkit_vault_native_host::upstream::{BrokerLockdown, BrokerUpstream, UpstreamConfig};
use rightpass_protocol::{ENGINE_NAME, VAULT_EXTENSION_APP, VAULT_SERVICE};
use zeroize::Zeroizing;

const EXIT_REFUSED: u8 = 2;
const EXIT_STREAM: u8 = 1;

/// The engine installed next to this executable.
fn engine_file() -> String {
    if cfg!(windows) {
        format!("{ENGINE_NAME}.exe")
    } else {
        ENGINE_NAME.to_string()
    }
}

fn own_dir() -> Option<PathBuf> {
    let exe = std::fs::canonicalize(std::env::current_exe().ok()?).ok()?;
    exe.parent().map(PathBuf::from)
}

fn run() -> Result<(), (u8, String)> {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(OsString::into_string)
        .collect::<Result<_, _>>()
        .map_err(|_| (EXIT_REFUSED, "an argument is not text".to_string()))?;
    let dir = own_dir().ok_or((
        EXIT_REFUSED,
        "the executable could not be located".to_string(),
    ))?;
    // The allowlist and the lockdown upstream come from the host manifests next to the executable.
    let allowlist = load_allowlist(&dir).map_err(|e| (EXIT_REFUSED, e.to_string()))?;
    let caller = admit(&args, &allowlist).map_err(|e| (EXIT_REFUSED, e.to_string()))?;
    // `rightkit_lockdown` in the manifests names the engine's browser service (protocol BROWSER_*); absent, the host
    // answers every lockdown as locked.
    let lockdown = load_lockdown(&dir).map_err(|e| (EXIT_REFUSED, e.to_string()))?;
    let engine = engine_file();

    let mut host = Host::new(
        BrokerUpstream::new(UpstreamConfig {
            service: VAULT_SERVICE.to_string(),
            app: VAULT_EXTENSION_APP.to_string(),
            engine_file_name: engine.clone(),
        }),
        caller,
    );
    if let Some(target) = lockdown {
        host = host.with_lockdown(Box::new(BrokerLockdown::new(target, &engine)));
    }
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    loop {
        let frame = match read_frame(&mut input, MAX_INBOUND_BYTES) {
            Ok(frame) => Zeroizing::new(frame),
            Err(FrameError::Closed) => return Ok(()),
            // Not on a frame boundary any more: stop, do not resynchronise.
            Err(e) => return Err((EXIT_STREAM, e.to_string())),
        };
        let reply = host.handle(&frame);
        write_frame(&mut output, &reply, MAX_OUTBOUND_BYTES)
            .map_err(|e| (EXIT_STREAM, e.to_string()))?;
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, reason)) => {
            if writeln!(io::stderr(), "rightkit-vault-native-host: {reason}").is_err() {
                // Nowhere left to report it; the exit code still says why.
            }
            ExitCode::from(code)
        }
    }
}
