//! `rightpass-passkey-provider`: the RightPass Windows 11 passkey provider.
//!
//!   rightpass-passkey-provider -PluginActivated   what the OS runs to activate the COM server (see the MSIX manifest)
//!   rightpass-passkey-provider --register         register with Windows (needs the package identity)
//!   rightpass-passkey-provider --unregister       remove the registration
//!   rightpass-passkey-provider --status           say whether the person switched the provider on in Settings
//!
//! On Windows the binary is a GUI-subsystem program: the OS starts it as a COM server and must not open a console, so
//! the three commands report in a message box and in the exit code (0 done, 1 refused or failed, 2 usage, 3 not
//! supported by this Windows build). Anywhere else it builds as a stub that does nothing and exits 2.

#![forbid(unsafe_code)]
#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod windows_main {
    use std::process::ExitCode;

    use rightpass_win_passkey::win::ffi::show_notice;
    use rightpass_win_passkey::win::register::{
        register, status, unregister, PluginState, RegisterError,
    };
    use rightpass_win_passkey::win::server::serve;

    const TITLE: &str = "RightPass passkey provider";
    const SETTINGS_PATH: &str = "Settings > Accounts > Passkeys > Advanced options";
    const EXIT_FAILED: u8 = 1;
    const EXIT_USAGE: u8 = 2;
    const EXIT_UNSUPPORTED: u8 = 3;

    fn failure(error: RegisterError) -> ExitCode {
        let (text, code) = match error {
            RegisterError::Unsupported => (
                "This version of Windows does not offer the passkey plugin API. It needs Windows 11 24H2 or 25H2 with a recent update."
                    .to_string(),
                EXIT_UNSUPPORTED,
            ),
            RegisterError::Refused(hr) => (
                format!(
                    "Windows refused the request (0x{:08X}). The command must be started from the installed RightPass package, not from a loose copy of the program.",
                    hr as u32
                ),
                EXIT_FAILED,
            ),
            RegisterError::BadResult => (
                "Windows answered in a way this program does not understand.".to_string(),
                EXIT_FAILED,
            ),
        };
        show_notice(TITLE, &text, true);
        ExitCode::from(code)
    }

    fn state_text(state: PluginState) -> String {
        match state {
            PluginState::Enabled => "RightPass is switched on as a passkey provider.".to_string(),
            PluginState::Disabled => {
                format!(
                    "RightPass is registered but switched off. Switch it on under {SETTINGS_PATH}."
                )
            }
        }
    }

    fn report_status() -> ExitCode {
        match status() {
            Ok(state) => {
                show_notice(TITLE, &state_text(state), false);
                ExitCode::SUCCESS
            }
            Err(error) => failure(error),
        }
    }

    pub fn run(args: &[String]) -> ExitCode {
        match args.first().map(String::as_str) {
            Some("-PluginActivated") => match serve() {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::from(EXIT_FAILED),
            },
            // Started from the Start menu or the alias with no argument: registering is the only useful thing to do.
            None | Some("--register") => match register() {
                Ok(_) => report_status(),
                Err(error) => failure(error),
            },
            Some("--unregister") => match unregister() {
                Ok(()) => {
                    show_notice(
                        TITLE,
                        "RightPass is no longer registered as a passkey provider.",
                        false,
                    );
                    ExitCode::SUCCESS
                }
                Err(error) => failure(error),
            },
            Some("--status") => report_status(),
            Some(_) => {
                show_notice(
                    TITLE,
                    "Usage: rightpass-passkey-provider [--register | --unregister | --status]",
                    true,
                );
                ExitCode::from(EXIT_USAGE)
            }
        }
    }
}

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    // `args_os`: `args` panics on an argument that is not valid Unicode.
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    windows_main::run(&args)
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("rightpass-passkey-provider: the passkey provider is Windows-only; nothing to do on this platform.");
    std::process::ExitCode::from(2)
}
