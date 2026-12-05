//! Shell <-> engine wire contract. The envelope (`hello`, `request`, `event`, `response`, and errors
//! that carry `retryable`) and the built-in `ping`/`doctor`/`shutdown` methods are rightkit-job-queue's
//! serve contract. This crate names the app's own methods and job kinds on top of it, and the one
//! private data root that the shell and the engine both resolve.
use std::path::PathBuf;

use rightkit_roots::mode::{self, AppId, Mode};
use rightkit_roots::Suite;

pub use rightkit_job_queue::{JobError, JobResult};

/// Engine name in the `hello` frame and in `doctor`.
pub const ENGINE_NAME: &str = "rightpass-engine";
/// Synchronous domain command: served by the CLI and the sidecar alike.
pub const METHOD_ECHO: &str = "echo";
/// Job kind for domain work submitted through `job.submit`. `echo` is the template's only kind.
pub const JOB_KIND_ECHO: &str = "echo";
/// This app's identity for `rightkit_daemon::mode`: the binding key and the folder name under the suite.
pub const APP: AppId = AppId::new("rightpass");
/// The vault broker's service name, which clients discover (`rightkit_daemon` service record).
pub const VAULT_SERVICE: &str = "rightpass-vault";
/// The `hello` app label of the RightPass window: every `vault.*` method.
pub const VAULT_WINDOW_APP: &str = "rightpass";
/// The `hello` app label of the `rp` command line: status, lock, list, match and generate only.
pub const VAULT_CLI_APP: &str = "rp";
/// The `hello` app label of the agent endpoint (`rp-mcp`): the nine `vault.agent.*` agent methods and nothing else.
pub const VAULT_AGENT_APP: &str = "rp-agent";
/// The `hello` app label of the browser native messaging host on the vault broker: `EXTENSION_METHODS` only
/// (status, matches, a reveal limited to the password of a login the page matches, capture). The host names it.
pub const VAULT_EXTENSION_APP: &str = "rp-extension";

/// The service name of the Windows passkey provider's endpoint. It is a second local service of the engine, apart from
/// the vault broker: the broker's method lists are fixed by the vault crate (window, CLI and agent), and a passkey
/// provider belongs on none of them, so it has a table and an allowlist of its own.
pub const PASSKEY_SERVICE: &str = "rightpass-passkey";
/// The `hello` app label of the Windows passkey provider: the four `vault.passkey.*` methods and nothing else.
pub const PASSKEY_APP: &str = "rp-passkey";
/// The file stem of the provider executable installed beside the engine. The engine identifies the process on the
/// other end of every call as this executable before it answers.
pub const PASSKEY_PROVIDER_NAME: &str = "rightpass-passkey-provider";
/// Whether the vault is unlocked: `{unlocked: bool}`. No credential data.
pub const PASSKEY_METHOD_STATUS: &str = "vault.passkey.status";
/// The passkeys of one relying party: names and credential ids only, no key material and no user handle.
pub const PASSKEY_METHOD_LIST: &str = "vault.passkey.list";
/// Creates and stores a passkey, then returns its authenticator data. Needs `user_proof = "verification"`.
pub const PASSKEY_METHOD_CREATE: &str = "vault.passkey.create";
/// Signs an assertion with a stored passkey. Needs `user_proof = "verification"`.
pub const PASSKEY_METHOD_GET: &str = "vault.passkey.get";
/// Everything the passkey endpoint serves. Never on the vault broker's window, CLI or agent lists.
pub const PASSKEY_METHODS: &[&str] = &[
    PASSKEY_METHOD_STATUS,
    PASSKEY_METHOD_LIST,
    PASSKEY_METHOD_CREATE,
    PASSKEY_METHOD_GET,
];

/// The service name of the browser lockdown endpoint (W4-07): a local service of the engine of its own, like the passkey
/// provider's, because the vault broker's method lists are fixed by the vault crate and have no place for it.
pub const BROWSER_SERVICE: &str = "rightpass-browser";
/// The `hello` app label of the browser native messaging host: the one method [`BROWSER_METHOD_LOCKDOWN`] and nothing else.
pub const BROWSER_APP: &str = "rp-browser";
/// The file stem of the native messaging host installed beside the engine (crate `rightkit-vault-native-host`). The
/// engine identifies the process on the other end of every call as this executable before it answers.
pub const BROWSER_HOST_NAME: &str = "rightkit-vault-native-host";
/// Whether an agent session is active, so the browser extension must refuse every fill, reveal and capture:
/// `{locked: bool, agent_sessions: u32, epoch: u64}`. No credential data.
pub const BROWSER_METHOD_LOCKDOWN: &str = "vault.browser.lockdown";
/// Everything the browser endpoint serves. Never on the vault broker's window, CLI or agent lists.
pub const BROWSER_METHODS: &[&str] = &[BROWSER_METHOD_LOCKDOWN];

/// The release-or-test decision, made once per process. Every binary of the app reaches it before it opens a
/// store, a log or a credential (`app_data_root` calls it). Every build decides "release": the real
/// per-user roots, with no override read from the environment (QA runs on the real data under rightkit-qa's snapshot and restore).
pub fn init() -> &'static Mode {
    mode::init_or_exit(&APP)
}

/// This app's private data root: `<app folder>/data`, owner-only. In a release run the app folder is the per-user
/// suite location; in a QA run it is the isolated directory rightkit-qa created. Nothing else can move it.
pub fn app_data_root() -> Result<PathBuf, String> {
    let roots = mode::roots(&APP, init()).map_err(|e| e.to_string())?;
    let dir = roots.app_dir.join("data");
    rightkit_fs::ensure_private_dir(&dir).map_err(|e| e.to_string())?;
    Ok(dir)
}

/// The per-user suite this app's local services live under (the engine's vault broker). It comes from the same
/// release decision as [`app_data_root`]: the real per-user suite from the account database, never from an
/// environment variable, so a launcher that sets variables cannot move the broker's endpoint.
pub fn app_suite() -> Result<Suite, String> {
    mode::roots(&APP, init())
        .map(|roots| roots.suite)
        .map_err(|e| e.to_string())
}

/// Creates `dir` owner-only if it is missing (through `rightkit-fs`, the file owner).
pub fn ensure_private_dir(dir: &std::path::Path) -> Result<(), String> {
    rightkit_fs::ensure_private_dir(dir).map_err(|e| e.to_string())
}
