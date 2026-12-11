//! RightPass desktop shell. `rightkit-tauri-shell` hosts the window (hardened webview, window state, single
//! instance, tray and menu hooks, the renderer log commands). `rightkit-job-queue` supervises the
//! `rightpass-engine` sidecar: restart budget, per-call deadline, no replay of a timed-out call. The product's
//! work lives in `crates/engine` behind the rightkit-job-queue contract. The data root comes from
//! `rightpass_protocol::app_data_root`, which goes through `rightkit_daemon::mode` (nothing in the environment
//! can move it in a release build). `services` registers the settings, legal-receipt, licence and HTTP owners under
//! the shell's host caller policy.

pub mod quickfill;
pub mod services;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rightkit_child_process::{OwnedCommand, RestartMode, RestartPolicy};
use rightkit_clipboard::{Board, ConcealedGuard};
use rightkit_crash::{install_process_hook, CrashConfig, ProcessKind};
use rightkit_credentials::{Config, Namespace, Store};
use rightkit_device::{credentials::CredentialStore, DeviceService};
use rightkit_job_queue::{EngineSupervisor, SupervisorConfig};
use rightkit_tauri_shell::logs_commands::{self, LogsConfig};
use rightkit_tauri_shell::Shell;
use rightpass_protocol::app_data_root;
use serde_json::Value;
use tauri::Manager;

/// Sidecar binary name: `bundle.externalBin` is `binaries/rightpass-engine`.
const ENGINE_BIN: &str = "rightpass-engine";

/// Engine launch for the supervisor. The engine resolves its own data root, so the shell passes nothing
/// app-specific in the environment. A call that outlives its deadline kills the engine and fails; it is
/// never replayed. Restarts are on demand, within 5 per minute.
pub fn engine_config(engine: PathBuf) -> Result<SupervisorConfig, String> {
    let restart = RestartPolicy::new(
        RestartMode::OnDemand,
        5,
        Duration::from_secs(60),
        Duration::from_millis(100),
        Duration::from_secs(2),
    )
    .map_err(|e| e.to_string())?;
    Ok(SupervisorConfig::new(ENGINE_BIN, move || {
        let mut command = OwnedCommand::new(&engine);
        command.command_mut().arg("--stdio");
        command.windows_hide();
        Ok(command)
    })
    .with_restart(restart)
    .with_rpc_timeout(Duration::from_secs(30)))
}

/// Packaged: Tauri places `externalBin` next to the executable (triple suffix stripped). There is one build, so QA
/// launches the installed app and its bundled engine; no environment variable names another engine.
fn engine_path(app: &tauri::AppHandle) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let name = if cfg!(windows) {
        "rightpass-engine.exe"
    } else {
        "rightpass-engine"
    };
    let exe_dir = std::env::current_exe()?
        .parent()
        .map(|p| p.to_path_buf())
        .ok_or("no exe dir")?;
    let packaged = exe_dir.join(name);
    if packaged.is_file() {
        return Ok(packaged);
    }
    Ok(app.path().resource_dir()?.join(name))
}

/// Keychain service for the device identity: the bundle identifier (`tauri.conf.json` `identifier`).
/// Frozen per app; changing it orphans the stored identity.
const DEVICE_SERVICE: &str = "com.orthiclabs.rightpass";
const DEVICE_ACCOUNT: &str = "device-id";

/// The app's credential store (namespace = bundle identifier): the device identity and the licence record.
fn credential_store() -> Result<Store, String> {
    let namespace = Namespace::new(DEVICE_SERVICE).map_err(|e| e.to_string())?;
    Ok(Store::open(Config::new(namespace)))
}

/// Device identity lives in the OS credential store through `rightkit-credentials` (adapted by
/// `rightkit-device`), so it survives profile wipes and is not a readable file. Read failures are errors,
/// never absence.
fn device_service(store: Store) -> Result<Arc<DeviceService<CredentialStore>>, String> {
    let store = CredentialStore::new(store, DEVICE_ACCOUNT).map_err(|e| e.to_string())?;
    Ok(Arc::new(DeviceService::new(store)))
}

#[tauri::command]
fn device_get_or_create(
    device: tauri::State<'_, Arc<DeviceService<CredentialStore>>>,
) -> Result<String, String> {
    device.get_or_create().map_err(|e| e.to_string())
}

/// One engine call. `async` here means Tauri runs the command off the UI thread, so a slow command never
/// stalls the window.
#[tauri::command(async)]
fn engine_call(
    engine: tauri::State<'_, Arc<EngineSupervisor>>,
    cmd: String,
    input: Value,
) -> Result<Value, String> {
    engine.call(&cmd, input).map_err(|e| e.to_string())
}

/// Copy a secret with OS concealed/transient clipboard markers (`RP-C87`), restricted to trusted windows.
/// Returns whether the current OS supports concealed markers; never stores the plaintext in shell state.
#[tauri::command]
fn clipboard_copy_secret(
    window: tauri::Window,
    guard: tauri::State<'_, Arc<ConcealedGuard>>,
    value: String,
) -> Result<bool, String> {
    if !services::TRUSTED_WINDOWS.contains(&window.label()) {
        return Err("untrusted window".into());
    }
    guard.copy(&Board::General, &value)?;
    Ok(rightkit_clipboard::concealed_supported())
}

/// Clear the general clipboard only if its current content still matches the keyed hash of the last
/// secret copied through [`clipboard_copy_secret`]. Never overwrites newer user clipboard content.
#[tauri::command]
fn clipboard_clear_secret(
    window: tauri::Window,
    guard: tauri::State<'_, Arc<ConcealedGuard>>,
) -> Result<bool, String> {
    if !services::TRUSTED_WINDOWS.contains(&window.label()) {
        return Err("untrusted window".into());
    }
    guard.clear_if_unchanged(&Board::General)
}

/// Starts the app and runs it until the last window closes. A start that fails is reported on stderr and ends the
/// process with exit code 1: there is no window yet to show it in.
pub fn run() {
    if let Err(error) = start() {
        eprintln!("RightPass could not start: {error}");
        std::process::exit(1);
    }
}

fn start() -> Result<(), Box<dyn std::error::Error>> {
    // The release-or-test decision comes first (inside app_data_root), before any store, log or credential opens.
    let data_root = app_data_root()?;
    install_process_hook(
        ProcessKind::Window,
        CrashConfig::new(
            "RightPass",
            env!("CARGO_PKG_VERSION"),
            data_root.join("crashes"),
        ),
    );
    // The shell plugin goes first so single-instance arbitration runs before any other plugin works.
    let shell = Shell::builder("rightpass")
        .app_name("RightPass")
        .frameless(true)
        .state_dir(data_root.join("shell"))
        .build()
        .plugin();
    let builder = tauri::Builder::default().plugin(shell);
    let store = credential_store()?;
    let device = device_service(store.clone())?;
    let license = services::license_setup(services::LICENSE.as_ref(), store, &data_root)
        .and_then(|setup| services::license_client(setup, device.clone()))?;
    let clipboard = Arc::new(ConcealedGuard::new());
    // The control service ships in the one build (ADR-0005). Its owner endpoint binds only in a session rightkit-qa
    // launched with a valid owner pass for this machine and account.
    builder
        .plugin(rightkit_control::builder::<tauri::Wry>("rightpass").build())
        .plugin(tauri_plugin_os::init())
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(device)
        .manage(clipboard)
        .setup(move |app| {
            // Settings, legal receipt and licence, under one caller policy (main window only). Installed before
            // the log commands, which then ask the same policy.
            services::host_services(&data_root, license)?.install(app.handle())?;
            if let Some(http) = services::app_http(services::LICENSE.as_ref()) {
                app.manage(http);
            }
            let mut logs = LogsConfig::new(
                "RightPass",
                env!("CARGO_PKG_VERSION"),
                data_root
                    .join("logs")
                    .join("rightkit-renderer.events.jsonl"),
            );
            logs.build = "release".into();
            logs_commands::install(app.handle(), logs)?;
            let engine = EngineSupervisor::new(engine_config(engine_path(app.handle())?)?);
            engine.start()?;
            app.manage(Arc::new(engine));
            // W2-07: the global Quick Access fill hotkey. A hotkey that cannot register (another program owns it) is
            // reported and the app runs without it: the in-window Quick Access still works.
            if let Err(error) = quickfill::install(app.handle()) {
                eprintln!("RightPass quick fill is unavailable: {error}");
            }
            Ok(())
        })
        // The shell's handler! registers its own commands and, with the `logs` feature, rightkit_logs_write/collect/clear.
        .invoke_handler(rightkit_tauri_shell::handler![
            device_get_or_create,
            engine_call,
            clipboard_copy_secret,
            clipboard_clear_secret,
        ])
        .build(tauri::generate_context!())?
        .run(|app, event| {
            if let tauri::RunEvent::Exit = event {
                if let Some(guard) = app.try_state::<Arc<ConcealedGuard>>() {
                    let _ = guard.clear_if_unchanged(&Board::General);
                }
                quickfill::shutdown(app);
                if let Some(engine) = app.try_state::<Arc<EngineSupervisor>>() {
                    engine.shutdown();
                }
            }
        });
    Ok(())
}
