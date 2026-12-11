//! rightpass-engine: the engine sidecar AND the headless CLI, one command table served by rightkit-job-queue.
//!
//!   rightpass-engine [--stdio]                    serve rightkit-job-queue frames over stdio (the shell supervises it)
//!   rightpass-engine <words> [--input <json>]     one-shot CLI (rightkit-job-queue `run_cli`); JSON on stdout
//!   rightpass-engine contract [--json]            the app's CLI contract (M22): every tool with its effect and approval
//!
//! Failure: `{"error":{"code","message"}}` on stdout. Exit codes: 0 ok, 1 state not reached, 2 refused or bad
//! usage (an unknown command included), 3 no result known. Domain work is job kinds (`job.submit`); `echo` is
//! also a synchronous command.
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc};

mod agents;
mod browser;
mod health;
mod import;
mod owner;
mod passkey;
mod ssh;
mod sync;
mod workload;

use rightkit_crash::{install_process_hook, CrashConfig, ProcessKind};
use rightkit_credentials::{Config, Namespace, Store};
use rightkit_job_queue::{
    run_cli, serve, CommandSet, Dispatcher, Job, JobCommands, JobControl, JobHandler, JobLocks,
    JobStore, Runner, Sink, CONTRACT_VERSION,
};
use rightkit_password_vault::broker::{Broker, BrokerConfig};
use rightkit_password_vault::engine::{AgentHook, OsKeyStore, VaultCommands};
use rightkit_password_vault::KdfParams;
use rightkit_power::{Event, Power};
use rightpass_protocol::{
    app_data_root, app_suite, JobError, JobResult, ENGINE_NAME, JOB_KIND_ECHO, METHOD_ECHO,
};
use serde_json::{json, Value};

const USAGE: &str = "usage: rightpass-engine [--stdio] | contract [--json] | doctor | echo --input <json> | job submit --input <json> [--wait] | --version";

/// The OS credential store namespace and account that hold this device's vault Secret Key.
const VAULT_KEY_SERVICE: &str = "com.orthiclabs.rightpass.vault";
const VAULT_KEY_ACCOUNT: &str = "secret-key";

/// The vault file under the app data root. Client sync keeps its state file beside it (`sync`).
const VAULT_DIR: &str = "vault";
const VAULT_FILE: &str = "vault.rkpv";

/// Exit code when the vault could not be locked and the process ends to drop its keys.
const LOCK_FAILED_EXIT: i32 = 1;

/// The tools RightPass exposes through its CLI contract (`rp` and `rightpass-engine`, RP-C74):
/// (name, summary, effect, approval). No CLI tool reveals or reads stored secrets; secret
/// generation and vault metadata queries go through the signed per-user broker (`rp`).
const TOOLS: &[(&str, &str, &str, &str)] = &[
    (
        "doctor",
        "Report engine version, data directory, contract version and registered methods.",
        "read",
        "none",
    ),
    (
        "rp status",
        "Report vault lock state, account and item count through the signed broker.",
        "read",
        "none",
    ),
    (
        "rp lock",
        "Lock the running vault immediately and drop all decrypted keys from memory.",
        "write",
        "none",
    ),
    (
        "rp list",
        "List non-secret item summaries (titles, usernames, origins, field names) from the unlocked vault.",
        "read",
        "none",
    ),
    (
        "rp match",
        "Find non-secret vault items matching an exact https origin.",
        "read",
        "none",
    ),
    (
        "rp generate",
        "Generate a fresh random password using the vault engine's CSPRNG.",
        "read",
        "none",
    ),
    (
        "echo",
        "Engine transport smoke test: return the JSON input unchanged.",
        "read",
        "none",
    ),
    (
        "job submit",
        "Engine durable job-queue smoke command; `--wait` waits for completion.",
        "write",
        "none",
    ),
];

/// The app's CLI contract (M22, schema rightkit-agent-tools/app-contract/1, contract version 2). Built here until
/// rightkit-agent-tools 0.4.0 ships `host::run`, which replaces this local builder.
fn contract() -> Value {
    json!({
        "contract": format!("{ENGINE_NAME}-cli"),
        "contract_version": 2,
        "schema": "rightkit-agent-tools/app-contract/1",
        "app": ENGINE_NAME,
        "app_version": env!("CARGO_PKG_VERSION"),
        "platforms": ["macos", "windows"],
        "exit_codes": { "0": "ok", "1": "state not reached", "2": "refused or bad usage", "3": "no result known" },
        "tools": TOOLS.iter().map(|(name, summary, effect, approval)| json!({
            "name": name, "summary": summary, "effect": effect, "approval": approval, "availability": "engine",
        })).collect::<Vec<_>>(),
    })
}

/// Runs one job of a known kind. Each kind is one domain command, expressed as durable work.
struct DomainJobs;

impl JobHandler for DomainJobs {
    fn run(&self, job: &Job, _ctl: &JobControl) -> JobResult<Value> {
        match job.kind.as_str() {
            JOB_KIND_ECHO => Ok(job.request.clone()),
            other => Err(JobError::new(
                "unknown_kind",
                format!("unknown job kind: {other}"),
            )),
        }
    }
}

/// Synchronous domain commands: the same operations as the job kinds, answered at once.
struct DomainCommands;

impl CommandSet for DomainCommands {
    fn methods(&self) -> Vec<String> {
        vec![METHOD_ECHO.into()]
    }

    fn call(&self, method: &str, params: &Value, _dry_run: bool, _emit: &Sink) -> JobResult<Value> {
        match method {
            METHOD_ECHO => Ok(params.clone()),
            other => Err(JobError::new(
                "unknown_method",
                format!("unknown method: {other}"),
            )),
        }
    }
}

/// The vault file under the app data root.
fn vault_file(data: &Path) -> PathBuf {
    data.join(VAULT_DIR).join(VAULT_FILE)
}

/// The vault command set over the vault file under the app data root, its device Secret Key in the OS credential store.
fn vault_commands(data: &Path, hook: Arc<dyn AgentHook>) -> Result<VaultCommands, String> {
    let namespace = Namespace::new(VAULT_KEY_SERVICE).map_err(|e| e.to_string())?;
    let keys = OsKeyStore::new(Store::open(Config::new(namespace)), VAULT_KEY_ACCOUNT);
    rightpass_protocol::ensure_private_dir(&data.join(VAULT_DIR))?;
    Ok(
        VaultCommands::new(vault_file(data), KdfParams::recommended(), Box::new(keys))
            .with_agent(hook),
    )
}

/// Hosts the vault as the per-user local service on this user's suite. Every caller must carry the RightPass signing
/// identity (`owner::policy`). Without the idle lock the keys could outlive their use, so a broker whose idle lock
/// could not start is a failed start, not a degraded one.
fn start_broker(data: &Path, hook: Arc<dyn AgentHook>) -> Result<Arc<Broker>, String> {
    let suite = app_suite()?;
    // The third label: the agent endpoint (`rp-mcp`) may call the nine agent methods only (never decide, pair or reveal).
    let config = BrokerConfig::new(
        owner::SERVICE,
        env!("CARGO_PKG_VERSION"),
        owner::WINDOW_APP,
        owner::CLI_APP,
        owner::policy(),
    )
    .agent_app(owner::AGENT_APP)
    // The fourth: the browser native messaging host (`rp-extension`), EXTENSION_METHODS only (W2-06).
    .extension_app(owner::EXTENSION_APP);
    let broker =
        Broker::start(&suite, vault_commands(data, hook)?, config).map_err(|e| e.to_string())?;
    if !broker.idle_lock_running() {
        return Err("the vault's idle lock could not start".to_string());
    }
    Ok(Arc::new(broker))
}

/// Drops the keys now. A lock that cannot be done leaves the process holding keys it was told to drop, so the process
/// ends instead (the supervisor restarts the engine on demand, locked).
fn lock_or_exit(broker: &Broker) {
    if broker.lock_now().is_err() {
        eprintln!("rightpass-engine: the vault could not be locked; exiting to drop its keys");
        std::process::exit(LOCK_FAILED_EXIT);
    }
}

/// Locks the vault when the session locks, the machine suspends, or the user signs out. The events come from
/// rightkit-power, the owner of the device's power and session state; this only decides what they mean here.
/// Resume and unlock do nothing: the vault stays locked until the person unlocks it.
fn watch_session(broker: Arc<Broker>) -> Result<(), String> {
    let (wake, woken) = mpsc::channel::<()>();
    let power = Power::spawn(move || {
        let _sent = wake.send(()).is_ok();
    });
    // The reader runs this itself as the system goes to sleep, before any event is read: the keys are gone before
    // the machine is (macOS does not wait for the event to be handled).
    let on_sleep = Arc::clone(&broker);
    power.on_suspending(move || lock_or_exit(&on_sleep));
    std::thread::Builder::new()
        .name("rightpass-session-lock".into())
        .spawn(move || {
            while woken.recv().is_ok() {
                for event in power.events() {
                    match event {
                        Event::Locked => lock_or_exit(&broker),
                        Event::Suspending(ack) | Event::EndingSession(ack) => {
                            lock_or_exit(&broker);
                            ack.done();
                        }
                        Event::Resumed | Event::Unlocked => {}
                    }
                }
            }
        })
        .map(|_handle| ())
        .map_err(|e| format!("session watcher: {e}"))
}

/// The one dispatcher behind both surfaces. The durable job store lives under the app data root. `vault` is the
/// vault command set the broker shares with the window (stdio only). The one-shot CLI has none: a second process that opens
/// the vault would be a second key holder, so vault access outside the window goes through `rp` and the broker.
fn dispatcher(data: &Path, vault: Option<Arc<dyn CommandSet>>) -> Result<Dispatcher, String> {
    let dir = data.join("engine");
    let locks = dir.join("locks");
    std::fs::create_dir_all(&locks).map_err(|e| format!("create {}: {e}", locks.display()))?;
    let store = JobStore::open(dir.join("jobs.sqlite")).map_err(|e| e.to_string())?;
    let runner = Runner::new(Arc::new(store), JobLocks::new(&locks), Arc::new(DomainJobs));
    let root = data.display().to_string();
    let dispatcher = Dispatcher::new(ENGINE_NAME, env!("CARGO_PKG_VERSION"))
        .with_doctor(Arc::new(move |dry_run: bool, methods: &[String]| {
            json!({
                "ok": true,
                "engine": ENGINE_NAME,
                "version": env!("CARGO_PKG_VERSION"),
                "contract_version": CONTRACT_VERSION,
                "app_data": root,
                "dry_run": dry_run,
                "methods": methods,
            })
        }))
        .with(Arc::new(DomainCommands))
        .with(Arc::new(JobCommands::new(Arc::new(runner))));
    Ok(match vault {
        Some(vault) => dispatcher.with(vault),
        None => dispatcher,
    })
}

fn exit_with(code: &str, message: &str, exit: i32) -> ! {
    println!(
        "{}",
        json!({ "error": { "code": code, "message": message } })
    );
    std::process::exit(exit)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--version") | Some("-V") => {
            println!("{}", json!({ "version": env!("CARGO_PKG_VERSION") }));
            return;
        }
        Some("--help") | Some("-h") | Some("help") => {
            eprintln!("{USAGE}");
            return;
        }
        // The contract needs no data root and opens no store: an agent may read it before the app ever ran.
        Some("contract") => {
            println!("{}", contract());
            return;
        }
        _ => {}
    }
    // `app_data_root` makes the process-wide release-or-test decision first (rightkit_daemon::mode), before any store opens.
    let data = app_data_root().unwrap_or_else(|e| exit_with("data_root", &e, 1));
    install_process_hook(
        ProcessKind::Engine,
        CrashConfig::new(ENGINE_NAME, env!("CARGO_PKG_VERSION"), data.join("crashes")),
    );

    if args.is_empty() || args[0] == "--stdio" {
        // The supervised engine is the one process that holds vault keys: the broker hosts the vault, the window's
        // stdio calls go through the SAME vault (and its idle clock), and the OS session events lock it.
        // Agent access: the agent module, then one SSH endpoint per active paired principal (ssh.rs), then the broker
        // that routes the agent label to the module.
        let agent = agents::AgentAccess::new().unwrap_or_else(|e| exit_with("agent_start", &e, 1));
        let ssh_root = data.join("ssh");
        rightpass_protocol::ensure_private_dir(&ssh_root)
            .unwrap_or_else(|e| exit_with("ssh_start", &e, 1));
        let ssh = ssh::SshHost::start(agent.ssh_directory(), ssh_root)
            .unwrap_or_else(|e| exit_with("ssh_start", &e, 1));
        // Client sync (W3-03) sits between the vault and the agent hook: it sees the vault handle and every lock, and
        // wraps the window's command set below with the window-only `vault.sync.*` methods.
        let sync = sync::SyncHost::new(&vault_file(&data), &data)
            .unwrap_or_else(|e| exit_with("sync_start", &e, 1));
        // Workload enrollment (W4-08) wraps the hook and the window's command set the same way: window-only methods.
        let workload = workload::WorkloadHost::new(&data)
            .unwrap_or_else(|e| exit_with("workload_start", &e, 1));
        // Import/export (W3-05, RP-C42..46) and local vault health / opt-in breach checks (W5-01, RP-C47..48).
        let import = import::ImportHost::new(&data);
        let health = health::HealthHost::new();
        // The Windows passkey provider's endpoint (W2-03) wraps the hook outermost: it takes the vault handle from
        // `attach_vault` and forwards everything else. Its service starts once the broker has the vault.
        let passkeys = passkey::PasskeyHost::new();
        // Browser lockdown (W4-07) wraps the hook outermost: it sees every agent call and tells the browser extension,
        // on a service of its own, whether an agent session is active.
        let browser = browser::BrowserGuard::new();
        let broker = start_broker(
            &data,
            browser.hook(passkeys.hook(
                health.hook(import.hook(workload.hook(sync.hook(agent.hook(Some(ssh.wake())))))),
            )),
        )
        .unwrap_or_else(|e| exit_with("broker_start", &e, 1));
        let browser_service = app_suite()
            .and_then(|suite| browser.start(&suite))
            .unwrap_or_else(|e| exit_with("browser_start", &e, 1));
        let passkey_service = app_suite()
            .and_then(|suite| passkeys.start(&suite))
            .unwrap_or_else(|e| exit_with("passkey_start", &e, 1));
        watch_session(Arc::clone(&broker)).unwrap_or_else(|e| exit_with("session_watch", &e, 1));
        let dispatcher =
            dispatcher(
                &data,
                Some(health.commands(
                    import.commands(workload.commands(sync.commands(broker.command_set()))),
                )),
            )
            .unwrap_or_else(|e| exit_with("engine_start", &e, 1));
        let served = serve(
            Arc::new(dispatcher),
            io::BufReader::new(io::stdin()),
            io::stdout(),
            false,
        );
        // Drop the keys before the process ends, whatever ended the serve loop.
        let locked = broker.lock_now();
        // `exit` runs no destructors: remove the SSH sockets and close their connections first.
        ssh.shutdown();
        passkey_service.shutdown();
        browser_service.shutdown();
        std::process::exit(if served.is_ok() && locked.is_ok() {
            0
        } else {
            1
        });
    }

    // One-shot CLI: no vault. Only the supervised engine holds vault keys; `rp` reaches them through the broker.
    let dispatcher = dispatcher(&data, None).unwrap_or_else(|e| exit_with("engine_start", &e, 1));

    let mut out: Vec<u8> = Vec::new();
    let code = run_cli(
        &dispatcher,
        args.into_iter(),
        &mut io::stdin(),
        &mut out,
        &mut io::stderr(),
    );
    // An unknown command is a refusal (exit 2, code `unknown_command`), as rightkit-job-queue reports it: exit 3 means no result known.
    // A result that cannot be written is a result the caller never saw: exit 3 (no result known).
    let code = match io::stdout().write_all(&out) {
        Ok(()) => code,
        Err(_) => 3,
    };
    std::process::exit(code);
}
