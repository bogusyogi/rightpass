//! `rp-broker run`: the broker that serves agents on this machine.
//!
//! ```text
//!   agent (rp-mcp, an SDK client) --local socket / pipe--> Handler
//!        admission: credential not expired, not revoked, revocation list fresh enough (gate)
//!        standing grants renewed under the owner's credential
//!        --> AgentEngine (rightkit-vault-agent): hello, services, call, request, status, cancel, receipt, ...
//!        --> the agent-only vault: only the shares the owner sealed to this machine
//! ```
//!
//! The agent module is the very one the desktop engine runs, over a vault file of this machine's own. Nothing the desktop
//! owns is here: the vault holds the shares the owner chose and the module's sealed state (principals, grants, receipts).
//! `vault.agent.call` runs the connector gateway inside this process, so a secret is read after an allow and never leaves.
//!
//! What this process holds in memory: the workload's seeds, the unlocked agent-only vault, and the shares in it. What it
//! never has: a key of the owner's vault, or any way to approve a request: it serves no window endpoint, so
//! `approval_required` cannot be turned into an approval here.
//!
//! The vault's password is derived from the workload's encryption seed and its Secret Key is stored wrapped under a key
//! derived from the same seed, so the vault file is useless without the key file.
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use rightkit_daemon::contract::{MethodPolicy, MethodTable};
use rightkit_daemon::{
    Allowlist, CallContext, Emit, Handler, HostExpectation, HostOptions, Service, ServiceConfig,
    ServiceError, Suite, ERROR_FORBIDDEN,
};
use rightkit_password_vault::engine::{
    AgentHook, Caller, Channel, CommandSet, JobError, JobResult, PeerCheck, SecretKeyStore, Sink,
    VaultAccess, VaultCommands, VaultHandle, AGENT_METHODS,
};
use rightkit_password_vault::KdfParams;
use rightkit_vault_agent::{AgentConfig, AgentEngine};
use rightkit_vault_connectors::HttpTransport;
use rightpass_protocol::{VAULT_AGENT_APP, VAULT_SERVICE};
use rightpass_workload::credential::Body;
use rightpass_workload::gate::{admit, Admission};
use rightpass_workload::package::Package;
use rightpass_workload::seal;
use rightpass_workload::text::hex_encode;
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::revocations::{Revocations, Source};
use crate::state::{self, Keys, StateDir};

/// The collection the shares live in.
const COLLECTION: &str = "Workload";
const VAULT_PASSWORD_INFO: &str = "rightpass-workload/vault-password/1";
const VAULT_WRAP_INFO: &str = "rightpass-workload/vault-wrap/1";
const VAULT_WRAP_AAD: &[u8] = b"rightpass-workload/vault-secret-key/1";
/// Item titles of shares: `rpshare:<share id>`.
const SHARE_TITLE_PREFIX: &str = "rpshare:";

/// The task id of grants the broker renews under the owner's credential.
const STANDING_TASK: &str = "standing";
/// How long one renewed grant lasts (the agent module allows 24 hours).
const GRANT_SECS: u64 = 6 * 60 * 60;
/// The shortest gap between two renewal passes.
const RENEW_MIN_SECS: u64 = 30;
/// Connection ids the broker uses for its own renewals. Real connections count up from zero.
const INTERNAL_CONN_BASE: u64 = u64::MAX - 1024;

/// Why the broker stopped. A `Final` stop will not be cured by starting again (the credential is dead or is not this
/// machine's), so the exit code says so and a service manager can be told not to restart it.
#[derive(Debug)]
pub enum Failure {
    Final(String),
    Retry(String),
}

impl From<String> for Failure {
    fn from(message: String) -> Failure {
        Failure::Retry(message)
    }
}

/// Removes files that hold shared credentials (or what opens them). A file that is not there is fine; one that cannot be
/// removed is reported, because the secrets are then still on the machine. The files are removed, not overwritten: a file
/// system keeps no promise about that.
fn erase(files: &[PathBuf]) {
    for file in files {
        match std::fs::remove_file(file) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => eprintln!("rp-broker: {} could not be removed: {e}", file.display()),
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The Secret Key of the agent-only vault, wrapped under a key derived from the workload's encryption seed.
struct WrappedKeyStore {
    file: PathBuf,
    wrap: Zeroizing<[u8; 32]>,
}

impl SecretKeyStore for WrappedKeyStore {
    fn load(&self) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        match std::fs::read(&self.file) {
            Ok(bytes) => seal::decrypt(&self.wrap, VAULT_WRAP_AAD, &bytes)
                .map(Some)
                .map_err(str::to_string),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("the wrapped vault key could not be read: {e}")),
        }
    }

    fn save(&self, key: &[u8]) -> Result<(), String> {
        let wrapped = seal::encrypt(&self.wrap, VAULT_WRAP_AAD, key).map_err(str::to_string)?;
        state::write_private(&self.file, &wrapped)
    }
}

/// The agent module, installed as the vault command set's hook. It also keeps the vault handle the command set gives it,
/// which is what lets this process call the module on the agent channel (the command set's own dispatch is the window's).
struct BrokerHook {
    engine: Arc<AgentEngine>,
    handle: Mutex<Option<VaultHandle>>,
}

impl BrokerHook {
    /// One agent-module call on the channel `caller` names.
    fn dispatch(&self, caller: &Caller<'_>, method: &str, params: &Value) -> JobResult<Value> {
        let handle = lock(&self.handle)
            .clone()
            .ok_or_else(|| JobError::new("unavailable", "the vault is not attached"))?;
        self.engine.call(caller, method, params, &handle.access())
    }
}

impl AgentHook for BrokerHook {
    fn call(
        &self,
        caller: &Caller<'_>,
        method: &str,
        params: &Value,
        vault: &VaultAccess<'_>,
    ) -> JobResult<Value> {
        self.engine.call(caller, method, params, vault)
    }

    fn on_lock(&self) {
        self.engine.on_lock();
    }

    fn connection_closed(&self, conn: u64) {
        self.engine.connection_closed(conn);
    }

    fn attach_vault(&self, handle: VaultHandle) {
        *lock(&self.handle) = Some(handle.clone());
        self.engine.attach_vault(handle);
    }
}

/// One window-channel call into the vault command set, in this process. Only the broker itself reaches it: no endpoint
/// serves it. Errors are the vault's own text, which carries no secret.
fn local(commands: &VaultCommands, method: &str, params: Value) -> Result<Value, String> {
    let sink: Sink = Arc::new(|_event: Value| {});
    commands
        .call(method, &params, false, &sink)
        .map_err(|e| format!("{method}: {}: {}", e.code, e.message))
}

fn text_of<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

/// A peer check that says yes. Only the broker's own renewal connections use it, and each is bound to a principal the
/// owner's credential defines.
struct InternalPeer;

impl PeerCheck for InternalPeer {
    fn is(&self, _executable: &str, _user: Option<&str>) -> bool {
        true
    }
}

/// What the OS verified about the caller's process, for the agent module's pairing check.
struct DaemonPeer<'a>(&'a CallContext);

impl PeerCheck for DaemonPeer<'_> {
    fn is(&self, executable: &str, user: Option<&str>) -> bool {
        if self
            .0
            .verify_peer_executable(&HostExpectation::executable(executable))
            .is_err()
        {
            return false;
        }
        match user {
            None => true,
            Some(want) => self.0.peer().is_some_and(|p| {
                p.sid.as_deref() == Some(want) || p.uid.is_some_and(|uid| uid.to_string() == want)
            }),
        }
    }
}

/// Creates the agent-only vault on the first run, unlocks it on every later one.
fn open_vault(commands: &VaultCommands, password: &str) -> Result<(), String> {
    let status = local(commands, "vault.status", json!({}))?;
    if status.get("exists").and_then(Value::as_bool) == Some(true) {
        let _status = local(commands, "vault.unlock", json!({ "password": password }))?;
    } else {
        // The answer holds the Secret Key once; it is already kept, wrapped, and is dropped here.
        let _created = local(
            commands,
            "vault.create",
            json!({ "password": password, "collection": COLLECTION }),
        )?;
    }
    Ok(())
}

/// Puts every share the credential names into the vault (those already there are left alone) and returns share id to
/// vault item id.
fn import_shares(
    commands: &VaultCommands,
    keys: &Keys,
    body: &Body,
    package: &Package,
) -> Result<BTreeMap<String, String>, String> {
    let collections = local(commands, "vault.collections", json!({}))?;
    let collection = collections
        .get("collections")
        .and_then(Value::as_array)
        .and_then(|list| list.first())
        .and_then(|c| text_of(c, "id"))
        .ok_or("the vault has no collection")?
        .to_string();
    let listed = local(commands, "vault.list", json!({}))?;
    let items = listed
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut map = BTreeMap::new();
    for spec in &body.shares {
        let title = format!("{SHARE_TITLE_PREFIX}{}", spec.id);
        let present = items
            .iter()
            .find(|item| text_of(item, "title") == Some(title.as_str()))
            .and_then(|item| text_of(item, "id"));
        if let Some(id) = present {
            map.insert(spec.id.clone(), id.to_string());
            continue;
        }
        let (field, value) = package
            .open_share(body, spec, &keys.enc_seed)
            .map_err(str::to_string)?;
        // Every alias that names this share must name the field the share carries.
        let consistent = body
            .principals
            .iter()
            .flat_map(|p| p.aliases.iter())
            .filter(|a| a.share == spec.id)
            .all(|a| a.secret_field == field);
        if !consistent {
            return Err(format!(
                "share {} carries another field than its aliases name",
                spec.id
            ));
        }
        let mut secrets = Map::new();
        secrets.insert(field, Value::String(value.as_str().to_string()));
        let saved = local(
            commands,
            "vault.save",
            json!({
                "collection": collection,
                "kind": "api_credential",
                "title": title,
                "secrets": Value::Object(secrets),
            }),
        )?;
        let id = text_of(&saved, "id").ok_or("the vault did not name the saved share")?;
        map.insert(spec.id.clone(), id.to_string());
    }
    Ok(map)
}

/// Pairs every agent the credential names. A principal of an earlier run (same name, still active) is updated in place, so
/// its id, which the agent was started with, stays the same. Returns the principal ids in the credential's order.
fn pair_principals(
    commands: &VaultCommands,
    body: &Body,
    items: &BTreeMap<String, String>,
) -> Result<Vec<String>, String> {
    let existing = local(commands, "vault.agent.principals", json!({}))?;
    let known = existing
        .get("principals")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut ids = Vec::new();
    for spec in &body.principals {
        let mut aliases = Vec::new();
        for alias in &spec.aliases {
            let item = items
                .get(&alias.share)
                .ok_or("an alias names a share that was not imported")?;
            aliases.push(json!({
                "alias": alias.alias,
                "connector": alias.connector,
                "item_id": item,
                "secret_field": alias.secret_field,
            }));
        }
        let mut params = Map::new();
        params.insert("display_name".into(), json!(spec.name));
        params.insert("harness".into(), json!(spec.harness));
        params.insert(
            "peer".into(),
            json!({ "executable": spec.executable, "user": spec.user }),
        );
        params.insert("aliases".into(), Value::Array(aliases));
        let previous = known
            .iter()
            .find(|p| {
                text_of(p, "display_name") == Some(spec.name.as_str())
                    && text_of(p, "status") == Some("active")
            })
            .and_then(|p| text_of(p, "id"));
        if let Some(id) = previous {
            params.insert("principal_id".into(), json!(id));
        }
        let paired = local(commands, "vault.agent.pair", Value::Object(params))?;
        let id = text_of(&paired, "principal_id").ok_or("the pairing did not name the agent")?;
        ids.push(id.to_string());
    }
    Ok(ids)
}

/// What the broker keeps after the vault is ready: the credential's scope bound to the agent module's own ids.
struct Provision {
    commands: Arc<VaultCommands>,
    hook: Arc<BrokerHook>,
    body: Body,
    principal_ids: Vec<String>,
    item_ids: Vec<String>,
    /// The vault, its wrapped Secret Key and the package: what holds the shared credentials at rest.
    erase: Vec<PathBuf>,
    last_renewal: Mutex<u64>,
}

impl Provision {
    /// Renews the standing grants that are missing, at most once per [`RENEW_MIN_SECS`]. The authority is the owner's
    /// credential, not an agent: each grant is the one the credential names, for the action's whole path template, for
    /// at most [`GRANT_SECS`] and never past the credential's expiry. The agent module still decides every call.
    fn renew(&self, now: u64) {
        {
            let mut last = lock(&self.last_renewal);
            if *last != 0 && now.saturating_sub(*last) < RENEW_MIN_SECS {
                return;
            }
            *last = now;
        }
        for (index, spec) in self.body.principals.iter().enumerate() {
            let Some(id) = self.principal_ids.get(index) else {
                continue;
            };
            let conn = INTERNAL_CONN_BASE.saturating_add(u64::try_from(index).unwrap_or(0));
            if let Err(e) = self.renew_principal(conn, id, spec, now) {
                eprintln!(
                    "rp-broker: renewing the standing grants of \"{}\" failed: {e}",
                    spec.name
                );
            }
        }
    }

    fn renew_principal(
        &self,
        conn: u64,
        id: &str,
        spec: &rightpass_workload::credential::PrincipalSpec,
        now: u64,
    ) -> Result<(), String> {
        let seconds = self.body.expires_at.saturating_sub(now).min(GRANT_SECS);
        if seconds == 0 || spec.grants.is_empty() {
            return Ok(());
        }
        let listing = local(&self.commands, "vault.agent.principals", json!({}))?;
        let grants = listing
            .get("principals")
            .and_then(Value::as_array)
            .and_then(|list| list.iter().find(|p| text_of(p, "id") == Some(id)))
            .and_then(|p| p.get("grants"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let caller = Caller {
            channel: Channel::Agent,
            conn,
            peer: &InternalPeer,
        };
        let mut said_hello = false;
        for alias in &spec.aliases {
            let wanted: Vec<_> = spec
                .grants
                .iter()
                .filter(|g| g.alias == alias.alias)
                .collect();
            let active = grants
                .iter()
                .filter(|g| {
                    text_of(g, "service") == Some(alias.alias.as_str())
                        && g.get("active").and_then(Value::as_bool) == Some(true)
                })
                .count();
            if wanted.is_empty() || active >= wanted.len() {
                continue;
            }
            if !said_hello {
                self.hook
                    .dispatch(&caller, "vault.agent.hello", &json!({ "principal_id": id }))
                    .map_err(|e| format!("hello: {}", e.code))?;
                said_hello = true;
            }
            for grant in wanted {
                let filed = self
                    .hook
                    .dispatch(
                        &caller,
                        "vault.agent.request",
                        &json!({
                            "service": grant.alias,
                            "operation": grant.operation,
                            "task_id": STANDING_TASK,
                            "reason": format!("standing grant from workload credential {}", self.body.id),
                            "duration_seconds": seconds,
                        }),
                    )
                    .map_err(|e| format!("request: {}", e.code))?;
                if text_of(&filed, "status") != Some("approval_required") {
                    continue;
                }
                let request_id = text_of(&filed, "request_id").ok_or("the request has no id")?;
                self.approve(request_id, seconds, grant.uses)?;
            }
        }
        Ok(())
    }

    /// The owner's credential approves the request it named, bound to the plan the module built for it.
    fn approve(&self, request_id: &str, seconds: u64, uses: u32) -> Result<(), String> {
        let pending = local(&self.commands, "vault.agent.approvals", json!({}))?;
        let plan_hash = pending
            .get("approvals")
            .and_then(Value::as_array)
            .and_then(|list| {
                list.iter()
                    .find(|a| text_of(a, "request_id") == Some(request_id))
            })
            .and_then(|a| text_of(a, "plan_hash"))
            .ok_or("the request is not waiting")?;
        let _decided = local(
            &self.commands,
            "vault.agent.decide",
            json!({
                "request_id": request_id,
                "decision": "approve",
                "plan_hash": plan_hash,
                "duration_seconds": seconds,
                "uses": uses,
            }),
        )?;
        Ok(())
    }

    /// Revokes every agent, deletes every share, locks the vault and removes the files that hold the shares. Called once,
    /// when the credential is found revoked or expired: the secrets have no further use on this machine. The deletes come
    /// first so that nothing a running call is about to read is left; the files go last because a deleted item's earlier
    /// revisions stay in the vault file until it is gone.
    fn wipe(&self) {
        for id in &self.principal_ids {
            let _revoked = local(
                &self.commands,
                "vault.agent.revoke",
                json!({ "principal_id": id }),
            )
            .is_ok();
        }
        for id in &self.item_ids {
            let _deleted = local(&self.commands, "vault.delete", json!({ "id": id })).is_ok();
        }
        let _locked = local(&self.commands, "vault.lock", json!({})).is_ok();
        erase(&self.erase);
    }
}

/// The answer an agent gets when admission refuses: the output contract's status and a fixed error code.
fn refusal(admission: Admission) -> Value {
    json!({ "status": admission.status(), "error_code": admission.code() })
}

struct WorkloadHandler {
    hook: Arc<BrokerHook>,
    provision: Arc<Provision>,
    revocations: Arc<Revocations>,
    id: String,
    expires_at: u64,
    grace_secs: u64,
    wiped: AtomicBool,
}

impl WorkloadHandler {
    fn wipe_once(&self) {
        if !self.wiped.swap(true, Ordering::SeqCst) {
            self.provision.wipe();
        }
    }
}

fn service_error(e: JobError) -> ServiceError {
    if e.retryable {
        ServiceError::retryable(e.code, e.message)
    } else {
        ServiceError::new(e.code, e.message)
    }
}

impl Handler for WorkloadHandler {
    fn call(
        &self,
        cx: &CallContext,
        method: &str,
        params: &Value,
        _emit: &Emit,
    ) -> Result<Value, ServiceError> {
        // The method table already limits this connection to the agent methods; this is the second check.
        if !AGENT_METHODS.contains(&method) {
            return Err(ServiceError::new(
                ERROR_FORBIDDEN,
                "this endpoint serves the agent methods only",
            ));
        }
        let now = unix_now();
        let (revoked, check) = self.revocations.standing(&self.id, self.grace_secs, now);
        let admission = admit(now, self.expires_at, revoked, check);
        if admission != Admission::Admit {
            if matches!(admission, Admission::Revoked | Admission::Expired) {
                self.wipe_once();
            }
            return Ok(refusal(admission));
        }
        if matches!(
            method,
            "vault.agent.call" | "vault.agent.request" | "vault.agent.services"
        ) {
            self.provision.renew(now);
        }
        let peer = DaemonPeer(cx);
        let caller = Caller {
            channel: Channel::Agent,
            conn: cx.conn_id(),
            peer: &peer,
        };
        self.hook
            .dispatch(&caller, method, params)
            .map_err(service_error)
    }

    fn connection_closed(&self, conn: u64) {
        self.hook.connection_closed(conn);
    }
}

pub struct Options {
    pub state: StateDir,
    pub key_file: PathBuf,
    pub revocation_url: Option<String>,
}

/// Builds the method table and allowlist of the agent endpoint: the agent methods, for the agent label, and nothing else.
fn agent_endpoint() -> Result<(MethodTable, Allowlist), String> {
    let mut table = MethodTable::new();
    for method in AGENT_METHODS {
        table = table
            .try_method(
                *method,
                MethodPolicy::local(vec![VAULT_AGENT_APP.to_string()]),
            )
            .map_err(|e| format!("method table: {e}"))?;
    }
    let allowlist = Allowlist::new().allow(VAULT_AGENT_APP, AGENT_METHODS.iter().copied());
    Ok((table, allowlist))
}

/// Starts the broker and serves until the process is stopped. Never returns `Ok`.
pub fn run(options: Options) -> Result<(), Failure> {
    let now = unix_now();
    let keys = state::load_keys(&options.key_file)?;
    let issuer = state::load_issuer(&options.state.issuer_file())?;
    let package = state::load_package(&options.state.package_file())?;
    let body = Body::open(&package.credential, &issuer.sign_key).map_err(str::to_string)?;
    if body.workload != keys.device.id().as_str() {
        return Err(Failure::Final(
            "the key file is not the key this credential was issued to".to_string(),
        ));
    }
    let erase_list = vec![
        options.state.vault_file(),
        options.state.wrapped_key_file(),
        options.state.package_file(),
    ];
    if now >= body.expires_at {
        erase(&erase_list);
        return Err(Failure::Final(
            "the credential has expired: its shared credentials were removed. Ask the owner to enroll this machine again"
                .to_string(),
        ));
    }
    options.state.ensure()?;

    let source = options
        .revocation_url
        .as_deref()
        .map(Source::new)
        .transpose()?;
    let revocations = Arc::new(Revocations::load(
        options.state.revocations_file(),
        issuer.sign_key,
        issuer.id.as_str().to_string(),
        source,
        body.issued_at,
    ));
    // A credential that is already on a list this machine holds is never started.
    let (revoked, _check) = revocations.standing(&body.id, body.offline_grace_secs, now);
    if revoked {
        erase(&erase_list);
        return Err(Failure::Final(
            "the owner has revoked this workload: its shared credentials were removed".to_string(),
        ));
    }

    let engine = AgentEngine::new(AgentConfig {
        transport: Arc::new(HttpTransport::new()),
        custom_connectors: Vec::new(),
        clock: None,
    })
    .map_err(|e| format!("agent engine: {e}"))?;
    let hook = Arc::new(BrokerHook {
        engine: Arc::new(engine),
        handle: Mutex::new(None),
    });
    let wrap = seal::derive(&keys.enc_seed, VAULT_WRAP_INFO).map_err(str::to_string)?;
    let password = Zeroizing::new(hex_encode(
        seal::derive(&keys.enc_seed, VAULT_PASSWORD_INFO)
            .map_err(str::to_string)?
            .as_slice(),
    ));
    let store = WrappedKeyStore {
        file: options.state.wrapped_key_file(),
        wrap,
    };
    let commands = Arc::new(
        VaultCommands::new(
            options.state.vault_file(),
            KdfParams::recommended(),
            Box::new(store),
        )
        .with_agent(hook.clone()),
    );
    open_vault(&commands, password.as_str())?;
    let items = import_shares(&commands, &keys, &body, &package)?;
    let principal_ids = pair_principals(&commands, &body, &items)?;
    for (spec, id) in body.principals.iter().zip(principal_ids.iter()) {
        println!("agent \"{}\" runs as principal {id}", spec.name);
    }
    let provision = Arc::new(Provision {
        commands: Arc::clone(&commands),
        hook: Arc::clone(&hook),
        item_ids: items.values().cloned().collect(),
        principal_ids,
        erase: erase_list,
        last_renewal: Mutex::new(0),
        body: body.clone(),
    });
    provision.renew(now);

    let handler = Arc::new(WorkloadHandler {
        hook,
        provision,
        revocations,
        id: body.id.clone(),
        expires_at: body.expires_at,
        grace_secs: body.offline_grace_secs,
        wiped: AtomicBool::new(false),
    });
    let suite = Suite::at(options.state.suite_dir()).map_err(|e| e.to_string())?;
    rightpass_protocol::ensure_private_dir(&options.state.suite_dir())?;
    let (table, allowlist) = agent_endpoint()?;
    // Held until the process ends: dropping the service would close the endpoint.
    let _service = Service::builder()
        .methods(table)
        .handler(handler)
        .local(
            &suite,
            ServiceConfig::new(
                VAULT_SERVICE,
                "vault",
                1,
                env!("CARGO_PKG_VERSION"),
                allowlist,
            ),
            HostOptions::new(),
        )
        .start()
        .map_err(|e| e.to_string())?;
    println!(
        "serving agents for credential {} until unix time {} under {}",
        body.id,
        body.expires_at,
        options.state.root().display()
    );
    // The service runs on its own threads and ends with the process; this thread has nothing left to do.
    loop {
        std::thread::park();
    }
}
