//! Browser lockdown in the engine (RightPass W4-07): tells the browser extension whether an agent session is active, so
//! the extension refuses every fill, reveal and capture while one is. See `docs/BROWSER_ISOLATION.md`.
//!
//! ## Where the method is
//!
//! `vault.browser.lockdown` is the only method of [`rightpass_protocol::BROWSER_METHODS`], served on a service of its own,
//! [`rightpass_protocol::BROWSER_SERVICE`], for the app label [`rightpass_protocol::BROWSER_APP`]. Every call checks that
//! the process on the other end is signed by the RightPass owner identity ([`crate::owner::policy`]) AND is the native
//! messaging host executable installed beside this engine. Until the release identities in `owner.rs` are filled in,
//! nothing is admitted, and the extension (which fails closed) stays locked.
//!
//! ## What counts as an agent session
//!
//! The engine cannot tell which agent drives a browser, so it counts every agent it can see, and errs toward locking:
//!
//! * a connection on the agent channel that completed `vault.agent.hello`, until that connection closes or the vault
//!   locks (a lock drops the principal binding, so the agent must say hello again);
//! * a `vault.agent.browser_login` call, for a lease of [`BROWSER_LEASE`] counted from the latest call for that
//!   `session`. The attempt counts whether or not the agent module accepted it: the call says an agent means to drive a
//!   browser.
//!
//! Both are recorded BEFORE the agent module answers, so an extension that asks right after the agent's call sees it.
//! The answer carries `epoch`, which changes whenever the set of sessions changes, so the extension can tell that
//! nothing changed between its check and its fill.
//!
//! No secret and no session identifier leaves this module: the answer is a flag, a count and a counter.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use rightkit_daemon::contract::{MethodPolicy, MethodTable};
use rightkit_daemon::{
    Allowlist, CallContext, Emit, Handler, HostExpectation, HostOptions, Service, ServiceConfig,
    ServiceError, Suite, ERROR_FORBIDDEN,
};
use rightkit_password_vault::engine::{AgentHook, Caller, Channel, VaultAccess, VaultHandle};
use rightpass_protocol::{
    JobResult, BROWSER_APP, BROWSER_HOST_NAME, BROWSER_METHODS, BROWSER_METHOD_LOCKDOWN,
    BROWSER_SERVICE,
};
use serde_json::{json, Value};

/// How long one `vault.agent.browser_login` call keeps the lockdown on.
const BROWSER_LEASE: Duration = Duration::from_secs(15 * 60);
/// Most leases kept. At the cap a new session id adds nothing: the lockdown is already on.
const MAX_LEASES: usize = 64;
/// Longest session id kept.
const MAX_SESSION_ID: usize = 128;
/// The key for a `browser_login` call that names no usable session.
const UNNAMED_SESSION: &str = "-";

const METHOD_HELLO: &str = "vault.agent.hello";
const METHOD_BROWSER_LOGIN: &str = "vault.agent.browser_login";

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The sessions the engine can see. Pure data: every transition takes the time as an argument.
#[derive(Default)]
struct Sessions {
    connections: BTreeSet<u64>,
    leases: BTreeMap<String, Instant>,
    epoch: u64,
}

impl Sessions {
    fn bump(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
    }

    /// An agent-channel call is about to run. Returns true when it added a connection, so a failed hello can undo it.
    fn begin(&mut self, conn: u64, method: &str, params: &Value, now: Instant) -> bool {
        match method {
            METHOD_HELLO => {
                let added = self.connections.insert(conn);
                if added {
                    self.bump();
                }
                added
            }
            METHOD_BROWSER_LOGIN => {
                let key = params
                    .get("session")
                    .and_then(Value::as_str)
                    .filter(|s| {
                        !s.is_empty()
                            && s.len() <= MAX_SESSION_ID
                            && s.bytes().all(|b| b.is_ascii_graphic())
                    })
                    .unwrap_or(UNNAMED_SESSION)
                    .to_string();
                let until = now.checked_add(BROWSER_LEASE).unwrap_or(now);
                let room = self.leases.contains_key(&key) || self.leases.len() < MAX_LEASES;
                if room && self.leases.insert(key, until).is_none() {
                    self.bump();
                }
                false
            }
            _ => false,
        }
    }

    /// The hello that `begin` counted was refused: it was no session.
    fn undo_hello(&mut self, conn: u64) {
        if self.connections.remove(&conn) {
            self.bump();
        }
    }

    fn connection_closed(&mut self, conn: u64) {
        if self.connections.remove(&conn) {
            self.bump();
        }
    }

    /// The vault locked: the agent module drops every principal binding, so no connection is a session any more. A
    /// `browser_login` lease stays: the browser may still be driven, and it ends only by its own expiry.
    fn locked(&mut self) {
        if !self.connections.is_empty() {
            self.connections.clear();
            self.bump();
        }
    }

    /// The number of sessions and the epoch, after dropping expired leases.
    fn snapshot(&mut self, now: Instant) -> (usize, u64) {
        let before = self.leases.len();
        self.leases.retain(|_, until| *until > now);
        if self.leases.len() != before {
            self.bump();
        }
        (self.connections.len() + self.leases.len(), self.epoch)
    }
}

/// The browser endpoint's state: the agent sessions the engine can see.
pub struct BrowserGuard {
    sessions: Mutex<Sessions>,
}

impl BrowserGuard {
    pub fn new() -> Arc<BrowserGuard> {
        Arc::new(BrowserGuard {
            sessions: Mutex::new(Sessions::default()),
        })
    }

    /// Wraps the hook the vault command set is given, so the guard sees every agent call. It forwards everything.
    pub fn hook(self: &Arc<Self>, inner: Arc<dyn AgentHook>) -> Arc<dyn AgentHook> {
        Arc::new(BrowserHook {
            inner,
            guard: Arc::clone(self),
        })
    }

    /// Hosts the endpoint on `suite`.
    pub fn start(self: &Arc<Self>, suite: &Suite) -> Result<Service, String> {
        let apps = vec![BROWSER_APP.to_string()];
        let table = BROWSER_METHODS
            .iter()
            .fold(MethodTable::new(), |table, method| {
                table.method(*method, MethodPolicy::local(apps.clone()))
            });
        let allowlist = Allowlist::new().allow(BROWSER_APP, BROWSER_METHODS.iter().copied());
        Service::builder()
            .methods(table)
            .handler(Arc::new(BrowserHandler {
                guard: Arc::clone(self),
            }))
            .local(
                suite,
                ServiceConfig::new(
                    BROWSER_SERVICE,
                    "browser",
                    1,
                    env!("CARGO_PKG_VERSION"),
                    allowlist,
                ),
                HostOptions::new(),
            )
            .start()
            .map_err(|e| e.to_string())
    }

    fn lockdown(&self, now: Instant) -> Value {
        let (count, epoch) = lock(&self.sessions).snapshot(now);
        json!({
            "locked": count > 0,
            "agent_sessions": u32::try_from(count).unwrap_or(u32::MAX),
            "epoch": epoch,
        })
    }
}

/// Forwards to the engine's own hook and records agent sessions.
struct BrowserHook {
    inner: Arc<dyn AgentHook>,
    guard: Arc<BrowserGuard>,
}

impl AgentHook for BrowserHook {
    fn call(
        &self,
        caller: &Caller<'_>,
        method: &str,
        params: &Value,
        vault: &VaultAccess<'_>,
    ) -> JobResult<Value> {
        if caller.channel != Channel::Agent {
            return self.inner.call(caller, method, params, vault);
        }
        let added = lock(&self.guard.sessions).begin(caller.conn, method, params, Instant::now());
        let result = self.inner.call(caller, method, params, vault);
        if added && result.is_err() {
            lock(&self.guard.sessions).undo_hello(caller.conn);
        }
        result
    }

    fn on_lock(&self) {
        lock(&self.guard.sessions).locked();
        self.inner.on_lock();
    }

    fn connection_closed(&self, conn: u64) {
        lock(&self.guard.sessions).connection_closed(conn);
        self.inner.connection_closed(conn);
    }

    fn attach_vault(&self, handle: VaultHandle) {
        self.inner.attach_vault(handle);
    }
}

struct BrowserHandler {
    guard: Arc<BrowserGuard>,
}

impl Handler for BrowserHandler {
    fn call(
        &self,
        cx: &CallContext,
        method: &str,
        _params: &Value,
        _emit: &Emit,
    ) -> Result<Value, ServiceError> {
        admit(cx)?;
        if method != BROWSER_METHOD_LOCKDOWN {
            return Err(ServiceError::new("unknown_method", "unknown method"));
        }
        Ok(self.guard.lockdown(Instant::now()))
    }
}

/// The file name of the native messaging host executable beside this one.
fn host_file() -> String {
    if cfg!(windows) {
        format!("{BROWSER_HOST_NAME}.exe")
    } else {
        BROWSER_HOST_NAME.to_string()
    }
}

/// Admits a caller that is signed by the RightPass owner AND is the native messaging host beside this engine. Checked on
/// every call, never cached.
fn admit(cx: &CallContext) -> Result<(), ServiceError> {
    let refused = || {
        ServiceError::new(
            ERROR_FORBIDDEN,
            "the caller is not the RightPass browser host",
        )
    };
    if cx.verify_peer_signed(&crate::owner::policy()).is_err() {
        return Err(refused());
    }
    let expect = HostExpectation::sibling_executable(host_file()).map_err(|_| refused())?;
    cx.verify_peer_executable(&expect)
        .map(|_| ())
        .map_err(|_| refused())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quiet(s: &mut Sessions, now: Instant) -> (usize, u64) {
        s.snapshot(now)
    }

    #[test]
    fn no_session_is_not_locked_and_a_hello_is_until_the_connection_closes() {
        let now = Instant::now();
        let mut s = Sessions::default();
        assert_eq!(quiet(&mut s, now).0, 0);
        assert!(s.begin(7, METHOD_HELLO, &json!({}), now));
        assert_eq!(quiet(&mut s, now).0, 1);
        s.connection_closed(7);
        assert_eq!(quiet(&mut s, now).0, 0);
    }

    #[test]
    fn a_refused_hello_is_no_session() {
        let now = Instant::now();
        let mut s = Sessions::default();
        assert!(s.begin(3, METHOD_HELLO, &json!({}), now));
        s.undo_hello(3);
        assert_eq!(quiet(&mut s, now).0, 0);
    }

    #[test]
    fn a_vault_lock_drops_connections_but_not_browser_leases() {
        let now = Instant::now();
        let mut s = Sessions::default();
        s.begin(1, METHOD_HELLO, &json!({}), now);
        s.begin(1, METHOD_BROWSER_LOGIN, &json!({ "session": "abc" }), now);
        assert_eq!(quiet(&mut s, now).0, 2);
        s.locked();
        assert_eq!(quiet(&mut s, now).0, 1);
    }

    #[test]
    fn a_browser_login_lease_expires_and_a_repeat_extends_it() {
        let now = Instant::now();
        let mut s = Sessions::default();
        s.begin(1, METHOD_BROWSER_LOGIN, &json!({ "session": "abc" }), now);
        let later = now + BROWSER_LEASE - Duration::from_secs(1);
        assert_eq!(quiet(&mut s, later).0, 1);
        s.begin(1, METHOD_BROWSER_LOGIN, &json!({ "session": "abc" }), later);
        let past_first = now + BROWSER_LEASE + Duration::from_secs(1);
        assert_eq!(quiet(&mut s, past_first).0, 1);
        let past_second = later + BROWSER_LEASE + Duration::from_secs(1);
        assert_eq!(quiet(&mut s, past_second).0, 0);
    }

    #[test]
    fn a_browser_login_without_a_usable_session_still_locks() {
        let now = Instant::now();
        let mut s = Sessions::default();
        for params in [json!({}), json!({ "session": "" }), json!({ "session": 5 })] {
            s.begin(1, METHOD_BROWSER_LOGIN, &params, now);
        }
        assert_eq!(quiet(&mut s, now).0, 1);
    }

    #[test]
    fn the_epoch_moves_when_the_set_changes_and_only_then() {
        let now = Instant::now();
        let mut s = Sessions::default();
        let start = quiet(&mut s, now).1;
        assert_eq!(quiet(&mut s, now).1, start);
        s.begin(1, METHOD_HELLO, &json!({}), now);
        let one = quiet(&mut s, now).1;
        assert_ne!(one, start);
        s.begin(1, METHOD_HELLO, &json!({}), now);
        assert_eq!(quiet(&mut s, now).1, one);
        s.connection_closed(1);
        assert_ne!(quiet(&mut s, now).1, one);
    }

    #[test]
    fn leases_are_capped_and_the_cap_does_not_unlock() {
        let now = Instant::now();
        let mut s = Sessions::default();
        for n in 0..(MAX_LEASES + 10) {
            s.begin(
                1,
                METHOD_BROWSER_LOGIN,
                &json!({ "session": format!("s{n}") }),
                now,
            );
        }
        assert_eq!(quiet(&mut s, now).0, MAX_LEASES);
    }

    #[test]
    fn other_agent_methods_are_not_sessions() {
        let now = Instant::now();
        let mut s = Sessions::default();
        for method in ["vault.agent.services", "vault.agent.call", "vault.status"] {
            assert!(!s.begin(1, method, &json!({}), now));
        }
        assert_eq!(quiet(&mut s, now).0, 0);
    }

    #[test]
    fn the_answer_is_a_flag_a_count_and_a_counter() {
        let guard = BrowserGuard::new();
        let now = Instant::now();
        let open = guard.lockdown(now);
        assert_eq!(open["locked"], json!(false));
        assert_eq!(open["agent_sessions"], json!(0));
        lock(&guard.sessions).begin(1, METHOD_HELLO, &json!({}), now);
        let shut = guard.lockdown(now);
        assert_eq!(shut["locked"], json!(true));
        assert_eq!(shut["agent_sessions"], json!(1));
        assert_eq!(shut.as_object().map(|m| m.len()), Some(3));
    }
}
