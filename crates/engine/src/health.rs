//! Vault health analysis and opt-in k-anonymity breach checking in the engine (RP-C47, RP-C48, RP-C90):
//! thin composition over `rightkit-vault-health`. Window-only methods, never exposed on the broker's
//! agent, CLI or browser-extension labels.
//!
//! ```text
//! vault.health.report        {old_after_days?}                  -> HealthReport (local only, zero network)
//! vault.health.breach_check  {old_after_days?, confirm: true}   -> HealthReport (opt-in HIBP 5-hex k-anonymity)
//! ```
//!
//! Boundary rules:
//! * Passwords are read into `Zeroizing<String>` under the vault lock, then the vault lock is released
//!   before `analyze_with` or any k-anonymity HTTP request runs, and inputs are zeroed on drop.
//! * No password, hash, or prefix ever appears in the returned `HealthReport`.
//! * `vault.health.breach_check` refuses to touch the network unless `confirm: true` is passed.
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use rightkit_password_vault::engine::{
    AgentHook, Caller, CommandSet, JobError, JobResult, Sink, VaultAccess, VaultHandle,
};
use rightkit_password_vault::Error as VaultError;
use rightkit_vault_health::pwned::PwnedPasswords;
use rightkit_vault_health::{
    analyze_with, apply_breach_check, BreachScanner, HealthInput, Options,
};
use serde_json::{json, Value};
use zeroize::Zeroizing;

/// Window-only health methods.
pub const HEALTH_METHODS: &[&str] = &["vault.health.report", "vault.health.breach_check"];

const DAY_SECS: u64 = 24 * 60 * 60;
const MAX_OLD_DAYS: u64 = 3650;

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn refuse(code: &str, message: impl Into<String>) -> JobError {
    JobError::new(code, message)
}

fn invalid(message: impl Into<String>) -> JobError {
    refuse("invalid", message)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn vault_error(error: VaultError) -> JobError {
    match error {
        VaultError::Locked => refuse("locked", "the vault is locked"),
        VaultError::Unknown(_) => refuse("unknown_item", "no such item"),
        _ => refuse("vault_error", "the vault could not complete the request"),
    }
}

fn parse_options(params: &Value) -> JobResult<Options> {
    match params.get("old_after_days") {
        None | Some(Value::Null) => Ok(Options::default()),
        Some(Value::Number(n)) => {
            let days = n
                .as_u64()
                .filter(|&d| (1..=MAX_OLD_DAYS).contains(&d))
                .ok_or_else(|| {
                    invalid(format!(
                        "`old_after_days` must be between 1 and {MAX_OLD_DAYS}"
                    ))
                })?;
            Ok(Options {
                old_after_secs: days.saturating_mul(DAY_SECS),
            })
        }
        Some(_) => Err(invalid("`old_after_days` must be a positive integer")),
    }
}

pub struct HealthHost {
    handle: Mutex<Option<VaultHandle>>,
    turn: Mutex<()>,
}

impl HealthHost {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            handle: Mutex::new(None),
            turn: Mutex::new(()),
        })
    }

    pub fn hook(self: &Arc<Self>, inner: Arc<dyn AgentHook>) -> Arc<dyn AgentHook> {
        Arc::new(HealthHook {
            inner,
            host: Arc::clone(self),
        })
    }

    pub fn commands(self: &Arc<Self>, inner: Arc<dyn CommandSet>) -> Arc<dyn CommandSet> {
        Arc::new(HealthCommands {
            inner,
            host: Arc::clone(self),
        })
    }

    fn attach(&self, handle: VaultHandle) {
        *lock(&self.handle) = Some(handle);
    }

    fn vault_handle(&self) -> JobResult<VaultHandle> {
        lock(&self.handle)
            .clone()
            .ok_or_else(|| refuse("locked", "the vault is not ready"))
    }

    fn collect_inputs(&self) -> JobResult<Vec<HealthInput>> {
        let handle = self.vault_handle()?;
        let now = now_secs();
        handle.access().with(|vault| {
            let summaries = vault.list().map_err(vault_error)?;
            let mut inputs = Vec::new();
            for summary in summaries {
                if !summary.secret_fields.iter().any(|f| f == "password") {
                    continue;
                }
                let secret = vault.reveal(&summary.id, "password").map_err(vault_error)?;
                let password = Zeroizing::new(secret.expose().to_string());
                drop(secret);
                let age_secs = if summary.updated_at > 0 {
                    Some(now.saturating_sub(summary.updated_at))
                } else {
                    None
                };
                let has_totp = summary
                    .secret_fields
                    .iter()
                    .any(|f| f == "totp_seed" || f == "totp");
                inputs.push(HealthInput {
                    item_id: summary.id,
                    origins: summary.origins,
                    username: summary.username,
                    password,
                    age_secs,
                    has_totp,
                });
            }
            Ok(inputs)
        })
    }

    fn window_call(&self, method: &str, params: &Value) -> JobResult<Value> {
        let _turn = lock(&self.turn);
        let options = parse_options(params)?;
        match method {
            "vault.health.report" => {
                let inputs = self.collect_inputs()?;
                let report = analyze_with(&inputs, &options);
                drop(inputs);
                serde_json::to_value(&report)
                    .map_err(|_| refuse("error", "the health report could not be encoded"))
            }
            "vault.health.breach_check" => {
                let confirmed = params
                    .get("confirm")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if !confirmed {
                    return Err(refuse(
                        "confirmation_required",
                        "pass `confirm: true` to run an opt-in k-anonymity breach check against api.pwnedpasswords.com",
                    ));
                }
                let inputs = self.collect_inputs()?;
                let mut report = analyze_with(&inputs, &options);
                let checker = PwnedPasswords::new();
                let scanner = BreachScanner::new(&checker);
                apply_breach_check(&mut report, &inputs, &scanner);
                scanner.clear_cache();
                drop(inputs);
                serde_json::to_value(&report)
                    .map_err(|_| refuse("error", "the health report could not be encoded"))
            }
            other => Err(refuse("unknown_method", format!("unknown method: {other}"))),
        }
    }
}

struct HealthHook {
    inner: Arc<dyn AgentHook>,
    host: Arc<HealthHost>,
}

impl AgentHook for HealthHook {
    fn call(
        &self,
        caller: &Caller<'_>,
        method: &str,
        params: &Value,
        vault: &VaultAccess<'_>,
    ) -> JobResult<Value> {
        self.inner.call(caller, method, params, vault)
    }

    fn on_lock(&self) {
        self.inner.on_lock();
    }

    fn connection_closed(&self, conn: u64) {
        self.inner.connection_closed(conn);
    }

    fn attach_vault(&self, handle: VaultHandle) {
        self.host.attach(handle.clone());
        self.inner.attach_vault(handle);
    }
}

struct HealthCommands {
    inner: Arc<dyn CommandSet>,
    host: Arc<HealthHost>,
}

impl CommandSet for HealthCommands {
    fn methods(&self) -> Vec<String> {
        let mut methods = self.inner.methods();
        methods.extend(HEALTH_METHODS.iter().map(|m| (*m).to_string()));
        methods
    }

    fn is_long(&self, method: &str, params: &Value) -> bool {
        if method == "vault.health.breach_check" {
            return true;
        }
        self.inner.is_long(method, params)
    }

    fn call(&self, method: &str, params: &Value, dry_run: bool, emit: &Sink) -> JobResult<Value> {
        if HEALTH_METHODS.contains(&method) {
            if dry_run {
                return Ok(json!({ "dry_run": true, "method": method }));
            }
            return self.host.window_call(method, params);
        }
        self.inner.call(method, params, dry_run, emit)
    }

    fn connection_closed(&self, conn: u64) {
        self.inner.connection_closed(conn);
    }

    fn shutdown(&self) {
        self.inner.shutdown();
    }
}

#[cfg(test)]
mod adversarial_tests {
    use super::*;
    use rightkit_password_vault::engine::{SecretKeyStore, VaultCommands};
    use rightkit_password_vault::KdfParams;
    use rightkit_vault_health::{
        BreachChecker, BreachError, DisabledBreachChecker, RangeEntry, PREFIX_LEN,
    };
    use std::path::PathBuf;
    use std::sync::Mutex as StdMutex;

    struct MemKeys(StdMutex<Option<[u8; 32]>>);
    impl SecretKeyStore for MemKeys {
        fn load(&self) -> Result<Option<[u8; 32]>, String> {
            Ok(*self.0.lock().unwrap_or_else(|e| e.into_inner()))
        }
        fn save(&self, key: &[u8; 32]) -> Result<(), String> {
            *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(*key);
            Ok(())
        }
    }

    struct NoopHook;
    impl AgentHook for NoopHook {
        fn call(
            &self,
            _: &Caller<'_>,
            _: &str,
            _: &Value,
            _: &VaultAccess<'_>,
        ) -> JobResult<Value> {
            Err(refuse("unsupported", "noop"))
        }
        fn on_lock(&self) {}
    }

    struct SpyChecker {
        seen_prefixes: StdMutex<Vec<String>>,
    }
    impl BreachChecker for SpyChecker {
        fn range(&self, prefix: &str) -> Result<Vec<RangeEntry>, BreachError> {
            if let Ok(mut list) = self.seen_prefixes.lock() {
                list.push(prefix.to_string());
            }
            // Return only a zero-count padding entry: MUST never be flagged as breached.
            Ok(vec![RangeEntry {
                suffix: "0".repeat(40 - PREFIX_LEN),
                count: 0,
            }])
        }
    }

    fn temp_vault(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "rightpass-health-{tag}-{}-{nanos}.rkpv",
            std::process::id()
        ))
    }

    #[test]
    fn breach_check_requires_explicit_confirm_and_report_never_leaks_secrets() {
        let path = temp_vault("privacy");
        let health = HealthHost::new();
        let cmds = VaultCommands::new(
            path.clone(),
            KdfParams {
                memory_kib: 19 * 1024,
                iterations: 2,
                lanes: 1,
            },
            Box::new(MemKeys(StdMutex::new(None))),
        )
        .with_agent(health.hook(Arc::new(NoopHook)));

        let sink: Sink = Arc::new(|_| {});
        assert!(cmds
            .call(
                "vault.create",
                &json!({ "password": "master-password-test" }),
                false,
                &sink
            )
            .is_ok());
        let cols = cmds
            .call("vault.collections", &json!({}), false, &sink)
            .ok();
        let col = cols
            .and_then(|v| {
                v.get("collections")?
                    .as_array()?
                    .first()?
                    .get("id")?
                    .as_str()
                    .map(str::to_string)
            })
            .unwrap_or_default();

        // Two items reusing the same weak canary password.
        for title in ["Site A", "Site B"] {
            assert!(cmds
                .call(
                    "vault.save",
                    &json!({
                        "collection": col,
                        "kind": "login",
                        "title": title,
                        "username": "alice",
                        "origins": ["https://github.com"],
                        "fields": {},
                        "secrets": { "password": "CANARY_REUSED_WEAK_123" }
                    }),
                    false,
                    &sink,
                )
                .is_ok());
        }

        // Local report runs offline, flags reuse, leaves breached == null, and contains NO password or hash.
        let report = health.window_call("vault.health.report", &json!({}));
        assert!(report.is_ok());
        if let Ok(val) = report {
            let text = val.to_string();
            assert!(!text.contains("CANARY_REUSED_WEAK_123"));
            assert_eq!(
                val.get("summary")
                    .and_then(|s| s.get("reused_items"))
                    .and_then(Value::as_u64),
                Some(2)
            );
            assert!(val
                .get("summary")
                .and_then(|s| s.get("breached"))
                .is_some_and(Value::is_null));
        }

        // Adversarial: breach_check MUST refuse unless `confirm: true` is boolean true.
        for bad_params in [
            json!({}),
            json!({ "confirm": false }),
            json!({ "confirm": "true" }),
        ] {
            let err = health.window_call("vault.health.breach_check", &bad_params);
            assert_eq!(
                err.err().map(|e| e.code),
                Some("confirmation_required".into())
            );
        }

        // Privacy invariant: only 5-hex prefixes reach BreachChecker; DisabledBreachChecker keeps breached == null (unknown != safe);
        // zero-count padding entries are never marked breached.
        let inputs = vec![HealthInput::new(
            "item_1",
            Zeroizing::new("CANARY_REUSED_WEAK_123".to_string()),
        )];
        let mut r_disabled = analyze_with(&inputs, &Options::default());
        apply_breach_check(
            &mut r_disabled,
            &inputs,
            &BreachScanner::new(&DisabledBreachChecker),
        );
        assert_eq!(r_disabled.summary.breached, None);

        let spy = SpyChecker {
            seen_prefixes: StdMutex::new(Vec::new()),
        };
        let mut r_spy = analyze_with(&inputs, &Options::default());
        apply_breach_check(&mut r_spy, &inputs, &BreachScanner::new(&spy));
        assert_eq!(r_spy.summary.breached, Some(0));
        if let Ok(prefixes) = spy.seen_prefixes.lock() {
            assert_eq!(prefixes.len(), 1);
            assert!(prefixes
                .iter()
                .all(|p| p.len() == PREFIX_LEN && p.bytes().all(|b| b.is_ascii_hexdigit())));
        }

        let _ = std::fs::remove_file(path);
    }
}
