//! Vault import and sealed export in the engine (RP-C42..RP-C46): thin composition over
//! `rightkit-vault-import`. Window-only methods, never exposed on the broker's agent, CLI or
//! browser-extension labels.
//!
//! ```text
//! vault.import.preview  {format, path}                                     -> {format, item_count, report}
//! vault.import.commit   {format, path, collection?, folder_mode?}          -> {format, imported, collection, report}
//! vault.export.sealed   {path, passphrase, overwrite?}                     -> {path, bytes, items, format}
//! vault.import.sealed   {path, passphrase, collection?, folder_mode?, dry_run?}
//!                                                                          -> {format, item_count?, imported?, report}
//! ```
//!
//! Boundary rules:
//! * Every parser and Argon2id key derivation runs OUTSIDE the vault lock.
//! * Source files are read with `rightkit_vault_import::read_input_file` (bounded size, zeroized on drop).
//! * Preview calls drop all parsed secrets before returning; only the secret-free `ImportReport` leaves.
//! * Target paths for sealed export must be absolute, outside the RightPass data directory, and written
//!   atomically with owner-only permissions.
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use rightkit_password_vault::engine::{
    AgentHook, Caller, CommandSet, JobError, JobResult, Sink, VaultAccess, VaultHandle,
    AGENT_COLLECTION,
};
use rightkit_password_vault::{Error as VaultError, KdfParams, Vault};
use rightkit_vault_import::{
    collect_from_vault, export_encrypted, import as parse_import, import_encrypted_export,
    read_input_file, Error as ImportError, ImportBatch, Limits, SourceFormat, EXPORT_FORMAT,
};
use serde_json::{json, Value};
use zeroize::Zeroizing;

/// Window-only import/export methods.
pub const IMPORT_METHODS: &[&str] = &[
    "vault.import.preview",
    "vault.import.commit",
    "vault.export.sealed",
    "vault.import.sealed",
];

const MAX_PATH_BYTES: usize = 4096;
const MAX_PASSPHRASE_BYTES: usize = 1024;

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

fn text<'a>(params: &'a Value, name: &str) -> JobResult<&'a str> {
    params
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid(format!("missing text parameter `{name}`")))
}

fn optional_text<'a>(params: &'a Value, name: &str) -> JobResult<Option<&'a str>> {
    match params.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(invalid(format!("`{name}` must be a string"))),
    }
}

fn flag(params: &Value, name: &str) -> JobResult<bool> {
    match params.get(name) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(invalid(format!("`{name}` must be true or false"))),
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn vault_error(error: VaultError) -> JobError {
    match error {
        VaultError::Locked => refuse("locked", "the vault is locked"),
        VaultError::Unknown(_) => refuse("unknown_item", "no such item or collection"),
        VaultError::Invalid { what, reason } => refuse("invalid", format!("{what}: {reason}")),
        _ => refuse("vault_error", "the vault could not complete the request"),
    }
}

fn import_error(error: ImportError) -> JobError {
    match error {
        ImportError::Open => refuse(
            "unlock_failed",
            "the export passphrase is not right or the file was altered",
        ),
        ImportError::TooLarge { limit } => refuse(
            "too_large",
            format!("the file exceeds the import limit of {limit} bytes"),
        ),
        ImportError::Unsupported(msg) => refuse("unsupported", msg),
        ImportError::Format { where_, reason } => {
            refuse("format", format!("could not read {where_}: {reason}"))
        }
        ImportError::Invalid { what, reason } => refuse("invalid", format!("{what}: {reason}")),
        ImportError::Io(kind) => refuse("io", format!("file error: {kind}")),
        ImportError::Vault(e) => vault_error(e),
        ImportError::Crypto(what) => refuse("crypto", format!("export error: {what}")),
    }
}

fn parse_format(name: &str) -> JobResult<SourceFormat> {
    match name.trim() {
        "nordpass_csv" => Ok(SourceFormat::NordPassCsv),
        "1password_csv" | "onepassword_csv" => Ok(SourceFormat::OnePasswordCsv),
        "1password_1pux" | "1password_pux" | "onepassword_pux" => Ok(SourceFormat::OnePasswordPux),
        "bitwarden_csv" => Ok(SourceFormat::BitwardenCsv),
        "bitwarden_json" => Ok(SourceFormat::BitwardenJson),
        "keepass_xml" => Ok(SourceFormat::KeePassXml),
        "fido_cxf_json" | "cxf_json" => Ok(SourceFormat::CredentialExchangeJson),
        other => Err(invalid(format!("unsupported import format `{other}`"))),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FolderMode {
    Tag,
    Collection,
    Ignore,
}

fn parse_folder_mode(params: &Value) -> JobResult<FolderMode> {
    match optional_text(params, "folder_mode")?.unwrap_or("tag") {
        "tag" => Ok(FolderMode::Tag),
        "collection" => Ok(FolderMode::Collection),
        "ignore" => Ok(FolderMode::Ignore),
        other => Err(invalid(format!(
            "unsupported folder_mode `{other}` (use tag, collection or ignore)"
        ))),
    }
}

fn check_input_path(given: &str) -> JobResult<PathBuf> {
    let trimmed = given.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_PATH_BYTES {
        return Err(invalid("the file path is empty or too long"));
    }
    let path = PathBuf::from(trimmed);
    if !path.is_absolute() {
        return Err(invalid("the file path must be a full path"));
    }
    Ok(path)
}

/// Safe export path: absolute, existing parent directory, outside RightPass's own data root,
/// and not overwriting an existing file unless `overwrite` is true.
fn check_export_path(data_root: &Path, given: &str, overwrite: bool) -> JobResult<PathBuf> {
    let path = check_input_path(given)?;
    let name = path
        .file_name()
        .ok_or_else(|| invalid("the export path names no file"))?;
    let folder = path
        .parent()
        .and_then(|p| std::fs::canonicalize(p).ok())
        .ok_or_else(|| invalid("the folder for the export does not exist"))?;
    if let Ok(app_dir) = std::fs::canonicalize(data_root) {
        if folder.starts_with(&app_dir) {
            return Err(invalid(
                "choose a folder outside RightPass's own data directory",
            ));
        }
    }
    let target = folder.join(name);
    match std::fs::symlink_metadata(&target) {
        Ok(meta) if meta.is_dir() => Err(invalid("that path is a folder")),
        Ok(_) if !overwrite => Err(refuse(
            "exists",
            "a file is already there; choose another name or allow overwrite",
        )),
        Ok(_) => Ok(target),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(target),
        Err(e) => Err(invalid(format!(
            "the export path could not be checked: {e}"
        ))),
    }
}

/// Resolves the default personal collection (or validates an explicit collection id).
fn resolve_default_collection(vault: &Vault, requested: Option<&str>) -> JobResult<String> {
    let collections = vault.collections().map_err(vault_error)?;
    if let Some(id) = requested.filter(|s| !s.is_empty()) {
        let matched = collections
            .iter()
            .find(|c| c.id == id && c.name != AGENT_COLLECTION)
            .ok_or_else(|| invalid("the target collection does not exist"))?;
        return Ok(matched.id.clone());
    }
    collections
        .iter()
        .find(|c| c.name != AGENT_COLLECTION)
        .map(|c| c.id.clone())
        .ok_or_else(|| refuse("vault_error", "the vault has no personal collection"))
}

/// Engine-wide import/export host. Holds only the vault handle and app data root.
pub struct ImportHost {
    data_root: PathBuf,
    handle: Mutex<Option<VaultHandle>>,
    turn: Mutex<()>,
}

impl ImportHost {
    pub fn new(data_root: &Path) -> Arc<Self> {
        Arc::new(Self {
            data_root: data_root.to_path_buf(),
            handle: Mutex::new(None),
            turn: Mutex::new(()),
        })
    }

    pub fn hook(self: &Arc<Self>, inner: Arc<dyn AgentHook>) -> Arc<dyn AgentHook> {
        Arc::new(ImportHook {
            inner,
            host: Arc::clone(self),
        })
    }

    pub fn commands(self: &Arc<Self>, inner: Arc<dyn CommandSet>) -> Arc<dyn CommandSet> {
        Arc::new(ImportCommands {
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

    fn window_call(&self, method: &str, params: &Value) -> JobResult<Value> {
        let _turn = lock(&self.turn);
        match method {
            "vault.import.preview" => self.preview(params),
            "vault.import.commit" => self.commit(params),
            "vault.export.sealed" => self.export_sealed(params),
            "vault.import.sealed" => self.import_sealed(params),
            other => Err(refuse("unknown_method", format!("unknown method: {other}"))),
        }
    }

    fn preview(&self, params: &Value) -> JobResult<Value> {
        let format = parse_format(text(params, "format")?)?;
        let path = check_input_path(text(params, "path")?)?;
        let limits = Limits::default();
        let bytes = read_input_file(&path, &limits).map_err(import_error)?;
        let batch = parse_import(format, &bytes, &limits).map_err(import_error)?;
        drop(bytes);
        let item_count = batch.items.len();
        let report = batch.report;
        drop(batch.items);
        let report_val = serde_json::to_value(&report)
            .map_err(|_| refuse("error", "the import report could not be encoded"))?;
        Ok(json!({
            "format": format.as_str(),
            "item_count": item_count,
            "report": report_val,
        }))
    }

    fn commit(&self, params: &Value) -> JobResult<Value> {
        let format = parse_format(text(params, "format")?)?;
        let path = check_input_path(text(params, "path")?)?;
        let target_collection = optional_text(params, "collection")?.map(str::to_string);
        let folder_mode = parse_folder_mode(params)?;
        let limits = Limits::default();
        let bytes = read_input_file(&path, &limits).map_err(import_error)?;
        let batch = parse_import(format, &bytes, &limits).map_err(import_error)?;
        drop(bytes);
        self.save_batch(
            format.as_str(),
            batch,
            target_collection.as_deref(),
            folder_mode,
        )
    }

    fn export_sealed(&self, params: &Value) -> JobResult<Value> {
        let given_path = text(params, "path")?.trim();
        let overwrite = flag(params, "overwrite")?;
        let passphrase = Zeroizing::new(text(params, "passphrase")?.to_string());
        if passphrase.len() > MAX_PASSPHRASE_BYTES {
            return Err(invalid("the passphrase is too long"));
        }
        let target = check_export_path(&self.data_root, given_path, overwrite)?;
        let handle = self.vault_handle()?;
        let items = handle
            .access()
            .with(|vault| collect_from_vault(vault).map_err(import_error))?;
        let count = items.len();
        let sealed = export_encrypted(&items, &passphrase, KdfParams::recommended())
            .map_err(import_error)?;
        drop(items);
        drop(passphrase);
        rightkit_fs::atomic::atomic_write_private(&target, &sealed)
            .map_err(|e| refuse("io", format!("the sealed export could not be written: {e}")))?;
        Ok(json!({
            "path": given_path,
            "bytes": sealed.len(),
            "items": count,
            "format": EXPORT_FORMAT,
        }))
    }

    fn import_sealed(&self, params: &Value) -> JobResult<Value> {
        let path = check_input_path(text(params, "path")?)?;
        let passphrase = Zeroizing::new(text(params, "passphrase")?.to_string());
        if passphrase.len() > MAX_PASSPHRASE_BYTES {
            return Err(invalid("the passphrase is too long"));
        }
        let dry_run = flag(params, "dry_run")?;
        let target_collection = optional_text(params, "collection")?.map(str::to_string);
        let folder_mode = parse_folder_mode(params)?;
        let limits = Limits::default();
        let bytes = read_input_file(&path, &limits).map_err(import_error)?;
        let batch = import_encrypted_export(&bytes, &passphrase, &limits).map_err(import_error)?;
        drop(bytes);
        drop(passphrase);
        if dry_run {
            let item_count = batch.items.len();
            let report = batch.report;
            drop(batch.items);
            let report_val = serde_json::to_value(&report)
                .map_err(|_| refuse("error", "the import report could not be encoded"))?;
            return Ok(json!({
                "format": SourceFormat::RightPassExport.as_str(),
                "item_count": item_count,
                "report": report_val,
            }));
        }
        self.save_batch(
            SourceFormat::RightPassExport.as_str(),
            batch,
            target_collection.as_deref(),
            folder_mode,
        )
    }

    fn save_batch(
        &self,
        format_name: &str,
        batch: ImportBatch,
        requested_collection: Option<&str>,
        folder_mode: FolderMode,
    ) -> JobResult<Value> {
        let handle = self.vault_handle()?;
        let now = now_secs();
        let ImportBatch { items, report } = batch;
        let (imported, default_collection) = handle.access().with(|vault| {
            let default_col = resolve_default_collection(vault, requested_collection)?;
            let mut by_name: HashMap<String, String> = vault
                .collections()
                .map_err(vault_error)?
                .into_iter()
                .filter(|c| c.name != AGENT_COLLECTION)
                .map(|c| (c.name, c.id))
                .collect();
            let mut saved = 0usize;
            for mut item in items {
                let folder = item.folder.take().filter(|f| !f.trim().is_empty());
                let collection_id = match (folder_mode, folder) {
                    (FolderMode::Collection, Some(name)) if name != AGENT_COLLECTION => {
                        if let Some(existing) = by_name.get(&name) {
                            existing.clone()
                        } else {
                            let created = vault.add_collection(&name).map_err(vault_error)?;
                            by_name.insert(created.name.clone(), created.id.clone());
                            created.id
                        }
                    }
                    (FolderMode::Tag, Some(name)) => {
                        item.fields.entry("folder".to_string()).or_insert(name);
                        default_col.clone()
                    }
                    _ => default_col.clone(),
                };
                let draft = item.into_draft(&collection_id);
                vault.save(draft, now).map_err(vault_error)?;
                saved += 1;
            }
            Ok((saved, default_col))
        })?;
        let report_val = serde_json::to_value(&report)
            .map_err(|_| refuse("error", "the import report could not be encoded"))?;
        Ok(json!({
            "format": format_name,
            "imported": imported,
            "collection": default_collection,
            "report": report_val,
        }))
    }
}

struct ImportHook {
    inner: Arc<dyn AgentHook>,
    host: Arc<ImportHost>,
}

impl AgentHook for ImportHook {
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

struct ImportCommands {
    inner: Arc<dyn CommandSet>,
    host: Arc<ImportHost>,
}

impl CommandSet for ImportCommands {
    fn methods(&self) -> Vec<String> {
        let mut methods = self.inner.methods();
        methods.extend(IMPORT_METHODS.iter().map(|m| (*m).to_string()));
        methods
    }

    fn is_long(&self, method: &str, params: &Value) -> bool {
        if IMPORT_METHODS.contains(&method) {
            return true;
        }
        self.inner.is_long(method, params)
    }

    fn call(&self, method: &str, params: &Value, dry_run: bool, emit: &Sink) -> JobResult<Value> {
        if IMPORT_METHODS.contains(&method) {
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

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "rightpass-import-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn preview_drops_secrets_and_import_survives_interruption_and_retry() {
        let base = temp_dir("retry");
        let data_root = base.join("appdata");
        let external = base.join("external");
        let _ = std::fs::create_dir_all(&data_root);
        let _ = std::fs::create_dir_all(&external);

        let import = ImportHost::new(&data_root);
        let vault_path = data_root.join("vault.rkpv");
        let cmds = VaultCommands::new(
            vault_path,
            KdfParams {
                memory_kib: 19 * 1024,
                iterations: 2,
                lanes: 1,
            },
            Box::new(MemKeys(StdMutex::new(None))),
        )
        .with_agent(import.hook(Arc::new(NoopHook)));

        // Create and unlock vault.
        let sink: Sink = Arc::new(|_| {});
        assert!(cmds
            .call(
                "vault.create",
                &json!({ "password": "master-password-test" }),
                false,
                &sink
            )
            .is_ok());

        // Write a NordPass CSV with a canary secret.
        let csv_path = external.join("nordpass.csv");
        let csv = "name,url,username,password,note,cardholdername,cardnumber,cvc,expirydate,zipcode,folder,full_name,phone_number,email,address1,address2,city,country,state\n\
Acme,https://acme.example,alice,CANARY_SECRET_PW_999,note,,,,,,,,,,,,,,,\n";
        assert!(std::fs::write(&csv_path, csv).is_ok());

        // Preview MUST reconcile and MUST NOT leak any secret into the returned JSON.
        let preview = import.window_call(
            "vault.import.preview",
            &json!({ "format": "nordpass_csv", "path": csv_path.to_string_lossy() }),
        );
        assert!(preview.is_ok());
        if let Ok(val) = preview {
            assert!(!val.to_string().contains("CANARY_SECRET_PW_999"));
            assert_eq!(val.get("item_count").and_then(Value::as_u64), Some(1));
        }

        // Simulate interruption: lock the vault BEFORE commit -> commit MUST fail cleanly with "locked" and write 0 items.
        assert!(cmds.call("vault.lock", &json!({}), false, &sink).is_ok());
        let interrupted = import.window_call(
            "vault.import.commit",
            &json!({ "format": "nordpass_csv", "path": csv_path.to_string_lossy() }),
        );
        assert_eq!(interrupted.err().map(|e| e.code), Some("locked".into()));

        // Unlock and retry commit -> succeeds cleanly and persists the imported item.
        assert!(cmds
            .call(
                "vault.unlock",
                &json!({ "password": "master-password-test" }),
                false,
                &sink
            )
            .is_ok());
        let committed = import.window_call(
            "vault.import.commit",
            &json!({ "format": "nordpass_csv", "path": csv_path.to_string_lossy() }),
        );
        assert!(committed.is_ok());
        assert_eq!(
            committed.ok().and_then(|v| v.get("imported")?.as_u64()),
            Some(1)
        );

        // Adversarial export path checks: inside app data dir refused; existing file without overwrite refused; wrong passphrase on sealed import refused.
        let inside = data_root.join("bad-export.rpexport");
        assert_eq!(
            import
                .window_call(
                    "vault.export.sealed",
                    &json!({ "path": inside.to_string_lossy(), "passphrase": "a-very-strong-passphrase" }),
                )
                .err()
                .map(|e| e.code),
            Some("invalid".into())
        );

        let sealed_path = external.join("vault.rpexport");
        assert!(import
            .window_call(
                "vault.export.sealed",
                &json!({ "path": sealed_path.to_string_lossy(), "passphrase": "a-very-strong-passphrase" }),
            )
            .is_ok());
        assert_eq!(
            import
                .window_call(
                    "vault.export.sealed",
                    &json!({ "path": sealed_path.to_string_lossy(), "passphrase": "a-very-strong-passphrase", "overwrite": false }),
                )
                .err()
                .map(|e| e.code),
            Some("exists".into())
        );
        assert_eq!(
            import
                .window_call(
                    "vault.import.sealed",
                    &json!({ "path": sealed_path.to_string_lossy(), "passphrase": "wrong-passphrase-1234", "dry_run": true }),
                )
                .err()
                .map(|e| e.code),
            Some("unlock_failed".into())
        );

        let _ = std::fs::remove_dir_all(base);
    }
}
