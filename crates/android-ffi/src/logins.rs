//! Saved logins for the Autofill service and for Credential Manager password entries: which items may be offered to
//! the page or app in front of the person, the one secret read (the password, after the person verified), and saving a
//! new login.
//!
//! The target is described by facts, and the decision is made here, through the credential matcher:
//!
//! * **A web page** is believed only when the app that reports it is trusted to. For Credential Manager the framework has
//!   already resolved the origin against the privileged-browser allowlist (`origin_framework_verified`). For Autofill,
//!   `ViewNode.getWebDomain()` is whatever the foreground app says, so any app can claim any domain: the reporting app's
//!   package and signing certificate must be on the allowlist given with the request, or the report is refused. A page
//!   then matches an item only through `WebBinding` (scheme, host and port equal after normalisation; the saved origin
//!   plus the owner's explicit aliases; never a registrable-domain or substring match).
//! * **A native app** matches an item only when the item lists that package and signing certificate (`decide_app`). The
//!   item lists them in the non-secret field `app_bindings`, one `android:<package>:<64 hex digits>` per line. The
//!   field name and format are a DECISION for the item-model owner (the desktop and Apple clients must read the same
//!   convention); other platforms' lines are ignored here.
//!
//! No decision here depends on a title, a label or a window.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::Path;

use rightkit_password_vault::{
    decide_app, AppId, ItemDraft, ItemKind, ItemSummary, MatchPolicy, SecretString, WebBinding,
};
use serde_json::{json, Value};

use crate::assetlinks;
use crate::error::Failure;
use crate::store;

/// The non-secret item field that lists the apps an item may be filled into.
pub const FIELD_APP_BINDINGS: &str = "app_bindings";
/// The secret field of a login's password.
pub const FIELD_PASSWORD: &str = "password";
const MAX_PACKAGE: usize = 255;
const MAX_ORIGIN: usize = 2048;
const MAX_TITLE: usize = 300;
const MAX_USERNAME: usize = 1024;
const MAX_PASSWORD: usize = 4096;
const MAX_SIGNERS: usize = 8;

/// The facts about the target of a fill or a save.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// The app the OS verified as the foreground app (Autofill) or the caller (Credential Manager).
    pub package: String,
    pub signer_cert_sha256: Vec<String>,
    /// The page origin that app reports, if it reports one.
    pub web_origin: Option<String>,
    /// Credential Manager resolved `web_origin` against the privileged-browser allowlist.
    pub origin_framework_verified: bool,
    /// The privileged-browser allowlist text, for Autofill.
    pub allowlist: Option<String>,
}

impl Target {
    pub fn parse(text: &str) -> Result<Target, Failure> {
        let value: Value =
            serde_json::from_str(text).map_err(|_| Failure::malformed("target json"))?;
        let map = value.as_object().ok_or(Failure::malformed("target json"))?;
        let optional_text = |name: &str, max: usize| -> Result<Option<String>, Failure> {
            match map.get(name) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::String(s)) if s.len() <= max => Ok(Some(s.clone())),
                _ => Err(Failure::malformed("target field")),
            }
        };
        let mut signer_cert_sha256 = Vec::new();
        match map.get("signer_cert_sha256") {
            None | Some(Value::Null) => {}
            Some(Value::Array(items)) if items.len() <= MAX_SIGNERS => {
                for item in items {
                    let digest = item.as_str().ok_or(Failure::malformed("target signer"))?;
                    signer_cert_sha256.push(digest.to_string());
                }
            }
            _ => return Err(Failure::malformed("target signers")),
        }
        Ok(Target {
            package: optional_text("package", MAX_PACKAGE)?.unwrap_or_default(),
            signer_cert_sha256,
            web_origin: optional_text("web_origin", MAX_ORIGIN)?,
            origin_framework_verified: map
                .get("origin_framework_verified")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            allowlist: optional_text("allowlist", assetlinks::MAX_TEXT)?,
        })
    }
}

/// What the target resolved to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    Web { origin: String },
    App { app: AppId, binding_line: String },
}

fn reporter(target: &Target) -> Result<(AppId, String), Failure> {
    let [cert] = target.signer_cert_sha256.as_slice() else {
        return Err(Failure::caller_refused(
            "the app must have one signing certificate",
        ));
    };
    let app = assetlinks::observed_app(&target.package, cert)
        .map_err(|_| Failure::caller_refused("package name or certificate"))?;
    let line = format!("android:{}:{}", target.package, cert.to_ascii_lowercase());
    Ok((app, line))
}

/// Resolves the facts, or refuses.
pub fn scope(target: &Target) -> Result<Scope, Failure> {
    let Some(origin) = &target.web_origin else {
        let (app, binding_line) = reporter(target)?;
        return Ok(Scope::App { app, binding_line });
    };
    let trusted = if target.origin_framework_verified {
        true
    } else if let Some(allowlist) = &target.allowlist {
        let browsers = assetlinks::privileged_browsers(allowlist)?;
        let (app, _) = reporter(target)?;
        assetlinks::is_listed(&browsers, &app)
    } else {
        false
    };
    if !trusted {
        return Err(Failure::caller_refused(
            "the app reporting this page is not a privileged browser",
        ));
    }
    Ok(Scope::Web {
        origin: origin.clone(),
    })
}

/// The apps an item lists in `app_bindings`. A line that is not `android:<package>:<64 hex>` is ignored.
pub fn saved_apps(item: &ItemSummary) -> Vec<AppId> {
    let Some(text) = item.fields.get(FIELD_APP_BINDINGS) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|line| line.trim().strip_prefix("android:"))
        .filter_map(|rest| rest.rsplit_once(':'))
        .filter_map(|(package, cert)| AppId::android(package, cert).ok())
        .collect()
}

/// May this item be offered to this scope.
pub fn item_matches(scope: &Scope, item: &ItemSummary) -> bool {
    if item.kind != ItemKind::Login {
        return false;
    }
    match scope {
        Scope::Web { origin } => {
            let policy = MatchPolicy::default();
            let Some((first, rest)) = item.origins.split_first() else {
                return false;
            };
            let aliases: Vec<&str> = rest.iter().map(String::as_str).collect();
            WebBinding::new(first, &aliases, &policy)
                .is_ok_and(|binding| binding.decide(origin, &policy).is_fill())
        }
        Scope::App { app, .. } => decide_app(&saved_apps(item), app).is_fill(),
    }
}

fn identity(item: &ItemSummary) -> Value {
    json!({
        "id": item.id,
        "title": item.title,
        "username": item.username.clone().unwrap_or_default(),
    })
}

/// The logins that may be offered to the target: `{logins: [{id, title, username}]}`. No secret.
pub fn list(files_dir: &Path, root_key: &[u8], target_json: &str) -> Result<Value, Failure> {
    let target = Target::parse(target_json)?;
    let scope = scope(&target)?;
    let _guard = store::lock_process()?;
    let vault = store::open_unlocked(files_dir, root_key)?;
    let logins: Vec<Value> = store::visible_items(&vault)?
        .iter()
        .filter(|item| item_matches(&scope, item))
        .map(identity)
        .collect();
    Ok(json!({ "logins": logins }))
}

/// The one secret that leaves the vault here: `{username, password}` of one login, after the target is decided again.
/// The caller must have verified the person for this fill before it released the root key.
pub fn reveal(
    files_dir: &Path,
    root_key: &[u8],
    item_id: &str,
    target_json: &str,
) -> Result<Value, Failure> {
    let target = Target::parse(target_json)?;
    let scope = scope(&target)?;
    let _guard = store::lock_process()?;
    let vault = store::open_unlocked(files_dir, root_key)?;
    let item = store::visible_items(&vault)?
        .into_iter()
        .find(|item| item.id == item_id)
        .ok_or(Failure::new("not_found", "no such login"))?;
    if !item_matches(&scope, &item) {
        return Err(Failure::caller_refused(
            "the login is not bound to this target",
        ));
    }
    let password = vault.reveal(&item.id, FIELD_PASSWORD)?;
    Ok(json!({
        "username": item.username.clone().unwrap_or_default(),
        "password": password.expose(),
    }))
}

/// Saves a new login for the target (never an overwrite): `{id}`. The caller must have shown the person what is saved
/// and verified them.
pub fn save(
    files_dir: &Path,
    root_key: &[u8],
    target_json: &str,
    title: &str,
    username: &str,
    password: &str,
    now: u64,
) -> Result<Value, Failure> {
    let target = Target::parse(target_json)?;
    let scope = scope(&target)?;
    let title = title.trim();
    if title.is_empty()
        || title.len() > MAX_TITLE
        || username.len() > MAX_USERNAME
        || password.is_empty()
        || password.len() > MAX_PASSWORD
    {
        return Err(Failure::malformed("login fields"));
    }
    let mut origins = Vec::new();
    let mut fields = BTreeMap::new();
    match &scope {
        Scope::Web { origin } => origins.push(origin.clone()),
        Scope::App { binding_line, .. } => {
            fields.insert(FIELD_APP_BINDINGS.to_string(), binding_line.clone());
        }
    }
    let mut secrets = BTreeMap::new();
    secrets.insert(
        FIELD_PASSWORD.to_string(),
        SecretString::new(password.to_string()),
    );
    let _guard = store::lock_process()?;
    let mut vault = store::open_unlocked(files_dir, root_key)?;
    let collection = store::target_collection(&vault)?;
    let saved = vault.save(
        ItemDraft {
            id: None,
            collection,
            kind: ItemKind::Login,
            title: title.to_string(),
            username: (!username.is_empty()).then(|| username.to_string()),
            origins,
            fields,
            secrets,
        },
        now,
    )?;
    Ok(json!({ "id": saved.id }))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Synthetic certificate digests: repeated patterns, not any real certificate.
    const CERT: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const CERT_OTHER: &str = "ff23456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn login(origins: &[&str], bindings: Option<&str>) -> ItemSummary {
        let mut fields = BTreeMap::new();
        if let Some(text) = bindings {
            fields.insert(FIELD_APP_BINDINGS.to_string(), text.to_string());
        }
        ItemSummary {
            id: "item-1".to_string(),
            collection: "c".to_string(),
            kind: ItemKind::Login,
            title: "Example".to_string(),
            username: Some("person".to_string()),
            origins: origins.iter().map(|o| o.to_string()).collect(),
            fields,
            secret_fields: vec![FIELD_PASSWORD.to_string()],
            revision: 1,
            updated_at: 0,
        }
    }

    fn page(origin: &str) -> Scope {
        Scope::Web {
            origin: origin.to_string(),
        }
    }

    #[test]
    fn a_page_matches_only_its_saved_origin_and_explicit_aliases() {
        let item = login(&["https://example.com", "https://login.example.net"], None);
        assert!(item_matches(&page("https://example.com"), &item));
        assert!(item_matches(&page("https://login.example.net"), &item));
        for phish in [
            "https://example.com.evil.test",
            "https://evil-example.com",
            "https://login.example.com",
            "http://example.com",
            "https://example.com:8443",
            "https://xn--exmple-cua.com",
            "https://example.com@evil.test",
            "https://EXAMPLE.com.evil.test",
        ] {
            assert!(!item_matches(&page(phish), &item), "{phish}");
        }
    }

    #[test]
    fn an_item_with_no_saved_origin_matches_no_page() {
        assert!(!item_matches(
            &page("https://example.com"),
            &login(&[], None)
        ));
    }

    fn app_scope(package: &str, cert: &str) -> Option<Scope> {
        AppId::android(package, cert).ok().map(|app| Scope::App {
            app,
            binding_line: String::new(),
        })
    }

    #[test]
    fn an_app_matches_only_the_package_and_certificate_the_item_lists() {
        let line = format!("android:com.example.app:{CERT}");
        let item = login(&[], Some(&line));
        let verdict = |package: &str, cert: &str| {
            app_scope(package, cert).map(|scope| item_matches(&scope, &item))
        };
        assert_eq!(verdict("com.example.app", CERT), Some(true));
        assert_eq!(verdict("com.example.app", CERT_OTHER), Some(false));
        assert_eq!(verdict("com.example.app2", CERT), Some(false));
        assert_eq!(verdict("com.Example.app", CERT), Some(false));
    }

    #[test]
    fn other_platforms_lines_and_junk_in_app_bindings_are_ignored() {
        let text = format!("macos:com.example.Vault:ABCDE12345\n\nandroid:nonsense\nandroid:com.example.app:{CERT}\n");
        let apps = saved_apps(&login(&[], Some(&text)));
        assert_eq!(apps.len(), 1);
    }

    fn target(origin: Option<&str>, verified: bool, allowlist: Option<&str>) -> Target {
        Target {
            package: "com.example.browser".to_string(),
            signer_cert_sha256: vec![CERT.to_string()],
            web_origin: origin.map(str::to_string),
            origin_framework_verified: verified,
            allowlist: allowlist.map(str::to_string),
        }
    }

    fn allowlist(cert: &str) -> String {
        format!(
            r#"{{"apps":[{{"type":"android","info":{{"package_name":"com.example.browser","signatures":[{{"build":"release","cert_fingerprint_sha256":"{cert}"}}]}}}}]}}"#
        )
    }

    #[test]
    fn an_unprivileged_app_cannot_claim_a_web_domain_for_autofill() {
        let claim = target(
            Some("https://example.com"),
            false,
            Some(&allowlist(CERT_OTHER)),
        );
        assert_eq!(scope(&claim).err().map(|f| f.code), Some("caller_refused"));
        let none = target(Some("https://example.com"), false, None);
        assert_eq!(scope(&none).err().map(|f| f.code), Some("caller_refused"));
        let empty = target(Some("https://example.com"), false, Some(r#"{"apps":[]}"#));
        assert_eq!(scope(&empty).err().map(|f| f.code), Some("caller_refused"));
    }

    #[test]
    fn a_listed_browser_or_a_framework_verified_origin_is_believed() {
        let listed = target(Some("https://example.com"), false, Some(&allowlist(CERT)));
        assert_eq!(
            scope(&listed).ok(),
            Some(Scope::Web {
                origin: "https://example.com".to_string()
            })
        );
        let framework = target(Some("https://example.com"), true, None);
        assert!(scope(&framework).is_ok());
    }

    #[test]
    fn target_json_reads_the_facts() {
        let parsed = Target::parse(&format!(
            r#"{{"package":"com.example.app","signer_cert_sha256":["{CERT}"],"web_origin":null,"origin_framework_verified":false}}"#
        ));
        assert_eq!(parsed.map(|t| t.web_origin).ok(), Some(None));
        assert!(Target::parse("[]").is_err());
    }
}
