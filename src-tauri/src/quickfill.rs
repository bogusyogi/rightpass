//! Quick Access fill (W2-07): a global hotkey opens a native picker that fills the app in front.
//!
//! Order, and why: (1) the foreground target is pinned BEFORE any window of ours exists, so the picker can
//! never be mistaken for the target; (2) the engine decides which logins fit that page (`vault.matches`, the
//! one match decision); (3) a native Win32 popup menu offers them: no text entry, no webview, no RPC surface;
//! (4) only after a choice is the target brought back, re-proven (same process instance, window, field, page
//! origin) and anchored; (5) only then is the password asked of the engine, and typed in small chunks that each
//! re-prove focus. Any doubt ends the fill with nothing more typed. Nothing is ever typed into RightPass, into
//! the picker, or into an elevated app, and there is no clipboard fallback.
//!
//! A page origin is what the app reports through UI Automation, so it is trusted only from a browser whose
//! Authenticode signer is verified here (`BROWSERS`). Desktop apps are not filled: the engine has no
//! app-match method yet (needed: a `vault.matches_app`, see the work-order report). Windows only; elsewhere
//! `install` does nothing.

#[cfg(windows)]
pub use imp::{install, shutdown};

#[cfg(not(windows))]
pub fn install(_app: &tauri::AppHandle) -> Result<(), String> {
    Ok(())
}

#[cfg(not(windows))]
pub fn shutdown(_app: &tauri::AppHandle) {}

#[cfg(windows)]
mod imp {
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use rightkit_automation::desktop::verified_fill::{
        capture_foreground, pick_native, FillRefusal, ForegroundIdentity, PickerEntry,
    };
    use rightkit_automation::{FieldOrigin, Secret};
    use rightkit_hotkeys::parse_chord;
    use rightkit_hotkeys::windows::GlobalHotkeys;
    use rightkit_job_queue::EngineSupervisor;
    use serde_json::{json, Value};
    use tauri::Manager;

    /// The default chord. Configurable later through settings; the registration is replaced, never doubled.
    const DEFAULT_CHORD: &str = "Ctrl+Shift+Space";
    /// Logins listed at most; the rest are reached through the app.
    const MAX_ITEMS: usize = 9;

    /// Browsers whose page origin is trusted: image name and the exact Authenticode signer common name that
    /// `WinVerifyTrust` must report for that image. A mismatch or an unsigned image refuses the fill (fail
    /// closed), so a wrong name here loses a browser, never leaks a password.
    const BROWSERS: &[(&str, &str)] = &[
        ("chrome.exe", "Google LLC"),
        ("msedge.exe", "Microsoft Corporation"),
        ("firefox.exe", "Mozilla Corporation"),
        ("brave.exe", "Brave Software, Inc."),
        ("vivaldi.exe", "Vivaldi Technologies AS"),
        ("opera.exe", "Opera Norway AS"),
    ];

    /// Keeps the hotkey registration alive for the life of the app.
    struct Hotkey(Mutex<Option<GlobalHotkeys>>);

    /// One fill at a time: a second hotkey press while a picker or a fill is open is ignored.
    static BUSY: AtomicBool = AtomicBool::new(false);

    struct BusyGuard;

    impl BusyGuard {
        fn take() -> Option<BusyGuard> {
            BUSY.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .ok()
                .map(|_| BusyGuard)
        }
    }

    impl Drop for BusyGuard {
        fn drop(&mut self) {
            BUSY.store(false, Ordering::Release);
        }
    }

    /// Why a fill ended without typing everything.
    enum Stop {
        /// The person dismissed the picker, or chose "Open RightPass".
        Cancelled,
        /// Told to the person in a one-line menu.
        Notice(String),
    }

    impl From<FillRefusal> for Stop {
        fn from(refusal: FillRefusal) -> Self {
            Stop::Notice(refusal.to_string())
        }
    }

    struct Candidate {
        id: String,
        label: String,
        username: Option<String>,
    }

    /// Start the focus observer and register the hotkey. The hotkey callback only hands off to a worker thread:
    /// the picker is a modal loop and the engine call can take a moment.
    pub fn install(app: &tauri::AppHandle) -> Result<(), String> {
        rightkit_automation::desktop::start_focus_observer();
        let chord = parse_chord(DEFAULT_CHORD).map_err(|e| format!("quick fill chord: {e:?}"))?;
        let handle = app.clone();
        let hotkeys = GlobalHotkeys::new(move |_id| {
            let app = handle.clone();
            let spawned = std::thread::Builder::new()
                .name("rightpass-quickfill".into())
                .spawn(move || run_fill(&app));
            if let Err(error) = spawned {
                eprintln!("RightPass quick fill could not start a worker: {error}");
            }
        })?;
        hotkeys.register(&chord).map_err(|e| e.to_string())?;
        app.manage(Hotkey(Mutex::new(Some(hotkeys))));
        Ok(())
    }

    /// Unregister the hotkey (app exit).
    pub fn shutdown(app: &tauri::AppHandle) {
        if let Some(hotkey) = app.try_state::<Hotkey>() {
            if let Ok(mut held) = hotkey.0.lock() {
                held.take();
            }
        }
    }

    fn run_fill(app: &tauri::AppHandle) {
        let Some(_busy) = BusyGuard::take() else {
            return;
        };
        match fill(app) {
            Ok(()) | Err(Stop::Cancelled) => {}
            Err(Stop::Notice(message)) => notice(&message),
        }
    }

    /// A one-line, unselectable menu: the way a refusal is told without a window that could take typing.
    fn notice(message: &str) {
        let _chosen = pick_native(&[PickerEntry {
            label: message.to_string(),
            enabled: false,
        }]);
    }

    fn open_main_window(app: &tauri::AppHandle) {
        let Some(window) = app.get_webview_window("main") else {
            return;
        };
        for step in [window.unminimize(), window.show(), window.set_focus()] {
            if let Err(error) = step {
                eprintln!("RightPass quick fill could not show the window: {error}");
            }
        }
    }

    fn engine(app: &tauri::AppHandle) -> Result<Arc<EngineSupervisor>, Stop> {
        app.try_state::<Arc<EngineSupervisor>>()
            .map(|state| Arc::clone(state.inner()))
            .ok_or_else(|| Stop::Notice("RightPass is starting; try again.".into()))
    }

    /// The page origin the engine may be asked about, only from a browser whose signer is verified.
    fn page_origin(origin: &FieldOrigin, identity: &ForegroundIdentity) -> Result<String, Stop> {
        match origin {
            FieldOrigin::Web(origin) => {
                if trusted_browser(identity) {
                    Ok(origin.clone())
                } else {
                    Err(Stop::Notice(
                        "Quick fill works in Chrome, Edge, Firefox, Brave, Vivaldi and Opera."
                            .into(),
                    ))
                }
            }
            FieldOrigin::Native | FieldOrigin::Unknown => Err(Stop::Notice(
                "Quick fill does not fill desktop apps yet.".into(),
            )),
        }
    }

    fn trusted_browser(identity: &ForegroundIdentity) -> bool {
        BROWSERS
            .iter()
            .find(|(exe, _)| *exe == identity.exe_name)
            .is_some_and(|(_, signer)| {
                rightkit_daemon::verify_authenticode(Path::new(&identity.exe_path), Some(signer))
                    .is_ok()
            })
    }

    enum Lookup {
        Found(Vec<Candidate>),
        Locked,
    }

    /// `vault.matches` for the page origin. The engine owns the decision (exact origin, https, saved bindings);
    /// nothing here widens it.
    fn matches(engine: &EngineSupervisor, origin: &str) -> Result<Lookup, Stop> {
        let reply = match engine.call("vault.matches", json!({ "url": origin })) {
            Ok(reply) => reply,
            Err(error) => {
                let text = error.to_string();
                return if text.starts_with("locked") {
                    Ok(Lookup::Locked)
                } else {
                    Err(Stop::Notice("RightPass could not look up logins.".into()))
                };
            }
        };
        let items = reply
            .get("items")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let mut found = Vec::new();
        for item in items {
            let Some(id) = item.get("id").and_then(Value::as_str) else {
                continue;
            };
            let has_password = item
                .get("secret_fields")
                .and_then(Value::as_array)
                .is_some_and(|fields| fields.iter().any(|f| f.as_str() == Some("password")));
            if !has_password {
                continue;
            }
            let title = item.get("title").and_then(Value::as_str).unwrap_or("Login");
            let username = item
                .get("username")
                .and_then(Value::as_str)
                .filter(|u| !u.is_empty())
                .map(str::to_owned);
            let label = match &username {
                Some(user) => format!("{title} - {user}"),
                None => title.to_string(),
            };
            found.push(Candidate {
                id: id.to_string(),
                label,
                username,
            });
        }
        Ok(Lookup::Found(found))
    }

    /// The password, asked of the engine only after the target was re-proven. It lives in a `Secret` (zeroed on
    /// drop); the reply value is moved out so no second copy stays in the JSON.
    fn reveal_password(engine: &EngineSupervisor, id: &str) -> Result<Secret, Stop> {
        let mut reply = match engine.call("vault.reveal", json!({ "id": id, "field": "password" }))
        {
            Ok(reply) => reply,
            Err(error) => {
                return Err(Stop::Notice(if error.to_string().starts_with("locked") {
                    "RightPass is locked. Unlock it first.".into()
                } else {
                    "RightPass could not read the password.".to_string()
                }));
            }
        };
        match reply.get_mut("value").map(Value::take) {
            Some(Value::String(password)) => Secret::new(password)
                .map_err(|_| Stop::Notice("The saved password cannot be typed.".into())),
            _ => Err(Stop::Notice(
                "RightPass could not read the password.".into(),
            )),
        }
    }

    fn fill(app: &tauri::AppHandle) -> Result<(), Stop> {
        // 1. The target, before any window of ours exists.
        let snapshot = capture_foreground()?;
        let origin = page_origin(snapshot.origin(), snapshot.identity())?;
        let password_only = snapshot.field_is_password();

        // 2. What fits that page, decided by the engine.
        let engine = engine(app)?;
        let lookup = matches(&engine, &origin)?;

        // 3. The native picker.
        let mut entries: Vec<PickerEntry> = Vec::new();
        let candidates: Vec<Candidate> = match lookup {
            Lookup::Locked => {
                entries.push(PickerEntry {
                    label: "RightPass is locked".into(),
                    enabled: false,
                });
                Vec::new()
            }
            Lookup::Found(found) if found.is_empty() => {
                entries.push(PickerEntry {
                    label: format!("No saved login for {}", origin_host(&origin)),
                    enabled: false,
                });
                Vec::new()
            }
            Lookup::Found(mut found) => {
                let extra = found.len().saturating_sub(MAX_ITEMS);
                found.truncate(MAX_ITEMS);
                for candidate in &found {
                    entries.push(PickerEntry {
                        label: candidate.label.clone(),
                        enabled: true,
                    });
                }
                if extra > 0 {
                    entries.push(PickerEntry {
                        label: format!("{extra} more in RightPass"),
                        enabled: false,
                    });
                }
                found
            }
        };
        let open_index = entries.len();
        entries.push(PickerEntry {
            label: "Open RightPass".into(),
            enabled: true,
        });
        let chosen = pick_native(&entries).ok_or(Stop::Cancelled)?;
        if chosen == open_index {
            open_main_window(app);
            return Err(Stop::Cancelled);
        }
        let candidate = candidates.get(chosen).ok_or(Stop::Cancelled)?;

        // What will be typed is settled before the target is touched or a secret is read.
        let username = if password_only {
            None
        } else {
            Some(candidate.username.as_deref().ok_or_else(|| {
                Stop::Notice(
                    "This login has no username. Click its password field and try again.".into(),
                )
            })?)
        };

        // 4. Re-prove the same target after the picker closed.
        let mut armed = snapshot.arm()?;

        // 5. Only now the password, then typing that aborts on any focus change.
        let secret = reveal_password(&engine, &candidate.id)?;
        if let Some(username) = username {
            armed.type_text(username)?;
            armed.tab_to_password_field()?;
        }
        armed.type_secret(&secret)?;
        Ok(())
    }

    fn origin_host(origin: &str) -> &str {
        origin.split_once("://").map_or(origin, |(_, rest)| rest)
    }
}
