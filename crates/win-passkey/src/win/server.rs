//! The out-of-process COM server: what runs when the OS activates the plugin's class (the manifest starts the
//! executable with `-PluginActivated`).
//!
//! Lifetime: the process starts on activation, registers its class factory, serves until no object and no server lock
//! has existed for [`IDLE_EXIT`], revokes the factory and exits. Multi-threaded apartment, so a `CancelOperation` is
//! delivered on another thread while `MakeCredential` waits for Windows Hello.
//!
//! NOT done here, deliberately flagged (README U10): `CoInitializeSecurity` with a restrictive access DACL. Without it COM
//! applies the process defaults. The real protection against a rogue local caller is the OS request signature, which
//! only the OS can produce; a tighter DACL is defence in depth to evaluate once the identity of the OS-side caller token
//! is known from a device.

use std::sync::Arc;
use std::time::Duration;

use windows::core::GUID;
use windows::Win32::System::Com::{
    CoInitializeEx, CoRegisterClassObject, CoRevokeClassObject, CoUninitialize, IClassFactory,
    CLSCTX_LOCAL_SERVER, COINIT_MULTITHREADED, REGCLS_MULTIPLEUSE,
};

use crate::ceremony::{Deps, Registry};
use crate::engine::DaemonEngine;
use crate::win::bcrypt::OsVerifier;
use crate::win::com::{Activity, Factory, Shared};
use crate::win::hello::HelloPrompter;
use crate::CLSID_U128;

/// How long the server waits with nothing to do before it exits.
pub const IDLE_EXIT: Duration = Duration::from_secs(60);

pub fn clsid() -> GUID {
    GUID::from_u128(CLSID_U128)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServeError {
    ComInit,
    Engine,
    Register,
}

/// Runs the server to its idle exit.
pub fn serve() -> Result<(), ServeError> {
    // SAFETY: first COM call of this thread; balanced by CoUninitialize below on the success path.
    unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }
        .ok()
        .map_err(|_| ServeError::ComInit)?;
    let result = serve_initialised();
    // SAFETY: matches the successful CoInitializeEx above.
    unsafe { CoUninitialize() };
    result
}

fn serve_initialised() -> Result<(), ServeError> {
    let engine = DaemonEngine::new().map_err(|_| ServeError::Engine)?;
    let shared = Arc::new(Shared {
        deps: Deps {
            engine: Box::new(engine),
            verifier: Box::new(OsVerifier::new(clsid())),
            prompter: Box::new(HelloPrompter::new(clsid())),
        },
        registry: Arc::new(Registry::default()),
        activity: Activity::new(),
    });
    let factory: IClassFactory = Factory::new(Arc::clone(&shared)).into();
    let class = clsid();
    // SAFETY: `class` and `factory` are valid for the call; the cookie is revoked below.
    let cookie =
        unsafe { CoRegisterClassObject(&class, &factory, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE) }
            .map_err(|_| ServeError::Register)?;

    shared.activity.wait_until_idle(IDLE_EXIT);

    // SAFETY: the cookie CoRegisterClassObject returned, revoked once.
    let _revoked = unsafe { CoRevokeClassObject(cookie) };
    Ok(())
}
