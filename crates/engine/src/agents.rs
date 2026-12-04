//! Agent access in the engine: builds the `rightkit-vault-agent` module, hands it to the vault command set as its
//! `AgentHook`, and tells the SSH endpoints (`ssh.rs`) when pairing, approvals or the vault's lock state change.
//!
//! The agent label the broker maps to the nine agent methods is [`crate::owner::AGENT_APP`]. No secret leaves the
//! engine through any of this: `vault.agent.call` runs the connector gateway in this process.
use std::sync::Arc;

use rightkit_password_vault::engine::{AgentHook, Caller, JobResult, VaultAccess, VaultHandle};
use rightkit_vault_agent::{AgentConfig, AgentEngine};
use rightkit_vault_connectors::HttpTransport;
use rightkit_vault_ssh::SshSigner;
use serde_json::Value;

use crate::ssh::{SshDirectory, SshWake};

/// Window-only methods after which the set of principals with an SSH endpoint may have changed.
const SSH_RELEVANT: &[&str] = &[
    "vault.agent.pair",
    "vault.agent.revoke",
    "vault.agent.decide",
];

/// The agent module, shared by the vault command set (as its hook) and the SSH endpoints (as their directory).
pub struct AgentAccess {
    engine: Arc<AgentEngine>,
}

impl AgentAccess {
    /// The standard connectors over the system HTTP transport. No custom connector definitions yet: the owner's
    /// trusted store for them does not exist, so the list is empty rather than read from anywhere else.
    pub fn new() -> Result<AgentAccess, String> {
        let engine = AgentEngine::new(AgentConfig {
            transport: Arc::new(HttpTransport::new()),
            custom_connectors: Vec::new(),
            clock: None,
        })
        .map_err(|e| format!("agent engine: {e}"))?;
        Ok(AgentAccess {
            engine: Arc::new(engine),
        })
    }

    /// The hook to install with `VaultCommands::with_agent`. `wake` is poked after anything that can change which
    /// principals have an SSH endpoint; it is `None` while the SSH endpoints are not running.
    pub fn hook(&self, wake: Option<SshWake>) -> Arc<dyn AgentHook> {
        Arc::new(NotifyingHook {
            inner: Arc::clone(&self.engine),
            wake,
        })
    }

    /// The directory the SSH endpoints reconcile against.
    pub fn ssh_directory(&self) -> Arc<dyn SshDirectory> {
        Arc::new(EngineDirectory {
            engine: Arc::clone(&self.engine),
        })
    }
}

/// Forwards to the agent module and pokes the SSH endpoints. It takes no vault lock and never waits: `on_lock` runs
/// with the vault lock held.
struct NotifyingHook {
    inner: Arc<AgentEngine>,
    wake: Option<SshWake>,
}

impl NotifyingHook {
    fn poke(&self) {
        if let Some(wake) = &self.wake {
            wake.poke();
        }
    }
}

impl AgentHook for NotifyingHook {
    fn call(
        &self,
        caller: &Caller<'_>,
        method: &str,
        params: &Value,
        vault: &VaultAccess<'_>,
    ) -> JobResult<Value> {
        let result = self.inner.call(caller, method, params, vault);
        if SSH_RELEVANT.contains(&method) {
            self.poke();
        }
        result
    }

    fn on_lock(&self) {
        self.inner.on_lock();
        self.poke();
    }

    fn connection_closed(&self, conn: u64) {
        self.inner.connection_closed(conn);
    }

    /// `VaultCommands::with_agent` calls this once with the vault. It must reach the agent module, or the SSH
    /// signers have no vault and list nothing. The module keeps the handle private to its SSH signing path.
    fn attach_vault(&self, handle: VaultHandle) {
        self.inner.attach_vault(handle);
    }
}

/// The SSH endpoints' view of the agent module. Both answers come from the engine's own vault, through the handle the
/// module was given by `with_agent`: no key bytes and no vault lock cross this boundary.
struct EngineDirectory {
    engine: Arc<AgentEngine>,
}

impl SshDirectory for EngineDirectory {
    fn active_principals(&self) -> Vec<String> {
        self.engine.ssh_principals()
    }

    fn signer_for(&self, principal: &str) -> Option<Arc<dyn SshSigner>> {
        self.engine.ssh_signer(principal)
    }
}
