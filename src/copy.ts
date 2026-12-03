// RightPass wording. Components take their text from here; nothing in a view hard-codes a product string.
export const COPY = {
  app: "RightPass",
  nav: {
    vaults: "Vaults", all: "All items", personal: "Personal", work: "Work", agentVault: "Agent vault",
    types: "Types", login: "Logins", passkey: "Passkeys", api: "API credentials", ssh: "SSH keys", card: "Cards", note: "Secure notes", identity: "Identities",
    agents: "Agents", approvals: "Approvals", principals: "Agents and grants", activity: "Activity",
  },
  titlebar: { synthetic: "Synthetic vault", quickAccess: "Quick Access", lock: "Lock" },
  status: { engine: "Vault engine", engineValue: "Not checked", engineRunning: "Running", check: "Check engine", sync: "Sync", syncValue: "Local only", agents: "Agents", agentsValue: "3 paired" },
  vault: {
    search: "Search this vault", empty: "Nothing here yet", emptyBody: "Items you add to this vault appear here.",
    select: "Select an item", selectBody: "Its details appear here. Secrets stay hidden until you reveal them.",
    username: "Username", password: "Password", hidden: "••••••••••••", totp: "One-time code", totpValue: "Set up",
    fillsOn: "Fills on", exactOnly: "Exact origin only", agentUse: "Agent use", noAgent: "No agent may use this item",
    updated: "Updated", vault: "Vault", copy: "Copy", reveal: "Reveal", edit: "Edit", newItem: "New item",
  },
  agents: {
    pendingTitle: "Waiting for you", none: "No requests are waiting", noneBody: "When an agent asks to use a credential, the request appears here.",
    approve: "Approve once", deny: "Deny", promise: "The agent gets the result of this one action. It never receives the password, token or key.",
    action: "Action", host: "Host", method: "Method", path: "Path", item: "Uses",
    principalsTitle: "Agents and grants", grants: "grants", active: "Active", paused: "Paused", pauseAll: "Pause all agents",
    activityTitle: "Activity", allowed: "Allowed", denied: "Denied",
  },
} as const;
