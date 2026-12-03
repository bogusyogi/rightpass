// RightPass wording. Components take their text from here; nothing in a view hard-codes a product string.
export const COPY = {
  app: "RightPass",
  nav: {
    vaults: "Vaults", all: "All items", personal: "Personal", work: "Work", agentVault: "Agent vault", newVault: "New vault",
    types: "Types", login: "Logins", passkey: "Passkeys", api_credential: "API credentials", ssh_key: "SSH keys", card: "Cards", note: "Secure notes", identity: "Identities",
    agents: "Agents", approvals: "Approvals", principals: "Agents and grants", activity: "Activity",
  },
  titlebar: { unlocked: "Unlocked", locked: "Locked", quickAccess: "Quick Access", lock: "Lock" },
  unlock: {
    createTitle: "Create your vault", createBody: "Choose a master password. It never leaves this device and cannot be recovered, so pick one you will remember.",
    unlockTitle: "Unlock RightPass", unlockBody: "Enter your master password.",
    password: "Master password", confirm: "Repeat master password", secretKey: "Secret Key",
    secretKeyNote: "This device has no Secret Key yet. Enter the one from your Emergency Kit.",
    create: "Create vault", unlock: "Unlock", mismatch: "The two passwords do not match.",
    wrong: "That did not unlock the vault. Check the password and try again.",
    kitTitle: "Save your Emergency Kit", kitBody: "This Secret Key and your master password are both needed to open your vault on a new device. It is shown once. Write it down or print it, and keep it somewhere safe.",
    kitAccount: "Account", kitDone: "I have saved it",
    review: "Not reviewed yet: this vault format has had no independent cryptographic review. Keep test data only in it for now.",
  },
  status: { engine: "Vault engine", engineValue: "Not checked", engineRunning: "Running", check: "Check engine", sync: "Sync", syncValue: "Local only", agents: "Agents", agentsValue: "3 paired" },
  vault: {
    search: "Search this vault", empty: "Nothing here yet", emptyBody: "Items you add to this vault appear here.",
    select: "Select an item", selectBody: "Its details appear here. Secrets stay hidden until you reveal them.",
    username: "Username", password: "Password", hidden: "••••••••••••", totp: "One-time code", totpValue: "Set up",
    fillsOn: "Fills on", exactOnly: "Exact origin only", agentUse: "Agent use", noAgent: "No agent may use this item",
    updated: "Updated", vault: "Vault", copy: "Copy", copied: "Copied", reveal: "Reveal", hide: "Hide", edit: "Edit", newItem: "New item",
    title: "Title", kind: "Type", website: "Website", websiteNote: "Full address starting with https://. The item fills on this exact origin only.",
    generate: "Generate", save: "Save", cancel: "Cancel", remove: "Delete", secret: "Secret", noOrigin: "No website",
  },
  agents: {
    pendingTitle: "Waiting for you", none: "No requests are waiting", noneBody: "When an agent asks to use a credential, the request appears here.",
    approve: "Approve once", deny: "Deny", promise: "The agent gets the result of this one action. It never receives the password, token or key.",
    action: "Action", host: "Host", method: "Method", path: "Path", item: "Uses",
    principalsTitle: "Agents and grants", grants: "grants", active: "Active", paused: "Paused", pauseAll: "Pause all agents",
    activityTitle: "Activity", allowed: "Allowed", denied: "Denied",
  },
} as const;
