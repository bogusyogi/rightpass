// Synthetic data only (milestone M0): every name, host and identifier here is invented. The real vault comes from the
// RightKit vault engine through the shell; these fixtures go away when that lands.
export type ItemKind = "login" | "passkey" | "api" | "ssh" | "card" | "note" | "identity";

export interface VaultItem {
  id: string;
  kind: ItemKind;
  vault: "personal" | "work" | "agents";
  title: string;
  subtitle: string;
  origin?: string;
  username?: string;
  hasTotp?: boolean;
  agentUse?: string;
  updated: string;
}

export const ITEMS: readonly VaultItem[] = [
  { id: "i1", kind: "login", vault: "work", title: "GitHub", subtitle: "dev@orchard.example", origin: "https://github.example", username: "dev@orchard.example", hasTotp: true, agentUse: "Scout may list pull requests", updated: "2 days ago" },
  { id: "i2", kind: "passkey", vault: "personal", title: "Fastmail", subtitle: "Passkey · this device", origin: "https://mail.example", username: "owner@mail.example", updated: "Last week" },
  { id: "i3", kind: "login", vault: "personal", title: "Harbor Bank", subtitle: "owner@mail.example", origin: "https://bank.example", username: "owner@mail.example", hasTotp: true, updated: "3 weeks ago" },
  { id: "i4", kind: "api", vault: "agents", title: "Cloud DNS token", subtitle: "Scoped to zone orchard.example", origin: "https://api.dns.example", agentUse: "Ledger may read DNS records", updated: "Yesterday" },
  { id: "i5", kind: "ssh", vault: "work", title: "Deploy key · build-01", subtitle: "ed25519 · sign only", updated: "1 month ago" },
  { id: "i6", kind: "card", vault: "personal", title: "Everyday card", subtitle: "•••• 4242", updated: "2 months ago" },
  { id: "i7", kind: "note", vault: "personal", title: "Router recovery", subtitle: "Secure note", updated: "5 months ago" },
  { id: "i8", kind: "identity", vault: "personal", title: "Home address", subtitle: "Identity", updated: "Last year" },
];

export interface ApprovalRequest {
  id: string;
  principal: string;
  host: string;
  action: string;
  method: string;
  path: string;
  item: string;
  expires: string;
}

export const PENDING: readonly ApprovalRequest[] = [
  { id: "a1", principal: "Scout · Prana", host: "api.github.example", action: "pr.list", method: "GET", path: "/repos/{owner}/{repo}/pulls", item: "GitHub", expires: "Expires in 2 min" },
];

export interface Principal { id: string; name: string; lane: string; grants: number; state: "active" | "paused" }

export const PRINCIPALS: readonly Principal[] = [
  { id: "p1", name: "Scout · Prana", lane: "Local agent", grants: 2, state: "active" },
  { id: "p2", name: "Ledger · Prana", lane: "Local agent", grants: 1, state: "active" },
  { id: "p3", name: "CodeRight", lane: "Local agent", grants: 3, state: "paused" },
];

export interface Receipt { id: string; when: string; principal: string; action: string; host: string; result: "allowed" | "denied" }

export const RECEIPTS: readonly Receipt[] = [
  { id: "r1", when: "09:42", principal: "Ledger · Prana", action: "dns.records.read", host: "api.dns.example", result: "allowed" },
  { id: "r2", when: "09:15", principal: "Scout · Prana", action: "pr.list", host: "api.github.example", result: "allowed" },
  { id: "r3", when: "Yesterday", principal: "CodeRight", action: "repo.delete", host: "api.github.example", result: "denied" },
];
