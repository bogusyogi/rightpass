// Synthetic data only: the agent screens have no engine behind them yet. Every name and host here is invented.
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
