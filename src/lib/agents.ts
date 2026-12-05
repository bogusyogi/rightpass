// Agent access, as the engine serves it (`vault.agent.*`, window-only). This file only names the calls and their
// shapes. No call here carries or returns a secret; the engine alone decides what an approval allows.
import { engineCall } from "./engine";

export interface AgentPrincipalRef { id: string; display_name: string; harness: string }
export interface AgentPlan { connector: string; action: string; host: string; method: string; path: string }

export interface ApprovalRequest {
  request_id: string;
  /** Binds an approval to exactly this plan: the engine refuses an approve without it. */
  plan_hash: string;
  /** True when the plan is one exact call (no path template). */
  exact: boolean;
  principal: AgentPrincipalRef;
  service: string;
  operation: string;
  target?: string;
  plan?: AgentPlan;
  reason: string;
  task_id: string;
  duration_seconds?: number;
  /** Unix seconds. */
  requested_at: number;
  expires_at: number;
}

export interface AgentPrincipal { id: string; display_name: string; harness: string; status: string; services: string[]; paired_at: number }

export interface AgentReceipt {
  receipt_id: string;
  request_id: string;
  task_id: string;
  principal_id: string;
  service: string;
  connector: string;
  action: string;
  target: string;
  method: string;
  path: string;
  decision: string;
  status: string;
  http_status?: number;
  at: number;
}

export type Decision = "approve" | "deny";
export interface DecideInput { request_id: string; plan_hash: string; decision: Decision; duration_seconds?: number; uses?: number }

/** One pending request as the engine sends it (`vault.agent.approvals`). */
interface RawApproval {
  request_id: string; plan_hash: string; principal_id: string; display_name?: string | null; harness?: string | null;
  service: string; operation: string; connector: string; action: string; host: string; method: string; path: string;
  exact: boolean; claimed_target?: string | null; reason: string; task_id: string;
  requested_duration_seconds?: number | null; created_at: number; expires_at: number;
}

interface RawPrincipal {
  id: string; display_name: string; harness: string; status: string; paired_at: number;
  aliases: { alias: string }[];
}

const toApproval = (r: RawApproval): ApprovalRequest => ({
  request_id: r.request_id,
  plan_hash: r.plan_hash,
  exact: r.exact,
  principal: { id: r.principal_id, display_name: r.display_name ?? r.principal_id, harness: r.harness ?? "" },
  service: r.service,
  operation: r.operation,
  target: r.claimed_target ?? undefined,
  plan: { connector: r.connector, action: r.action, host: r.host, method: r.method, path: r.path },
  reason: r.reason,
  task_id: r.task_id,
  duration_seconds: r.requested_duration_seconds ?? undefined,
  requested_at: r.created_at,
  expires_at: r.expires_at,
});

const toPrincipal = (p: RawPrincipal): AgentPrincipal => ({
  id: p.id, display_name: p.display_name, harness: p.harness, status: p.status, paired_at: p.paired_at,
  services: p.aliases.map((a) => a.alias),
});

export const agents = {
  approvals: async () => (await engineCall<{ approvals: RawApproval[] }>("vault.agent.approvals")).approvals.map(toApproval),
  decide: (input: DecideInput) => engineCall<{ status: string }>("vault.agent.decide", { ...input }),
  principals: async () => (await engineCall<{ principals: RawPrincipal[] }>("vault.agent.principals")).principals.map(toPrincipal),
  pair: (displayName: string, harness: string, peer: string) => engineCall<{ principal_id: string }>("vault.agent.pair", { display_name: displayName, harness, peer }),
  revoke: (principalId: string) => engineCall<{ status: string }>("vault.agent.revoke", { principal_id: principalId }),
  receipts: async (principalId?: string, limit = 50) => (await engineCall<{ receipts: AgentReceipt[] }>("vault.agent.receipts", principalId ? { principal_id: principalId, limit } : { limit })).receipts,
};
