// Workload enrollment and revocation, as the engine serves them (`vault.workload.*`, window-only). This file only names the
// calls and their shapes. Nothing here carries a key or a secret: the engine reads the shared credentials from the vault
// and seals each one to the machine's own key, so the package it returns is safe to copy (it holds ciphertext and a
// signed credential). The messages between this window and the machine's `rp-broker enroll` are public data.
import { engineCall } from "./engine";

export type WorkloadStatus = "active" | "expired" | "revoked";

export interface Workload {
  id: string;
  label: string;
  /** The machine's device id. */
  workload: string;
  status: WorkloadStatus;
  /** Unix seconds. */
  issued_at: number;
  expires_at: number;
  revoked_at?: number | null;
  agents: string[];
  services: number;
}

export interface ConnectorInfo { id: string; actions: string[] }

/** A message carried between the machine and this window, kept as the JSON it is: the engine reads it. */
export type WireMessage = Record<string, unknown>;

export interface AliasInput { alias: string; connector: string; item_id: string; secret_field: string }
export interface GrantInput { alias: string; operation: string; uses?: number }
export interface AgentInput {
  name: string;
  harness: string;
  /** The absolute path of the agent program on the machine. The machine's OS must identify it on every connection. */
  executable: string;
  user?: string;
  aliases: AliasInput[];
  grants: GrantInput[];
}

export interface IssueInput {
  session: string;
  /** The six digits the machine shows. Three wrong ones end the enrollment. */
  code: string;
  days: number;
  grace_minutes?: number;
  principals: AgentInput[];
}

export const workloads = {
  /** The connectors and the typed actions an agent can be given. */
  catalog: async () => (await engineCall<{ connectors: ConnectorInfo[] }>("vault.workload.catalog")).connectors,
  list: () => engineCall<{ workloads: Workload[]; revocation_seq: number }>("vault.workload.list"),
  /** 1: the machine's request in, the offer to carry back out. */
  begin: (request: WireMessage) => engineCall<{ session: string; offer: WireMessage; label: string; expires_in: number }>("vault.workload.begin", { request }),
  /** 2: the machine's reveal in, the six digits to show out. */
  reveal: (session: string, reveal: WireMessage) => engineCall<{ session: string; code: string; label: string }>("vault.workload.reveal", { session, reveal }),
  /** 3: the digits read off the machine and the scope chosen in; the package for the machine out. Nothing is issued unless the digits match. */
  issue: (input: IssueInput) => engineCall<{ id: string; package: string; expires_at: number }>("vault.workload.issue", { ...input }),
  /** Revokes a workload. The answer is the signed revocation list to publish or to apply on the machine. */
  revoke: (id: string) => engineCall<{ id: string; seq: number; document: string }>("vault.workload.revoke", { id }),
  /** The current signed revocation list. */
  revocations: () => engineCall<{ seq: number; document: string }>("vault.workload.revocations"),
};
