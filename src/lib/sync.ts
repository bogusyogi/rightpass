// Client sync, as the engine serves it (`vault.sync.*`, window-only) and the vault's conflict calls (`vault.conflicts`,
// `vault.resolve`). This file only names the calls and their shapes. Nothing here holds a key: the engine owns the
// device keys, the roster and every check; a pairing message is public data the person carries between two devices.
import { engineCall } from "./engine";
import type { ItemSummary } from "./vault";

/**
 * Why sync is in the state it is in. `rollback`, `fork`, `self_revoked` and `server_contradicts_roster` are findings
 * about the server or this device and each reads differently; the rest are routine.
 */
export type SyncCode =
  | "ok" | "starting" | "backoff" | "offline" | "auth" | "server_refused" | "inconsistent" | "error"
  | "rollback" | "fork" | "self_revoked" | "server_contradicts_roster"
  | "not_configured" | "locked" | "key_store" | "state" | "settings";

export interface SyncStatus {
  /** False when no sync server is configured: sync is off. */
  configured: boolean;
  state: "off" | "starting" | "syncing" | "idle" | "backoff" | "halted" | "error";
  /** A `SyncCode`; typed loosely because a newer engine may add codes. */
  code: string;
  message: string;
  /** A local problem that did not stop sync (a change waiting to be queued, a key that did not load). */
  problem?: string | null;
  host?: string | null;
  account?: string;
  device_id?: string;
  member?: boolean;
  /** Unix seconds. */
  last_sync_at?: number | null;
  retry_at?: number | null;
  head_seq?: number;
  pinned_seq?: number;
  pending_ops?: number;
  conflicts?: number;
  /** Conflicts where one side is a delete: the vault cannot show these as two versions. */
  delete_conflicts?: number;
  refused_ops?: number;
  rotation_owed?: number;
  active_devices?: number;
  deferred_exports?: number;
  diverged_exports?: number;
  dropped_exports?: number;
  import_waiting?: number;
  import_refused?: number;
  rejected_ops?: number;
  roster_refused?: number;
  wraps_refused?: number;
  roster_contention?: boolean;
  pairing?: boolean;
}

export interface SyncDevice {
  id: string;
  this_device: boolean;
  root: boolean;
  enrolled_seq: number;
  approved_by: string;
  status: "active" | "revoked";
  revoked_by: string | null;
  revoked_seq: number | null;
}

export interface ConflictHead {
  /** The vault's revision id: what `vault.resolve` takes as the winner. */
  revision: string;
  parents: string[];
  epoch: number;
  /** Unix seconds. */
  updated_at: number;
  tombstone: boolean;
  /** Non-secret view; null for a deletion. */
  summary: ItemSummary | null;
}

export interface VaultConflict { id: string; collection: string; heads: ConflictHead[] }

/** What the new device sent (`request`, then `reveal`), kept as the JSON it is: the engine reads it, this window only carries it. */
export type PairingMessage = Record<string, unknown>;

export const sync = {
  status: () => engineCall<SyncStatus>("vault.sync.status"),
  /** One pass now. Answers the status after it. A halted sync (rollback, fork, revoked) does not run. */
  now: () => engineCall<SyncStatus>("vault.sync.now"),
  devices: async () => (await engineCall<{ devices: SyncDevice[] }>("vault.sync.devices")).devices,
  /** Pairing, approver side. 1: the new device's request in, the offer to carry back out. */
  pairBegin: (request: PairingMessage) => engineCall<{ session: string; offer: PairingMessage; expires_in: number }>("vault.sync.pair_begin", { request }),
  /** 2: the new device's reveal in, the short code to show out. Both screens must show the same code. */
  pairReveal: (session: string, reveal: PairingMessage) => engineCall<{ session: string; code: string }>("vault.sync.pair_confirm", { session, reveal }),
  /** 3: the code the person read off the new device. Answers the draft for the new device to countersign. */
  pairCode: (session: string, code: string) => engineCall<{ session: string; draft: PairingMessage }>("vault.sync.pair_confirm", { session, code }),
  /** 4: the new device's countersignature (base64). The device is enrolled and the collection keys are wrapped to it. */
  pairFinish: (session: string, countersignature: string) => engineCall<{ enrolled: string; granted_keys: number }>("vault.sync.pair_confirm", { session, countersignature }),
  revoke: (device: string) => engineCall<{ revoked: string; rotated_collections: number }>("vault.sync.revoke", { device }),
  conflicts: async () => (await engineCall<{ conflicts: VaultConflict[] }>("vault.conflicts")).conflicts,
  /** Keep `revision`'s content; the merge names every head as a parent. Never chosen for the person. */
  resolve: (id: string, revision: string) => engineCall<{ resolved: boolean; item: ItemSummary | null }>("vault.resolve", { id, revision }),
};
