// Lock and remote-revoke handling for the sync layer (W3-03) to call. UI-thread side; the verification and the wipe run in
// the enroll worker against the pinned roster.
//
// The rules, from the staged sync design (rightkit-vault-sync README, "Refusals"):
//  - A revocation is believed only from the signed roster. A server that says "device_revoked" causes a re-read of the
//    roster and nothing else. If the re-read fails, the vault is locked (reversible) and NOT wiped.
//  - On a verified revocation: the marker is written, the keys and the passkey record are erased, the vault ciphertext is
//    wiped, the vault is locked and every other tab is told to lock. The marker keeps the browser from unlocking.
//  - A roster that omits this device, or is older than the pin, is a refusal (`roster_invalid`, `rollback`): no wipe.
import { enrollClient } from "./client";
import type { RosterState } from "./types";

type Listener = () => void;
const listeners = new Set<Listener>();

/** Subscribe to "this browser was revoked". Returns the unsubscribe function. */
export function onRevoked(listener: Listener): () => void {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}

export type Reconciled = RosterState | "not_enrolled";

/**
 * Check a freshly fetched signed roster (`entriesJson`, the sync layer's raw response) against the pin. `lock` is the
 * session lock. Throws EnrollCallError for a roster that does not verify; the caller treats that as "unknown", never as
 * "fine" and never as "revoked".
 */
export async function reconcileRoster(entriesJson: string, lock: (reason?: string) => void): Promise<Reconciled> {
  const out = await enrollClient.call("reconcile_roster", { entriesJson });
  if (out.state === "revoked") {
    lock();
    for (const l of listeners) l();
  }
  return out.state;
}

/**
 * The server answered `device_revoked` (or a 401/403 on a device that should be active). Do not wipe on its word: lock,
 * re-read the roster through `fetchRosterJson`, and reconcile. If the roster cannot be fetched or verified, stay locked.
 */
export async function serverSaysRevoked(fetchRosterJson: () => Promise<string>, lock: (reason?: string) => void): Promise<Reconciled | "unverified"> {
  lock();
  try {
    return await reconcileRoster(await fetchRosterJson(), lock);
  } catch {
    return "unverified";
  }
}
