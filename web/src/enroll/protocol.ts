// Typed messages between the UI thread and the enroll worker (enroll/worker.ts). A second worker, not the vault's: it
// holds pairing and recovery sessions, runs the network calls of W3-07 and never holds an unlocked vault for the UI.
// The vault worker (crypto/worker.ts) is untouched except for the one `unlock_prf` command in `PrfUnlockCommand`.
//
// What crosses here, in the clear, from the person: a password and a Secret Key (once, to `pair_finish`,
// `recover_prepare` or `prf_begin`), a recovery code (once, to `recover_code`), the typed short code, and a PRF output
// (to `prf_register`, `prf_verify`) which the worker zeroes. What comes back never includes a key. The new access
// recovery code in `recover_prepare` is the one secret returned, shown once for the Emergency Kit page.
import type { PairStep, RosterState } from "./types";

export interface EnrollStatus {
  /** A revocation marker is present. The UI shows the revoked screen and never the unlock form. */
  readonly revoked: boolean;
  /** This browser holds a vault header. */
  readonly hasVault: boolean;
  /** This browser holds sealed device keys and a roster pin (it joined by pairing or recovery). */
  readonly enrolled: boolean;
  readonly pair: { readonly step: PairStep; readonly code?: string; readonly deviceId?: string; readonly error?: string };
  readonly recover: { readonly step: "idle" | "signed_in" | "verified" | "prepared" };
  /** A passkey record exists. `credentialId` and `prfSalt` are public inputs for the unlock ceremony. */
  readonly prf: { readonly present: boolean; readonly credentialId?: string; readonly prfSalt?: string };
}

export interface PrfCreateOptions {
  readonly rpName: string;
  readonly userId: string; // base64url, 16 random bytes
  readonly userName: string;
  readonly challenge: string; // base64url
  readonly prfSalt: string; // hex
}

export interface EnrollCommandMap {
  status: { params: Record<string, never>; result: EnrollStatus };

  // Pairing, browser = new device.
  pair_start: { params: { invitation: string }; result: EnrollStatus };
  /** One relay read. The UI repeats it every LIMITS.pollMs. Never blocks. */
  pair_poll: { params: Record<string, never>; result: EnrollStatus };
  pair_confirm: { params: { typed: string }; result: EnrollStatus };
  pair_finish: { params: { password: string; secretKey: string }; result: { account: string } };
  pair_cancel: { params: Record<string, never>; result: EnrollStatus };

  // Recovery.
  recover_code: { params: { account: string; code: string }; result: EnrollStatus };
  recover_webauthn_begin: { params: { account: string }; result: { challenge: string; credentialIds: string[] } };
  recover_webauthn_finish: { params: { account: string; challenge: string; assertion: Record<string, string> }; result: EnrollStatus };
  recover_fetch: { params: { anchor: string; generation: number }; result: EnrollStatus };
  recover_prepare: { params: { password: string; secretKey: string }; result: { account: string; newRecoveryCode: string } };
  recover_commit: { params: Record<string, never>; result: { account: string } };
  recover_cancel: { params: Record<string, never>; result: EnrollStatus };

  // Roster, lock and revoke. `entriesJson` is the signed roster the sync layer fetched; the worker trusts nothing in it
  // that the pinned chain does not verify.
  reconcile_roster: { params: { entriesJson: string }; result: { state: RosterState | "not_enrolled"; rosterSeq?: number } };
  /** After a revocation: finish any interrupted erase, then drop the marker so the browser can be set up again. */
  ack_revoked: { params: Record<string, never>; result: EnrollStatus };

  // Passkey (WebAuthn PRF) remembered browser.
  prf_begin: { params: { password: string; secretKey: string }; result: PrfCreateOptions };
  prf_register: { params: { credentialId: string; output: Uint8Array }; result: { verifyChallenge: string } };
  prf_verify: { params: { output: Uint8Array }; result: { enabled: true } };
  prf_abort: { params: Record<string, never>; result: EnrollStatus };
  prf_remove: { params: Record<string, never>; result: EnrollStatus };
}

export type EnrollCommandName = keyof EnrollCommandMap;

export interface EnrollRequest<C extends EnrollCommandName = EnrollCommandName> { readonly seq: number; readonly command: C; readonly params: EnrollCommandMap[C]["params"] }

export type EnrollReply =
  | { readonly seq: number; readonly ok: true; readonly result: unknown }
  | { readonly seq: number; readonly ok: false; readonly code: string; readonly message: string };

export interface EnrollReady { readonly enrollReady: true }

/**
 * The ONE command the vault worker (crypto/worker.ts) must add. It runs there because the unlocked core lives there.
 * The UI sends the PRF output once; the worker reads the PRF record (enroll/store.ts) and the vault ciphertext, calls
 * `vault_open_with_prf`, builds the search index and answers with the same WorkerStatus as `unlock`.
 */
export interface PrfUnlockCommand { readonly command: "unlock_prf"; readonly params: { readonly output: Uint8Array } }
