// Recovery and backup, as the engine serves them (`vault.recovery.*` and `vault.backup.*`, window-only). This file only
// names the calls and their shapes. The access recovery code and the Secret Key cross it as the answer to one call each,
// to be shown for a moment (the kit, on Reveal) or until the person has written them down (the code), and then dropped.
import { engineCall } from "./engine";

/** `recovery_stale` means the sync server's recovery state is behind this device: rotate to bring it up. */
export type RecoveryCode = "ok" | "recovery_not_set" | "recovery_stale";

export interface RecoveryStatus {
  account: string;
  state: "not_set" | "active" | "stale";
  /** A `RecoveryCode`; typed loosely because a newer engine may add codes. */
  code: string;
  offer: "setup" | "rotate" | null;
  /** Why the state is stale: `generation` (this device is ahead), `header` (the password changed), `unconfirmed` (an answer was lost). */
  reasons: string[];
  generation: number;
  registered_generation: number | null;
  /** Unix seconds. */
  registered_at: number | null;
  /** Whether a sync server is set, and whether a sync token is stored: both are needed to set a code. */
  configured: boolean;
  token_present: boolean;
}

export interface EmergencyKit {
  account: string;
  generation: number;
  has_secret_key: boolean;
  /** Present only when it was asked for. */
  secret_key?: string;
}

export interface IssuedCode {
  /** The access recovery code. It is shown once; the engine keeps nothing that can show it again. */
  code: string;
  generation: number;
  account: string;
  /** False when this device could not write its own note of it; the code works and status will ask for a rotate. */
  state_saved: boolean;
}

export interface BackupWritten { path: string; bytes: number; account: string; created_at: number }
export interface BackupRestored { restored: boolean; account: string; generation: number; unlocked: boolean }

export const recovery = {
  status: () => engineCall<RecoveryStatus>("vault.recovery.status"),
  kit: (reveal: boolean) => engineCall<EmergencyKit>("vault.recovery.kit", { reveal }),
  setup: () => engineCall<IssuedCode>("vault.recovery.setup"),
  rotate: () => engineCall<IssuedCode>("vault.recovery.rotate"),
  exportBackup: (path: string, overwrite = false) => engineCall<BackupWritten>("vault.backup.export", { path, overwrite }),
  /** Into an empty vault slot only. A wrong password or Secret Key writes nothing. */
  restoreBackup: (path: string, password: string, secretKey: string) => engineCall<BackupRestored>("vault.backup.restore", { path, password, secret_key_kit: secretKey }),
};
