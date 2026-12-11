// The vault, as the engine serves it (rightkit-password-vault's `vault.*` command set). This file only names the
// calls and their shapes: every rule, key and cipher lives in the engine. Nothing here keeps a secret.
import { engineCall } from "./engine";

export { EngineError as VaultError, isLocked } from "./engine";

export type ItemKind = "login" | "passkey" | "api_credential" | "ssh_key" | "card" | "note" | "identity";
export const ITEM_KINDS: readonly ItemKind[] = ["login", "passkey", "api_credential", "ssh_key", "card", "note", "identity"];

export type DeviceUnlockState = "unsupported" | "available" | "enrolled" | "invalidated" | "unavailable";
export interface DeviceUnlockStatus {
  state: DeviceUnlockState;
  mechanism?: string | null;
  less_protected?: boolean;
}
export interface VaultStatus {
  exists: boolean;
  unlocked: boolean;
  has_secret_key: boolean;
  device_unlock?: DeviceUnlockStatus;
  account?: string;
}
export interface Collection { id: string; name: string; items: number }

/** An item as listed: everything except its secrets. `secret_fields` only names them; `vault.reveal` returns one value. */
export interface ItemSummary {
  id: string;
  collection: string;
  kind: ItemKind;
  title: string;
  username: string | null;
  origins: string[];
  fields: Record<string, string>;
  secret_fields: string[];
  revision: number;
  updated_at: number;
}

export interface ItemDraft {
  id?: string;
  collection: string;
  kind: ItemKind;
  title: string;
  username?: string;
  origins: string[];
  fields: Record<string, string>;
  secrets: Record<string, string>;
  /** Existing stored secret field names to carry over inside the engine without revealing to JS (RP-C06). */
  keep_secrets?: readonly string[];
  /** Expected revision for optimistic compare-and-swap on edit (RP-C06). */
  expected_revision?: number;
}

export interface TotpCode {
  code: string;
  valid_for_seconds: number;
  period: number;
}

export interface CapturedLogin {
  id: string;
  origin: string;
  username: string;
  password: string;
  title: string;
  item_id?: string | null;
  at: number;
}

/** What an edit changes. `secrets` holds only values the user typed; the rest of the item's secrets are kept (or dropped when named in `removeSecrets`). */
export interface ItemEdit extends Omit<ItemDraft, "id" | "secrets"> {
  secrets: Record<string, string>;
  removeSecrets: readonly string[];
}

export interface PasswordOptions { length?: number; lower?: boolean; upper?: boolean; digits?: boolean; symbols?: boolean }

const reveal = async (id: string, field: string): Promise<string> => (await engineCall<{ value: string }>("vault.reveal", { id, field })).value;
const save = (draft: ItemDraft) => engineCall<ItemSummary>("vault.save", { ...draft });

export const vault = {
  status: () => engineCall<VaultStatus>("vault.status"),
  create: (password: string, collection?: string) => engineCall<{ account: string; secret_key: string }>("vault.create", collection ? { password, collection } : { password }),
  unlock: (password: string, secretKey?: string) => engineCall<VaultStatus>("vault.unlock", secretKey ? { password, secret_key: secretKey } : { password }),
  unlockDevice: () => engineCall<VaultStatus>("vault.unlock_device"),
  enrollDevice: () => engineCall<VaultStatus>("vault.enroll_device"),
  unenrollDevice: () => engineCall<VaultStatus>("vault.unenroll_device"),
  lock: () => engineCall<VaultStatus>("vault.lock"),
  changePassword: (newPassword: string) => engineCall<VaultStatus>("vault.change_password", { new_password: newPassword }),
  collections: async () => (await engineCall<{ collections: Collection[] }>("vault.collections")).collections,
  addCollection: (name: string) => engineCall<Collection>("vault.collection.add", { name }),
  list: async () => (await engineCall<{ items: ItemSummary[] }>("vault.list")).items,
  get: (id: string) => engineCall<ItemSummary>("vault.get", { id }),
  matches: async (url: string) => (await engineCall<{ items: ItemSummary[] }>("vault.matches", { url })).items,
  /** One secret field of one item, on a deliberate user action. The caller owns the value: show it briefly, copy it, drop it. */
  reveal,
  /** Live RFC 6238 TOTP code computed inside the engine (RP-C21). The seed never leaves the engine. */
  totp: (id: string) => engineCall<TotpCode>("vault.totp", { id }),
  /** Drain browser-extension captured logins awaiting explicit owner confirmation (never auto-saved). */
  takeCaptures: async () => (await engineCall<{ captures: CapturedLogin[] }>("vault.capture.take")).captures,
  save,
  /**
   * Save an edit without round-tripping untouched secrets through JS (RP-C06).
   * Untouched secret field names travel in `keep_secrets`, and `expected_revision` guards against concurrent edits.
   */
  update: async (current: ItemSummary, edit: ItemEdit): Promise<ItemSummary> => {
    const secrets: Record<string, string> = {};
    for (const [name, value] of Object.entries(edit.secrets)) if (value !== "") secrets[name] = value;
    const keep_secrets = current.secret_fields.filter((name) => !(name in secrets) && !edit.removeSecrets.includes(name));
    const { removeSecrets: _removed, secrets: _typed, ...rest } = edit;
    return save({ ...rest, id: current.id, secrets, keep_secrets, expected_revision: current.revision });
  },
  remove: (id: string) => engineCall<{ deleted: boolean }>("vault.delete", { id }),
  generate: async (options: PasswordOptions = {}) => (await engineCall<{ value: string }>("vault.generate", { ...options })).value,
};
