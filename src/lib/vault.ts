// The vault, as the engine serves it (rightkit-password-vault's `vault.*` command set). This file only names the
// calls and their shapes: every rule, key and cipher lives in the engine. Nothing here keeps a secret.
import { invoke } from "./host";

export type ItemKind = "login" | "passkey" | "api_credential" | "ssh_key" | "card" | "note" | "identity";
export const ITEM_KINDS: readonly ItemKind[] = ["login", "passkey", "api_credential", "ssh_key", "card", "note", "identity"];

export interface VaultStatus { exists: boolean; unlocked: boolean; has_secret_key: boolean; account?: string }
export interface Collection { id: string; name: string; items: number }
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
}

/** An engine refusal: `code` is the engine's own (`locked`, `unlock_failed`, `secret_key_needed`, `invalid`, ...). */
export class VaultError extends Error {
  constructor(readonly code: string, message: string) { super(message); }
}

async function call<T>(cmd: string, input: Record<string, unknown> = {}): Promise<T> {
  try {
    return await invoke<T>("engine_call", { cmd, input });
  } catch (e) {
    const text = e instanceof Error ? e.message : String(e);
    const code = /^([a-z_]+):/.exec(text)?.[1] ?? "engine";
    throw new VaultError(code, text);
  }
}

export const vault = {
  status: () => call<VaultStatus>("vault.status"),
  create: (password: string) => call<{ account: string; secret_key: string }>("vault.create", { password }),
  unlock: (password: string, secretKey?: string) => call<VaultStatus>("vault.unlock", secretKey ? { password, secret_key: secretKey } : { password }),
  lock: () => call<VaultStatus>("vault.lock"),
  collections: async () => (await call<{ collections: Collection[] }>("vault.collections")).collections,
  addCollection: (name: string) => call<Collection>("vault.collection.add", { name }),
  list: async () => (await call<{ items: ItemSummary[] }>("vault.list")).items,
  reveal: async (id: string, field: string) => (await call<{ value: string }>("vault.reveal", { id, field })).value,
  save: (draft: ItemDraft) => call<ItemSummary>("vault.save", { ...draft }),
  remove: (id: string) => call<{ deleted: boolean }>("vault.delete", { id }),
  generate: async (length = 24) => (await call<{ value: string }>("vault.generate", { length })).value,
};
