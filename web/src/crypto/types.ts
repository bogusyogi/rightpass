// The vault's record format as the browser sees it. Every rule here mirrors rightkit-password-vault (format /2); the
// Rust core compiled to WebAssembly is the only implementation of the cryptography. This file names constants and
// shapes so the TypeScript side can validate input and storage, and so a mismatch with the core is caught by the
// cross-target vectors (W3-06), never by editing a value here.

/** Vault file format written by the core. `open` in the core also reads `/1` and migrates it in memory. */
export const VAULT_FORMAT = "rightkit-password-vault/2";
export const VAULT_FORMAT_LEGACY = "rightkit-password-vault/1";

/** Domain string at the head of every /2 revision AAD. */
export const REVISION_AAD_DOMAIN = "rightkit-password-vault/2 revision";

/** AAD purposes. An envelope sealed for one purpose never opens for another. */
export type AadPurpose = "root-key" | "collection-key" | "collection-name" | "item-key" | "item-body";

/**
 * The authenticated-data tuple of a /2 revision envelope, in encoding order. Each string is length-prefixed (u32 BE)
 * and the epoch is a u64 BE after the strings. No counter is bound. The core builds and checks it; the browser only
 * ever passes the ids that name the slot.
 *   domain, vault id (the account id), purpose, collection id, item id, revision id (`rev_` + 32 hex), epoch
 */
export interface RevisionAad {
  readonly domain: typeof REVISION_AAD_DOMAIN;
  readonly vaultId: string;
  readonly purpose: "item-key" | "item-body";
  readonly collectionId: string;
  readonly itemId: string;
  readonly revisionId: string;
  readonly epoch: number;
}

/** Argon2id cost. The bounds are the core's `KdfParams::validate`; a record outside them is refused, never clamped. */
export interface KdfParams { readonly memoryKib: number; readonly iterations: number; readonly lanes: number }
export const KDF_BOUNDS = { minMemoryKib: 19 * 1024, maxMemoryKib: 1024 * 1024, minIterations: 2, maxIterations: 16, minLanes: 1, maxLanes: 16 } as const;
/** `KdfParams::recommended()`: 64 MiB, 3 passes, 4 lanes. */
export const KDF_RECOMMENDED: KdfParams = { memoryKib: 64 * 1024, iterations: 3, lanes: 4 };

/** Key derivation: Argon2id(password, salt) then HKDF-SHA256(salt = Secret Key, info = label + 0x00 + account id). */
export const KEY_DERIVATION = {
  argon2: { algorithm: "argon2id", version: 0x13, outputBytes: 32, saltBytes: 16 },
  hkdf: { hash: "SHA-256", accountUnlockKeyInfo: "rightkit-password-vault/1 account-unlock-key", outputBytes: 32 },
} as const;

/** XChaCha20-Poly1305 envelope: 24-byte random nonce, ciphertext plus 16-byte tag. Hex-encoded in the vault file. */
export const ENVELOPE = { cipher: "xchacha20-poly1305", nonceBytes: 24, tagBytes: 16 } as const;
export interface Envelope { readonly n: string; readonly c: string }

/** Secret Key kit form: `RK1-` then Crockford base32 in groups of five (52 symbols). */
export const SECRET_KEY_KIT = /^RK1(?:-?[0-9A-HJKMNP-TV-Z]{5}){10}-?[0-9A-HJKMNP-TV-Z]{2}$/i;

// ---------------------------------------------------------------------------------------------------------------
// What the UI may see. Titles, user names and origins are not secret fields in the vault's own model; secret values
// are only returned by `reveal`.
// ---------------------------------------------------------------------------------------------------------------

export type ItemKind = "login" | "passkey" | "api_credential" | "ssh_key" | "card" | "note" | "identity";
export const ITEM_KINDS: readonly ItemKind[] = ["login", "passkey", "api_credential", "ssh_key", "card", "note", "identity"];

export interface ItemSummary {
  readonly id: string;
  readonly collection: string;
  readonly kind: ItemKind;
  readonly title: string;
  readonly username: string | null;
  readonly origins: readonly string[];
  readonly fields: Readonly<Record<string, string>>;
  readonly secretFields: readonly string[];
  readonly revision: string;
  readonly updatedAt: number;
}

export interface ItemDraft {
  readonly id?: string;
  readonly collection: string;
  readonly kind: ItemKind;
  readonly title: string;
  readonly username?: string;
  readonly origins: readonly string[];
  readonly fields: Readonly<Record<string, string>>;
  /** The complete secret set of the item. The core replaces the stored set with it. */
  readonly secrets: Readonly<Record<string, string>>;
}

/** One search hit: an id plus the few non-secret fields a list row shows. */
export interface SearchHit { readonly id: string; readonly kind: ItemKind; readonly title: string; readonly username: string | null; readonly origin: string | null }

export interface PasswordOptions { readonly length?: number; readonly lower?: boolean; readonly upper?: boolean; readonly digits?: boolean; readonly symbols?: boolean }

// ---------------------------------------------------------------------------------------------------------------
// Ciphertext at rest (what storage may hold). Nothing in these types is plaintext.
// ---------------------------------------------------------------------------------------------------------------

/** Public vault header: ids, KDF parameters, the salt and the root key wrapped under the Account Unlock Key. */
export interface VaultMeta {
  readonly format: string;
  readonly vaultId: string;
  readonly kdf: KdfParams;
  readonly saltHex: string;
  readonly rootKey: Envelope;
  readonly deviceId: string;
}

/** A collection: opaque id, the collection key wrapped under the root key (current and retired epochs), the name sealed. */
export interface StoredCollection {
  readonly id: string;
  readonly epoch: number;
  readonly key: Envelope;
  readonly oldKeys: readonly { readonly epoch: number; readonly key: Envelope }[];
  readonly name: Envelope;
}

/** One revision as the core's `RevisionEnvelope::to_bytes` produces it: the sync operation's ciphertext, opaque here. */
export interface StoredRevision {
  readonly revisionId: string;
  readonly itemId: string;
  readonly collectionId: string;
  readonly epoch: number;
  readonly tombstone: boolean;
  /** Vault revision ids of the parents. Ids only, as in the core's envelope. */
  readonly parents: readonly string[];
  readonly bytes: Uint8Array;
}

/** A change waiting for the sync worker: the same ciphertext, plus how many times it was tried. */
export interface PendingOp {
  readonly opId: string;
  readonly revisionId: string;
  readonly attempts: number;
  readonly createdAt: number;
}

export interface SyncCursor { readonly scope: string; readonly cursor: string }

/** Everything the core needs to open a vault, read from storage by the worker. */
export interface PersistedVault {
  readonly meta: VaultMeta;
  readonly collections: readonly StoredCollection[];
  readonly revisions: readonly StoredRevision[];
}

/** What a core operation changed, to be written in one transaction. */
export interface PersistDelta {
  readonly meta?: VaultMeta;
  readonly putCollections: readonly StoredCollection[];
  readonly putRevisions: readonly StoredRevision[];
  readonly deleteRevisionIds: readonly string[];
  readonly enqueue: readonly PendingOp[];
}
