// IndexedDB store of ciphertext only. It is opened by the crypto worker, not by the UI thread.
//
// What may be stored (03_Web_Vault.md section 4): the vault header with the wrapped root key, collection records with
// wrapped keys and sealed names, revision envelopes, pending operations, sync cursors, and opaque ids. Never a title, a
// user name, a secret, a search index, a Secret Key or a password. Every write goes through a shape check that accepts
// only the fields named here, so a plaintext field added by mistake is refused at the door.
import type { PendingOp, PersistDelta, PersistedVault, StoredCollection, StoredRevision, SyncCursor, VaultMeta } from "../crypto/types";

export const DB_NAME = "rightpass-ciphertext";
export const DB_VERSION = 1;

const META = "meta";
const COLLECTIONS = "collections";
const REVISIONS = "revisions";
const PENDING = "pending";
const CURSORS = "cursors";
const META_KEY = "vault";

/** Per-record ceilings. A record above them is not written and not read. */
const MAX_ENVELOPE_BYTES = 1024 * 1024;
const MAX_ID_CHARS = 128;
const MAX_PARENTS = 64;

export class StoreError extends Error {
  constructor(readonly code: "unavailable" | "invalid" | "blocked", message: string) {
    super(message);
    this.name = "StoreError";
  }
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const isId = (v: unknown): v is string => typeof v === "string" && v.length > 0 && v.length <= MAX_ID_CHARS && /^[A-Za-z0-9_.:-]+$/.test(v);
const isHex = (v: unknown): v is string => typeof v === "string" && v.length <= MAX_ENVELOPE_BYTES * 2 && /^(?:[0-9a-f]{2})*$/i.test(v);
const hasOnly = (v: Record<string, unknown>, keys: readonly string[]) => Object.keys(v).every((k) => keys.includes(k));

function isEnvelope(v: unknown): boolean {
  return isRecord(v) && hasOnly(v, ["n", "c"]) && isHex(v["n"]) && isHex(v["c"]);
}

function isKdf(v: unknown): boolean {
  return isRecord(v) && hasOnly(v, ["memoryKib", "iterations", "lanes"]) && ["memoryKib", "iterations", "lanes"].every((k) => Number.isSafeInteger(v[k]));
}

export function isVaultMeta(v: unknown): v is VaultMeta {
  return isRecord(v) && hasOnly(v, ["format", "vaultId", "kdf", "saltHex", "rootKey", "deviceId"]) &&
    typeof v["format"] === "string" && isId(v["vaultId"]) && isId(v["deviceId"]) && isKdf(v["kdf"]) && isHex(v["saltHex"]) && isEnvelope(v["rootKey"]);
}

export function isStoredCollection(v: unknown): v is StoredCollection {
  return isRecord(v) && hasOnly(v, ["id", "epoch", "key", "oldKeys", "name"]) && isId(v["id"]) && Number.isSafeInteger(v["epoch"]) && isEnvelope(v["key"]) && isEnvelope(v["name"]) &&
    Array.isArray(v["oldKeys"]) && v["oldKeys"].length <= 4096 && v["oldKeys"].every((o) => isRecord(o) && hasOnly(o, ["epoch", "key"]) && Number.isSafeInteger(o["epoch"]) && isEnvelope(o["key"]));
}

export function isStoredRevision(v: unknown): v is StoredRevision {
  return isRecord(v) && hasOnly(v, ["revisionId", "itemId", "collectionId", "epoch", "tombstone", "parents", "bytes"]) &&
    isId(v["revisionId"]) && isId(v["itemId"]) && isId(v["collectionId"]) && Number.isSafeInteger(v["epoch"]) && typeof v["tombstone"] === "boolean" &&
    Array.isArray(v["parents"]) && v["parents"].length <= MAX_PARENTS && v["parents"].every(isId) &&
    v["bytes"] instanceof Uint8Array && v["bytes"].byteLength <= MAX_ENVELOPE_BYTES;
}

export function isPendingOp(v: unknown): v is PendingOp {
  return isRecord(v) && hasOnly(v, ["opId", "revisionId", "attempts", "createdAt"]) && isId(v["opId"]) && isId(v["revisionId"]) && Number.isSafeInteger(v["attempts"]) && Number.isSafeInteger(v["createdAt"]);
}

function isCursor(v: unknown): v is SyncCursor {
  return isRecord(v) && hasOnly(v, ["scope", "cursor"]) && isId(v["scope"]) && typeof v["cursor"] === "string" && v["cursor"].length <= 512;
}

function check<T>(value: unknown, guard: (v: unknown) => v is T, what: string): T {
  if (!guard(value)) throw new StoreError("invalid", `Refused to store or read a ${what} that is not ciphertext-only.`);
  return value;
}

const request = <T>(r: IDBRequest<T>): Promise<T> =>
  new Promise((resolve, reject) => {
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(new StoreError("unavailable", "The browser storage failed."));
  });

const finished = (tx: IDBTransaction): Promise<void> =>
  new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(new StoreError("unavailable", "The browser storage failed."));
    tx.onabort = () => reject(new StoreError("unavailable", "The browser storage failed."));
  });

export class CiphertextStore {
  private constructor(private readonly db: IDBDatabase) {}

  static open(factory: IDBFactory = indexedDB): Promise<CiphertextStore> {
    return new Promise((resolve, reject) => {
      const open = factory.open(DB_NAME, DB_VERSION);
      open.onupgradeneeded = () => {
        const db = open.result;
        db.createObjectStore(META);
        db.createObjectStore(COLLECTIONS, { keyPath: "id" });
        const revisions = db.createObjectStore(REVISIONS, { keyPath: "revisionId" });
        revisions.createIndex("byItem", "itemId");
        db.createObjectStore(PENDING, { keyPath: "opId" });
        db.createObjectStore(CURSORS, { keyPath: "scope" });
      };
      open.onsuccess = () => resolve(new CiphertextStore(open.result));
      open.onerror = () => reject(new StoreError("unavailable", "Browser storage is not available (private mode or blocked)."));
      open.onblocked = () => reject(new StoreError("blocked", "Close the other RightPass tabs and try again."));
    });
  }

  close(): void {
    this.db.close();
  }

  /** The vault header, or undefined on a browser that has none (enroll or recover; never recreate silently). */
  async readMeta(): Promise<VaultMeta | undefined> {
    const tx = this.db.transaction(META, "readonly");
    const value = await request(tx.objectStore(META).get(META_KEY));
    return value === undefined ? undefined : check(value, isVaultMeta, "vault header");
  }

  /** The whole stored vault, for the core to open. Undefined when there is no header. */
  async readVault(): Promise<PersistedVault | undefined> {
    const tx = this.db.transaction([META, COLLECTIONS, REVISIONS], "readonly");
    const metaValue = await request(tx.objectStore(META).get(META_KEY));
    if (metaValue === undefined) return undefined;
    const collections = (await request(tx.objectStore(COLLECTIONS).getAll())) as unknown[];
    const revisions = (await request(tx.objectStore(REVISIONS).getAll())) as unknown[];
    return {
      meta: check(metaValue, isVaultMeta, "vault header"),
      collections: collections.map((c) => check(c, isStoredCollection, "collection record")),
      revisions: revisions.map((r) => check(r, isStoredRevision, "revision")),
    };
  }

  /** Apply what a core operation changed, all or nothing. Every record is shape-checked before the transaction opens. */
  async apply(delta: PersistDelta): Promise<void> {
    if (delta.meta) check(delta.meta, isVaultMeta, "vault header");
    delta.putCollections.forEach((c) => check(c, isStoredCollection, "collection record"));
    delta.putRevisions.forEach((r) => check(r, isStoredRevision, "revision"));
    delta.enqueue.forEach((p) => check(p, isPendingOp, "pending operation"));
    delta.deleteRevisionIds.forEach((id) => check(id, isId, "revision id"));

    const tx = this.db.transaction([META, COLLECTIONS, REVISIONS, PENDING], "readwrite");
    if (delta.meta) tx.objectStore(META).put(delta.meta, META_KEY);
    for (const c of delta.putCollections) tx.objectStore(COLLECTIONS).put(c);
    for (const r of delta.putRevisions) tx.objectStore(REVISIONS).put(r);
    for (const id of delta.deleteRevisionIds) tx.objectStore(REVISIONS).delete(id);
    for (const p of delta.enqueue) tx.objectStore(PENDING).put(p);
    await finished(tx);
  }

  async pending(): Promise<PendingOp[]> {
    const rows = (await request(this.db.transaction(PENDING, "readonly").objectStore(PENDING).getAll())) as unknown[];
    return rows.map((p) => check(p, isPendingOp, "pending operation"));
  }

  async revision(revisionId: string): Promise<StoredRevision | undefined> {
    const value = await request(this.db.transaction(REVISIONS, "readonly").objectStore(REVISIONS).get(revisionId));
    return value === undefined ? undefined : check(value, isStoredRevision, "revision");
  }

  async acknowledge(opIds: readonly string[], cursor?: SyncCursor): Promise<void> {
    if (cursor) check(cursor, isCursor, "sync cursor");
    const tx = this.db.transaction([PENDING, CURSORS], "readwrite");
    for (const id of opIds) tx.objectStore(PENDING).delete(id);
    if (cursor) tx.objectStore(CURSORS).put(cursor);
    await finished(tx);
  }

  async cursor(scope: string): Promise<SyncCursor | undefined> {
    const value = await request(this.db.transaction(CURSORS, "readonly").objectStore(CURSORS).get(scope));
    return value === undefined ? undefined : check(value, isCursor, "sync cursor");
  }

  /** Remove every record. For sign-out on a shared computer. */
  async wipe(): Promise<void> {
    const names = [META, COLLECTIONS, REVISIONS, PENDING, CURSORS];
    const tx = this.db.transaction(names, "readwrite");
    for (const name of names) tx.objectStore(name).clear();
    await finished(tx);
  }
}
