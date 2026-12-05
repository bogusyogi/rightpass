// IndexedDB for what W3-07 keeps beside the vault: this browser's sealed device keys and roster pin, the PRF record and
// the revocation marker. Separate database from the vault's (crypto/../storage/store.ts is not edited), opened by any
// worker. Same rule as the vault store: every record is shape-checked on the way in and out against an allowlist, so
// a plaintext field is refused. Nothing here is a key, a password, a Secret Key, a recovery code or a PRF output.
import { CiphertextStore } from "../storage/store";
import { b64url, isHexOf, isName, type DeviceRecord, type PrfRecord, type RevokedMarker, type RosterPin, type SealedEnvelope } from "./types";

export const ENROLL_DB = "rightpass-enroll";
const DEVICE = "device";
const PRF = "prf";
const STATE = "state";
const KEY = "this";
const REVOKED = "revoked";

export class EnrollStoreError extends Error {
  constructor(readonly code: "unavailable" | "invalid" | "blocked", message: string) {
    super(message);
    this.name = "EnrollStoreError";
  }
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const hasOnly = (v: Record<string, unknown>, keys: readonly string[]) => Object.keys(v).every((k) => keys.includes(k));
const isUint = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0;
const isHex = (v: unknown): v is string => typeof v === "string" && v.length <= 2 * 1024 * 1024 && /^(?:[0-9a-f]{2})*$/i.test(v);
const isEnvelope = (v: unknown): v is SealedEnvelope => isRecord(v) && hasOnly(v, ["n", "c"]) && isHex(v["n"]) && isHex(v["c"]);
const isPin = (v: unknown): v is RosterPin => isRecord(v) && hasOnly(v, ["rootDevice", "rosterSeq", "rosterHash", "generation"]) && isName(v["rootDevice"]) && isUint(v["rosterSeq"]) && isHexOf(v["rosterHash"], 32) && isUint(v["generation"]);

export const isDeviceRecord = (v: unknown): v is DeviceRecord =>
  isRecord(v) && hasOnly(v, ["account", "deviceId", "keys", "pin", "enrolledAt"]) && isName(v["account"]) && isName(v["deviceId"]) && isEnvelope(v["keys"]) && isPin(v["pin"]) && isUint(v["enrolledAt"]);

export const isPrfRecord = (v: unknown): v is PrfRecord =>
  isRecord(v) && hasOnly(v, ["version", "account", "deviceId", "credentialId", "prfSalt", "kdfSalt", "envelope", "createdAt"]) && v["version"] === 1 &&
  isName(v["account"]) && isName(v["deviceId"]) && typeof v["credentialId"] === "string" && /^[A-Za-z0-9_-]{1,1024}$/.test(v["credentialId"]) &&
  isHexOf(v["prfSalt"], 32) && isHexOf(v["kdfSalt"], 32) && isEnvelope(v["envelope"]) && isUint(v["createdAt"]);

const isRevoked = (v: unknown): v is RevokedMarker =>
  isRecord(v) && hasOnly(v, ["at", "rosterSeq", "rosterHash", "account", "deviceId"]) && isUint(v["at"]) && isUint(v["rosterSeq"]) && isHexOf(v["rosterHash"], 32) && isName(v["account"]) && isName(v["deviceId"]);

function check<T>(value: unknown, guard: (v: unknown) => v is T, what: string): T {
  if (!guard(value)) throw new EnrollStoreError("invalid", `Refused to store or read a ${what} that is not ciphertext-only.`);
  return value;
}

const request = <T>(r: IDBRequest<T>): Promise<T> =>
  new Promise((resolve, reject) => { r.onsuccess = () => resolve(r.result); r.onerror = () => reject(new EnrollStoreError("unavailable", "The browser storage failed.")); });
const finished = (tx: IDBTransaction): Promise<void> =>
  new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(new EnrollStoreError("unavailable", "The browser storage failed."));
    tx.onabort = () => reject(new EnrollStoreError("unavailable", "The browser storage failed."));
  });

export class EnrollStore {
  private constructor(private readonly db: IDBDatabase) {}

  static open(factory: IDBFactory = indexedDB): Promise<EnrollStore> {
    return new Promise((resolve, reject) => {
      const open = factory.open(ENROLL_DB, 1);
      open.onupgradeneeded = () => { for (const name of [DEVICE, PRF, STATE]) open.result.createObjectStore(name); };
      open.onsuccess = () => resolve(new EnrollStore(open.result));
      open.onerror = () => reject(new EnrollStoreError("unavailable", "Browser storage is not available."));
      open.onblocked = () => reject(new EnrollStoreError("blocked", "Close the other RightPass tabs and try again."));
    });
  }

  close(): void { this.db.close(); }

  async readDevice(): Promise<DeviceRecord | undefined> {
    const v = await request(this.db.transaction(DEVICE, "readonly").objectStore(DEVICE).get(KEY));
    return v === undefined ? undefined : check(v, isDeviceRecord, "device record");
  }

  /** Write the device record. A pin never goes down: a lower roster position or generation than the stored one is refused. */
  async putDevice(record: DeviceRecord): Promise<void> {
    check(record, isDeviceRecord, "device record");
    const tx = this.db.transaction(DEVICE, "readwrite");
    const store = tx.objectStore(DEVICE);
    const current = (await request(store.get(KEY))) as unknown;
    if (current !== undefined) {
      const old = check(current, isDeviceRecord, "device record");
      if (old.account !== record.account || old.pin.rootDevice !== record.pin.rootDevice) { tx.abort(); throw new EnrollStoreError("invalid", "The device record names a different account or root."); }
      if (record.pin.rosterSeq < old.pin.rosterSeq || record.pin.generation < old.pin.generation) { tx.abort(); throw new EnrollStoreError("invalid", "A pin may not go backwards."); }
    }
    store.put(record, KEY);
    await finished(tx);
  }

  async readPrf(): Promise<PrfRecord | undefined> {
    const v = await request(this.db.transaction(PRF, "readonly").objectStore(PRF).get(KEY));
    return v === undefined ? undefined : check(v, isPrfRecord, "passkey record");
  }
  async putPrf(record: PrfRecord): Promise<void> {
    check(record, isPrfRecord, "passkey record");
    const tx = this.db.transaction(PRF, "readwrite");
    tx.objectStore(PRF).put(record, KEY);
    await finished(tx);
  }
  async deletePrf(): Promise<void> {
    const tx = this.db.transaction(PRF, "readwrite");
    tx.objectStore(PRF).delete(KEY);
    await finished(tx);
  }

  async readRevoked(): Promise<RevokedMarker | undefined> {
    const v = await request(this.db.transaction(STATE, "readonly").objectStore(STATE).get(REVOKED));
    return v === undefined ? undefined : check(v, isRevoked, "revocation marker");
  }

  /**
   * Revocation, in an order that survives a crash at any point: the marker is written FIRST and alone, then the keys, the
   * passkey record and the vault ciphertext are erased. If the erase is interrupted the marker is still there, the UI
   * refuses to unlock, and `finishRevocationWipe` runs again at the next start.
   */
  async markRevoked(marker: RevokedMarker): Promise<void> {
    check(marker, isRevoked, "revocation marker");
    const tx = this.db.transaction(STATE, "readwrite");
    tx.objectStore(STATE).put(marker, REVOKED);
    await finished(tx);
  }

  /** Only after the vault ciphertext is gone (finishRevocationWipe) and the person chose to set this browser up again. */
  async clearRevoked(): Promise<void> {
    const tx = this.db.transaction(STATE, "readwrite");
    tx.objectStore(STATE).delete(REVOKED);
    await finished(tx);
  }

  /** Erase device keys and the passkey record. The revocation marker is kept. */
  async eraseDeviceMaterial(): Promise<void> {
    const tx = this.db.transaction([DEVICE, PRF], "readwrite");
    tx.objectStore(DEVICE).clear();
    tx.objectStore(PRF).clear();
    await finished(tx);
  }
}

/** Run `work` against a short-lived handle. Workers open the store per use so a lock never leaves a handle behind. */
export async function withEnrollStore<T>(work: (store: EnrollStore) => Promise<T>): Promise<T> {
  const store = await EnrollStore.open();
  try { return await work(store); } finally { store.close(); }
}

/**
 * Complete a revocation wipe: marker first (already written by the caller or a previous run), then device material, then
 * the vault ciphertext. Safe to repeat. Returns when nothing of the vault is left in this browser.
 */
export async function finishRevocationWipe(): Promise<void> {
  const enroll = await EnrollStore.open();
  try {
    if ((await enroll.readRevoked()) === undefined) return;
    await enroll.eraseDeviceMaterial();
  } finally {
    enroll.close();
  }
  const vault = await CiphertextStore.open();
  try { await vault.wipe(); } finally { vault.close(); }
}

export const credentialIdText = (raw: ArrayBuffer): string => b64url(new Uint8Array(raw));
