// The JS <-> WebAssembly boundary. Imported by the crypto worker only: the UI thread never loads the wasm package.
//
// `rp-wasm` is the wasm-bindgen package of the Rust vault core (rightkit-password-vault compiled to wasm32). The core
// does every cryptographic operation and holds every key in wasm linear memory. This file converts between the
// package's JSON/bytes surface and the typed adapter below, validates what comes back, and enforces the memory ceiling.
import init, { VaultCore, abi_version, generate_password, kdf_capacity_kib, vault_open_with_prf } from "rp-wasm";
import {
  KDF_BOUNDS,
  type ItemDraft,
  type ItemSummary,
  type KdfParams,
  type PasswordOptions,
  type PersistDelta,
  type PersistedVault,
} from "./types";

/** The package and this file must agree on the boundary. Bumped with any change to pkg.d.ts. */
export const WASM_ABI_VERSION = 1;

/**
 * Ceiling on the wasm heap, in bytes. The Argon2id working set at the recommended cost is 64 MiB; the rest is the vault.
 * The package is linked with a matching maximum memory (README), so a runaway allocation traps instead of growing.
 */
export const WASM_HEAP_CEILING_BYTES = 256 * 1024 * 1024;

/** The most revisions a worker opens. A larger vault is refused rather than half-loaded. */
export const MAX_REVISIONS = 50_000;

export type CoreErrorCode =
  | "unlock_failed" | "secret_key_needed" | "stale_prf" | "kdf_out_of_range" | "kdf_unsupported" | "format"
  | "locked" | "unknown" | "invalid" | "conflict" | "memory" | "abi" | "internal";

export class CoreError extends Error {
  constructor(readonly code: CoreErrorCode, message: string) {
    super(message);
    this.name = "CoreError";
  }
}

export interface SaveResult { readonly item: ItemSummary; readonly delta: PersistDelta }
export interface RemoveResult { readonly delta: PersistDelta }
export interface CreateResult { readonly kit: string; readonly persisted: PersistedVault }

/**
 * The typed adapter every consumer of the vault core uses. One instance is one unlocked vault. It is created in the
 * worker, never leaves it, and `dispose()` frees the wasm instance, which zeroes the keys.
 */
export interface VaultCoreAdapter {
  list(): ItemSummary[];
  get(itemId: string): ItemSummary;
  /** One secret field of one item. The only call that returns a secret value. */
  reveal(itemId: string, field: string): string;
  /** The current one-time code of an item and the seconds it stays valid. */
  totp(itemId: string, nowSeconds: number): { code: string; validForSeconds: number };
  save(draft: ItemDraft, nowSeconds: number): SaveResult;
  remove(itemId: string, nowSeconds: number): RemoveResult;
  collections(): { id: string; name: string; items: number }[];
  importRevision(bytes: Uint8Array, nowSeconds: number): { outcome: "attached" | "detached" | "already_known"; delta: PersistDelta };
  exportRevision(itemId: string, revisionId: string): Uint8Array;
  heapBytes(): number;
  dispose(): void;
}

let ready: Promise<void> | undefined;

/** Load and instantiate the module once per worker, and check the boundary version. */
export function loadWasm(): Promise<void> {
  ready ??= (async () => {
    await init();
    if (abi_version() !== WASM_ABI_VERSION) throw new CoreError("abi", "The vault core and this web build do not match.");
  })();
  return ready;
}

/**
 * Whether the browser can run the recorded Argon2id cost. If not, refuse. The cost is never lowered to fit: a vault
 * made on a desktop with a larger memory cost must be opened on a device that can pay it, or by another client.
 */
export function assertKdfSupported(params: KdfParams): void {
  const inRange =
    params.memoryKib >= KDF_BOUNDS.minMemoryKib && params.memoryKib <= KDF_BOUNDS.maxMemoryKib &&
    params.iterations >= KDF_BOUNDS.minIterations && params.iterations <= KDF_BOUNDS.maxIterations &&
    params.lanes >= KDF_BOUNDS.minLanes && params.lanes <= KDF_BOUNDS.maxLanes;
  if (!inRange) throw new CoreError("kdf_out_of_range", "This vault asks for key derivation settings outside the supported range.");
  if (params.memoryKib > kdf_capacity_kib()) {
    throw new CoreError("kdf_unsupported", "This browser cannot allocate the memory this vault's key derivation needs. Use another browser or device.");
  }
}

// JSON has no byte type: the core writes every `bytes` field as base64 text and reads base64 back.
const b64 = (u: Uint8Array): string => {
  let s = "";
  for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode(...u.subarray(i, i + 0x8000));
  return btoa(s);
};
const unb64 = (t: string): Uint8Array => Uint8Array.from(atob(t), (c) => c.charCodeAt(0));
const toCore = (value: unknown): string => JSON.stringify(value, (_k, v) => (v instanceof Uint8Array ? b64(v) : v));

function parse<T>(json: string): T {
  try {
    return JSON.parse(json, (k, v) => (k === "bytes" && typeof v === "string" ? unb64(v) : v)) as T;
  } catch {
    throw new CoreError("internal", "The vault core returned something unreadable.");
  }
}

function coded(error: unknown): never {
  if (error instanceof CoreError) throw error;
  // wasm-bindgen errors from the core arrive as `code: message`; a trap or out-of-memory arrives as a RuntimeError.
  const text = error instanceof Error ? error.message : String(error);
  if (error instanceof WebAssembly.RuntimeError || /memory/i.test(text)) throw new CoreError("memory", "The browser ran out of memory for the vault.");
  const match = /^([a-z_]+):\s*(.*)$/s.exec(text);
  const code = match?.[1] as CoreErrorCode | undefined;
  throw new CoreError(code ?? "internal", code ? (match?.[2] ?? "") : "The vault core refused the request.");
}

function guard<T>(core: VaultCore, work: () => T): T {
  try {
    const out = work();
    if (core.heapBytes() > WASM_HEAP_CEILING_BYTES) throw new CoreError("memory", "The vault is larger than this browser build will hold.");
    return out;
  } catch (error) {
    return coded(error);
  }
}

function wrap(core: VaultCore): VaultCoreAdapter {
  return {
    list: () => guard(core, () => parse<ItemSummary[]>(core.list())),
    get: (id) => guard(core, () => parse<ItemSummary>(core.get(id))),
    reveal: (id, field) => guard(core, () => core.reveal(id, field)),
    totp: (id, now) => guard(core, () => parse<{ code: string; validForSeconds: number }>(core.totp(id, now))),
    save: (draft, now) => guard(core, () => parse<SaveResult>(core.save(toCore(draft), now))),
    remove: (id, now) => guard(core, () => parse<RemoveResult>(core.remove(id, now))),
    collections: () => guard(core, () => parse<{ id: string; name: string; items: number }[]>(core.collections())),
    importRevision: (bytes, now) => guard(core, () => parse<{ outcome: "attached" | "detached" | "already_known"; delta: PersistDelta }>(core.importRevision(bytes, now))),
    exportRevision: (item, revision) => guard(core, () => core.exportRevision(item, revision)),
    heapBytes: () => core.heapBytes(),
    dispose: () => core.free(),
  };
}

function checkSize(persisted: PersistedVault): void {
  if (persisted.revisions.length > MAX_REVISIONS) throw new CoreError("memory", "This vault has more records than the web client will open.");
}

/** Create a vault under the recommended or a stronger cost. The Secret Key kit string is returned once. */
export async function createVault(password: string, kdf: KdfParams, deviceId: string, nowSeconds: number): Promise<{ adapter: VaultCoreAdapter; result: CreateResult }> {
  await loadWasm();
  try {
    assertKdfSupported(kdf);
    const made = VaultCore.create(password, JSON.stringify(kdf), deviceId, nowSeconds);
    return { adapter: wrap(made.core), result: parse<CreateResult>(made.resultJson) };
  } catch (error) {
    return coded(error);
  }
}

/** Open a vault. `secretKeyKit` is required on a browser that has never held this vault's Secret Key. */
export async function openVault(persisted: PersistedVault, password: string, secretKeyKit: string | undefined): Promise<VaultCoreAdapter> {
  await loadWasm();
  try {
    checkSize(persisted);
    assertKdfSupported(persisted.meta.kdf);
    return wrap(VaultCore.open(toCore(persisted), password, secretKeyKit));
  } catch (error) {
    return coded(error);
  }
}

/** Open a vault using a WebAuthn PRF output (32 bytes, zeroed on every path). */
export async function openVaultWithPrf(
  persisted: PersistedVault,
  prfOutput: Uint8Array,
  contextJson: string,
  kdfSaltHex: string,
  envelopeJson: string,
): Promise<VaultCoreAdapter> {
  await loadWasm();
  try {
    if (prfOutput.length !== 32) throw new CoreError("invalid", "The passkey unlock output was not valid.");
    checkSize(persisted);
    return wrap(vault_open_with_prf(toCore(persisted), prfOutput, contextJson, kdfSaltHex, envelopeJson));
  } catch (error) {
    return coded(error);
  } finally {
    prfOutput.fill(0);
  }
}

/** Generate a password. Needs no unlocked vault. */
export async function generatePassword(options: PasswordOptions): Promise<string> {
  await loadWasm();
  try {
    return generate_password(JSON.stringify(options));
  } catch (error) {
    return coded(error);
  }
}
