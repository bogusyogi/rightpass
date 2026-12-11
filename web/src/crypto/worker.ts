// The dedicated crypto and storage worker. It owns the unlocked vault core (and so the keys), the IndexedDB store and
// the decrypted search index. The UI thread talks to it only through protocol.ts. Locking is done by the UI terminating
// this worker; `lock` below also disposes the core first so a polite lock zeroes the keys before the thread dies.
import { LIMITS, type CommandMap, type CommandName, type SyncOutcome, type WorkerReply, type WorkerRequest, type WorkerStatus } from "./protocol";
import { KDF_RECOMMENDED, VAULT_FORMAT, type ItemSummary, type PersistDelta, type SearchHit } from "./types";
import { CoreError, createVault, generatePassword, openVault, openVaultWithPrf, type VaultCoreAdapter } from "./wasm";
import { CiphertextStore, StoreError } from "../storage/store";
import { withEnrollStore } from "../enroll/store";
import { prfContextOf } from "../enroll/types";

interface WorkerScope {
  postMessage(message: unknown): void;
  addEventListener(type: "message", listener: (event: MessageEvent<unknown>) => void): void;
}
const scope = self as unknown as WorkerScope;

interface IndexRow { readonly hit: SearchHit; readonly haystack: string }

let store: CiphertextStore | undefined;
let core: VaultCoreAdapter | undefined;
let account: string | undefined;
let index: IndexRow[] = [];

const nowSeconds = () => Math.floor(Date.now() / 1000);

async function theStore(): Promise<CiphertextStore> {
  store ??= await CiphertextStore.open();
  return store;
}

function requireCore(): VaultCoreAdapter {
  if (!core) throw new CoreError("locked", "The vault is locked.");
  return core;
}

function bounded(text: string, max: number, what: string): string {
  if (text.length > max) throw new CoreError("invalid", `${what} is too long.`);
  return text;
}

/** Drop the keys and every decrypted structure. Safe to call twice. */
function dropSession(): void {
  index = [];
  account = undefined;
  const live = core;
  core = undefined;
  try { live?.dispose(); } catch { /* the thread is about to be terminated; nothing here may block the lock */ }
}

function rebuildIndex(adapter: VaultCoreAdapter): void {
  const items = adapter.list();
  if (items.length > LIMITS.indexedItems) throw new CoreError("memory", "This vault has more items than the web client will search.");
  index = items.map(rowOf);
}

function rowOf(item: ItemSummary): IndexRow {
  const origin = item.origins[0] ?? null;
  return {
    hit: { id: item.id, kind: item.kind, title: item.title.slice(0, LIMITS.titleChars), username: item.username, origin },
    haystack: [item.title, item.username ?? "", ...item.origins].join("\n").toLowerCase(),
  };
}

function search(query: string, limit: number): SearchHit[] {
  const terms = bounded(query, LIMITS.queryChars, "The search").toLowerCase().split(/\s+/).filter((t) => t !== "");
  const cap = Math.min(Math.max(1, limit), LIMITS.searchHits);
  const hits: SearchHit[] = [];
  for (const row of index) {
    if (terms.every((t) => row.haystack.includes(t))) {
      hits.push(row.hit);
      if (hits.length >= cap) break;
    }
  }
  return hits.sort((a, b) => a.title.localeCompare(b.title));
}

/** Persist before the UI hears success. If storage fails the session is dropped: memory and disk must not diverge. */
async function persist(delta: PersistDelta): Promise<void> {
  try {
    await (await theStore()).apply(delta);
  } catch (error) {
    dropSession();
    throw error;
  }
}

const status = async (): Promise<WorkerStatus> => {
  const meta = await (await theStore()).readMeta();
  return { hasVault: meta !== undefined, unlocked: core !== undefined, ...(account ? { account } : {}) };
};

type Handlers = { [C in CommandName]: (params: CommandMap[C]["params"]) => Promise<CommandMap[C]["result"]> };

const handlers: Handlers = {
  status,

  async enroll({ password }) {
    if (core) throw new CoreError("invalid", "A vault is already open.");
    bounded(password, LIMITS.passwordChars, "The password");
    if (password.length === 0) throw new CoreError("invalid", "Choose a password.");
    const db = await theStore();
    // Never recreate an account silently: a browser that already holds a vault must unlock or recover it.
    if ((await db.readMeta()) !== undefined) throw new CoreError("invalid", "This browser already holds a vault.");
    const deviceId = `dev_${crypto.randomUUID().replaceAll("-", "")}`;
    const made = await createVault(password, KDF_RECOMMENDED, deviceId, nowSeconds());
    try {
      if (made.result.persisted.meta.format !== VAULT_FORMAT) throw new CoreError("format", "The vault core wrote an unexpected format.");
      await db.apply({ meta: made.result.persisted.meta, putCollections: made.result.persisted.collections, putRevisions: made.result.persisted.revisions, deleteRevisionIds: [], enqueue: [] });
      core = made.adapter;
      account = made.result.persisted.meta.vaultId;
      rebuildIndex(core);
    } catch (error) {
      made.adapter.dispose();
      dropSession();
      throw error;
    }
    return { account: made.result.persisted.meta.vaultId, kit: made.result.kit };
  },

  async unlock({ password, secretKey }) {
    if (core) return status();
    bounded(password, LIMITS.passwordChars, "The password");
    const persisted = await (await theStore()).readVault();
    if (!persisted) throw new CoreError("invalid", "This browser holds no vault. Enroll, pair or recover first.");
    const adapter = await openVault(persisted, password, secretKey?.trim() || undefined);
    if (core) { adapter.dispose(); return status(); }
    try {
      rebuildIndex(adapter);
    } catch (error) {
      adapter.dispose();
      throw error;
    }
    core = adapter;
    account = persisted.meta.vaultId;
    return status();
  },

  async unlock_prf({ output }) {
    try {
      if (core) return status();
      if (!(output instanceof Uint8Array) || output.length !== 32) {
        throw new CoreError("invalid", "The passkey unlock output was not valid.");
      }
      const persisted = await (await theStore()).readVault();
      if (!persisted) throw new CoreError("invalid", "This browser holds no vault. Enroll, pair or recover first.");
      const prf = await withEnrollStore((s) => s.readPrf());
      if (!prf || prf.account !== persisted.meta.vaultId) {
        throw new CoreError("stale_prf", "No matching passkey unlock record exists for this vault.");
      }
      const contextJson = prfContextOf(prf.account, prf.deviceId, prf.credentialId, "vault");
      const adapter = await openVaultWithPrf(persisted, output, contextJson, prf.kdfSalt, JSON.stringify(prf.envelope));
      if (core) { adapter.dispose(); return status(); }
      try {
        rebuildIndex(adapter);
      } catch (error) {
        adapter.dispose();
        throw error;
      }
      core = adapter;
      account = persisted.meta.vaultId;
      return status();
    } finally {
      if (output instanceof Uint8Array) output.fill(0);
    }
  },

  async lock() {
    dropSession();
    return status();
  },

  async query_metadata({ query, limit }) {
    requireCore();
    return search(query, limit ?? LIMITS.searchHits);
  },

  async get_item({ id }) {
    return requireCore().get(id);
  },

  async collections() {
    return requireCore().collections();
  },

  async save_item({ draft, keepSecrets }) {
    const adapter = requireCore();
    bounded(draft.title, LIMITS.titleChars, "The title");
    for (const value of Object.values(draft.secrets)) bounded(value, LIMITS.secretChars, "A secret");
    // The core replaces an item's whole secret set on save, so carried-over secrets are read here, inside the worker.
    const secrets: Record<string, string> = { ...draft.secrets };
    if (draft.id !== undefined) {
      for (const name of keepSecrets ?? []) {
        if (!(name in secrets)) secrets[name] = adapter.reveal(draft.id, name);
      }
    }
    const saved = adapter.save({ ...draft, secrets }, nowSeconds());
    await persist(saved.delta);
    rebuildIndex(adapter);
    return saved.item;
  },

  async delete_item({ id }) {
    const adapter = requireCore();
    const removed = adapter.remove(id, nowSeconds());
    await persist(removed.delta);
    rebuildIndex(adapter);
    return { deleted: true };
  },

  async prepare_reveal({ id, field }) {
    return { value: requireCore().reveal(id, field) };
  },

  async totp({ id }) {
    return requireCore().totp(id, nowSeconds());
  },

  async generate({ options }) {
    return { value: await generatePassword(options) };
  },

  // The sync transport (W3-03 client, W3-02 worker) is not wired in this slice. The cursor and pending-op stores it
  // will use already exist in storage/store.ts. Reporting this honestly keeps the UI from claiming a sync that did not run.
  async sync_pull(): Promise<SyncOutcome> {
    requireCore();
    return { status: "not_configured" };
  },
  async sync_push(): Promise<SyncOutcome> {
    requireCore();
    return { status: "not_configured" };
  },
};

function describe(error: unknown): { code: string; message: string } {
  if (error instanceof CoreError || error instanceof StoreError) return { code: error.code, message: error.message };
  // Never forward an arbitrary message: it could carry vault content.
  return { code: "internal", message: "The vault worker could not complete that." };
}

scope.addEventListener("message", (event) => {
  const request = event.data as WorkerRequest;
  if (typeof request !== "object" || request === null || typeof request.seq !== "number" || !Object.hasOwn(handlers, request.command)) return;
  const run = handlers[request.command] as (params: unknown) => Promise<unknown>;
  void run(request.params ?? {}).then(
    (result) => scope.postMessage({ seq: request.seq, ok: true, result } satisfies WorkerReply),
    (error: unknown) => scope.postMessage({ seq: request.seq, ok: false, ...describe(error) } satisfies WorkerReply),
  );
});

scope.postMessage({ ready: true });
