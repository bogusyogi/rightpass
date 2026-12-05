// Type surface of the generated wasm-bindgen package ("rp-wasm" aliases web/pkg/rp_wasm.js, see vite.config.ts and the
// README). The generated package ships its own .d.ts; this declaration lets the web source type-check against the
// boundary in wasm.ts before and after the package exists. Strings cross the boundary as JSON (camelCase keys), bytes
// as Uint8Array. Key material never crosses it: the core keeps keys in wasm linear memory and zeroes them on free().
declare module "rp-wasm" {
  /** Compile and instantiate the module. `input` is the .wasm URL, bytes or a compiled WebAssembly.Module. */
  export default function init(input?: { module_or_path: URL | string | BufferSource | WebAssembly.Module }): Promise<{ memory: WebAssembly.Memory }>;

  export function abi_version(): number;
  /** The Argon2id memory this build can allocate, in KiB. Used to refuse an unlock that cannot run at the recorded cost. */
  export function kdf_capacity_kib(): number;
  export function generate_password(optionsJson: string): string;

  export class VaultCore {
    private constructor();
    /** New vault. Returns `{ kit, persisted }` as JSON: the Secret Key kit string (shown once) and the PersistedVault. */
    static create(password: string, kdfJson: string, deviceId: string, nowSeconds: number): { core: VaultCore; resultJson: string };
    /** Open a vault. Throws a coded error ("unlock_failed", "secret_key_needed", "kdf_out_of_range", "format"). */
    static open(persistedJson: string, password: string, secretKeyKit: string | undefined): VaultCore;
    list(): string;
    get(itemId: string): string;
    reveal(itemId: string, field: string): string;
    totp(itemId: string, nowSeconds: number): string;
    save(draftJson: string, nowSeconds: number): string;
    remove(itemId: string, nowSeconds: number): string;
    collections(): string;
    importRevision(bytes: Uint8Array, nowSeconds: number): string;
    exportRevision(itemId: string, revisionId: string): Uint8Array;
    heapBytes(): number;
    free(): void;
  }
}
