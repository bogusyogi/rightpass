// W3-07 additions to the wasm surface of "rp-wasm" (the list for the rightkit-vault-wasm crate; no Rust is written here).
// It is a global script like pkg.d.ts, so the two `declare module "rp-wasm"` blocks merge. Classes cannot merge, so
// additions to VaultCore are an interface (instance methods only); anything static is a free function.
//
// Rules for every item below, enforced in Rust and not in TypeScript:
//  - Key material never crosses out. Seeds, the root key, the PRF-derived key and the recovery key stay in wasm memory.
//    The only secret that crosses IN is something a person typed or an authenticator produced (password, Secret Key,
//    recovery code, PRF output), and each is used once and zeroed by the call that took it.
//  - Errors are thrown as `code: message` with the codes in EnrollErrorCode (wasm-enroll.ts).
//  - JSON keys are camelCase; bytes are hex in JSON and Uint8Array across the call; `Envelope` is { n, c } hex.
declare module "rp-wasm" {
  // ------------------------------------------------------------------------------------------------------------
  // 1. Pairing, the browser as the NEW device. Mirrors rightkit-vault-sync `NewDeviceSession` (pairing.rs) and adds the
  //    bundle. Device keys (Ed25519 sign + X25519 enc) are generated inside `start` by the core RNG.
  // ------------------------------------------------------------------------------------------------------------
  export class PairingNew {
    private constructor();
    /** `requestJson` is a `PairingRequest` { account, signKey, encKey, commit }. Fails on an invalid account name. */
    static start(account: string): { session: PairingNew; requestJson: string };
    /** `offerJson` is a `PairingOffer` { approver, root, nonceApprover }. Returns `{ revealJson, code }`. One offer only. */
    receiveOffer(offerJson: string): string;
    /** Typed digits only, constant time, 3 wrong then the session is burned (`pair_burned`). Wrong: `pair_mismatch`. */
    confirmCode(typed: string): void;
    /** The device's own fingerprint for the approver's screen (device id derived from both public keys). */
    deviceId(): string;
    /**
     * Check the approver's draft Enroll entry against this session's own request and offer (NewDeviceSession::countersign)
     * and return the countersignature. Throws `pair_order` before confirmCode succeeded.
     */
    countersign(draftJson: string): Uint8Array;
    /**
     * Verify what the approver finished with and open the sealed bundle:
     *  1. rebuild the roster from `rosterJson` (RosterEntry[]) starting at the root pinned by the CONFIRMED offer, with
     *     Roster::apply semantics; this device must be Enrolled by exactly the approver it paired with, with the
     *     pairing proof it countersigned;
     *  2. open `sealedBundle` (X25519 to this device's enc key, HKDF salted with the transcript hash, XChaCha20-Poly1305
     *     with the transcript hash as AAD; transcript = domain, slot id, account, both device ids, root id, both nonces,
     *     the roster head the approver signed). The bundle holds the Account Root Key, the public vault header
     *     (VaultMeta without deviceId) and the recovery generation. It is held inside the session, never returned.
     * Returns `{ rosterSeq, rosterHash, rootDevice, generation, kdf }` so the UI can refuse an unsupported KDF cost
     * before asking for the password. Throws `pair_order` before confirmCode, `roster_invalid`, `bundle_invalid`.
     */
    acceptEnrollment(rosterJson: string, sealedBundle: Uint8Array, slot: string): string;
    /**
     * Derive the Account Unlock Key from `password` and `secretKeyKit` over the bundle's header, unwrap the header's root
     * key, require it to equal the root key from the sealed bundle in constant time (`unlock_failed` or
     * `bundle_invalid` otherwise), and return `{ meta, deviceKeys, pin }`: the header with deviceId = this device, the
     * device key set sealed under the root key (`deviceKeys`, an Envelope) and the RosterPin. Needs acceptEnrollment.
     */
    finishJoin(password: string, secretKeyKit: string): string;
    free(): void;
  }

  // ------------------------------------------------------------------------------------------------------------
  // 2. Recovery sign-in. The access recovery code is high entropy (>= 128 bits). The server holds a verifier, never the
  //    code. The code is the derivation input and is never sent.
  // ------------------------------------------------------------------------------------------------------------
  export class RecoveryProof {
    private constructor();
    /** Throws `recovery_invalid` for a code that does not parse. HKDF(code, "rightpass-recovery/1 lookup" | "... key" | account). */
    static derive(code: string, account: string): RecoveryProof;
    /** Hex lookup id sent to the server (HKDF output, not the code, not reversible to it). */
    lookupId(): string;
    /** Ed25519 public key (hex) the server compares with the verifier it holds. */
    verifier(): string;
    /** Signs "rightpass-recovery/1 proof\0" + message. The domain prefix is added inside; the key signs nothing else. */
    sign(message: string): Uint8Array;
    free(): void;
  }

  /** Recovery enrollment of this browser. Device keys are generated in `start`. */
  export class RecoveryNew {
    private constructor();
    static start(account: string): RecoveryNew;
    /**
     * Verify a recovery bundle `{ meta, roster, generation, statements }` from the server: the roster chain verifies from
     * the Emergency Kit anchor (`anchor`, whatever the kit prints for the roster root or account signing key, compared
     * in the core), the generation is not below `kitGeneration`, the header is for `account`. Returns `{ kdf, generation }`.
     */
    acceptBundle(bundleJson: string, anchor: string, kitGeneration: number): string;
    /**
     * Derive from password + Secret Key, unwrap the root key, and prepare, without sending anything:
     *  - the roster entry that enrolls this device under the recovered account authority (new device key signature plus
     *    the account signing key's),
     *  - the generation +1 statement consuming the code and naming a new verifier,
     *  - a NEW access recovery code (shown once) and its verifier,
     *  - the local header, the sealed device keys and the pin.
     * Returns `{ entryJson, statementJson, newRecoveryCode, newVerifier, meta, deviceKeys, pin }`.
     */
    prepare(password: string, secretKeyKit: string, nowSeconds: number): string;
    free(): void;
  }

  // ------------------------------------------------------------------------------------------------------------
  // 3. Roster verification without any secret. Usable in any worker, including at sync time.
  // ------------------------------------------------------------------------------------------------------------
  /**
   * `pinJson` is a RosterPin. `entriesJson` is RosterEntry[] starting at seq 1 or at the pin (the core decides which it
   * needs; the pinned head hash must appear in the chain). Fully replays with Roster::apply. Throws `roster_invalid` on
   * any break, `rollback` when the verified head is lower than the pin or its hash differs at the pinned seq. Returns
   * `{ state: "active" | "revoked" | "absent", rosterSeq, rosterHash, generation }` for `deviceId`.
   */
  export function roster_verify(pinJson: string, entriesJson: string, deviceId: string): string;

  // ------------------------------------------------------------------------------------------------------------
  // 4. WebAuthn PRF remembered browser (03_Web_Vault.md 5.5).
  //    Key = HKDF-SHA256(ikm = prfOutput (32 bytes), salt = kdfSalt, info = Enc("rightpass-web/prf-wrap/1", version,
  //    account, deviceId, credentialId, purpose)) with Enc as in rightkit-vault-sync codec (u64 BE lengths). AAD of every
  //    envelope is the same Enc string, so an envelope never opens under another account, device, credential or purpose.
  //    `contextJson` = { version: 1, account, deviceId, credentialId, purpose: "vault" | "canary" }; the core ignores a
  //    caller-supplied purpose and sets it per function.
  // ------------------------------------------------------------------------------------------------------------
  export interface VaultCore {
    /**
     * Seal { root key, device key set } under the PRF-derived key (purpose "vault") and return an Envelope as JSON.
     * `deviceKeysJson` is the Envelope stored by the device record; the core opens it with the root key it holds. Only a
     * core opened with password + Secret Key (VaultCore.open) may call this; `vault_open_with_prf` cores throw
     * `pair_order`, so a PRF record can only be made from a validated password + Secret Key unlock.
     */
    sealForPrf(prfOutput: Uint8Array, contextJson: string, kdfSaltHex: string, deviceKeysJson: string | undefined): string;
    /** Account id of the open vault, for the context check. */
    accountId(): string;
  }
  /** Canary: seals the fixed string "rightpass-prf-canary/1" under purpose "canary". Returns an Envelope. */
  export function prf_canary_seal(prfOutput: Uint8Array, contextJson: string, kdfSaltHex: string): string;
  /** True only if the envelope opens under purpose "canary" to exactly the fixed string. Never throws for a bad tag. */
  export function prf_canary_open(prfOutput: Uint8Array, contextJson: string, kdfSaltHex: string, envelopeJson: string): boolean;
  /**
   * Open the vault with the PRF-wrapped root key (purpose "vault"). Runs in the MAIN crypto worker (`unlock_prf`).
   * Throws `unlock_failed` when the envelope does not open, and `stale_prf` when it opens to a root key that does not
   * open the stored collections (the account's root key was rotated since: D.9 compromise row).
   */
  export function vault_open_with_prf(persistedJson: string, prfOutput: Uint8Array, contextJson: string, kdfSaltHex: string, envelopeJson: string): VaultCore;
}
