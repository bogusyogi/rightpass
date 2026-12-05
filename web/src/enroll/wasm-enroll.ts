// The typed boundary onto the W3-07 wasm additions (pkg-enroll.d.ts). Imported by workers only. The core does every
// derivation, signature, key wrap and transcript check; this file converts JSON, validates the shape that comes back,
// zeroes inputs after use and turns a thrown `code: message` into an EnrollError with a fixed message of our own.
import { PairingNew, RecoveryNew, RecoveryProof, VaultCore, prf_canary_open, prf_canary_seal, roster_verify, vault_open_with_prf } from "rp-wasm";
import { MAX_REVISIONS, assertKdfSupported, loadWasm } from "../crypto/wasm";
import type { KdfParams, PersistedVault, VaultMeta } from "../crypto/types";
import { isHexOf, isName, type RosterPin, type RosterState, type SealedEnvelope } from "./types";

import { ENROLL_MESSAGES, EnrollError, type EnrollErrorCode } from "./messages";

export { ENROLL_MESSAGES, EnrollError, type EnrollErrorCode };

const KNOWN = new Set<string>(Object.keys(ENROLL_MESSAGES));

/** Map anything thrown across the boundary to an EnrollError. A trap or out-of-memory is `memory`. */
export function coded(error: unknown): never {
  if (error instanceof EnrollError) throw error;
  const text = error instanceof Error ? error.message : String(error);
  if (error instanceof WebAssembly.RuntimeError || /out of memory|memory access/i.test(text)) throw new EnrollError("memory");
  const code = /^([a-z_]+):/.exec(text)?.[1];
  throw new EnrollError(code !== undefined && KNOWN.has(code) ? (code as EnrollErrorCode) : "internal");
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const isEnvelope = (v: unknown): v is SealedEnvelope => isRecord(v) && typeof v["n"] === "string" && typeof v["c"] === "string" && /^[0-9a-f]+$/.test(v["n"]) && /^[0-9a-f]+$/.test(v["c"]);
const isUint = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0;

function parse<T>(json: string, ok: (v: unknown) => v is T): T {
  let value: unknown;
  try { value = JSON.parse(json); } catch { throw new EnrollError("internal"); }
  if (!ok(value)) throw new EnrollError("internal");
  return value;
}

const isKdf = (v: unknown): v is KdfParams => isRecord(v) && isUint(v["memoryKib"]) && isUint(v["iterations"]) && isUint(v["lanes"]);
const isPin = (v: unknown): v is RosterPin => isRecord(v) && isName(v["rootDevice"]) && isUint(v["rosterSeq"]) && isHexOf(v["rosterHash"], 32) && isUint(v["generation"]);
const isMeta = (v: unknown): v is VaultMeta => isRecord(v) && typeof v["format"] === "string" && isName(v["vaultId"]) && isName(v["deviceId"]) && isKdf(v["kdf"]) && typeof v["saltHex"] === "string" && isEnvelope(v["rootKey"]);

/** Wipe a caller-owned buffer that held a secret. */
export const zero = (bytes: Uint8Array): void => { bytes.fill(0); };

// ---------------------------------------------------------------------------------------------------------------
// Pairing
// ---------------------------------------------------------------------------------------------------------------

export interface JoinResult { readonly meta: VaultMeta; readonly deviceKeys: SealedEnvelope; readonly pin: RosterPin }
export interface Enrollment { readonly rosterSeq: number; readonly rosterHash: string; readonly rootDevice: string; readonly generation: number; readonly kdf: KdfParams }

const isJoin = (v: unknown): v is JoinResult => isRecord(v) && isMeta(v["meta"]) && isEnvelope(v["deviceKeys"]) && isPin(v["pin"]);
const isEnrollment = (v: unknown): v is Enrollment => isRecord(v) && isUint(v["rosterSeq"]) && isHexOf(v["rosterHash"], 32) && isName(v["rootDevice"]) && isUint(v["generation"]) && isKdf(v["kdf"]);

export interface PairingHandle {
  readonly requestJson: string;
  deviceId(): string;
  receiveOffer(offerJson: string): { revealJson: string; code: string };
  confirmCode(typed: string): void;
  countersign(draftJson: string): Uint8Array;
  acceptEnrollment(rosterJson: string, bundle: Uint8Array, slot: string): Enrollment;
  finishJoin(password: string, secretKey: string): JoinResult;
  dispose(): void;
}

export async function startPairing(account: string): Promise<PairingHandle> {
  await loadWasm();
  try {
    const made = PairingNew.start(account);
    const s = made.session;
    return {
      requestJson: made.requestJson,
      deviceId: () => { try { return s.deviceId(); } catch (e) { return coded(e); } },
      receiveOffer: (offer) => {
        try {
          const out = parse(s.receiveOffer(offer), (v): v is { revealJson: string; code: string } => isRecord(v) && typeof v["revealJson"] === "string" && typeof v["code"] === "string" && /^\d{6}$/.test(v["code"]));
          return out;
        } catch (e) { return coded(e); }
      },
      confirmCode: (typed) => { try { s.confirmCode(typed); } catch (e) { coded(e); } },
      countersign: (draft) => { try { return s.countersign(draft); } catch (e) { return coded(e); } },
      acceptEnrollment: (roster, bundle, slot) => {
        try {
          const out = parse(s.acceptEnrollment(roster, bundle, slot), isEnrollment);
          assertKdfSupported(out.kdf);
          return out;
        } catch (e) { return coded(e); }
      },
      finishJoin: (password, secretKey) => { try { return parse(s.finishJoin(password, secretKey), isJoin); } catch (e) { return coded(e); } },
      dispose: () => { try { s.free(); } catch { /* already freed */ } },
    };
  } catch (error) {
    return coded(error);
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Recovery
// ---------------------------------------------------------------------------------------------------------------

export interface RecoveryPrepared extends JoinResult {
  readonly entryJson: string;
  readonly statementJson: string;
  readonly newRecoveryCode: string;
  readonly newVerifier: string;
}
const isPrepared = (v: unknown): v is RecoveryPrepared =>
  isJoin(v) && typeof (v as unknown as Record<string, unknown>)["entryJson"] === "string" && typeof (v as unknown as Record<string, unknown>)["statementJson"] === "string" &&
  typeof (v as unknown as Record<string, unknown>)["newRecoveryCode"] === "string" && isHexOf((v as unknown as Record<string, unknown>)["newVerifier"], 32);

export interface ProofHandle { lookupId(): string; verifier(): string; sign(message: string): Uint8Array; dispose(): void }

export async function deriveRecoveryProof(code: string, account: string): Promise<ProofHandle> {
  await loadWasm();
  try {
    const p = RecoveryProof.derive(code, account);
    return {
      lookupId: () => p.lookupId(),
      verifier: () => p.verifier(),
      sign: (m) => { try { return p.sign(m); } catch (e) { return coded(e); } },
      dispose: () => { try { p.free(); } catch { /* freed */ } },
    };
  } catch (error) {
    return coded(error);
  }
}

export interface RecoveryHandle {
  acceptBundle(bundleJson: string, anchor: string, kitGeneration: number): { kdf: KdfParams; generation: number };
  prepare(password: string, secretKey: string, nowSeconds: number): RecoveryPrepared;
  dispose(): void;
}

export async function startRecovery(account: string): Promise<RecoveryHandle> {
  await loadWasm();
  try {
    const r = RecoveryNew.start(account);
    return {
      acceptBundle: (bundle, anchor, gen) => {
        try {
          const out = parse(r.acceptBundle(bundle, anchor, gen), (v): v is { kdf: KdfParams; generation: number } => isRecord(v) && isKdf(v["kdf"]) && isUint(v["generation"]));
          assertKdfSupported(out.kdf);
          return out;
        } catch (e) { return coded(e); }
      },
      prepare: (password, secretKey, now) => { try { return parse(r.prepare(password, secretKey, now), isPrepared); } catch (e) { return coded(e); } },
      dispose: () => { try { r.free(); } catch { /* freed */ } },
    };
  } catch (error) {
    return coded(error);
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Roster
// ---------------------------------------------------------------------------------------------------------------

export interface RosterVerdict { readonly state: RosterState; readonly rosterSeq: number; readonly rosterHash: string; readonly generation: number }

/** Replay the signed roster against the pin. Needs no key. Never trusts a server's claim: only the signed chain counts. */
export async function verifyRoster(pin: RosterPin, entriesJson: string, deviceId: string): Promise<RosterVerdict> {
  await loadWasm();
  try {
    const out = parse(roster_verify(JSON.stringify(pin), entriesJson, deviceId), (v): v is RosterVerdict =>
      isRecord(v) && (v["state"] === "active" || v["state"] === "revoked" || v["state"] === "absent") && isUint(v["rosterSeq"]) && isHexOf(v["rosterHash"], 32) && isUint(v["generation"]));
    // The core already refuses a lower head. This is the same rule again at the edge: a pin only ever rises.
    if (out.rosterSeq < pin.rosterSeq || out.generation < pin.generation) throw new EnrollError("rollback");
    return out;
  } catch (error) {
    return coded(error);
  }
}

// ---------------------------------------------------------------------------------------------------------------
// PRF. The output is consumed here and zeroed whatever happens.
// ---------------------------------------------------------------------------------------------------------------

export interface PrfContext { readonly version: 1; readonly account: string; readonly deviceId: string; readonly credentialId: string; readonly purpose: "vault" | "canary" }

export const prfContextOf = (account: string, deviceId: string, credentialId: string, purpose: PrfContext["purpose"]): string =>
  JSON.stringify({ version: 1, account, deviceId, credentialId, purpose } satisfies PrfContext);

function usingOutput<T>(output: Uint8Array, work: () => T): T {
  if (output.length !== 32) { zero(output); throw new EnrollError("unsupported"); }
  try { return work(); } catch (e) { return coded(e); } finally { zero(output); }
}

export const sealCanary = (output: Uint8Array, ctx: string, kdfSaltHex: string): SealedEnvelope =>
  usingOutput(output, () => parse(prf_canary_seal(output, ctx, kdfSaltHex), isEnvelope));

export const openCanary = (output: Uint8Array, ctx: string, kdfSaltHex: string, envelope: SealedEnvelope): boolean =>
  usingOutput(output, () => prf_canary_open(output, ctx, kdfSaltHex, JSON.stringify(envelope)) === true);

/** `deviceKeys` is undefined for a vault made in this browser before any device keys exist (W3-03 creates them). */
export const sealVaultForPrf = (core: VaultCore, output: Uint8Array, ctx: string, kdfSaltHex: string, deviceKeys: SealedEnvelope | undefined): SealedEnvelope =>
  usingOutput(output, () => parse(core.sealForPrf(output, ctx, kdfSaltHex, deviceKeys ? JSON.stringify(deviceKeys) : undefined), isEnvelope));

/** Open the stored vault from the PRF envelope and free the core at once. True only if it really opens. */
export async function trialOpenWithPrf(persisted: PersistedVault, output: Uint8Array, ctx: string, kdfSaltHex: string, envelope: SealedEnvelope): Promise<boolean> {
  await loadWasm();
  try {
    return usingOutput(output, () => {
      const json = JSON.stringify(persisted, (_k, v) => (v instanceof Uint8Array ? b64(v) : v));
      const core = vault_open_with_prf(json, output, ctx, kdfSaltHex, JSON.stringify(envelope));
      core.free();
      return true;
    });
  } catch (error) {
    if (error instanceof EnrollError && (error.code === "unlock_failed" || error.code === "stale_prf")) return false;
    return coded(error);
  }
}

const b64 = (u: Uint8Array): string => {
  let s = "";
  for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode(...u.subarray(i, i + 0x8000));
  return btoa(s);
};

/**
 * Open the stored vault with the password and Secret Key, in THIS worker, for the one purpose of sealing a PRF record.
 * This is the validation gate of 03_Web_Vault.md 5.5: the only way to hold a core that may `sealForPrf` is to have just
 * passed the password + Secret Key unlock. The Secret Key is required here, not optional.
 */
export async function openCoreForPrf(persisted: PersistedVault, password: string, secretKey: string): Promise<VaultCore> {
  await loadWasm();
  try {
    if (secretKey.trim() === "") throw new EnrollError("secret_key_needed");
    if (persisted.revisions.length > MAX_REVISIONS) throw new EnrollError("memory");
    assertKdfSupported(persisted.meta.kdf);
    const json = JSON.stringify(persisted, (_k, v) => (v instanceof Uint8Array ? b64(v) : v));
    return VaultCore.open(json, password, secretKey.trim());
  } catch (error) {
    return coded(error);
  }
}

export type { VaultCore };
