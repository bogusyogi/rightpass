// Error codes and the wording for them. No imports, so the UI thread can use it: the UI thread never loads the wasm
// package (wasm-enroll.ts does, and is worker-only).
export type EnrollErrorCode =
  | "pair_mismatch" | "pair_burned" | "pair_order" | "roster_invalid" | "bundle_invalid" | "rollback"
  | "unlock_failed" | "secret_key_needed" | "kdf_out_of_range" | "kdf_unsupported" | "recovery_invalid" | "stale_prf"
  | "relay" | "expired" | "revoked" | "unsupported" | "cancelled" | "invalid" | "memory" | "format" | "internal";

/** Wording the UI may show. Never the core's own message: it is not ours to forward. */
export const ENROLL_MESSAGES: Readonly<Record<EnrollErrorCode, string>> = {
  pair_mismatch: "That code does not match. Check the code on the other device and try again.",
  pair_burned: "Too many wrong codes. Start pairing again.",
  pair_order: "That step is not available yet. Start pairing again.",
  roster_invalid: "The device list from the server did not verify, so nothing was accepted.",
  bundle_invalid: "The keys sent to this browser did not verify, so nothing was accepted.",
  rollback: "The server showed an older device list than this browser has already seen. Nothing was accepted.",
  unlock_failed: "The password or Secret Key is not right for this vault.",
  secret_key_needed: "Enter the Secret Key from your Emergency Kit.",
  kdf_out_of_range: "This vault asks for key derivation settings outside the supported range.",
  kdf_unsupported: "This browser cannot allocate the memory this vault needs to unlock. Use another browser or device.",
  recovery_invalid: "That recovery code is not valid. Check it against your Emergency Kit.",
  stale_prf: "Passkey unlock is out of date for this vault. Unlock with the password and Secret Key.",
  relay: "The sync service did not answer correctly. Try again.",
  expired: "This session expired. Start again.",
  revoked: "This browser was removed from the account. Its local copy has been erased.",
  unsupported: "This browser or authenticator does not support that.",
  cancelled: "Cancelled.",
  invalid: "That input is not valid.",
  memory: "The browser ran out of memory for the vault.",
  format: "The vault core wrote an unexpected format.",
  internal: "That did not work. Try again.",
};

export class EnrollError extends Error {
  constructor(readonly code: EnrollErrorCode, message?: string) {
    super(message ?? ENROLL_MESSAGES[code]);
    this.name = "EnrollError";
  }
}

export const isEnrollCode = (code: string): code is EnrollErrorCode => Object.hasOwn(ENROLL_MESSAGES, code);

/** Text for any error that reached the UI. Our own wording only. */
export function enrollMessage(error: unknown): string {
  const code = (error as { code?: unknown } | null)?.code;
  if (typeof code === "string" && isEnrollCode(code)) {
    const text = (error as Error).message;
    // Some worker errors carry a sentence written here for this exact case (an existing vault, a bad invitation).
    return text && text.length <= 200 ? text : ENROLL_MESSAGES[code];
  }
  if (code === "unavailable" || code === "blocked") return "Browser storage is unavailable (private mode or blocked). RightPass cannot keep a vault here.";
  return ENROLL_MESSAGES.internal;
}
