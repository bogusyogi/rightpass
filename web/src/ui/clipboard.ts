// Copy to the clipboard with a verified timed clear. Same rule and numbers as the desktop app's src/lib/clipboard.ts
// (copied, not imported, so the web build has no dependency on the desktop tree): the clear reads the clipboard first
// and wipes it only when it still holds what this page put there. Only a keyed digest of the value is kept for the
// wait (HMAC with a random, non-extractable per-page key). If the read is refused, the clipboard is left alone.

export const CLIPBOARD_CLEAR_MS = 30_000;

export type ClearOutcome = "cleared" | "changed" | "unverified" | "nothing";

let keyPromise: Promise<CryptoKey> | undefined;
let pending: { tag: string; timer: number } | undefined;

const sessionKey = () => (keyPromise ??= crypto.subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, false, ["sign"]));

async function tagOf(text: string): Promise<string> {
  const mac = await crypto.subtle.sign("HMAC", await sessionKey(), new TextEncoder().encode(text));
  return Array.from(new Uint8Array(mac), (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Copy something that is not secret (a user name, a site). No clear is scheduled. */
export async function copyText(text: string): Promise<void> {
  await navigator.clipboard.writeText(text);
}

/** Copy a secret and schedule the verified clear. A later copy replaces the earlier schedule. */
export async function copySecret(value: string): Promise<void> {
  await navigator.clipboard.writeText(value);
  if (pending) window.clearTimeout(pending.timer);
  pending = undefined;
  const tag = await tagOf(value);
  pending = { tag, timer: window.setTimeout(() => void clearIfOurs(), CLIPBOARD_CLEAR_MS) };
}

/** Clear the clipboard if, and only if, it still holds the last secret this page copied. Runs on the timer and on lock. */
export async function clearIfOurs(): Promise<ClearOutcome> {
  const mine = pending;
  if (!mine) return "nothing";
  window.clearTimeout(mine.timer);
  pending = undefined;
  try {
    const now = await navigator.clipboard.readText();
    if ((await tagOf(now)) !== mine.tag) return "changed";
    await navigator.clipboard.writeText("");
    return "cleared";
  } catch {
    return "unverified";
  }
}
