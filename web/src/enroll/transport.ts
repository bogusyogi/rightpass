// Network side of W3-07. Used from the enroll worker only. It talks to the sync worker origin (VITE_SYNC_ORIGIN, the only
// network origin the CSP allows) and carries opaque, already sealed or public bytes: pairing messages, the signed
// roster, the recovery proof and the recovery bundle. No key, password, Secret Key or recovery code is ever an argument
// here: the recovery code is turned into a lookup id and a signature by the core before this layer sees it.
//
// STATUS OF THE ROUTES: the staged sync worker (sync-worker/src/v2/routes.ts) has /v2/sync/* only. The /v2/pair/* and
// /v2/recovery/* routes below are the PROPOSED contract this client is written against (README "Worker routes needed").
// They do not exist yet; until they do every call here fails closed with `relay`.
import { EnrollError } from "./messages";
import { LIMITS, PAIR_KINDS, isHexOf, isName, type Invitation, type PairKind, type RelayMessage } from "./types";

/** The bare https origin from the build, or undefined when no network is configured. */
export function syncOrigin(): string | undefined {
  const raw = (import.meta.env["VITE_SYNC_ORIGIN"] as string | undefined)?.trim();
  if (!raw || !/^https:\/\/[a-z0-9.-]+(:\d+)?$/i.test(raw)) return undefined;
  return raw.toLowerCase();
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** Read a response body up to `max` bytes. Longer is refused without being parsed. */
async function boundedText(res: Response, max: number): Promise<string> {
  const declared = Number(res.headers.get("content-length") ?? "0");
  if (Number.isFinite(declared) && declared > max) throw new EnrollError("relay");
  const reader = res.body?.getReader();
  if (!reader) return "";
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) { void reader.cancel(); throw new EnrollError("relay"); }
    chunks.push(value);
  }
  const all = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) { all.set(c, at); at += c.byteLength; }
  return new TextDecoder("utf-8", { fatal: true }).decode(all);
}

export interface Call { readonly method: "GET" | "POST"; readonly path: string; readonly auth?: string; readonly body?: unknown; readonly signal?: AbortSignal }

/**
 * One request. No cookies, no redirects, no referrer, no cache, a hard timeout, JSON only, a size cap. The non-2xx
 * body is never shown: the caller gets `status` and nothing the server wrote.
 */
export async function send(call: Call): Promise<{ status: number; json: unknown }> {
  const origin = syncOrigin();
  if (!origin) throw new EnrollError("relay");
  const signals = [AbortSignal.timeout(LIMITS.requestTimeoutMs), ...(call.signal ? [call.signal] : [])];
  let res: Response;
  try {
    res = await fetch(`${origin}${call.path}`, {
      method: call.method,
      credentials: "omit",
      redirect: "error",
      referrerPolicy: "no-referrer",
      cache: "no-store",
      mode: "cors",
      headers: { accept: "application/json", ...(call.body !== undefined ? { "content-type": "application/json" } : {}), ...(call.auth ? { authorization: call.auth } : {}) },
      ...(call.body !== undefined ? { body: JSON.stringify(call.body) } : {}),
      signal: AbortSignal.any(signals),
    });
  } catch {
    throw new EnrollError("relay");
  }
  if (!/^application\/json\b/i.test(res.headers.get("content-type") ?? "") && res.status !== 204) {
    void res.body?.cancel();
    return { status: res.status, json: undefined };
  }
  if (res.status === 204) return { status: 204, json: undefined };
  try {
    return { status: res.status, json: JSON.parse(await boundedText(res, LIMITS.responseBytes)) as unknown };
  } catch {
    throw new EnrollError("relay");
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Pairing mailbox (PROPOSED). A mailbox is one pairing session. The relay stores opaque bodies and cannot read, reorder
// past the limits, or add a message kind the client accepts. Auth is the invitation secret, which only keeps strangers
// out of the mailbox; it does not authenticate the approver. The short code does.
//   POST /v2/pair/{slot}/messages            { from, kind, body }     -> 201 { n }
//   GET  /v2/pair/{slot}/messages?after=n    -> { messages: [{ n, from, kind, body }], expiresAt }
// Server rules the client relies on: TTL 10 minutes from the first request, one `request` per slot, at most 8 messages,
// 512 KiB body, rate limit per IP and per account on slot creation and on `request`, mailbox deleted on completion.
// ---------------------------------------------------------------------------------------------------------------

const pairAuth = (inv: Invitation): string => `Pair ${inv.secret}`;

export async function postPair(inv: Invitation, kind: PairKind, body: string, signal?: AbortSignal): Promise<void> {
  if (body.length > LIMITS.relayBodyChars) throw new EnrollError("invalid");
  const { status } = await send({ method: "POST", path: `/v2/pair/${inv.slot}/messages`, auth: pairAuth(inv), body: { from: "new", kind, body }, ...(signal ? { signal } : {}) });
  if (status === 410) throw new EnrollError("expired");
  if (status !== 201) throw new EnrollError("relay");
}

/** Messages from the approver after `after`. Anything not exactly the expected shape is refused, not skipped. */
export async function fetchPair(inv: Invitation, after: number, signal?: AbortSignal): Promise<{ messages: RelayMessage[]; expiresAt: number }> {
  const { status, json } = await send({ method: "GET", path: `/v2/pair/${inv.slot}/messages?after=${Math.max(0, Math.floor(after))}`, auth: pairAuth(inv), ...(signal ? { signal } : {}) });
  if (status === 410 || status === 404) throw new EnrollError("expired");
  if (status !== 200 || !isRecord(json) || !Array.isArray(json["messages"]) || json["messages"].length > 8 || !Number.isSafeInteger(json["expiresAt"])) throw new EnrollError("relay");
  const messages: RelayMessage[] = [];
  for (const m of json["messages"] as unknown[]) {
    if (!isRecord(m) || !Number.isSafeInteger(m["n"]) || m["from"] !== "approver" || typeof m["kind"] !== "string" || !(PAIR_KINDS as readonly string[]).includes(m["kind"]) ||
        typeof m["body"] !== "string" || m["body"].length > LIMITS.relayBodyChars) throw new EnrollError("relay");
    messages.push({ n: m["n"] as number, from: "approver", kind: m["kind"] as PairKind, body: m["body"] });
  }
  return { messages, expiresAt: json["expiresAt"] as number };
}

// ---------------------------------------------------------------------------------------------------------------
// Recovery sign-in (PROPOSED). Server rules the client relies on: a challenge is returned for ANY lookup id so an unknown
// account or code is not distinguishable; challenges are one-use and expire in 2 minutes; `session` failures all answer
// 401 `recovery_failed`; attempts are rate-limited by account and by IP with a lockout that doubles; a recovery code is
// consumed by `enroll`, not by `session`; a recovery token reaches `bundle` and `enroll` and nothing else.
//   POST /v2/recovery/challenge   { account, lookup }                       -> { challenge, audience, expiresAt }
//   POST /v2/recovery/session     { account, lookup, challenge, signature } -> { token, expiresAt, scope: "recovery" }
//   POST /v2/recovery/webauthn/challenge  { account }                        -> { challenge, audience, expiresAt, credentialIds[] }
//   POST /v2/recovery/webauthn/session    { account, challenge, assertion }  -> { token, expiresAt, scope: "recovery" }
//   GET  /v2/recovery/bundle      (Bearer)  -> { meta, roster[], generation }       header and signed roster, ciphertext and public data
//   POST /v2/recovery/enroll      (Bearer)  { entry, statement, newVerifier }       one device, one use of the code
// ---------------------------------------------------------------------------------------------------------------

export interface Challenge { readonly challenge: string; readonly audience: string; readonly expiresAt: number }
export interface RecoverySession { readonly token: string; readonly expiresAt: number }

function asChallenge(json: unknown): Challenge {
  if (!isRecord(json) || !isHexOf(json["challenge"], 32) || typeof json["audience"] !== "string" || !Number.isSafeInteger(json["expiresAt"])) throw new EnrollError("relay");
  // The audience is the origin the proof is for. A server that names another origin gets no signature.
  if (json["audience"] !== syncOrigin()) throw new EnrollError("relay");
  return { challenge: json["challenge"], audience: json["audience"], expiresAt: json["expiresAt"] as number };
}

function asSession(status: number, json: unknown): RecoverySession {
  if (status === 401 || status === 403 || status === 429) throw new EnrollError("recovery_invalid");
  if (status !== 200 || !isRecord(json) || json["scope"] !== "recovery" || typeof json["token"] !== "string" || !/^[A-Za-z0-9._~+/=-]{16,2048}$/.test(json["token"]) || !Number.isSafeInteger(json["expiresAt"])) throw new EnrollError("relay");
  return { token: json["token"], expiresAt: json["expiresAt"] as number };
}

/** The exact text the recovery key signs (the core adds its own domain prefix). Binds account, challenge, audience and expiry. */
export const recoveryProofMessage = (account: string, lookup: string, c: Challenge): string =>
  ["rightpass-recovery/1", account, lookup, c.challenge, c.audience, String(c.expiresAt)].join("\n");

export async function recoveryChallenge(account: string, lookup: string): Promise<Challenge> {
  if (!isName(account) || !isHexOf(lookup, 32)) throw new EnrollError("invalid");
  const { status, json } = await send({ method: "POST", path: "/v2/recovery/challenge", body: { account, lookup } });
  if (status === 429) throw new EnrollError("recovery_invalid");
  if (status !== 200) throw new EnrollError("relay");
  return asChallenge(json);
}

export async function recoverySession(account: string, lookup: string, c: Challenge, signatureHex: string): Promise<RecoverySession> {
  const { status, json } = await send({ method: "POST", path: "/v2/recovery/session", body: { account, lookup, challenge: c.challenge, signature: signatureHex } });
  return asSession(status, json);
}

export async function webauthnChallenge(account: string): Promise<Challenge & { credentialIds: string[] }> {
  if (!isName(account)) throw new EnrollError("invalid");
  const { status, json } = await send({ method: "POST", path: "/v2/recovery/webauthn/challenge", body: { account } });
  if (status !== 200) throw new EnrollError("relay");
  const c = asChallenge(json);
  const ids = (json as Record<string, unknown>)["credentialIds"];
  if (!Array.isArray(ids) || ids.length > 32 || !ids.every((x) => typeof x === "string" && /^[A-Za-z0-9_-]{1,1024}$/.test(x))) throw new EnrollError("relay");
  return { ...c, credentialIds: ids as string[] };
}

/** `assertion` is the public WebAuthn response: ids and signature, all base64url. Nothing secret. */
export async function webauthnSession(account: string, challenge: string, assertion: Record<string, string>): Promise<RecoverySession> {
  const { status, json } = await send({ method: "POST", path: "/v2/recovery/webauthn/session", body: { account, challenge, assertion } });
  return asSession(status, json);
}

export async function recoveryBundle(token: string): Promise<string> {
  const { status, json } = await send({ method: "GET", path: "/v2/recovery/bundle", auth: `Bearer ${token}` });
  if (status === 401 || status === 403) throw new EnrollError("recovery_invalid");
  if (status !== 200 || !isRecord(json) || !isRecord(json["meta"]) || !Array.isArray(json["roster"]) || json["roster"].length > LIMITS.rosterEntries || !Number.isSafeInteger(json["generation"])) throw new EnrollError("relay");
  // The raw text goes to the core, which verifies it. Re-serialising here is fine: the core accepts only its own shapes.
  return JSON.stringify(json);
}

export async function recoveryEnroll(token: string, entryJson: string, statementJson: string, newVerifier: string): Promise<void> {
  if (!isHexOf(newVerifier, 32)) throw new EnrollError("invalid");
  let entry: unknown;
  let statement: unknown;
  try { entry = JSON.parse(entryJson); statement = JSON.parse(statementJson); } catch { throw new EnrollError("internal"); }
  const { status } = await send({ method: "POST", path: "/v2/recovery/enroll", auth: `Bearer ${token}`, body: { entry, statement, newVerifier } });
  if (status === 401 || status === 403) throw new EnrollError("recovery_invalid");
  if (status !== 200 && status !== 201) throw new EnrollError("relay");
}
