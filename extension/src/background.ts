// Background worker: the only part of the extension that talks to the native host.
//
// Rules (02_Architecture.md F.2, 05_Implementation.md W2-06 and W4-07):
// - Origin, tab, frame and document come from the browser (webNavigation, sender), never from a page or a message body.
// - Fill starts only from the extension's own popup (a user gesture), never by a page or on load.
// - Every fill, list, capture and save first asks the engine, through the host, whether an agent session is active
//   (lockdown.ts). An agent session, or no confirmation, refuses the operation. Nothing is cached across operations.
// - Navigation, frame, focus and lockdown are re-verified after the host answers and before anything is delivered.
// - Secrets live only in local variables of one call, plus one pending captured login in memory (pending.ts).
// - No chrome.storage, no remote code, no eval.
import { checkFillFrame, frameChanged, proposeOrigin, proposeUpdate, tabAgreesWithTop, validCaptureFields } from "./frames.ts";
import type { FillTarget, FrameSnapshot, Summary } from "./frames.ts";
import { banner, guard, INITIAL, mustPurge, next, unchanged } from "./lockdown.ts";
import type { LockEvent, LockState, Operation } from "./lockdown.ts";
import { PendingStore } from "./pending.ts";

const api: ExtApi = globalThis.browser ?? globalThis.chrome;
const HOST = "com.rightpass.vault";
const PROTOCOL = 1;
const REQUEST_TIMEOUT_MS = 15000;
const POLL_ALARM = "rp-lock-poll";
const POLL_MINUTES = 0.5;
const MAX_MATCHES = 50;

class Refused extends Error {
  code: string;
  constructor(code: string) {
    super(code);
    this.code = code;
  }
}

// A monotonic clock for the freshness rules. It restarts with the worker, as does every state that uses it.
function now(): number {
  return performance.now();
}

// ---- native host ------------------------------------------------------------------------------------------------

interface Inflight {
  resolve: (result: Record<string, unknown>) => void;
  reject: (error: Refused) => void;
  timer: ReturnType<typeof setTimeout>;
}

let port: ExtPort | null = null;
const inflight = new Map<string, Inflight>();
const pending = new PendingStore();
let lockState: LockState = INITIAL;

function randomId(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function failAll(code: string): void {
  for (const [id, entry] of inflight) {
    clearTimeout(entry.timer);
    entry.reject(new Refused(code));
    inflight.delete(id);
  }
}

function clearBadge(tabId: number): void {
  api.action.setBadgeText({ tabId, text: "" }).catch(() => {});
}

function dropAllPending(): void {
  for (const tabId of pending.clear()) clearBadge(tabId);
}

function onHostMessage(message: unknown): void {
  if (typeof message !== "object" || message === null) return;
  const m = message as { v?: unknown; id?: unknown; ok?: unknown; result?: unknown; error?: { code?: unknown } };
  if (m.v !== PROTOCOL || typeof m.id !== "string") return;
  const entry = inflight.get(m.id);
  if (!entry) return; // stale or unsolicited: ignored
  inflight.delete(m.id);
  clearTimeout(entry.timer);
  if (m.ok === true && typeof m.result === "object" && m.result !== null) {
    entry.resolve(m.result as Record<string, unknown>);
  } else {
    entry.reject(new Refused(typeof m.error?.code === "string" ? m.error.code : "host_error"));
  }
}

function connect(): ExtPort {
  if (port) return port;
  const p = api.runtime.connectNative(HOST);
  p.onMessage.addListener(onHostMessage);
  p.onDisconnect.addListener(() => {
    if (port === p) port = null;
    failAll("host_unavailable");
    // The host went away (vault lock, engine stop, uninstall): nothing can be confirmed and no secret outlives it.
    applyLock({ type: "host_lost" });
  });
  port = p;
  return p;
}

function hostCall(method: string, params: Record<string, unknown>): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const id = randomId();
    const timer = setTimeout(() => {
      inflight.delete(id);
      reject(new Refused("timeout"));
    }, REQUEST_TIMEOUT_MS);
    inflight.set(id, { resolve, reject, timer });
    try {
      connect().postMessage({ v: PROTOCOL, id, method, params });
    } catch {
      clearTimeout(timer);
      inflight.delete(id);
      reject(new Refused("host_unavailable"));
    }
  });
}

// ---- lockdown ---------------------------------------------------------------------------------------------------

function applyLock(event: LockEvent): LockState {
  const before = lockState;
  lockState = next(before, event);
  if (mustPurge(lockState)) dropAllPending();
  if (lockState.kind !== before.kind) {
    api.action.setBadgeText({ text: lockState.kind === "locked" ? "LOCK" : lockState.kind === "unconfirmed" ? "!" : "" }).catch(() => {});
    void broadcastLock(lockState.kind);
  }
  return lockState;
}

async function broadcastLock(state: LockState["kind"]): Promise<void> {
  let tabs: ExtTab[];
  try {
    tabs = await api.tabs.query({});
  } catch {
    return;
  }
  for (const tab of tabs) {
    if (tab.id !== undefined) api.tabs.sendMessage(tab.id, { type: "rp:lock", state }, { frameId: 0 }).catch(() => {});
  }
}

// Ask the engine now. The request's own send time stamps the answer. Any failure, in any form, is "unconfirmed".
async function confirm(): Promise<LockState> {
  const sentAt = now();
  try {
    const raw = await hostCall("lockdown", {});
    return applyLock({ type: "reply", raw, at: sentAt });
  } catch (error) {
    return applyLock({ type: "failure", code: error instanceof Refused ? error.code : "failed" });
  }
}

// A fresh confirmation, and the verdict on it. Throws Refused("locked") or Refused("unconfirmed").
async function requireOpen(operation: Operation): Promise<LockState> {
  const state = await confirm();
  const verdict = guard(state, operation, now());
  if (!verdict.allow) throw new Refused(verdict.reason);
  return state;
}

// ---- what the browser says about the page -----------------------------------------------------------------------

async function snapshot(tabId: number, frameId: number): Promise<FrameSnapshot> {
  const frame = await api.webNavigation.getFrame({ tabId, frameId });
  if (!frame) throw new Refused("no_frame");
  return {
    tabId,
    frameId,
    parentFrameId: frame.parentFrameId,
    documentId: frame.documentId ?? null,
    documentLifecycle: frame.documentLifecycle ?? null,
    url: frame.url,
    errorOccurred: frame.errorOccurred === true,
  };
}

// The place a fill would go, as the browser reports it now: the top frame of the tab, active, https, with a document id,
// agreeing with the tab. Only the top frame (frame 0) is offered to the host.
async function fillTarget(tabId: number): Promise<FillTarget> {
  if (!Number.isInteger(tabId)) throw new Refused("bad_tab");
  const top = await snapshot(tabId, 0);
  const verdict = checkFillFrame(top, top, []);
  if (!verdict.ok) throw new Refused(verdict.reason);
  const tab = await api.tabs.get(tabId);
  if (!tabAgreesWithTop(tab, top)) throw new Refused(tab.status !== undefined && tab.status !== "complete" ? "page_loading" : "navigated");
  return verdict.target;
}

async function requireActiveTab(tabId: number): Promise<void> {
  const [active] = await api.tabs.query({ active: true, lastFocusedWindow: true });
  if (!active || active.id !== tabId) throw new Refused("focus_changed");
}

function pageParams(target: FillTarget): Record<string, unknown> {
  return { origin: target.origin, top_origin: target.topOrigin, frame_id: target.frameId };
}

// ---- operations -------------------------------------------------------------------------------------------------

async function popupState(tabId: number): Promise<Record<string, unknown>> {
  const lock = await confirm();
  const verdict = guard(lock, "list", now());
  const out: Record<string, unknown> = {
    lock: verdict.allow ? "open" : banner(lock),
    exists: false,
    unlocked: false,
    origin: null,
    matches: [],
    pending: null,
  };
  if (!verdict.allow) return out;
  const status = await hostCall("status", {});
  out.exists = status.exists === true;
  out.unlocked = status.unlocked === true;
  if (!out.unlocked) return out;
  const target = await fillTarget(tabId);
  out.origin = target.origin;
  const found = await hostCall("matches", pageParams(target));
  const items: Summary[] = (Array.isArray(found.items) ? found.items : []).slice(0, MAX_MATCHES).map((i: Record<string, unknown>) => ({
    id: String(i.id),
    title: String(i.title ?? ""),
    username: String(i.username ?? ""),
  }));
  out.matches = items;
  const captured = pending.get(tabId, now(), target.origin);
  if (captured) {
    const update = proposeUpdate(captured.username, items);
    out.pending = { username: captured.username, updateId: update ? update.id : null, updateTitle: update ? update.title : null };
  } else {
    clearBadge(tabId);
  }
  return out;
}

async function fillLogin(tabId: number, itemId: unknown): Promise<void> {
  if (typeof itemId !== "string" || itemId.length === 0 || itemId.length > 128) throw new Refused("bad_item");
  const first = await requireOpen("fill");
  await requireActiveTab(tabId);
  const before = await fillTarget(tabId);
  let secret: Record<string, unknown> | null = await hostCall("fill", { ...pageParams(before), item_id: itemId });
  try {
    // The host took time. The agent may have started, and the page may not be the page we asked about any more.
    const second = await requireOpen("fill");
    if (!unchanged(first, second)) throw new Refused("locked");
    await requireActiveTab(tabId);
    const after = await fillTarget(tabId);
    const changed = frameChanged(before, after);
    if (changed !== null) throw new Refused(changed);
    const password = secret.password;
    if (typeof password !== "string" || password === "") throw new Refused("no_secret");
    const reply = (await api.tabs.sendMessage(
      tabId,
      { type: "rp:fill", origin: after.origin, username: String(secret.username ?? ""), password },
      { documentId: after.documentId },
    )) as { ok?: unknown; reason?: unknown } | undefined;
    if (!reply || reply.ok !== true) throw new Refused(typeof reply?.reason === "string" ? reply.reason : "fill_failed");
  } finally {
    secret = null; // best effort: strings cannot be wiped, the reference is dropped
  }
}

async function saveCaptured(tabId: number, updateId: unknown): Promise<void> {
  try {
    await requireOpen("save");
    await requireActiveTab(tabId);
    const target = await fillTarget(tabId);
    const captured = pending.get(tabId, now(), target.origin);
    if (!captured) throw new Refused("nothing_to_save"); // saved under the origin it was typed on, or not at all
    const params: Record<string, unknown> = { ...pageParams(target), username: captured.username, password: captured.password };
    if (typeof updateId === "string" && updateId.length > 0) params.item_id = updateId;
    await hostCall("capture", params);
  } finally {
    if (pending.drop(tabId)) clearBadge(tabId);
  }
}

// ---- messages ---------------------------------------------------------------------------------------------------

function fromPopup(sender: ExtMessageSender): boolean {
  return sender.id === api.runtime.id && !sender.tab && typeof sender.url === "string" && sender.url === api.runtime.getURL("popup.html");
}

function fromTopFrameContent(sender: ExtMessageSender): sender is ExtMessageSender & { tab: ExtTab & { id: number } } {
  return sender.id === api.runtime.id && sender.tab !== undefined && typeof sender.tab.id === "number" && sender.frameId === 0 && typeof sender.url === "string";
}

async function onMessage(raw: unknown, sender: ExtMessageSender): Promise<unknown> {
  if (typeof raw !== "object" || raw === null) throw new Refused("bad_message");
  const message = raw as Record<string, unknown>;
  if (typeof message.type !== "string") throw new Refused("bad_message");
  switch (message.type) {
    case "popup:state":
      if (!fromPopup(sender)) throw new Refused("bad_sender");
      return popupState(message.tabId as number);
    case "popup:fill":
      if (!fromPopup(sender)) throw new Refused("bad_sender");
      await fillLogin(message.tabId as number, message.itemId);
      return {};
    case "popup:save":
      if (!fromPopup(sender)) throw new Refused("bad_sender");
      await saveCaptured(message.tabId as number, message.updateId);
      return {};
    case "popup:dismiss":
      if (!fromPopup(sender)) throw new Refused("bad_sender");
      if (typeof message.tabId === "number" && pending.drop(message.tabId)) clearBadge(message.tabId);
      return {};
    case "rp:lockstate": {
      // The content script learns the state for its banner. A recent confirmation is reused for this; an operation never is.
      if (!fromTopFrameContent(sender)) throw new Refused("bad_sender");
      const state = guard(lockState, "list", now()).allow ? lockState : await confirm();
      return { state: state.kind };
    }
    case "rp:captured": {
      // The origin is the browser's own report of the sender, not a field of the message.
      if (!fromTopFrameContent(sender)) throw new Refused("bad_sender");
      const proposal = proposeOrigin(sender.url as string);
      if (!proposal.ok) throw new Refused(proposal.reason);
      const { username, password } = message;
      if (!validCaptureFields(username, password)) throw new Refused("bad_message");
      // Nothing is kept while an agent session is active or the engine cannot say there is none.
      await requireOpen("capture");
      pending.set(sender.tab.id, { origin: proposal.origin, username: username as string, password: password as string, at: now() });
      api.action.setBadgeText({ tabId: sender.tab.id, text: "1" }).catch(() => {});
      return {};
    }
    default:
      throw new Refused("bad_message");
  }
}

api.runtime.onMessage.addListener((message, sender, sendResponse) => {
  onMessage(message, sender).then(
    (result) => sendResponse({ ok: true, result }),
    (error: unknown) => sendResponse({ ok: false, code: error instanceof Refused ? error.code : "failed" }),
  );
  return true; // answer asynchronously
});

// A captured password never follows the user to another origin, and never outlives its tab.
api.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId !== 0) return;
  const proposal = proposeOrigin(details.url);
  if (pending.navigated(details.tabId, proposal.ok ? proposal.origin : null)) clearBadge(details.tabId);
});
api.tabs.onRemoved.addListener((tabId) => {
  pending.drop(tabId);
});

// Keep the toolbar and the pages honest while nobody clicks: ask the engine twice a minute, and drop expired captures.
// (An operation never relies on this: it asks for itself.)
api.alarms.create(POLL_ALARM, { periodInMinutes: POLL_MINUTES });
api.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name !== POLL_ALARM) return;
  for (const tabId of pending.expired(now())) {
    pending.drop(tabId);
    clearBadge(tabId);
  }
  void confirm();
});
