import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { LOCK_CHANNEL, VaultCallError, VaultClient, isLockedError } from "../crypto/client";
import type { CommandMap, CommandName } from "../crypto/protocol";
import { COPY } from "./copy";
import { clearIfOurs } from "./clipboard";

/** Auto-lock after this long without input (03_Web_Vault.md section 5.6). */
export const AUTO_LOCK_MS = 5 * 60_000;

export type Phase = "loading" | "unenrolled" | "locked" | "unlocked" | "unsupported";

interface Session {
  phase: Phase;
  account: string | undefined;
  notice: string;
  call<C extends CommandName>(command: C, params: CommandMap[C]["params"]): Promise<CommandMap[C]["result"]>;
  /** Mark the vault unlocked after a successful `unlock` or `enroll` call. */
  opened(account: string | undefined): void;
  lock(reason?: string): void;
}

const Ctx = createContext<Session | undefined>(undefined);

export const useSession = (): Session => {
  const s = useContext(Ctx);
  if (!s) throw new Error("useSession outside SessionProvider");
  return s;
};

/** A readable message for an error from the worker. Never shows anything but our own wording. */
export function messageOf(error: unknown): string {
  if (!(error instanceof VaultCallError)) return COPY.web.errorGeneric;
  switch (error.code) {
    case "unlock_failed": return COPY.unlock.wrong;
    case "kdf_unsupported": return COPY.web.kdfUnsupported;
    case "memory": return COPY.web.memory;
    case "unavailable": case "blocked": return COPY.web.storageBlocked;
    case "locked": return COPY.vault.lockedNote;
    default: return error.message || COPY.web.errorGeneric;
  }
}

export function SessionProvider({ children }: { children: ReactNode }) {
  const client = useRef(new VaultClient()).current;
  const [phase, setPhase] = useState<Phase>("loading");
  const [account, setAccount] = useState<string | undefined>();
  const [notice, setNotice] = useState("");
  const last = useRef(Date.now());
  const channel = useRef<BroadcastChannel | undefined>(undefined);
  const phaseRef = useRef<Phase>("loading");
  phaseRef.current = phase;

  const lockLocal = useCallback((reason = "") => {
    if (phaseRef.current !== "unlocked") return;
    // Order matters: end the reveal/clipboard exposure, then terminate the worker (which discards keys and index).
    void clearIfOurs();
    client.lock();
    setAccount(undefined);
    setNotice(reason);
    setPhase("locked");
  }, [client]);

  const lock = useCallback((reason = "") => {
    lockLocal(reason);
    channel.current?.postMessage("lock");
  }, [lockLocal]);

  const call = useCallback(async <C extends CommandName>(command: C, params: CommandMap[C]["params"]) => {
    last.current = Date.now();
    try {
      return await client.call(command, params);
    } catch (error) {
      if (isLockedError(error)) lockLocal();
      throw error;
    }
  }, [client, lockLocal]);

  const opened = useCallback((id: string | undefined) => {
    last.current = Date.now();
    setAccount(id);
    setNotice("");
    setPhase("unlocked");
  }, []);

  // First load: is there a vault in this browser?
  useEffect(() => {
    if (typeof Worker === "undefined" || typeof indexedDB === "undefined" || !globalThis.crypto?.subtle) { setPhase("unsupported"); return; }
    client.call("status", {}).then(
      (s) => setPhase(s.hasVault ? "locked" : "unenrolled"),
      () => setPhase("unsupported"),
    );
  }, [client]);

  // Locks: idle, resume, page hide, back-forward restore, and the other tabs. The broadcast carries the word "lock" only.
  useEffect(() => {
    const touch = () => { last.current = Date.now(); };
    const expired = () => Date.now() - last.current > AUTO_LOCK_MS;
    const check = () => { if (phaseRef.current === "unlocked" && expired()) lock(COPY.web.lockedIdle); };
    const onVisible = () => { if (!document.hidden) check(); };
    const onPageHide = () => lockLocal();
    const onPageShow = (e: PageTransitionEvent) => { if (e.persisted) lockLocal(); else check(); };
    const events = ["pointerdown", "keydown", "wheel", "touchstart"] as const;
    events.forEach((n) => window.addEventListener(n, touch, { passive: true }));
    document.addEventListener("visibilitychange", onVisible);
    window.addEventListener("pagehide", onPageHide);
    window.addEventListener("pageshow", onPageShow);
    const timer = window.setInterval(check, 15_000);
    const bc = typeof BroadcastChannel === "undefined" ? undefined : new BroadcastChannel(LOCK_CHANNEL);
    if (bc) bc.onmessage = (m: MessageEvent<unknown>) => { if (m.data === "lock") lockLocal(); };
    channel.current = bc;
    return () => {
      events.forEach((n) => window.removeEventListener(n, touch));
      document.removeEventListener("visibilitychange", onVisible);
      window.removeEventListener("pagehide", onPageHide);
      window.removeEventListener("pageshow", onPageShow);
      window.clearInterval(timer);
      bc?.close();
      channel.current = undefined;
    };
  }, [lock, lockLocal]);

  const value = useMemo<Session>(() => ({ phase, account, notice, call, opened, lock }), [phase, account, notice, call, opened, lock]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}
