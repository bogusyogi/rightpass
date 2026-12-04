import { createContext, useCallback, useContext, type ReactNode } from "react";
import { isLocked } from "./engine";

interface VaultSession {
  /** The engine said `locked`: drop what the window holds and show the unlock screen. */
  onLocked: () => void;
}

const Session = createContext<VaultSession>({ onLocked: () => undefined });

export function VaultSessionProvider({ onLocked, children }: { onLocked: () => void; children: ReactNode }) {
  return <Session.Provider value={{ onLocked }}>{children}</Session.Provider>;
}

export const errorText = (e: unknown): string => (e instanceof Error ? e.message : String(e));

/**
 * Run an engine call for a view. A `locked` refusal sends the whole window back to the unlock screen; any other
 * failure goes to `fail` (a message to show) and the call resolves to `undefined`.
 */
export function useVaultGuard() {
  const { onLocked } = useContext(Session);
  return useCallback(
    async <T,>(work: () => Promise<T>, fail?: (message: string) => void): Promise<T | undefined> => {
      try {
        return await work();
      } catch (e) {
        if (isLocked(e)) onLocked();
        else fail?.(errorText(e));
        return undefined;
      }
    },
    [onLocked],
  );
}
