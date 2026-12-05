import type { ReactNode } from "react";
import { Notice, useShortcuts } from "@rightkit/react-shell/react";
import { COPY } from "../copy";
import { VaultSessionProvider } from "../lib/session";
import type { Collection, ItemSummary, VaultStatus } from "../lib/vault";
import AgentsView, { type AgentsSection } from "./AgentsView";
import QuickAccess from "./QuickAccess";
import RecoveryView from "./RecoveryView";
import SyncView, { type SyncSection } from "./SyncView";
import UnlockView from "./UnlockView";
import VaultView from "./VaultView";

export const QUICK_ACCESS_CHORD = "mod+shift+k";
const AGENT_SECTIONS: readonly AgentsSection[] = ["approvals", "principals", "workloads", "activity"];
const SYNC_SECTIONS: readonly SyncSection[] = ["sync", "devices"];

export interface WorkspaceProps {
  active: string;
  status: VaultStatus | undefined;
  collections: readonly Collection[];
  /** The items of the current destination (summaries, no secrets). */
  items: readonly ItemSummary[];
  /** Every item, for Quick Access. */
  allItems: readonly ItemSummary[];
  vaultError: string;
  notice: string;
  quickOpen: boolean;
  onQuickOpen: (open: boolean) => void;
  onRefresh: () => void;
  onLocked: () => void;
  /** Settings is not vault data: it stays reachable while locked. */
  settings: ReactNode;
}

/**
 * The content plane, rendered inside the shell so it can register shortcuts. One rule for every vault-backed view:
 * when the vault is locked, or an engine call answers `locked`, the window shows UnlockView and holds no items.
 */
export default function Workspace(p: WorkspaceProps) {
  const unlocked = p.status?.unlocked === true;
  useShortcuts([{ id: "rightpass.quick-access", chord: QUICK_ACCESS_CHORD, label: COPY.quick.title, group: COPY.app, allowInInput: true, when: () => unlocked, run: () => p.onQuickOpen(true) }]);

  const agentsSection = AGENT_SECTIONS.find((x) => x === p.active);
  const syncSection = SYNC_SECTIONS.find((x) => x === p.active);
  let body: ReactNode;
  if (p.active === "settings") body = p.settings;
  else if (p.vaultError) body = <p className="p-4" role="alert" data-testid="vault-error">{p.vaultError}</p>;
  else if (!p.status) body = <p className="p-4">Loading…</p>;
  else if (!unlocked) body = <UnlockView status={p.status} onUnlocked={p.onRefresh} />;
  else if (agentsSection) body = <AgentsView section={agentsSection} />;
  else if (syncSection) body = <SyncView section={syncSection} />;
  else if (p.active === "recovery") body = <RecoveryView />;
  else body = <VaultView key={p.active} items={p.items} collections={p.collections} onChanged={p.onRefresh} />;

  return (
    <VaultSessionProvider onLocked={p.onLocked}>
      <div className="flex h-full min-h-0 flex-col">
        {p.notice ? <div className="p-3"><Notice tone="bad" data-testid="vault-notice-global">{p.notice}</Notice></div> : null}
        <div className="min-h-0 flex-1">{body}</div>
      </div>
      {p.quickOpen && unlocked ? <QuickAccess items={p.allItems} onClose={() => p.onQuickOpen(false)} /> : null}
    </VaultSessionProvider>
  );
}
