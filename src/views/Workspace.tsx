import { useState, type ReactNode } from "react";
import { Button, Notice, useShortcuts } from "@rightkit/react-shell/react";
import { COPY } from "../copy";
import { VaultSessionProvider } from "../lib/session";
import { vault, type CapturedLogin, type Collection, type ItemSummary, type VaultStatus } from "../lib/vault";
import AgentsView, { type AgentsSection } from "./AgentsView";
import HealthView from "./HealthView";
import MigrationView from "./MigrationView";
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
  /** Browser-extension captured logins awaiting explicit owner confirmation. */
  captures: readonly CapturedLogin[];
  onDismissCapture: (id: string) => void;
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
  else if (p.active === "health") body = <HealthView items={p.allItems} />;
  else if (p.active === "migration") body = <MigrationView collections={p.collections} onImported={p.onRefresh} />;
  else body = <VaultView key={p.active} items={p.items} collections={p.collections} onChanged={p.onRefresh} />;

  const activeCapture = unlocked ? p.captures[0] : undefined;

  return (
    <VaultSessionProvider onLocked={p.onLocked}>
      <div className="flex h-full min-h-0 flex-col">
        {p.notice ? <div className="p-3"><Notice tone="bad" data-testid="vault-notice-global">{p.notice}</Notice></div> : null}
        {activeCapture ? (
          <CaptureBanner
            capture={activeCapture}
            items={p.allItems}
            collections={p.collections}
            onSaved={() => { p.onDismissCapture(activeCapture.id); p.onRefresh(); }}
            onDismiss={() => p.onDismissCapture(activeCapture.id)}
          />
        ) : null}
        <div className="min-h-0 flex-1">{body}</div>
      </div>
      {p.quickOpen && unlocked ? <QuickAccess items={p.allItems} onClose={() => p.onQuickOpen(false)} /> : null}
    </VaultSessionProvider>
  );
}

/** Owner confirmation banner for logins captured by the browser extension. Never auto-saves. */
function CaptureBanner({
  capture,
  items,
  collections,
  onSaved,
  onDismiss,
}: {
  capture: CapturedLogin;
  items: readonly ItemSummary[];
  collections: readonly Collection[];
  onSaved: () => void;
  onDismiss: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const matched = capture.item_id ? items.find((i) => i.id === capture.item_id) : undefined;

  const confirm = async () => {
    setBusy(true); setError("");
    try {
      if (matched) {
        await vault.update(matched, {
          collection: matched.collection,
          kind: matched.kind,
          title: matched.title,
          username: capture.username || matched.username || undefined,
          origins: matched.origins,
          fields: matched.fields,
          secrets: { password: capture.password },
          removeSecrets: [],
        });
      } else {
        const col = collections[0]?.id;
        if (!col) throw new Error("No vault collection available.");
        await vault.save({
          collection: col,
          kind: "login",
          title: capture.title || capture.origin,
          username: capture.username || undefined,
          origins: capture.origin ? [capture.origin] : [],
          fields: {},
          secrets: { password: capture.password },
        });
      }
      onSaved();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      setBusy(false);
    }
  };

  return (
    <div className="rp-line flex flex-wrap items-center justify-between gap-3 border-b px-4 py-3" data-testid="capture-banner">
      <div className="min-w-0 flex-1">
        <div className="font-medium text-sm">
          {matched ? COPY.capture.updateTitle(matched.title, capture.origin) : COPY.capture.newTitle(capture.origin)}
        </div>
        <div className="rp-muted text-xs">{COPY.capture.body(capture.username)}</div>
        {error ? <div className="rp-muted text-xs" role="alert">{error}</div> : null}
      </div>
      <div className="flex gap-2">
        <Button variant="primary" size="sm" data-testid="capture-confirm" disabled={busy} onClick={() => void confirm()}>
          {busy ? COPY.capture.saving : (matched ? COPY.capture.update : COPY.capture.save)}
        </Button>
        <Button variant="ghost" size="sm" data-testid="capture-dismiss" disabled={busy} onClick={onDismiss}>
          {COPY.capture.dismiss}
        </Button>
      </div>
    </div>
  );
}
