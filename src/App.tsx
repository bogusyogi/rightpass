import { useEffect, useState } from "react";
import type { NavGroup } from "@rightkit/react-shell";
import { AppShell, Button, StatusRow } from "@rightkit/react-shell/react";
import type { PersistedOnboardingState } from "@rightkit/onboarding";
import { SettingsPanel, standardSections } from "@rightkit/settings-ui";
import "@rightkit/settings-ui/settings.css";
import { invoke } from "./lib/host";
import { legalDocuments } from "./lib/legal";
import { detectPlatform } from "./lib/platform";
import { license, licensingEnabled, settings } from "./lib/services";
import { shell, shellBridge } from "./lib/shell";
import Setup, { setupComplete } from "./Setup";
import { COPY } from "./copy";
import { ITEMS, PENDING, PRINCIPALS, RECEIPTS, type ItemKind, type VaultItem } from "./fixtures/synthetic";
import AgentsView, { type AgentsSection } from "./views/AgentsView";
import VaultView from "./views/VaultView";
import { version } from "../package.json";

const N = COPY.nav;
const VAULTS: readonly VaultItem["vault"][] = ["personal", "work", "agents"];
const KINDS: readonly ItemKind[] = ["login", "passkey", "api", "ssh", "card", "note", "identity"];
const AGENT_SECTIONS: readonly AgentsSection[] = ["approvals", "principals", "activity"];
const vaultLabel = (v: VaultItem["vault"]) => (v === "agents" ? N.agentVault : N[v]);
const count = (n: number) => (n > 0 ? String(n) : undefined);

// Composition: which destinations exist and their order. The shell draws the fused sidebar, titlebar and active row.
const NAV: readonly NavGroup[] = [
  { title: N.vaults, items: [
    { id: "all", label: N.all, badge: count(ITEMS.length) },
    ...VAULTS.map((v) => ({ id: `vault:${v}`, label: vaultLabel(v), badge: count(ITEMS.filter((i) => i.vault === v).length) })),
  ] },
  { title: N.types, items: KINDS.map((k) => ({ id: `kind:${k}`, label: N[k], badge: count(ITEMS.filter((i) => i.kind === k).length) })) },
  { title: N.agents, items: [
    { id: "approvals", label: N.approvals, badge: count(PENDING.length) },
    { id: "principals", label: N.principals },
    { id: "activity", label: N.activity },
  ] },
];

function titleFor(id: string): string {
  for (const g of NAV) for (const i of g.items) if (i.id === id) return i.label;
  return COPY.app;
}

function itemsFor(id: string): readonly VaultItem[] {
  if (id.startsWith("vault:")) return ITEMS.filter((i) => `vault:${i.vault}` === id);
  if (id.startsWith("kind:")) return ITEMS.filter((i) => `kind:${i.kind}` === id);
  return ITEMS;
}

type Phase = { kind: "loading" } | { kind: "setup" | "app"; licensing: boolean } | { kind: "error"; message: string };

export default function App() {
  const [phase, setPhase] = useState<Phase>({ kind: "loading" });
  const [active, setActive] = useState("all");
  const [doctor, setDoctor] = useState<string>("");
  const platform = detectPlatform();

  useEffect(() => {
    let live = true;
    void (async () => {
      try {
        const licensing = await licensingEnabled();
        const state = (await settings.load()).values["onboarding.state"] as PersistedOnboardingState | undefined;
        if (live) setPhase({ kind: setupComplete(state, licensing) ? "app" : "setup", licensing });
      } catch (e) {
        if (live) setPhase({ kind: "error", message: e instanceof Error ? e.message : String(e) });
      }
    })();
    return () => { live = false; };
  }, []);

  if (phase.kind === "loading") return <p className="p-4" data-testid="loading">Loading…</p>;
  if (phase.kind === "error") return <p className="p-4" role="alert" data-testid="startup-error">{phase.message}</p>;
  if (phase.kind === "setup") return <Setup licensing={phase.licensing} onDone={() => setPhase({ kind: "app", licensing: phase.licensing })} />;

  const openExternal = (url: string) => shell?.openExternal(url);
  const agentsSection = AGENT_SECTIONS.find((x) => x === active);
  return (
    <AppShell
      title={active === "settings" ? "Settings" : titleFor(active)}
      groups={NAV}
      activeId={active}
      onNavigate={setActive}
      onOpenSettings={() => setActive("settings")}
      settingsActive={active === "settings"}
      sidebarResizable={{ storageKey: "rightpass.sidebar" }}
      wordmark={<span><span style={{ color: "var(--rk-accent)" }}>Right</span>Pass</span>}
      titlebarEnd={
        <div className="flex items-center gap-2">
          <span className="rp-tag" data-tone="idle" data-testid="vault-state">{COPY.titlebar.synthetic}</span>
          <Button variant="ghost" size="sm">{COPY.titlebar.quickAccess}</Button>
          <Button variant="secondary" size="sm">{COPY.titlebar.lock}</Button>
        </div>
      }
      statusFooter={
        <>
          <StatusRow tone={doctor ? "ok" : "idle"} label={COPY.status.engine} value={doctor ? COPY.status.engineRunning : COPY.status.engineValue} />
          <StatusRow tone="idle" label={COPY.status.sync} value={COPY.status.syncValue} />
          <StatusRow tone="ok" label={COPY.status.agents} value={COPY.status.agentsValue} />
          <div className="rp-faint flex items-center justify-between px-2 text-xs">
            <span data-testid="platform">{platform}</span>
            <button
              type="button"
              data-testid="run-doctor"
              className="cursor-pointer border-0 bg-transparent p-0 underline"
              style={{ color: "inherit" }}
              onClick={async () => setDoctor(JSON.stringify(await invoke("engine_call", { cmd: "doctor", input: {} })))}
            >
              {COPY.status.check}
            </button>
            <span data-testid="doctor" className="sr-only">{doctor}</span>
          </div>
        </>
      }
      bridge={shellBridge}
      platform={platform}
    >
      {active === "settings" ? (
        <SettingsPanel
          backend={settings}
          sections={standardSections({
            appearance: false,
            about: { appName: COPY.app, version, platform, openExternal },
            license: phase.licensing ? { client: license, openExternal } : false,
            legal: { documents: legalDocuments, openExternal },
          })}
        />
      ) : agentsSection ? (
        <AgentsView section={agentsSection} pending={PENDING} principals={PRINCIPALS} receipts={RECEIPTS} />
      ) : (
        <VaultView key={active} items={itemsFor(active)} vaultLabel={vaultLabel} />
      )}
    </AppShell>
  );
}
