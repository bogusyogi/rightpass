import { useCallback, useEffect, useState } from "react";
import type { NavGroup } from "@rightkit/react-shell";
import { AppShell, Button, StatusRow } from "@rightkit/react-shell/react";
import type { PersistedOnboardingState } from "@rightkit/onboarding";
import { relaunch } from "@tauri-apps/plugin-process";
import { SettingsPanel, standardSections, type SettingsSection } from "@rightkit/settings-ui";
import "@rightkit/settings-ui/settings.css";
import { clearIfOurs } from "./lib/clipboard";
import { engineDoctor } from "./lib/engine";
import { legalDocuments } from "./lib/legal";
import { detectPlatform } from "./lib/platform";
import { license, licensingEnabled, settings } from "./lib/services";
import { errorText } from "./lib/session";
import { shell, shellBridge } from "./lib/shell";
import { updates } from "./lib/updates";
import Setup, { setupComplete } from "./Setup";
import { COPY } from "./copy";
import { agents } from "./lib/agents";
import { sync, type SyncStatus } from "./lib/sync";
import { ITEM_KINDS, isLocked, vault, type CapturedLogin, type Collection, type ItemSummary, type VaultStatus } from "./lib/vault";
import SecuritySettings from "./views/SecuritySettings";
import Workspace from "./views/Workspace";
import { version } from "../package.json";

const N = COPY.nav;
/** How often the window asks the engine whether it is still unlocked (an OS lock or an idle lock happens outside this window). */
const STATUS_POLL_MS = 10_000;
const count = (n: number) => (n > 0 ? String(n) : undefined);

// Composition: which destinations exist and their order. The shell draws the fused sidebar, titlebar and active row.
function navFor(collections: readonly Collection[], items: readonly ItemSummary[], pending: number, conflicts: number): readonly NavGroup[] {
  return [
    { title: N.vaults, items: [
      { id: "all", label: N.all, badge: count(items.length) },
      ...collections.map((c) => ({ id: `vault:${c.id}`, label: c.name, badge: count(c.items) })),
    ] },
    { title: N.types, items: ITEM_KINDS.map((k) => ({ id: `kind:${k}`, label: N[k], badge: count(items.filter((i) => i.kind === k).length) })) },
    { title: N.agents, items: [
      { id: "approvals", label: N.approvals, badge: count(pending) },
      { id: "principals", label: N.principals },
      { id: "workloads", label: N.workloads },
      { id: "activity", label: N.activity },
    ] },
    { title: N.sync, items: [
      { id: "sync", label: N.syncStatus, badge: count(conflicts) },
      { id: "devices", label: N.devices },
      { id: "recovery", label: N.recoveryBackup },
    ] },
    { title: N.tools, items: [
      { id: "health", label: N.health },
      { id: "migration", label: N.migration },
    ] },
  ];
}

/** Footer tone: a finding about the server or this device is bad; an up-to-date sync is ok; anything else is idle. */
function syncTone(status: SyncStatus | undefined): "ok" | "bad" | "idle" {
  if (!status || status.state === "off") return "idle";
  if (status.state === "halted" || status.state === "error") return "bad";
  return status.state === "idle" ? "ok" : "idle";
}

function titleFor(nav: readonly NavGroup[], id: string): string {
  for (const g of nav) for (const i of g.items) if (i.id === id) return i.label;
  return COPY.app;
}

function itemsFor(items: readonly ItemSummary[], id: string): readonly ItemSummary[] {
  if (id.startsWith("vault:")) return items.filter((i) => `vault:${i.collection}` === id);
  if (id.startsWith("kind:")) return items.filter((i) => `kind:${i.kind}` === id);
  return items;
}

type Phase = { kind: "loading" } | { kind: "setup" | "app"; licensing: boolean } | { kind: "error"; message: string };

export default function App() {
  const [phase, setPhase] = useState<Phase>({ kind: "loading" });
  const [active, setActive] = useState("all");
  const [doctor, setDoctor] = useState<string>("");
  const [status, setStatus] = useState<VaultStatus | undefined>();
  const [collections, setCollections] = useState<readonly Collection[]>([]);
  const [items, setItems] = useState<readonly ItemSummary[]>([]);
  const [vaultError, setVaultError] = useState("");
  const [notice, setNotice] = useState("");
  const [quickOpen, setQuickOpen] = useState(false);
  const [pending, setPending] = useState(0);
  const [captures, setCaptures] = useState<readonly CapturedLogin[]>([]);
  const [syncStatus, setSyncStatus] = useState<SyncStatus | undefined>();
  const platform = detectPlatform();
  const inApp = phase.kind === "app";
  const unlocked = status?.unlocked === true;

  // Locked: this window holds no items, and a secret this window copied is taken off the clipboard (if still there).
  const drop = useCallback(() => {
    setCollections([]); setItems([]); setCaptures([]); setQuickOpen(false);
    void clearIfOurs();
  }, []);
  const markLocked = useCallback(() => {
    setStatus((s) => (s ? { ...s, unlocked: false } : s));
    drop();
  }, [drop]);

  // The vault's state is the engine's: read it on entry and after every change.
  const refresh = useCallback(async () => {
    try {
      const next = await vault.status();
      setStatus(next);
      if (next.unlocked) {
        const [c, i] = await Promise.all([vault.collections(), vault.list()]);
        setCollections(c); setItems(i);
      } else {
        drop();
      }
      setVaultError("");
    } catch (e) {
      if (isLocked(e)) { markLocked(); setVaultError(""); }
      else setVaultError(errorText(e));
    }
  }, [drop, markLocked]);
  useEffect(() => { if (inApp) void refresh(); }, [inApp, refresh]);

  // Notice a lock that happened elsewhere (sleep, idle, another process): status only, never the item list.
  useEffect(() => {
    if (!inApp || !unlocked) return;
    const timer = window.setInterval(() => {
      void vault.status().then((s) => { if (!s.unlocked) { setStatus(s); drop(); } }, (e) => { if (isLocked(e)) markLocked(); });
    }, STATUS_POLL_MS);
    return () => window.clearInterval(timer);
  }, [inApp, unlocked, drop, markLocked]);

  // The Approvals badge: how many agent requests wait. A count only; the view itself reads the details.
  useEffect(() => {
    if (!inApp || !unlocked) { setPending(0); return; }
    const read = () => { if (document.visibilityState === "visible") void agents.approvals().then((r) => setPending(r.length), () => undefined); };
    read();
    const timer = window.setInterval(read, 3_000);
    return () => window.clearInterval(timer);
  }, [inApp, unlocked]);

  // Browser-extension captured logins waiting for explicit owner confirmation (never auto-saved; cleared on lock).
  useEffect(() => {
    if (!inApp || !unlocked) { setCaptures([]); return; }
    const poll = () => {
      if (document.visibilityState !== "visible") return;
      void vault.takeCaptures().then((fresh) => {
        if (fresh.length > 0) setCaptures((prev) => [...prev, ...fresh]);
      }, () => undefined);
    };
    poll();
    const timer = window.setInterval(poll, 4_000);
    return () => window.clearInterval(timer);
  }, [inApp, unlocked]);

  // The footer's sync row: the engine's own status (a read, never a sync pass).
  useEffect(() => {
    if (!inApp || !unlocked) { setSyncStatus(undefined); return; }
    const read = () => { if (document.visibilityState === "visible") void sync.status().then(setSyncStatus, () => undefined); };
    read();
    const timer = window.setInterval(read, 10_000);
    return () => window.clearInterval(timer);
  }, [inApp, unlocked]);

  useEffect(() => {
    let live = true;
    void (async () => {
      try {
        const licensing = await licensingEnabled();
        const state = (await settings.load()).values["onboarding.state"] as PersistedOnboardingState | undefined;
        if (live) setPhase({ kind: setupComplete(state, licensing) ? "app" : "setup", licensing });
      } catch (e) {
        if (live) setPhase({ kind: "error", message: errorText(e) });
      }
    })();
    return () => { live = false; };
  }, []);

  if (phase.kind === "loading") return <p className="p-4" data-testid="loading">Loading…</p>;
  if (phase.kind === "error") return <p className="p-4" role="alert" data-testid="startup-error">{phase.message}</p>;
  if (phase.kind === "setup") return <Setup licensing={phase.licensing} onDone={() => setPhase({ kind: "app", licensing: phase.licensing })} />;

  const openExternal = (url: string) => shell?.openExternal(url);
  const nav = navFor(collections, items, pending, syncStatus?.conflicts ?? 0);
  // Lock: the engine drops its keys first. If it refuses, say so and keep showing the truth (still unlocked).
  const lock = async () => {
    setNotice("");
    try { await vault.lock(); } catch (e) { if (!isLocked(e)) setNotice(errorText(e)); }
    await refresh();
  };
  return (
    <AppShell
      title={active === "settings" ? "Settings" : titleFor(nav, active)}
      groups={nav}
      activeId={active}
      onNavigate={setActive}
      onOpenSettings={() => setActive("settings")}
      settingsActive={active === "settings"}
      sidebarResizable={{ storageKey: "rightpass.sidebar" }}
      wordmark={<span><span style={{ color: "var(--rk-accent)" }}>Right</span>Pass</span>}
      titlebarEnd={
        <div className="flex items-center gap-2">
          <span className="rp-tag" data-tone={unlocked ? "ok" : "idle"} data-testid="vault-state">{unlocked ? COPY.titlebar.unlocked : COPY.titlebar.locked}</span>
          <Button variant="ghost" size="sm" data-testid="quick-access" title={COPY.titlebar.quickAccessHint} disabled={!unlocked} onClick={() => setQuickOpen(true)}>{COPY.titlebar.quickAccess}</Button>
          <Button variant="secondary" size="sm" data-testid="lock" disabled={!unlocked} onClick={() => void lock()}>{COPY.titlebar.lock}</Button>
        </div>
      }
      statusFooter={
        <>
          <StatusRow tone={doctor ? "ok" : "idle"} label={COPY.status.engine} value={doctor ? COPY.status.engineRunning : COPY.status.engineValue} />
          <StatusRow tone={syncTone(syncStatus)} label={COPY.status.sync} value={syncStatus && syncStatus.state !== "off" ? (COPY.sync.states as Record<string, string>)[syncStatus.state] ?? syncStatus.state : COPY.status.syncValue} />
          <StatusRow tone={pending > 0 ? "ok" : "idle"} label={COPY.status.agents} value={pending > 0 ? COPY.status.agentsWaiting(pending) : COPY.status.agentsValue} />
          <div className="rp-faint flex items-center justify-between px-2 text-xs">
            <span data-testid="platform">{platform}</span>
            <button
              type="button"
              data-testid="run-doctor"
              className="cursor-pointer border-0 bg-transparent p-0 underline"
              style={{ color: "inherit" }}
              onClick={async () => setDoctor(await engineDoctor())}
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
      <Workspace
        active={active}
        status={status}
        collections={collections}
        items={itemsFor(items, active)}
        allItems={items}
        captures={captures}
        onDismissCapture={(id) => setCaptures((all) => all.filter((c) => c.id !== id))}
        vaultError={vaultError}
        notice={notice}
        quickOpen={quickOpen}
        onQuickOpen={setQuickOpen}
        onRefresh={() => void refresh()}
        onLocked={() => { markLocked(); void refresh(); }}
        settings={
          <SettingsPanel
            backend={settings}
            sections={[
              {
                id: "security",
                label: COPY.security.sectionLabel,
                order: 50,
                keywords: ["biometric", "touch id", "windows hello", "password", "master password"],
                render: () => <SecuritySettings status={status} onChanged={() => void refresh()} onLocked={() => { markLocked(); void refresh(); }} />,
              } satisfies SettingsSection,
              ...standardSections({
                appearance: false,
                updates: { client: updates, currentVersion: version, onRestart: () => void relaunch() },
                about: { appName: COPY.app, version, platform, openExternal },
                license: phase.licensing ? { client: license, openExternal } : false,
                legal: { documents: legalDocuments, openExternal },
              }),
            ]}
          />
        }
      />
    </AppShell>
  );
}
