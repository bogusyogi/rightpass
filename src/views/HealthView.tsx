import { useCallback, useEffect, useMemo, useState } from "react";
import { Button, ConfirmDialog, EmptyState, Notice } from "@rightkit/react-shell/react";
import { COPY } from "../copy";
import { health, type HealthReport, type ItemHealth } from "../lib/health";
import { useVaultGuard } from "../lib/session";
import type { ItemSummary } from "../lib/vault";

const T = COPY.health;
type Filter = "all" | "breached" | "weak" | "reused" | "old" | "2fa";

function hasIssue(h: ItemHealth): boolean {
  return h.weak || Boolean(h.reused_group) || Boolean(h.duplicate_group) || h.old || h.missing_2fa_hint || h.breached === true;
}

/**
 * Local password health & explicit opt-in k-anonymity breach check (RP-C47, RP-C48, RP-C90).
 * Backed by `rightkit-vault-health` inside the engine; zero passwords or hashes reach the UI.
 */
export default function HealthView({ items }: { items: readonly ItemSummary[] }) {
  const guard = useVaultGuard();
  const [report, setReport] = useState<HealthReport | undefined>();
  const [filter, setFilter] = useState<Filter>("all");
  const [busy, setBusy] = useState(false);
  const [breaching, setBreaching] = useState(false);
  const [confirmBreach, setConfirmBreach] = useState(false);
  const [error, setError] = useState("");

  const byId = useMemo(() => new Map(items.map((i) => [i.id, i])), [items]);

  const load = useCallback(async () => {
    setBusy(true); setError("");
    const next = await guard(() => health.report(), () => setError(T.failed));
    setBusy(false);
    if (next) setReport(next);
  }, [guard]);

  useEffect(() => {
    void load();
  }, [load]);

  const runBreachCheck = async () => {
    setConfirmBreach(false);
    setBreaching(true); setError("");
    const next = await guard(() => health.breachCheck(), setError);
    setBreaching(false);
    if (next) setReport(next);
  };

  const rows = useMemo(() => {
    if (!report) return [];
    return report.items.filter((h) => {
      if (filter === "breached") return h.breached === true;
      if (filter === "weak") return h.weak;
      if (filter === "reused") return Boolean(h.reused_group) || Boolean(h.duplicate_group);
      if (filter === "old") return h.old;
      if (filter === "2fa") return h.missing_2fa_hint;
      return hasIssue(h);
    });
  }, [report, filter]);

  const s = report?.summary;

  return (
    <div className="h-full min-h-0 overflow-y-auto p-6" data-testid="health-view">
      <div className="mx-auto flex max-w-3xl flex-col gap-5">
        <header className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 flex-1">
            <h1 className="m-0 text-xl font-semibold">{T.title}</h1>
            <p className="rp-muted mt-1 mb-0 text-sm">{T.intro}</p>
          </div>
          <div className="flex gap-2">
            <Button variant="secondary" size="sm" data-testid="health-refresh" disabled={busy || breaching} onClick={() => void load()}>
              {T.refresh}
            </Button>
            <Button variant="primary" size="sm" data-testid="health-breach-check" disabled={busy || breaching} onClick={() => setConfirmBreach(true)}>
              {breaching ? T.breachRunning : T.breachButton}
            </Button>
          </div>
        </header>

        {error ? <Notice tone="bad" data-testid="health-error">{error}</Notice> : null}

        {s ? (
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6" data-testid="health-summary">
            <Stat label={T.statTotal} value={String(s.items)} />
            <Stat label={T.statWeak} value={String(s.weak)} bad={s.weak > 0} />
            <Stat label={T.statReused} value={String(s.reused_items)} bad={s.reused_items > 0} />
            <Stat label={T.statOld} value={String(s.old)} bad={s.old > 0} />
            <Stat label={T.stat2fa} value={String(s.missing_2fa_hint)} />
            <Stat label={T.statBreached} value={s.breached === null ? T.notChecked : String(s.breached)} bad={(s.breached ?? 0) > 0} />
          </div>
        ) : null}

        <div className="flex flex-wrap gap-2" role="tablist" aria-label={T.title}>
          {(
            [
              ["all", T.filterAll],
              ["breached", T.filterBreached],
              ["weak", T.filterWeak],
              ["reused", T.filterReused],
              ["old", T.filterOld],
              ["2fa", T.filter2fa],
            ] as const
          ).map(([id, label]) => (
            <Button key={id} variant={filter === id ? "primary" : "ghost"} size="sm" data-testid={`health-filter-${id}`} onClick={() => setFilter(id)}>
              {label}
            </Button>
          ))}
        </div>

        {!report ? null : report.summary.items === 0 ? (
          <EmptyState title={T.empty}>{T.emptyBody}</EmptyState>
        ) : rows.length === 0 ? (
          <EmptyState title={T.allClear}>{T.allClearBody}</EmptyState>
        ) : (
          <div className="rp-panel divide-y" style={{ borderColor: "var(--rk-line)" }} data-testid="health-list">
            {rows.map((h) => {
              const item = byId.get(h.item_id);
              return (
                <div key={h.item_id} className="rp-line flex flex-col gap-1.5 px-4 py-3" data-testid="health-row">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="truncate font-medium">{item?.title ?? h.item_id}</div>
                      {item?.username ? <div className="rp-muted truncate text-xs">{item.username}</div> : null}
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {h.breached === true ? <span className="rp-tag" data-tone="bad">{T.badgeBreached}</span> : null}
                      {h.weak ? <span className="rp-tag" data-tone="bad">{T.badgeWeak}</span> : null}
                      {h.reused_group ? <span className="rp-tag" data-tone="bad">{T.badgeReused(h.reused_group)}</span> : null}
                      {h.duplicate_group ? <span className="rp-tag" data-tone="idle">{T.badgeDuplicate(h.duplicate_group)}</span> : null}
                      {h.old ? <span className="rp-tag" data-tone="idle">{T.badgeOld}</span> : null}
                      {h.missing_2fa_hint ? <span className="rp-tag" data-tone="idle">{T.badge2fa}</span> : null}
                    </div>
                  </div>
                  {h.weak_reasons.length > 0 ? (
                    <div className="rp-muted text-xs">
                      {h.weak_reasons.map((r) => T.reasons[r]).join(" · ")}
                    </div>
                  ) : null}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {confirmBreach ? (
        <ConfirmDialog
          title={T.breachConfirmTitle}
          description={T.breachConfirmBody}
          confirmLabel={T.breachConfirmAction}
          cancelLabel={T.cancel}
          onConfirm={() => void runBreachCheck()}
          onCancel={() => setConfirmBreach(false)}
        />
      ) : null}
    </div>
  );
}

function Stat({ label, value, bad }: { label: string; value: string; bad?: boolean }) {
  return (
    <div className="rp-panel flex flex-col gap-0.5 px-3 py-2.5">
      <span className="rp-muted text-xs">{label}</span>
      <span className="text-lg font-semibold" style={bad ? { color: "var(--rk-bad, var(--rk-danger))" } : undefined}>
        {value}
      </span>
    </div>
  );
}
