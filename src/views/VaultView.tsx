import { useState } from "react";
import { Button, DescriptionList, EmptyState, Input } from "@rightkit/react-shell/react";
import { COPY } from "../copy";
import type { VaultItem } from "../fixtures/synthetic";

const T = COPY.vault;

/** List and detail panes inside the shell plane. Presentation only: the items come in, nothing is decrypted here. */
export default function VaultView({ items, vaultLabel }: { items: readonly VaultItem[]; vaultLabel: (v: VaultItem["vault"]) => string }) {
  const [selectedId, setSelectedId] = useState<string | undefined>(items[0]?.id);
  const [query, setQuery] = useState("");
  const shown = items.filter((i) => `${i.title} ${i.subtitle}`.toLowerCase().includes(query.trim().toLowerCase()));
  const selected = shown.find((i) => i.id === selectedId);

  return (
    <div className="grid h-full min-h-0 grid-cols-[minmax(260px,340px)_1fr]" data-testid="vault-view">
      <section className="rp-line flex min-h-0 flex-col border-r" aria-label={T.search}>
        <div className="flex items-center gap-2 p-3">
          <Input type="search" value={query} onChange={(e) => setQuery(e.target.value)} placeholder={T.search} aria-label={T.search} className="min-w-0 flex-1" />
          <Button variant="primary" size="sm">{T.newItem}</Button>
        </div>
        {shown.length === 0 ? (
          <EmptyState title={T.empty}>{T.emptyBody}</EmptyState>
        ) : (
          <div role="listbox" aria-label={T.search} className="min-h-0 flex-1 overflow-y-auto px-2 pb-3">
            {shown.map((item) => (
              <button key={item.id} type="button" role="option" aria-selected={item.id === selected?.id} className="rp-row" onClick={() => setSelectedId(item.id)}>
                <span className="rp-glyph" aria-hidden="true">{item.title.slice(0, 1)}</span>
                <span className="min-w-0 flex-1">
                  <span className="block truncate font-medium">{item.title}</span>
                  <span className="rp-muted block truncate text-sm">{item.subtitle}</span>
                </span>
                {item.agentUse ? <span className="rp-tag" title={item.agentUse}>{COPY.nav.agents}</span> : null}
              </button>
            ))}
          </div>
        )}
      </section>

      <section className="min-h-0 overflow-y-auto p-6" aria-live="polite">
        {!selected ? (
          <EmptyState title={T.select}>{T.selectBody}</EmptyState>
        ) : (
          <div className="mx-auto flex max-w-2xl flex-col gap-5" data-testid="item-detail">
            <header className="flex items-center gap-4">
              <span className="rp-glyph" style={{ width: 48, height: 48, fontSize: 18 }} aria-hidden="true">{selected.title.slice(0, 1)}</span>
              <div className="min-w-0 flex-1">
                <h1 className="m-0 truncate text-xl font-semibold">{selected.title}</h1>
                <p className="rp-muted m-0 text-sm">{vaultLabel(selected.vault)} · {T.updated} {selected.updated}</p>
              </div>
              <Button variant="secondary" size="sm">{T.edit}</Button>
            </header>

            {selected.username ? (
              <div className="rp-panel divide-y" style={{ borderColor: "var(--rk-line)" }}>
                <SecretRow label={T.username} value={selected.username} action={T.copy} />
                <SecretRow label={T.password} value={T.hidden} action={T.reveal} mono />
                {selected.hasTotp ? <SecretRow label={T.totp} value="••• •••" action={T.copy} mono /> : null}
              </div>
            ) : null}

            <DescriptionList
              items={[
                ...(selected.origin ? [{ label: T.fillsOn, value: <span><span className="rp-mono">{selected.origin}</span> <span className="rp-tag" data-tone="idle">{T.exactOnly}</span></span> }] : []),
                { label: T.agentUse, value: selected.agentUse ?? <span className="rp-muted">{T.noAgent}</span> },
                { label: T.vault, value: vaultLabel(selected.vault) },
              ]}
            />
          </div>
        )}
      </section>
    </div>
  );
}

function SecretRow({ label, value, action, mono }: { label: string; value: string; action: string; mono?: boolean }) {
  return (
    <div className="rp-line flex items-center gap-3 px-4 py-3">
      <div className="min-w-0 flex-1">
        <div className="rp-muted text-xs">{label}</div>
        <div className={mono ? "rp-mono truncate" : "truncate"}>{value}</div>
      </div>
      <Button variant="ghost" size="sm">{action}</Button>
    </div>
  );
}
