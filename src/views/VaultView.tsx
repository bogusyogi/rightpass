import { useState } from "react";
import { Button, DescriptionList, EmptyState, Input, Notice, PromptDialog } from "@rightkit/react-shell/react";
import { COPY } from "../copy";
import { copyText } from "../lib/clipboard";
import { filterItems } from "../lib/items";
import { useVaultGuard } from "../lib/session";
import { vault, type Collection, type ItemSummary } from "../lib/vault";
import GeneratorDialog from "./GeneratorDialog";
import ItemForm from "./ItemForm";
import SecretRow from "./SecretRow";
import TotpRow from "./TotpRow";

const T = COPY.vault;

/**
 * List and detail panes inside the shell plane. Everything shown comes from list results (no secrets). A secret is
 * fetched from the engine only through SecretRow, on an explicit Reveal or Copy.
 */
export default function VaultView({ items, collections, onChanged }: { items: readonly ItemSummary[]; collections: readonly Collection[]; onChanged: () => void }) {
  const guard = useVaultGuard();
  const [selectedId, setSelectedId] = useState<string | undefined>(items[0]?.id);
  const [query, setQuery] = useState("");
  const [editing, setEditing] = useState<ItemSummary | "new" | undefined>();
  const [newVault, setNewVault] = useState(false);
  const [generator, setGenerator] = useState(false);
  const [notice, setNotice] = useState("");
  const shown = filterItems(items, query);
  const selected = shown.find((i) => i.id === selectedId);
  const nameOf = (id: string) => collections.find((c) => c.id === id)?.name ?? id;

  const addVault = (name: string) => {
    setNewVault(false);
    void guard(async () => { await vault.addCollection(name.trim()); onChanged(); }, setNotice);
  };

  return (
    <div className="grid h-full min-h-0 grid-cols-[minmax(260px,340px)_1fr]" data-testid="vault-view">
      <section className="rp-line flex min-h-0 flex-col border-r" aria-label={T.search}>
        <div className="flex items-center gap-2 p-3">
          <Input type="search" data-testid="vault-search" autoComplete="off" spellCheck={false} value={query} onChange={(e) => setQuery(e.target.value)} placeholder={T.search} aria-label={T.search} className="min-w-0 flex-1" />
          <Button variant="primary" size="sm" data-testid="new-item" onClick={() => { setEditing("new"); setNotice(""); }}>{T.newItem}</Button>
        </div>
        <div className="flex items-center gap-2 px-3 pb-2">
          <Button variant="ghost" size="sm" data-testid="new-vault" onClick={() => setNewVault(true)}>{T.newVault}</Button>
          <Button variant="ghost" size="sm" data-testid="open-generator" onClick={() => setGenerator(true)}>{T.generator}</Button>
        </div>
        {notice ? <div className="px-3 pb-2"><Notice tone="bad" data-testid="vault-notice">{notice}</Notice></div> : null}
        {shown.length === 0 ? (
          items.length === 0 ? <EmptyState title={T.empty}>{T.emptyBody}</EmptyState> : <EmptyState title={T.noResults}>{T.noResultsBody}</EmptyState>
        ) : (
          <div role="listbox" aria-label={T.search} data-testid="item-list" className="min-h-0 flex-1 overflow-y-auto px-2 pb-3">
            {shown.map((item) => (
              <button key={item.id} type="button" role="option" data-testid="item-row" data-item-id={item.id} aria-selected={item.id === selected?.id} className="rp-row" onClick={() => { setSelectedId(item.id); setEditing(undefined); }}>
                <span className="rp-glyph" aria-hidden="true">{item.title.slice(0, 1)}</span>
                <span className="min-w-0 flex-1">
                  <span className="block truncate font-medium">{item.title}</span>
                  <span className="rp-muted block truncate text-sm">{item.username ?? COPY.nav[item.kind]}</span>
                </span>
              </button>
            ))}
          </div>
        )}
      </section>

      <section className="min-h-0 overflow-y-auto p-6" aria-live="polite">
        {editing ? (
          <ItemForm
            key={editing === "new" ? "new" : editing.id}
            item={editing === "new" ? undefined : editing}
            collections={collections}
            onCancel={() => setEditing(undefined)}
            onSaved={(saved) => { setEditing(undefined); setSelectedId(saved?.id); onChanged(); }}
          />
        ) : !selected ? (
          <EmptyState title={T.select}>{T.selectBody}</EmptyState>
        ) : (
          <div className="mx-auto flex max-w-2xl flex-col gap-5" data-testid="item-detail" data-item-id={selected.id}>
            <header className="flex items-center gap-4">
              <span className="rp-glyph" style={{ width: 48, height: 48, fontSize: 18 }} aria-hidden="true">{selected.title.slice(0, 1)}</span>
              <div className="min-w-0 flex-1">
                <h1 className="m-0 truncate text-xl font-semibold" data-testid="item-title-text">{selected.title}</h1>
                <p className="rp-muted m-0 text-sm">{nameOf(selected.collection)} · {T.updated} {new Date(selected.updated_at * 1000).toLocaleDateString()}</p>
              </div>
              <Button variant="secondary" size="sm" data-testid="item-edit" onClick={() => setEditing(selected)}>{T.edit}</Button>
            </header>

            <div className="rp-panel divide-y" style={{ borderColor: "var(--rk-line)" }}>
              {selected.username ? <UsernameRow value={selected.username} /> : null}
              {selected.secret_fields.includes("totp_seed") || selected.secret_fields.includes("totp") ? (
                <TotpRow key={`totp:${selected.id}:${selected.revision}`} id={selected.id} />
              ) : null}
              {selected.secret_fields.map((field) => (
                <SecretRow key={`${selected.id}:${selected.revision}:${field}`} id={selected.id} field={field} />
              ))}
            </div>

            <DescriptionList
              items={[
                { label: T.fillsOn, value: selected.origins.length ? <span>{selected.origins.map((o) => <span key={o} className="rp-mono">{o} </span>)}<span className="rp-tag" data-tone="idle">{T.exactOnly}</span></span> : <span className="rp-muted">{T.noOrigin}</span> },
                { label: T.agentUse, value: <span className="rp-muted">{T.noAgent}</span> },
                { label: T.vault, value: nameOf(selected.collection) },
                ...Object.entries(selected.fields).map(([name, value]) => ({ label: name, value })),
              ]}
            />
          </div>
        )}
      </section>

      {newVault ? <PromptDialog title={T.newVault} label={T.vaultName} confirmLabel={T.create} cancelLabel={T.cancel} validate={(v) => (v.trim() === "" ? T.vaultName : null)} onSubmit={addVault} onCancel={() => setNewVault(false)} /> : null}
      {generator ? <GeneratorDialog onClose={() => setGenerator(false)} /> : null}
    </div>
  );
}

/** A user name is not a secret: it is shown, and copying it needs no timed clear. */
function UsernameRow({ value }: { value: string }) {
  const [note, setNote] = useState("");
  return (
    <div className="rp-line flex items-center gap-3 px-4 py-3" data-testid="username-row">
      <div className="min-w-0 flex-1">
        <div className="rp-muted text-xs">{T.username}</div>
        <div className="truncate" data-testid="item-username-text">{value}</div>
        {note ? <div className="rp-muted text-xs" role="status">{note}</div> : null}
      </div>
      <Button variant="ghost" size="sm" data-testid="copy-username" onClick={() => void copyText(value).then(() => setNote(T.copied), (e) => setNote(e instanceof Error ? e.message : String(e)))}>{T.copy}</Button>
    </div>
  );
}
