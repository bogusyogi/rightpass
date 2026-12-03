import { useEffect, useState } from "react";
import { Button, DescriptionList, EmptyState, Field, FormStack, Input, Notice, Select } from "@rightkit/react-shell/react";
import { COPY } from "../copy";
import { ITEM_KINDS, vault, type Collection, type ItemKind, type ItemSummary } from "../lib/vault";

const T = COPY.vault;
const SECRET_FIELD = "password";
const CLEAR_CLIPBOARD_MS = 30_000;

/** List and detail panes inside the shell plane. Summaries come in; a secret is fetched from the engine only on Reveal or Copy. */
export default function VaultView({ items, collections, onChanged }: { items: readonly ItemSummary[]; collections: readonly Collection[]; onChanged: () => void }) {
  const [selectedId, setSelectedId] = useState<string | undefined>(items[0]?.id);
  const [query, setQuery] = useState("");
  const [editing, setEditing] = useState<ItemSummary | "new" | undefined>();
  const shown = items.filter((i) => `${i.title} ${i.username ?? ""}`.toLowerCase().includes(query.trim().toLowerCase()));
  const selected = shown.find((i) => i.id === selectedId);
  const nameOf = (id: string) => collections.find((c) => c.id === id)?.name ?? id;

  return (
    <div className="grid h-full min-h-0 grid-cols-[minmax(260px,340px)_1fr]" data-testid="vault-view">
      <section className="rp-line flex min-h-0 flex-col border-r" aria-label={T.search}>
        <div className="flex items-center gap-2 p-3">
          <Input type="search" value={query} onChange={(e) => setQuery(e.target.value)} placeholder={T.search} aria-label={T.search} className="min-w-0 flex-1" />
          <Button variant="primary" size="sm" data-testid="new-item" onClick={() => setEditing("new")}>{T.newItem}</Button>
        </div>
        {shown.length === 0 ? (
          <EmptyState title={T.empty}>{T.emptyBody}</EmptyState>
        ) : (
          <div role="listbox" aria-label={T.search} className="min-h-0 flex-1 overflow-y-auto px-2 pb-3">
            {shown.map((item) => (
              <button key={item.id} type="button" role="option" aria-selected={item.id === selected?.id} className="rp-row" onClick={() => { setSelectedId(item.id); setEditing(undefined); }}>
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
          <div className="mx-auto flex max-w-2xl flex-col gap-5" data-testid="item-detail">
            <header className="flex items-center gap-4">
              <span className="rp-glyph" style={{ width: 48, height: 48, fontSize: 18 }} aria-hidden="true">{selected.title.slice(0, 1)}</span>
              <div className="min-w-0 flex-1">
                <h1 className="m-0 truncate text-xl font-semibold">{selected.title}</h1>
                <p className="rp-muted m-0 text-sm">{nameOf(selected.collection)} · {T.updated} {new Date(selected.updated_at * 1000).toLocaleDateString()}</p>
              </div>
              <Button variant="secondary" size="sm" onClick={() => setEditing(selected)}>{T.edit}</Button>
            </header>

            <div className="rp-panel divide-y" style={{ borderColor: "var(--rk-line)" }}>
              {selected.username ? <PlainRow label={T.username} value={selected.username} /> : null}
              {selected.secret_fields.map((field) => (
                <SecretRow key={`${selected.id}:${selected.revision}:${field}`} id={selected.id} field={field} label={field === SECRET_FIELD ? T.password : field} />
              ))}
            </div>

            <DescriptionList
              items={[
                { label: T.fillsOn, value: selected.origins.length ? <span>{selected.origins.map((o) => <span key={o} className="rp-mono">{o} </span>)}<span className="rp-tag" data-tone="idle">{T.exactOnly}</span></span> : <span className="rp-muted">{T.noOrigin}</span> },
                { label: T.agentUse, value: <span className="rp-muted">{T.noAgent}</span> },
                { label: T.vault, value: nameOf(selected.collection) },
              ]}
            />
          </div>
        )}
      </section>
    </div>
  );
}

async function copyThenClear(value: string) {
  await navigator.clipboard.writeText(value);
  setTimeout(() => { void navigator.clipboard.writeText(""); }, CLEAR_CLIPBOARD_MS);
}

function PlainRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="rp-line flex items-center gap-3 px-4 py-3">
      <div className="min-w-0 flex-1">
        <div className="rp-muted text-xs">{label}</div>
        <div className="truncate">{value}</div>
      </div>
      <Button variant="ghost" size="sm" onClick={() => void navigator.clipboard.writeText(value)}>{T.copy}</Button>
    </div>
  );
}

/** One secret field. The value is in this component's state only while revealed, and is dropped on Hide or unmount. */
function SecretRow({ id, field, label }: { id: string; field: string; label: string }) {
  const [shown, setShown] = useState<string | undefined>();
  const [note, setNote] = useState("");
  useEffect(() => () => setShown(undefined), []);
  const guard = async (work: () => Promise<void>) => {
    try { await work(); } catch (e) { setNote(e instanceof Error ? e.message : String(e)); }
  };
  return (
    <div className="rp-line flex items-center gap-3 px-4 py-3">
      <div className="min-w-0 flex-1">
        <div className="rp-muted text-xs">{label}</div>
        <div className="rp-mono truncate" data-testid={`secret-${field}`}>{shown ?? T.hidden}</div>
        {note ? <div className="rp-muted text-xs" role="status">{note}</div> : null}
      </div>
      <Button variant="ghost" size="sm" onClick={() => void guard(async () => { setShown(shown === undefined ? await vault.reveal(id, field) : undefined); setNote(""); })}>{shown === undefined ? T.reveal : T.hide}</Button>
      <Button variant="ghost" size="sm" onClick={() => void guard(async () => { await copyThenClear(await vault.reveal(id, field)); setNote(T.copied); })}>{T.copy}</Button>
    </div>
  );
}

function ItemForm({ item, collections, onCancel, onSaved }: { item?: ItemSummary; collections: readonly Collection[]; onCancel: () => void; onSaved: (saved?: ItemSummary) => void }) {
  const [title, setTitle] = useState(item?.title ?? "");
  const [kind, setKind] = useState<ItemKind>(item?.kind ?? "login");
  const [collection, setCollection] = useState(item?.collection ?? collections[0]?.id ?? "");
  const [username, setUsername] = useState(item?.username ?? "");
  const [origin, setOrigin] = useState(item?.origins[0] ?? "");
  const [secret, setSecret] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  // Editing keeps the stored secret unless a new one is typed: the engine is asked for it only at save time.
  const save = async () => {
    setBusy(true); setError("");
    try {
      const kept = item && secret === "" && item.secret_fields.includes(SECRET_FIELD) ? await vault.reveal(item.id, SECRET_FIELD) : secret;
      const saved = await vault.save({
        ...(item ? { id: item.id } : {}),
        collection, kind, title: title.trim(),
        ...(username.trim() ? { username: username.trim() } : {}),
        origins: origin.trim() ? [origin.trim()] : [],
        fields: item?.fields ?? {},
        secrets: kept ? { [SECRET_FIELD]: kept } : {},
      });
      setSecret("");
      onSaved(saved);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="mx-auto flex max-w-xl flex-col gap-4" data-testid="item-form" onSubmit={(e) => { e.preventDefault(); void save(); }}>
      <h1 className="m-0 text-xl font-semibold">{item ? T.edit : T.newItem}</h1>
      <FormStack>
        <Field label={T.title}>{(f) => (<Input {...f} autoFocus value={title} onChange={(e) => setTitle(e.target.value)} />)}</Field>
        <Field label={T.kind}>{(f) => (<Select<ItemKind> {...f} label={T.kind} value={kind} onChange={setKind} options={ITEM_KINDS.map((k) => ({ value: k, label: COPY.nav[k] }))} />)}</Field>
        <Field label={T.vault}>{(f) => (<Select {...f} label={T.vault} value={collection} onChange={setCollection} options={collections.map((c) => ({ value: c.id, label: c.name }))} />)}</Field>
        <Field label={T.username}>{(f) => (<Input {...f} autoComplete="off" value={username} onChange={(e) => setUsername(e.target.value)} />)}</Field>
        <Field label={T.website} note={T.websiteNote}>{(f) => (<Input {...f} type="url" placeholder="https://" value={origin} onChange={(e) => setOrigin(e.target.value)} />)}</Field>
        <Field label={kind === "login" ? T.password : T.secret}>{(f) => (<div className="flex gap-2">
            <Input {...f} className="rp-mono min-w-0 flex-1" type="password" autoComplete="new-password" value={secret} onChange={(e) => setSecret(e.target.value)} placeholder={item ? T.hidden : ""} />
            <Button variant="secondary" type="button" onClick={() => void vault.generate().then(setSecret, (e) => setError(String(e)))}>{T.generate}</Button>
          </div>)}</Field>
      </FormStack>
      {error ? <Notice tone="bad">{error}</Notice> : null}
      <div className="flex gap-2">
        <Button variant="primary" type="submit" disabled={busy || title.trim() === "" || collection === ""}>{T.save}</Button>
        <Button variant="ghost" type="button" onClick={onCancel}>{T.cancel}</Button>
        {item ? <Button variant="ghost" type="button" className="ml-auto" onClick={() => void vault.remove(item.id).then(() => onSaved(undefined), (e) => setError(String(e)))}>{T.remove}</Button> : null}
      </div>
    </form>
  );
}
