import { useCallback, useEffect, useState } from "react";
import type { ItemSummary, SearchHit } from "../crypto/types";
import Generator from "./Generator";
import { COPY } from "./copy";
import ItemForm from "./ItemForm";
import ItemView from "./ItemView";
import { messageOf, useSession } from "./session";

type Mode =
  | { kind: "view" }
  | { kind: "new" }
  | { kind: "edit"; item: ItemSummary }
  | { kind: "delete"; item: ItemSummary }
  | { kind: "generator" };

const V = COPY.vault;

/**
 * The vault list, search and item pane. The list holds ids and row text from the worker's search; nothing else about
 * an item is held on this side until one is opened, and a secret only when a person reveals or copies it.
 */
export default function VaultScreen() {
  const { call } = useSession();
  const [query, setQuery] = useState("");
  const [hits, setHits] = useState<SearchHit[]>([]);
  const [selected, setSelected] = useState<string | undefined>();
  const [mode, setMode] = useState<Mode>({ kind: "view" });
  const [collection, setCollection] = useState<string | undefined>();
  const [error, setError] = useState("");
  // Bumped after a save so the open item re-reads itself.
  const [version, setVersion] = useState(0);

  const refresh = useCallback(async (q: string) => {
    try {
      setHits(await call("query_metadata", { query: q }));
      setError("");
    } catch (e) {
      setError(messageOf(e));
    }
  }, [call]);

  useEffect(() => {
    const timer = window.setTimeout(() => void refresh(query), 120);
    return () => window.clearTimeout(timer);
  }, [query, refresh, version]);

  useEffect(() => {
    call("collections", {}).then((c) => setCollection(c[0]?.id), (e: unknown) => setError(messageOf(e)));
  }, [call]);

  const saved = (item: ItemSummary) => { setSelected(item.id); setMode({ kind: "view" }); setVersion((v) => v + 1); };
  const remove = async (item: ItemSummary) => {
    try {
      await call("delete_item", { id: item.id });
      setSelected(undefined); setMode({ kind: "view" }); setVersion((v) => v + 1);
    } catch (e) {
      setError(messageOf(e));
    }
  };

  return (
    <div className="rp-split">
      <nav className="rp-list" aria-label={COPY.web.results}>
        <input className="rp-search" type="search" data-testid="vault-search" placeholder={COPY.web.search} aria-label={V.search} value={query} onChange={(e) => setQuery(e.target.value)} maxLength={256} autoComplete="off" />
        <div className="rp-row-plain">
          <button className="rp-btn" data-variant="primary" data-testid="new-item" disabled={collection === undefined} onClick={() => { setSelected(undefined); setMode({ kind: "new" }); }}>{COPY.web.newItem}</button>
          <button className="rp-btn" data-variant="ghost" onClick={() => setMode({ kind: "generator" })}>{V.generator}</button>
        </div>
        {error ? <p className="rp-notice" data-tone="bad" role="alert">{error}</p> : null}
        <p className="rp-faint rp-small" aria-live="polite">{COPY.web.showing(hits.length)}</p>
        {hits.length === 0 ? (
          <div className="rp-empty"><strong>{query ? V.noResults : V.empty}</strong><span className="rp-muted">{query ? V.noResultsBody : V.emptyBody}</span></div>
        ) : (
          <ul role="listbox" aria-label={COPY.web.results} className="rp-rows">
            {hits.map((h) => (
              <li key={h.id} role="option" aria-selected={h.id === selected}>
                <button className="rp-row" aria-selected={h.id === selected} onClick={() => { setSelected(h.id); setMode({ kind: "view" }); }}>
                  <span className="rp-glyph" aria-hidden="true">{(h.title[0] ?? "?").toUpperCase()}</span>
                  <span className="rp-grow"><span className="rp-block">{h.title}</span><span className="rp-block rp-muted rp-small">{h.username ?? h.origin ?? ""}</span></span>
                </button>
              </li>
            ))}
          </ul>
        )}
      </nav>
      <section className="rp-pane">
        {mode.kind === "new" && collection !== undefined ? <ItemForm collection={collection} onSaved={saved} onCancel={() => setMode({ kind: "view" })} /> : null}
        {mode.kind === "edit" ? <ItemForm item={mode.item} collection={mode.item.collection} onSaved={saved} onCancel={() => setMode({ kind: "view" })} /> : null}
        {mode.kind === "generator" ? <Generator onClose={() => setMode({ kind: "view" })} /> : null}
        {mode.kind === "delete" ? (
          <div className="rp-stack" role="alertdialog" aria-label={V.deleteTitle}>
            <h2>{V.deleteTitle}</h2>
            <p className="rp-muted">{V.deleteBody}</p>
            <div className="rp-row-plain">
              <button className="rp-btn" data-variant="danger" onClick={() => void remove(mode.item)}>{COPY.web.deleteConfirm}</button>
              <button className="rp-btn" data-variant="ghost" onClick={() => setMode({ kind: "view" })}>{V.cancel}</button>
            </div>
          </div>
        ) : null}
        {mode.kind === "view" && selected !== undefined ? <ItemView id={selected} revisionKey={version} onEdit={(item) => setMode({ kind: "edit", item })} onDelete={(item) => setMode({ kind: "delete", item })} /> : null}
        {mode.kind === "view" && selected === undefined ? <div className="rp-empty"><strong>{V.select}</strong><span className="rp-muted">{V.selectBody}</span></div> : null}
      </section>
    </div>
  );
}
