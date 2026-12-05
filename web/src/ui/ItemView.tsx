import { useEffect, useState } from "react";
import type { ItemSummary } from "../crypto/types";
import { copySecret, copyText } from "./clipboard";
import { COPY } from "./copy";
import { useTimedSecret } from "./reveal";
import { messageOf, useSession } from "./session";

const V = COPY.vault;

/** One secret field: masked by default, shown for 20 seconds on request, copied with a 30 second verified clear. */
function SecretRow({ itemId, field }: { itemId: string; field: string }) {
  const { call } = useSession();
  const shown = useTimedSecret();
  const [note, setNote] = useState("");
  const [error, setError] = useState("");

  // A different item or field starts masked.
  useEffect(() => { shown.hide(); setNote(""); setError(""); }, [itemId, field]); // eslint-disable-line react-hooks/exhaustive-deps

  const load = async () => (await call("prepare_reveal", { id: itemId, field })).value;

  const reveal = () => { setError(""); void shown.show(load).catch((e: unknown) => setError(messageOf(e))); };
  const copy = async () => {
    setError(""); setNote("");
    try {
      // The value is fetched for this one copy and goes straight to the clipboard; it is not kept in state.
      await copySecret(await load());
      setNote(V.copySecretNote);
    } catch (e) {
      setError(e instanceof DOMException ? COPY.web.copyFailed : messageOf(e));
    }
  };

  return (
    <div className="rp-detail" data-testid={`secret-${field}`}>
      <div className="rp-muted rp-small">{field === "password" ? V.password : field}</div>
      <div className="rp-row-plain">
        <div className="rp-mono rp-break rp-grow" data-state={shown.value !== undefined ? "revealed" : "hidden"}>{shown.value ?? V.hidden}</div>
        <button className="rp-btn" data-variant="ghost" onClick={shown.value !== undefined ? shown.hide : reveal}>{shown.value !== undefined ? V.hide : V.reveal}</button>
        <button className="rp-btn" data-variant="ghost" onClick={() => void copy()}>{V.copy}</button>
      </div>
      {shown.value !== undefined ? <div className="rp-faint rp-small">{V.revealIn} {shown.secondsLeft}{V.seconds}</div> : null}
      {note ? <div className="rp-muted rp-small" role="status">{note}</div> : null}
      {error ? <div className="rp-notice" data-tone="bad" role="alert">{error}</div> : null}
    </div>
  );
}

/** The one-time code of an item, fetched on request and shown with its remaining validity. Never stored. */
function CodeRow({ itemId }: { itemId: string }) {
  const { call } = useSession();
  const shown = useTimedSecret(30_000);
  const [error, setError] = useState("");
  useEffect(() => { shown.hide(); setError(""); }, [itemId]); // eslint-disable-line react-hooks/exhaustive-deps
  const show = () => void shown.show(async () => (await call("totp", { id: itemId })).code).catch((e: unknown) => setError(messageOf(e)));
  return (
    <div className="rp-detail">
      <div className="rp-muted rp-small">{V.totp}</div>
      <div className="rp-row-plain">
        <div className="rp-mono rp-grow">{shown.value ?? V.hidden}</div>
        <button className="rp-btn" data-variant="ghost" onClick={shown.value !== undefined ? shown.hide : show}>{shown.value !== undefined ? V.hide : V.reveal}</button>
      </div>
      {error ? <div className="rp-notice" data-tone="bad" role="alert">{error}</div> : null}
    </div>
  );
}

/** The detail of one item. All text is rendered as text; origins are shown, never made into links. */
export default function ItemView({ id, revisionKey, onEdit, onDelete }: { id: string; revisionKey: number; onEdit: (item: ItemSummary) => void; onDelete: (item: ItemSummary) => void }) {
  const { call } = useSession();
  const [item, setItem] = useState<ItemSummary | undefined>();
  const [error, setError] = useState("");
  const [note, setNote] = useState("");

  useEffect(() => {
    let live = true;
    setItem(undefined); setError(""); setNote("");
    call("get_item", { id }).then((i) => { if (live) setItem(i); }, (e: unknown) => { if (live) setError(messageOf(e)); });
    return () => { live = false; };
  }, [call, id, revisionKey]);

  if (error) return <div className="rp-notice" data-tone="bad" role="alert">{error}</div>;
  if (!item) return null;
  const secrets = item.secretFields.filter((f) => f !== "totp");
  return (
    <article className="rp-stack" data-testid="item-view" aria-label={item.title}>
      <header className="rp-row-plain">
        <h2 className="rp-grow">{item.title}</h2>
        <button className="rp-btn" onClick={() => onEdit(item)}>{V.edit}</button>
        <button className="rp-btn" data-variant="danger" onClick={() => onDelete(item)}>{V.remove}</button>
      </header>
      {item.username ? (
        <div className="rp-detail">
          <div className="rp-muted rp-small">{V.username}</div>
          <div className="rp-row-plain">
            <div className="rp-grow rp-break">{item.username}</div>
            <button className="rp-btn" data-variant="ghost" onClick={() => void copyText(item.username ?? "").then(() => setNote(COPY.quick.copiedPlain), () => setNote(COPY.web.copyFailed))}>{V.copy}</button>
          </div>
        </div>
      ) : null}
      {secrets.map((f) => <SecretRow key={`${item.id}:${f}`} itemId={item.id} field={f} />)}
      {item.secretFields.includes("totp") ? <CodeRow itemId={item.id} /> : null}
      <div className="rp-detail">
        <div className="rp-muted rp-small">{V.fillsOn}</div>
        {item.origins.length === 0 ? <div className="rp-faint">{V.noOrigin}</div> : item.origins.map((o) => <div key={o} className="rp-mono rp-break">{o}</div>)}
      </div>
      {Object.keys(item.fields).length > 0 ? (
        <div className="rp-detail">
          <div className="rp-muted rp-small">{V.otherFields}</div>
          {Object.entries(item.fields).map(([k, v]) => <div key={k}><span className="rp-muted">{k}: </span><span className="rp-break">{v}</span></div>)}
        </div>
      ) : null}
      <div className="rp-faint rp-small">{V.updated} {new Date(item.updatedAt * 1000).toLocaleString()}</div>
      {note ? <div className="rp-muted rp-small" role="status">{note}</div> : null}
    </article>
  );
}
