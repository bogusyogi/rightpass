import { useState, type FormEvent } from "react";
import { ITEM_KINDS, type ItemDraft, type ItemKind, type ItemSummary } from "../crypto/types";
import { COPY } from "./copy";
import Generator from "./Generator";
import { messageOf, useSession } from "./session";

const V = COPY.vault;
const KIND_LABEL: Record<ItemKind, string> = {
  login: COPY.nav.login, passkey: COPY.nav.passkey, api_credential: COPY.nav.api_credential, ssh_key: COPY.nav.ssh_key,
  card: COPY.nav.card, note: COPY.nav.note, identity: COPY.nav.identity,
};

/** Origins are exact https origins. Anything else is refused here and again in the core. */
export function parseOrigins(text: string): { origins: string[]; bad: boolean } {
  const origins: string[] = [];
  for (const line of text.split("\n").map((l) => l.trim()).filter((l) => l !== "")) {
    try {
      const url = new URL(line);
      if (url.protocol !== "https:") return { origins: [], bad: true };
      origins.push(url.origin);
    } catch {
      return { origins: [], bad: true };
    }
  }
  return { origins, bad: false };
}

/**
 * Create or edit an item. The password field starts empty on an edit: leaving it empty keeps the stored secret, so a
 * secret is only ever in this form's state when the person typed or generated it. The worker receives the complete
 * secret set, reading the untouched ones from the core.
 */
export default function ItemForm({ item, collection, onSaved, onCancel }: { item?: ItemSummary; collection: string; onSaved: (saved: ItemSummary) => void; onCancel: () => void }) {
  const { call } = useSession();
  const [title, setTitle] = useState(item?.title ?? "");
  const [kind, setKind] = useState<ItemKind>(item?.kind ?? "login");
  const [username, setUsername] = useState(item?.username ?? "");
  const [origins, setOrigins] = useState(item?.origins.join("\n") ?? "");
  const [password, setPassword] = useState("");
  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const parsed = parseOrigins(origins);
    if (parsed.bad) { setError(V.websiteNote); return; }
    setBusy(true); setError("");
    try {
      const secrets: Record<string, string> = {};
      if (password !== "") secrets["password"] = password;
      // Untouched secrets of an existing item are carried over inside the worker; the UI never fetches them for a save.
      const keepSecrets = item ? item.secretFields.filter((name) => !(name in secrets)) : [];
      const draft: ItemDraft = {
        ...(item ? { id: item.id } : {}), collection: item?.collection ?? collection, kind, title: title.trim(),
        ...(username.trim() !== "" ? { username: username.trim() } : {}),
        origins: parsed.origins, fields: item?.fields ?? {}, secrets,
      };
      const saved = await call("save_item", { draft, keepSecrets });
      setPassword("");
      onSaved(saved);
    } catch (err) {
      setError(messageOf(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="rp-stack" data-testid="item-form" onSubmit={(e) => void submit(e)}>
      <h2>{item ? V.edit : V.newItem}</h2>
      <label className="rp-field">{V.title}<input data-testid="item-title" value={title} onChange={(e) => setTitle(e.target.value)} autoFocus required maxLength={512} /></label>
      <label className="rp-field">{V.kind}
        <select value={kind} onChange={(e) => setKind(e.target.value as ItemKind)} disabled={item !== undefined}>
          {ITEM_KINDS.map((k) => <option key={k} value={k}>{KIND_LABEL[k]}</option>)}
        </select>
      </label>
      <label className="rp-field">{V.username}<input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="off" /></label>
      <label className="rp-field">{V.originsLabel}
        <textarea rows={2} value={origins} onChange={(e) => setOrigins(e.target.value)} spellCheck={false} />
        <span className="rp-muted rp-small">{V.originsNote}</span>
      </label>
      <label className="rp-field">{V.password}
        <input data-testid="item-password" type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />
        {item ? <span className="rp-muted rp-small">{V.replaceNote}</span> : null}
      </label>
      <div><button type="button" className="rp-btn" onClick={() => setGenerating((g) => !g)}>{V.generate}</button></div>
      {generating ? <Generator onUse={setPassword} onClose={() => setGenerating(false)} /> : null}
      {error ? <p className="rp-notice" data-tone="bad" role="alert">{error}</p> : null}
      <div className="rp-row-plain">
        <button type="submit" className="rp-btn" data-variant="primary" data-testid="item-save" disabled={busy || title.trim() === ""}>{V.save}</button>
        <button type="button" className="rp-btn" data-variant="ghost" onClick={onCancel}>{V.cancel}</button>
      </div>
    </form>
  );
}
