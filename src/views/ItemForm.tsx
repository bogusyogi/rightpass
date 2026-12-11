import { useState } from "react";
import { Button, Checkbox, ConfirmDialog, Field, FormStack, Input, Notice, Select, Textarea } from "@rightkit/react-shell/react";
import { COPY } from "../copy";
import { defaultSecretName, secretLabel } from "../lib/items";
import { useVaultGuard } from "../lib/session";
import { ITEM_KINDS, vault, type Collection, type ItemKind, type ItemSummary } from "../lib/vault";
import GeneratorDialog from "./GeneratorDialog";

const T = COPY.vault;
interface FieldRow { key: number; name: string; value: string }

/**
 * Create or edit an item. Secrets are typed or generated here and sent once on Save; an existing secret is never
 * loaded into the form (leave its box empty to keep it, tick Remove to drop it). Typed values are state of this form
 * only and go away with it, including when the vault locks.
 */
export default function ItemForm({ item, collections, onCancel, onSaved }: { item?: ItemSummary; collections: readonly Collection[]; onCancel: () => void; onSaved: (saved?: ItemSummary) => void }) {
  const guard = useVaultGuard();
  const [title, setTitle] = useState(item?.title ?? "");
  const [kind, setKind] = useState<ItemKind>(item?.kind ?? "login");
  const [collection, setCollection] = useState(item?.collection ?? collections[0]?.id ?? "");
  const [username, setUsername] = useState(item?.username ?? "");
  const [origins, setOrigins] = useState(item?.origins.join("\n") ?? "");
  const [rows, setRows] = useState<FieldRow[]>(() => Object.entries(item?.fields ?? {}).map(([name, value], key) => ({ key, name, value })));
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  const [extraSecrets, setExtraSecrets] = useState<string[]>([]);
  const [newSecretName, setNewSecretName] = useState("");
  const [removed, setRemoved] = useState<ReadonlySet<string>>(new Set());
  const [generatingFor, setGeneratingFor] = useState<string | undefined>();
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const stored = item?.secret_fields ?? [];
  const starter = defaultSecretName(kind);
  const defaults = kind === "login" ? ["password", "totp_seed"] : (starter ? [starter] : []);
  const names = [...new Set([...stored, ...defaults, ...extraSecrets])];

  const labelForSecret = (name: string) => (name === "totp_seed" ? T.totpSeedLabel : secretLabel(name));
  const addSecretField = () => {
    const clean = newSecretName.trim().toLowerCase().replace(/\s+/g, "_");
    if (!clean || names.includes(clean)) return;
    setExtraSecrets((all) => [...all, clean]);
    setNewSecretName("");
  };

  const setRow = (key: number, patch: Partial<FieldRow>) => setRows((all) => all.map((r) => (r.key === key ? { ...r, ...patch } : r)));
  const setDraft = (name: string, value: string) => setDrafts((all) => ({ ...all, [name]: value }));
  const toggleRemoved = (name: string, on: boolean) => setRemoved((all) => { const next = new Set(all); if (on) next.add(name); else next.delete(name); return next; });

  const save = async () => {
    setBusy(true); setError("");
    const fields = Object.fromEntries(rows.map((r) => [r.name.trim(), r.value] as const).filter(([name]) => name !== ""));
    const secrets = Object.fromEntries(names.filter((n) => !removed.has(n) && (drafts[n] ?? "") !== "").map((n) => [n, drafts[n] as string] as const));
    const base = {
      collection, kind, title: title.trim(),
      ...(username.trim() ? { username: username.trim() } : {}),
      origins: origins.split("\n").map((o) => o.trim()).filter(Boolean),
      fields,
    };
    const saved = await guard(
      () => (item ? vault.update(item, { ...base, secrets, removeSecrets: [...removed] }) : vault.save({ ...base, secrets })),
      (msg) => setError(msg.startsWith("conflict:") ? T.conflictError : msg),
    );
    setBusy(false);
    if (saved) { setDrafts({}); onSaved(saved); }
  };

  const remove = async () => {
    if (!item) return;
    setConfirmDelete(false);
    const done = await guard(() => vault.remove(item.id), setError);
    if (done) onSaved(undefined);
  };

  return (
    <>
      <form className="mx-auto flex max-w-xl flex-col gap-4" data-testid="item-form" onSubmit={(e) => { e.preventDefault(); void save(); }}>
        <h1 className="m-0 text-xl font-semibold">{item ? T.edit : T.newItem}</h1>
        <FormStack>
          <Field label={T.title}>{(f) => (<Input {...f} data-testid="item-title" autoFocus value={title} onChange={(e) => setTitle(e.target.value)} />)}</Field>
          <Field label={T.kind}>{(f) => (<Select<ItemKind> {...f} data-testid="item-kind" label={T.kind} value={kind} onChange={setKind} options={ITEM_KINDS.map((k) => ({ value: k, label: COPY.nav[k] }))} />)}</Field>
          <Field label={T.vault}>{(f) => (<Select {...f} data-testid="item-collection" label={T.vault} value={collection} onChange={setCollection} options={collections.map((c) => ({ value: c.id, label: c.name }))} />)}</Field>
          <Field label={T.username}>{(f) => (<Input {...f} data-testid="item-username" autoComplete="off" value={username} onChange={(e) => setUsername(e.target.value)} />)}</Field>
          <Field label={T.originsLabel} note={T.originsNote}>{(f) => (<Textarea {...f} data-testid="item-origins" rows={2} spellCheck={false} placeholder="https://" value={origins} onChange={(e) => setOrigins(e.target.value)} />)}</Field>
        </FormStack>

        <fieldset className="m-0 flex flex-col gap-3 border-0 p-0" data-testid="item-secrets">
          <legend className="rp-muted p-0 text-sm font-medium">{T.secretsLabel}</legend>
          {names.length === 0 ? <p className="rp-faint m-0 text-sm">{COPY.nav[kind]}</p> : null}
          {names.map((name) => {
            const exists = stored.includes(name);
            return (
              <div key={name} className="flex flex-col gap-1" data-testid={`secret-edit-${name}`}>
                <Field label={labelForSecret(name)} note={exists ? T.replaceNote : undefined}>{(f) => (
                  <div className="flex gap-2">
                    <Input {...f} data-testid={`secret-input-${name}`} className="rp-mono min-w-0 flex-1" type="password" autoComplete="new-password" spellCheck={false} disabled={removed.has(name)} value={drafts[name] ?? ""} onChange={(e) => setDraft(name, e.target.value)} placeholder={exists ? T.unchanged : (name === "totp_seed" ? "otpauth://totp/... or Base32" : "")} />
                    {name !== "totp_seed" ? <Button variant="secondary" data-testid={`secret-generate-${name}`} disabled={removed.has(name)} onClick={() => setGeneratingFor(name)}>{T.generate}</Button> : null}
                  </div>
                )}</Field>
                {exists ? <Checkbox label={T.removeSecret} checked={removed.has(name)} onChange={(on) => toggleRemoved(name, on)} /> : null}
              </div>
            );
          })}
          <div className="flex gap-2">
            <Input aria-label={T.secretName} data-testid="secret-new-name" className="w-48" placeholder={T.secretName} value={newSecretName} onChange={(e) => setNewSecretName(e.target.value)} />
            <Button variant="secondary" size="sm" data-testid="secret-add" disabled={newSecretName.trim() === ""} onClick={addSecretField}>{T.addSecret}</Button>
          </div>
        </fieldset>

        <fieldset className="m-0 flex flex-col gap-2 border-0 p-0" data-testid="item-fields">
          <legend className="rp-muted p-0 text-sm font-medium">{T.fieldsLabel}</legend>
          {rows.map((r) => (
            <div key={r.key} className="flex gap-2">
              <Input aria-label={T.fieldName} data-testid="field-name" className="w-40" value={r.name} onChange={(e) => setRow(r.key, { name: e.target.value })} />
              <Input aria-label={T.fieldValue} data-testid="field-value" className="min-w-0 flex-1" value={r.value} onChange={(e) => setRow(r.key, { value: e.target.value })} />
              <Button variant="ghost" aria-label={T.removeField} data-testid="field-remove" onClick={() => setRows((all) => all.filter((x) => x.key !== r.key))}>×</Button>
            </div>
          ))}
          <div><Button variant="secondary" size="sm" data-testid="field-add" onClick={() => setRows((all) => [...all, { key: Math.max(-1, ...all.map((x) => x.key)) + 1, name: "", value: "" }])}>{T.addField}</Button></div>
        </fieldset>

        {error ? <Notice tone="bad" data-testid="item-error">{error}</Notice> : null}
        <div className="flex gap-2">
          <Button variant="primary" type="submit" data-testid="item-save" disabled={busy || title.trim() === "" || collection === ""}>{T.save}</Button>
          <Button variant="ghost" data-testid="item-cancel" onClick={onCancel}>{T.cancel}</Button>
          {item ? <Button variant="ghost" className="ml-auto" data-testid="item-delete" onClick={() => setConfirmDelete(true)}>{T.remove}</Button> : null}
        </div>
      </form>

      {generatingFor ? <GeneratorDialog onUse={(value) => setDraft(generatingFor, value)} onClose={() => setGeneratingFor(undefined)} /> : null}
      {confirmDelete ? <ConfirmDialog danger title={T.deleteTitle} description={T.deleteBody} confirmLabel={T.remove} cancelLabel={T.cancel} onConfirm={() => void remove()} onCancel={() => setConfirmDelete(false)} /> : null}
    </>
  );
}
