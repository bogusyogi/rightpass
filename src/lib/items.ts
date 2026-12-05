// Pure helpers over item summaries. Nothing here touches the engine or a secret.
import { COPY } from "../copy";
import type { ItemKind, ItemSummary } from "./vault";

/** The secret a new item of this kind starts with. Other kinds of secret are named by the item itself. */
const DEFAULT_SECRET: Partial<Record<ItemKind, string>> = {
  login: "password",
  api_credential: "token",
  ssh_key: "private_key",
  card: "number",
  note: "note",
  identity: "document_number",
};
export const defaultSecretName = (kind: ItemKind): string | undefined => DEFAULT_SECRET[kind];

/** The secret that Quick Access copies: `password` if the item has one, otherwise its first secret field. */
export function primarySecretField(item: ItemSummary): string | undefined {
  return item.secret_fields.includes("password") ? "password" : item.secret_fields[0];
}

export const secretLabel = (field: string): string => (field === "password" ? COPY.vault.password : field.replace(/_/g, " "));

/** Host part of an origin for display; the origin itself when it does not parse. */
export function hostOf(origin: string): string {
  try { return new URL(origin).host; } catch { return origin; }
}

/** In-memory search over what a list already holds: title, user name, origins and type. Never secrets, never the engine. */
export function filterItems(items: readonly ItemSummary[], query: string): readonly ItemSummary[] {
  const terms = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (terms.length === 0) return items;
  return items.filter((item) => {
    const haystack = [item.title, item.username ?? "", ...item.origins, COPY.nav[item.kind]].join(" ").toLowerCase();
    return terms.every((t) => haystack.includes(t));
  });
}
