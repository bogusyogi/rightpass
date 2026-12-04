import { useMemo } from "react";
import { CommandPalette, useToast, type Command } from "@rightkit/react-shell/react";
import { COPY } from "../copy";
import { copySecret, copyText } from "../lib/clipboard";
import { hostOf, primarySecretField } from "../lib/items";
import { useVaultGuard } from "../lib/session";
import { vault, type ItemSummary } from "../lib/vault";

const T = COPY.quick;

/**
 * Compact search-and-copy over the shell's own command palette. Rows are built from item summaries only, and the
 * palette ranks over title, user name and sites. Choosing a row asks the engine for that one secret, copies it with the
 * timed clear and shows nothing. Opened by Ctrl/Cmd+Shift+K or the titlebar button; an in-window surface only (the
 * global hotkey and fill into other apps are W2-07).
 */
export default function QuickAccess({ items, onClose }: { items: readonly ItemSummary[]; onClose: () => void }) {
  const guard = useVaultGuard();
  const toast = useToast();

  const commands = useMemo<Command[]>(() => {
    const failed = (message: string) => toast(message, "error");
    const rows: Command[] = [];
    for (const item of items) {
      const keywords = [item.username ?? "", ...item.origins.map(hostOf)].filter(Boolean);
      const sublabel = item.username ?? (item.origins[0] ? hostOf(item.origins[0]) : COPY.nav[item.kind]);
      const secret = primarySecretField(item);
      if (secret) {
        rows.push({
          id: `qa-secret:${item.id}`, label: item.title, sublabel, keywords, group: T.copyPassword, kind: COPY.nav[item.kind],
          run: () => void guard(async () => { await copySecret(await vault.reveal(item.id, secret)); toast(T.copied, "success"); }, failed),
        });
      }
      if (item.username) {
        const username = item.username;
        rows.push({
          id: `qa-user:${item.id}`, label: item.title, sublabel: username, keywords, group: T.copyUsername, kind: COPY.nav[item.kind],
          run: () => void guard(async () => { await copyText(username); toast(T.copiedPlain, "success"); }, failed),
        });
      }
    }
    return rows;
  }, [items, guard, toast]);

  return (
    <CommandPalette
      commands={commands}
      onClose={onClose}
      limit={12}
      paletteWidth={560}
      groupOrder={[T.copyPassword, T.copyUsername]}
      labels={{ title: T.title, placeholder: T.placeholder, empty: T.empty, results: T.results }}
    />
  );
}
