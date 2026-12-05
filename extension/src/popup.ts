// Popup: the user's gesture. Shows summaries only (title, username); a password is never sent here. Text is set with
// textContent, never as HTML. When the background reports a lockdown, or cannot confirm there is none, it shows only
// that and offers nothing to click.
export {};

const api: ExtApi = globalThis.browser ?? globalThis.chrome;
const root = document.getElementById("root");

function el(tag: string, text?: string, attrs: Record<string, string> = {}): HTMLElement {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  return node;
}

function say(text: string): void {
  root?.replaceChildren(el("p", text));
}

async function send(message: Record<string, unknown>): Promise<Record<string, unknown>> {
  const reply = (await api.runtime.sendMessage(message)) as { ok?: unknown; code?: unknown; result?: unknown } | undefined;
  if (!reply || reply.ok !== true) throw new Error(typeof reply?.code === "string" ? reply.code : "failed");
  return (reply.result ?? {}) as Record<string, unknown>;
}

const MESSAGES: Record<string, string> = {
  host_unavailable: "RightPass is not running, or the browser link is not set up.",
  locked: "RightPass is locked while an agent is using the browser. Nothing is filled or saved.",
  unconfirmed: "RightPass cannot confirm that no agent is using the browser. Nothing is filled or saved.",
  unknown_method: "The RightPass browser link is out of date. Update RightPass.",
  insecure_page: "RightPass fills only on https pages.",
  navigated: "The page changed. Try again.",
  focus_changed: "Focus changed. Try again.",
  no_password_field: "No visible password field on this page.",
  ambiguous_fields: "More than one password field. Fill it by hand.",
  form_action_cross_origin: "This form sends your password to another site. Not filled.",
  cross_origin_frame: "This page is not served from one site. Not filled.",
  no_match: "That login is not for this site.",
  frame_refused: "Only the top page is filled.",
};

function fail(error: unknown): void {
  const code = error instanceof Error ? error.message : "failed";
  say(MESSAGES[code] ?? "RightPass could not do that.");
}

interface Match {
  id: string;
  title: string;
  username: string;
}

interface PendingView {
  username: string;
  updateId: string | null;
  updateTitle: string | null;
}

async function render(tabId: number): Promise<void> {
  let state: Record<string, unknown>;
  try {
    state = await send({ type: "popup:state", tabId });
  } catch (error) {
    return fail(error);
  }
  if (state.lock !== "open") return say(MESSAGES[state.lock === "locked" ? "locked" : "unconfirmed"] ?? "");
  if (!state.exists) return say("No vault yet. Create one in the RightPass app.");
  if (!state.unlocked) return say("RightPass is locked. Unlock it in the app.");
  const origin = typeof state.origin === "string" ? state.origin : "RightPass";
  const nodes: HTMLElement[] = [el("h1", origin)];
  const pending = state.pending as PendingView | null;
  if (pending) {
    const box = el("div", undefined, { class: "banner" });
    const update = pending.updateId !== null;
    const who = pending.username || "this account";
    box.append(
      el("p", update ? `Update the saved login "${pending.updateTitle ?? ""}" for ${who}?` : `Save the login for ${who}?`),
      el("p", "You confirm it in the RightPass app. Nothing is changed before that.", { class: "muted" }),
    );
    const save = el("button", update ? "Send update to RightPass" : "Send to RightPass");
    save.addEventListener("click", async () => {
      try {
        await send({ type: "popup:save", tabId, updateId: pending.updateId });
        say("Sent. Confirm it in the RightPass app.");
      } catch (error) {
        fail(error);
      }
    });
    const dismiss = el("button", "Dismiss");
    dismiss.addEventListener("click", async () => {
      await send({ type: "popup:dismiss", tabId }).catch(() => {});
      void render(tabId);
    });
    box.append(save, dismiss);
    nodes.push(box);
  }
  const matches = (Array.isArray(state.matches) ? state.matches : []) as Match[];
  if (matches.length === 0) nodes.push(el("p", "No saved login for this site.", { class: "muted" }));
  for (const item of matches) {
    const button = el("button");
    const row = el("span", undefined, { class: "row" });
    row.append(el("strong", item.title || origin), el("span", item.username, { class: "muted" }));
    button.append(row);
    button.addEventListener("click", async () => {
      (button as HTMLButtonElement).disabled = true;
      try {
        await send({ type: "popup:fill", tabId, itemId: item.id });
        window.close();
      } catch (error) {
        fail(error);
      }
    });
    nodes.push(button);
  }
  root?.replaceChildren(...nodes);
}

const [tab] = await api.tabs.query({ active: true, currentWindow: true });
if (tab && typeof tab.id === "number") void render(tab.id);
else say("No page to fill.");
