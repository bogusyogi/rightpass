// Content script: top frame only (manifest all_frames false, and re-checked here), isolated world only (no `world` key in
// the manifest). It never touches native messaging or the vault. It does three things: report a submitted login to the
// background, fill one when the background (which has checked the lockdown, the page and the user's gesture) says so,
// and show the lockdown banner. It has no imports on purpose: it is a classic script, built as one file.
(() => {
  "use strict";
  if (window.top !== window || location.protocol !== "https:") return;
  const api: ExtApi = globalThis.browser ?? globalThis.chrome;

  // What the background last said: "open", "locked" or "unconfirmed". Until it says "open" nothing is captured; a
  // confirmed "locked" also refuses a fill. The background decides every operation again on its own: this copy only
  // keeps the page side from reading a password it would only be told to throw away.
  let lock: string = "unconfirmed";

  const inputValueSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
  const formActionGetter = Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, "action")?.get;
  if (!inputValueSetter || !formActionGetter) return;

  // ---- the lock banner ------------------------------------------------------------------------------------------

  // A closed shadow root, styled through the style object only (a page's content security policy can block a style
  // element or attribute). It is a notice for the person, not a boundary: the page can remove it, and the refusal does
  // not depend on it.
  let bannerHost: HTMLElement | null = null;

  function showBanner(show: boolean): void {
    if (!show) {
      bannerHost?.remove();
      bannerHost = null;
      return;
    }
    if (bannerHost?.isConnected) return;
    const host = document.createElement("div");
    const shadow = host.attachShadow({ mode: "closed" });
    const bar = document.createElement("div");
    bar.setAttribute("role", "status");
    bar.textContent = "RightPass is locked while an agent is using the browser. No logins are filled or saved.";
    const s = bar.style;
    s.setProperty("all", "initial");
    s.setProperty("position", "fixed");
    s.setProperty("top", "0");
    s.setProperty("left", "0");
    s.setProperty("right", "0");
    s.setProperty("z-index", "2147483647");
    s.setProperty("padding", "6px 12px");
    s.setProperty("font", "13px system-ui, sans-serif");
    s.setProperty("color", "#fff");
    s.setProperty("background", "#7a1f1f");
    s.setProperty("text-align", "center");
    shadow.append(bar);
    (document.documentElement ?? document).append(host);
    bannerHost = host;
  }

  function setLock(state: string): void {
    lock = state === "open" || state === "locked" ? state : "unconfirmed";
    showBanner(lock === "locked");
  }

  // ---- fill -----------------------------------------------------------------------------------------------------

  // Visible to a person: sized, shown, opaque, enabled, and the topmost thing at its centre (no overlay, no
  // zero-size or transparent trap field). Hidden fields are never filled and never read.
  function usable(el: HTMLInputElement): boolean {
    if (el.disabled || el.readOnly || el.type === "hidden" || el.getAttribute("aria-hidden") === "true") return false;
    const style = getComputedStyle(el);
    if (style.display === "none" || style.visibility !== "visible" || parseFloat(style.opacity) < 0.1) return false;
    const box = el.getBoundingClientRect();
    if (box.width < 8 || box.height < 8) return false;
    const hit = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
    return hit === el || (hit !== null && el.contains(hit)) || (hit !== null && hit.closest("label")?.control === el);
  }

  function textFieldBefore(password: HTMLInputElement): HTMLInputElement | null {
    const scope: ParentNode = password.form ?? document;
    const fields = Array.from(scope.querySelectorAll("input")).filter((el) => {
      const t = (el.getAttribute("type") ?? "text").toLowerCase();
      return t === "text" || t === "email" || t === "tel";
    });
    let found: HTMLInputElement | null = null;
    for (const el of fields) {
      if (el.compareDocumentPosition(password) & Node.DOCUMENT_POSITION_FOLLOWING && usable(el)) found = el;
    }
    return found;
  }

  function setValue(el: HTMLInputElement, value: string): void {
    inputValueSetter?.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }

  interface FillMessage {
    origin: string;
    username: string;
    password: string;
  }

  function fill(message: FillMessage): { ok: boolean; reason?: string } {
    if (lock === "locked") return { ok: false, reason: "locked" };
    if (window.top !== window) return { ok: false, reason: "not_top_frame" };
    // The frame-change defence, last line: the document being filled is still the origin the background checked.
    if (location.origin !== message.origin) return { ok: false, reason: "navigated" };
    if (document.visibilityState !== "visible") return { ok: false, reason: "not_visible" };
    const passwords = Array.from(document.querySelectorAll<HTMLInputElement>('input[type="password"]')).filter(usable);
    if (passwords.length === 0) return { ok: false, reason: "no_password_field" };
    if (passwords.length > 1) return { ok: false, reason: "ambiguous_fields" };
    const password = passwords[0];
    if (!password) return { ok: false, reason: "no_password_field" };
    const form = password.form;
    if (form) {
      // A login form that posts somewhere else is how a phished page collects a real password. The getter is taken
      // from the prototype so a field named "action" cannot stand in for the attribute.
      const action: unknown = formActionGetter?.call(form);
      if (typeof action !== "string") return { ok: false, reason: "form_action_unreadable" };
      let target: URL;
      try {
        target = new URL(action, location.href);
      } catch {
        return { ok: false, reason: "form_action_unreadable" };
      }
      if (target.origin !== location.origin) return { ok: false, reason: "form_action_cross_origin" };
    }
    const username = textFieldBefore(password);
    if (username && message.username) setValue(username, message.username);
    setValue(password, message.password);
    return { ok: true };
  }

  api.runtime.onMessage.addListener((raw, sender, sendResponse) => {
    // Only this extension's background, never a page (a page cannot reach this listener) and never another extension.
    if (sender.id !== api.runtime.id || sender.tab || typeof raw !== "object" || raw === null) return undefined;
    const message = raw as Record<string, unknown>;
    if (message.type === "rp:lock") {
      setLock(typeof message.state === "string" ? message.state : "unconfirmed");
      return undefined;
    }
    if (message.type !== "rp:fill") return undefined;
    if (typeof message.origin !== "string" || typeof message.password !== "string" || typeof message.username !== "string") {
      sendResponse({ ok: false, reason: "bad_message" });
      return undefined;
    }
    sendResponse(fill({ origin: message.origin, username: message.username, password: message.password }));
    return undefined;
  });

  // ---- capture --------------------------------------------------------------------------------------------------

  // Report a submitted login. Only real user submissions count: a page cannot forge a trusted event. Nothing is read
  // unless the background has said "open"; the background asks the engine again before it keeps anything.
  document.addEventListener(
    "submit",
    (event) => {
      if (lock !== "open" || !event.isTrusted || !(event.target instanceof HTMLFormElement)) return;
      const fields = Array.from(event.target.querySelectorAll<HTMLInputElement>('input[type="password"]')).filter((el) => el.value && usable(el));
      const values = fields.map((el) => el.value);
      // One password (sign in), or two equal ones (sign up with confirmation). Anything else is not a capture.
      if (values.length === 0 || values.length > 2 || new Set(values).size !== 1) return;
      const field = fields[0];
      const user = field ? textFieldBefore(field) : null;
      api.runtime.sendMessage({ type: "rp:captured", username: user ? user.value : "", password: values[0] }).catch(() => {});
    },
    true,
  );

  // Learn the state for the banner and for capture. The background asks the engine if it has no recent answer.
  api.runtime.sendMessage({ type: "rp:lockstate" }).then(
    (reply) => {
      const r = reply as { ok?: unknown; result?: { state?: unknown } } | undefined;
      setLock(r && r.ok === true && typeof r.result?.state === "string" ? r.result.state : "unconfirmed");
    },
    () => setLock("unconfirmed"),
  );
})();
