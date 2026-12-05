// Static policy checks over the manifest and the sources: the rules that no browser test is needed to prove and that a
// careless edit could break without any type error. They read the files; nothing is executed or loaded.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { check } from "./harness.ts";

function read(relative: string): string {
  return readFileSync(new URL(`../${relative}`, import.meta.url), "utf8");
}

const manifest = JSON.parse(read("manifest.json")) as Record<string, unknown>;
const SOURCES = ["background.ts", "content.ts", "popup.ts", "frames.ts", "lockdown.ts", "pending.ts"];

// Block comments, whole-line comments and trailing " // " comments removed, so prose cannot trip a code pattern.
function code(source: string): string {
  return source
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/^\s*\/\/.*$/gm, "")
    .replace(/\s\/\/\s.*$/gm, "");
}

check("manifest: MV3, no incognito, exactly these permissions and no host permissions", () => {
  assert.equal(manifest.manifest_version, 3);
  assert.equal(manifest.incognito, "not_allowed");
  assert.deepEqual([...(manifest.permissions as string[])].sort(), ["activeTab", "alarms", "nativeMessaging", "webNavigation"]);
  for (const key of ["host_permissions", "optional_permissions", "optional_host_permissions", "externally_connectable", "web_accessible_resources", "sandbox", "commands", "omnibox", "devtools_page"]) {
    assert.equal(key in manifest, false, key);
  }
});

check("manifest: strict extension CSP, no remote code", () => {
  const csp = (manifest.content_security_policy as Record<string, string>).extension_pages;
  assert.equal(csp, "default-src 'none'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'");
  assert.equal(/unsafe-eval|unsafe-inline|wasm-unsafe-eval|https?:|\*/.test(csp), false);
});

check("manifest: one content script, https only, top frame only, isolated world, no about:blank", () => {
  const scripts = manifest.content_scripts as Record<string, unknown>[];
  assert.equal(scripts.length, 1);
  const only = scripts[0] as Record<string, unknown>;
  assert.deepEqual(only.matches, ["https://*/*"]);
  assert.equal(only.all_frames, false);
  assert.equal(only.match_about_blank, false);
  assert.equal(only.match_origin_as_fallback, false);
  assert.equal("world" in only, false); // the default is the isolated world; MAIN is never named
  assert.deepEqual(only.js, ["content.js"]);
  assert.equal("css" in only, false);
});

check("manifest: the background is a module and the popup is the only page", () => {
  const background = manifest.background as Record<string, unknown>;
  assert.equal(background.type, "module");
  assert.equal(background.service_worker, "background.js");
  assert.equal((manifest.action as Record<string, unknown>).default_popup, "popup.html");
  assert.equal("options_ui" in manifest, false);
  assert.equal("chrome_url_overrides" in manifest, false);
});

check("sources: no remote code, no dynamic code, no HTML injection", () => {
  for (const name of SOURCES) {
    const text = code(read(`src/${name}`));
    assert.equal(/\beval\s*\(/.test(text), false, `${name}: eval`);
    assert.equal(/new\s+Function\b/.test(text), false, `${name}: new Function`);
    assert.equal(/\bimportScripts\b/.test(text), false, `${name}: importScripts`);
    assert.equal(/\bimport\s*\(/.test(text), false, `${name}: dynamic import`);
    assert.equal(/\b(innerHTML|outerHTML|insertAdjacentHTML)\b|document\.write/.test(text), false, `${name}: html injection`);
    assert.equal(/https?:\/\//.test(text), false, `${name}: a URL`);
    assert.equal(/createElement\(\s*["']script["']/.test(text), false, `${name}: script element`);
    assert.equal(/\bfetch\s*\(|XMLHttpRequest|WebSocket|sendBeacon/.test(text), false, `${name}: network`);
  }
});

check("sources: no persistence of any kind (no chrome.storage, no web storage, no IndexedDB, no cookies)", () => {
  for (const name of SOURCES) {
    const text = code(read(`src/${name}`));
    assert.equal(/\.storage\b|localStorage|sessionStorage|indexedDB|caches\b|document\.cookie|\.cookies\b/.test(text), false, name);
  }
});

check("sources: nothing injects into the page's own world", () => {
  for (const name of SOURCES) {
    const text = code(read(`src/${name}`));
    assert.equal(/executeScript|registerContentScripts|\.scripting\b|world\s*:/.test(text), false, name);
  }
});

check("content script: a classic script, with no imports and no exports", () => {
  const text = code(read("src/content.ts"));
  assert.equal(/^\s*(import|export)\b/m.test(text), false);
  assert.equal(/window\.top\s*!==\s*window/.test(text), true);
});

check("background: every host call that reaches the vault is behind a lockdown check in the same function", () => {
  const text = code(read("src/background.ts"));
  const pieces = text.split(/^(?:async )?function /m);
  let seen = 0;
  for (const piece of pieces) {
    if (/hostCall\(\s*"(fill|capture|matches|status)"/.test(piece)) {
      seen += 1;
      assert.equal(/requireOpen\(|guard\(/.test(piece), true, piece.slice(0, 60));
    }
  }
  assert.equal(seen >= 3, true); // popupState, fillLogin, saveCaptured
});

check("background: fill is confirmed before the host AND again after it, and the frame is re-read before delivery", () => {
  const text = code(read("src/background.ts"));
  const start = text.indexOf("async function fillLogin");
  const end = text.indexOf("async function saveCaptured");
  const body = text.slice(start, end);
  const first = body.indexOf('requireOpen("fill")');
  const call = body.indexOf('hostCall("fill"');
  const second = body.indexOf('requireOpen("fill")', call);
  const after = body.indexOf("await fillTarget(tabId)", call);
  const changed = body.indexOf("frameChanged(before, after)");
  const deliver = body.indexOf("tabs.sendMessage");
  assert.equal(first >= 0 && first < call, true);
  assert.equal(second > call, true);
  assert.equal(after > second && changed > after && deliver > changed, true);
  assert.equal(body.includes("unchanged(first, second)"), true);
});

check("background: a capture is kept only after the lockdown check, and only from the top frame content script", () => {
  const text = code(read("src/background.ts"));
  const start = text.indexOf('case "rp:captured"');
  const body = text.slice(start, text.indexOf("default:", start));
  assert.equal(body.indexOf("fromTopFrameContent(sender)") >= 0, true);
  assert.equal(body.indexOf('requireOpen("capture")') > body.indexOf("fromTopFrameContent(sender)"), true);
  assert.equal(body.indexOf("pending.set(") > body.indexOf('requireOpen("capture")'), true);
});

check("background: the fill message names the document, never a frame id beside it (Chromium refuses both)", () => {
  const text = code(read("src/background.ts"));
  assert.equal(/documentId:\s*after\.documentId/.test(text), true);
  assert.equal(/documentId:\s*after\.documentId\s*,\s*frameId/.test(text), false);
});

check("native host manifests: placeholders only, one caller each, ids per browser", () => {
  const chromium = JSON.parse(read("native-host-manifests/com.rightpass.vault.json")) as Record<string, unknown>;
  const firefox = JSON.parse(read("native-host-manifests/com.rightpass.vault.firefox.json")) as Record<string, unknown>;
  assert.equal(chromium.name, "com.rightpass.vault");
  assert.equal(firefox.name, "com.rightpass.vault");
  assert.deepEqual(chromium.allowed_origins, ["chrome-extension://__32_LETTER_EXTENSION_ID__/"]);
  const gecko = (manifest.browser_specific_settings as { gecko: { id: string } }).gecko;
  assert.deepEqual(firefox.allowed_extensions, [gecko.id]);
  assert.equal("allowed_extensions" in chromium, false);
  assert.equal("allowed_origins" in firefox, false);
});
