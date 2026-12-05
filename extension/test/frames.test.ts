import assert from "node:assert/strict";
import { check } from "./harness.ts";
import { checkFillFrame, frameChanged, proposeOrigin, proposeUpdate, tabAgreesWithTop, validCaptureFields } from "../src/frames.ts";
import type { FillTarget, FrameSnapshot } from "../src/frames.ts";

function frame(over: Partial<FrameSnapshot> = {}): FrameSnapshot {
  return {
    tabId: 1,
    frameId: 0,
    parentFrameId: -1,
    documentId: "DOC-TOP",
    documentLifecycle: "active",
    url: "https://login.example.com/signin",
    errorOccurred: false,
    ...over,
  };
}

function sub(over: Partial<FrameSnapshot> = {}): FrameSnapshot {
  return frame({ frameId: 3, parentFrameId: 0, documentId: "DOC-SUB", url: "https://login.example.com/widget", ...over });
}

check("origin proposal: https host, with port, path dropped", () => {
  assert.deepEqual(proposeOrigin("https://Login.Example.com/a/b?q=1#f"), { ok: true, origin: "https://login.example.com" });
  assert.deepEqual(proposeOrigin("https://example.com:8443/"), { ok: true, origin: "https://example.com:8443" });
});

check("origin proposal: refuses http, userinfo, IP literals, opaque and garbage", () => {
  const refused = [
    "http://example.com/",
    "https://user:pw@example.com/",
    "https://user@example.com/",
    "https://127.0.0.1/",
    "https://10.0.0.8:8443/",
    "https://[::1]/",
    "https://[2001:db8::1]/",
    "about:blank",
    "data:text/html,hi",
    "file:///etc/passwd",
    "chrome-extension://abc/popup.html",
    "not a url",
    "",
  ];
  for (const url of refused) assert.equal(proposeOrigin(url).ok, false, url);
});

check("origin proposal: a look-alike is a different origin, never the real one", () => {
  const real = proposeOrigin("https://example.com/");
  for (const url of ["https://example.com.evil.test/", "https://examp1e.com/", "https://sub.example.com/", "https://example.com:444/"]) {
    const other = proposeOrigin(url);
    assert.ok(real.ok && other.ok && real.origin !== other.origin, url);
  }
});

check("fill frame: the top frame of an https page is a target", () => {
  const top = frame();
  const verdict = checkFillFrame(top, top, []);
  assert.ok(verdict.ok);
  assert.equal(verdict.target.origin, "https://login.example.com");
  assert.equal(verdict.target.frameId, 0);
  assert.equal(verdict.target.documentId, "DOC-TOP");
});

check("fill frame: a same-origin subframe under a same-origin chain is a target", () => {
  const top = frame();
  const child = sub();
  const verdict = checkFillFrame(top, child, [top]);
  assert.ok(verdict.ok);
  assert.equal(verdict.target.frameId, 3);
  assert.equal(verdict.target.topDocumentId, "DOC-TOP");
});

check("fill frame: a cross-origin subframe is refused", () => {
  const top = frame();
  const verdict = checkFillFrame(top, sub({ url: "https://ads.example.net/frame" }), [top]);
  assert.deepEqual(verdict, { ok: false, reason: "cross_origin_frame" });
});

check("fill frame: a different port, scheme or sibling host is cross-origin", () => {
  const top = frame();
  for (const url of ["https://login.example.com:8443/x", "https://other.example.com/x", "http://login.example.com/x"]) {
    assert.equal(checkFillFrame(top, sub({ url }), [top]).ok, false, url);
  }
});

check("fill frame: a same-origin frame under a cross-origin parent is refused", () => {
  const top = frame();
  const middle = frame({ frameId: 2, parentFrameId: 0, documentId: "DOC-MID", url: "https://evil.example.net/mid" });
  const inner = sub({ frameId: 5, parentFrameId: 2 });
  assert.deepEqual(checkFillFrame(top, inner, [middle, top]), { ok: false, reason: "cross_origin_frame" });
});

check("fill frame: about:blank and srcdoc subframes are refused", () => {
  const top = frame();
  assert.equal(checkFillFrame(top, sub({ url: "about:blank" }), [top]).ok, false);
  assert.equal(checkFillFrame(top, sub({ url: "about:srcdoc" }), [top]).ok, false);
});

check("fill frame: inactive, errored or id-less documents are refused", () => {
  const top = frame();
  assert.deepEqual(checkFillFrame(frame({ documentLifecycle: "prerender" }), frame({ documentLifecycle: "prerender" }), []), { ok: false, reason: "frame_not_active" });
  assert.deepEqual(checkFillFrame(frame({ documentLifecycle: "cached" }), frame({ documentLifecycle: "cached" }), []), { ok: false, reason: "frame_not_active" });
  assert.deepEqual(checkFillFrame(frame({ documentLifecycle: null }), frame({ documentLifecycle: null }), []), { ok: false, reason: "frame_not_active" });
  assert.deepEqual(checkFillFrame(frame({ errorOccurred: true }), frame({ errorOccurred: true }), []), { ok: false, reason: "no_frame" });
  assert.deepEqual(checkFillFrame(frame({ documentId: null }), frame({ documentId: null }), []), { ok: false, reason: "no_document_id" });
  assert.equal(checkFillFrame(top, sub({ documentLifecycle: "prerender" }), [top]).ok, false);
});

check("fill frame: an insecure top page is refused whatever the target", () => {
  const top = frame({ url: "http://login.example.com/" });
  assert.equal(checkFillFrame(top, top, []).ok, false);
});

check("fill frame: a chain that does not end at the top frame, or crosses tabs, is refused", () => {
  const top = frame();
  assert.deepEqual(checkFillFrame(top, sub(), []), { ok: false, reason: "no_top_frame" });
  assert.deepEqual(checkFillFrame(top, sub(), [sub({ frameId: 4 })]), { ok: false, reason: "no_top_frame" });
  assert.equal(checkFillFrame(top, sub(), [frame({ tabId: 2 })]).ok, false);
  assert.equal(checkFillFrame(top, sub({ tabId: 2 }), [top]).ok, false);
  assert.deepEqual(checkFillFrame(frame({ frameId: 2 }), frame({ frameId: 2 }), []), { ok: false, reason: "no_top_frame" });
});

check("fill frame: frame 0 with a different document than the top report is refused", () => {
  assert.deepEqual(checkFillFrame(frame(), frame({ documentId: "DOC-OTHER" }), []), { ok: false, reason: "navigated" });
});

function target(over: Partial<FillTarget> = {}): FillTarget {
  return { tabId: 1, frameId: 0, documentId: "DOC-TOP", origin: "https://login.example.com", topOrigin: "https://login.example.com", topDocumentId: "DOC-TOP", ...over };
}

check("frame change: nothing changed is null", () => {
  assert.equal(frameChanged(target(), target()), null);
});

check("frame change: a new document in the same origin cancels the fill", () => {
  assert.equal(frameChanged(target(), target({ documentId: "DOC-NEW", topDocumentId: "DOC-NEW" })), "navigated");
  assert.equal(frameChanged(target(), target({ topDocumentId: "DOC-NEW" })), "navigated");
});

check("frame change: another origin, tab or frame cancels the fill", () => {
  assert.equal(frameChanged(target(), target({ origin: "https://evil.test", topOrigin: "https://evil.test" })), "navigated");
  assert.equal(frameChanged(target(), target({ topOrigin: "https://evil.test" })), "navigated");
  assert.equal(frameChanged(target(), target({ tabId: 2 })), "other_tab");
  assert.equal(frameChanged(target(), target({ frameId: 3 })), "other_frame");
});

check("tab and top frame must agree: a navigation in flight is not a place to fill", () => {
  const top = frame();
  assert.equal(tabAgreesWithTop({ url: "https://login.example.com/other", status: "complete" }, top), true);
  assert.equal(tabAgreesWithTop({ url: "https://evil.test/", status: "complete" }, top), false);
  assert.equal(tabAgreesWithTop({ url: "https://login.example.com/", status: "loading" }, top), false);
  assert.equal(tabAgreesWithTop({ url: "about:blank" }, top), false);
  assert.equal(tabAgreesWithTop({}, top), true);
});

check("update proposal: exactly one exact user name match proposes an update, else a new login", () => {
  const offered = [
    { id: "a", title: "Work", username: "ada@example.com" },
    { id: "b", title: "Home", username: "ada.home@example.com" },
    { id: "c", title: "Work 2", username: "ada@example.com" },
  ];
  assert.deepEqual(proposeUpdate("ada.home@example.com", offered), { id: "b", title: "Home" });
  assert.equal(proposeUpdate("ada@example.com", offered), null); // two items: never a guess
  assert.equal(proposeUpdate("Ada.Home@example.com", offered), null); // exact, case-sensitive
  assert.equal(proposeUpdate("", offered), null);
  assert.equal(proposeUpdate("nobody", offered), null);
});

check("capture fields: the host limits are applied before anything is kept", () => {
  assert.equal(validCaptureFields("ada", "pw-synthetic-1"), true);
  assert.equal(validCaptureFields("", "pw-synthetic-1"), true);
  assert.equal(validCaptureFields("ada", ""), false);
  assert.equal(validCaptureFields("ada", "a\0b"), false);
  assert.equal(validCaptureFields("ada", "x".repeat(1024)), true);
  assert.equal(validCaptureFields("ada", "x".repeat(1025)), false);
  assert.equal(validCaptureFields("ada", "é".repeat(513)), false); // bytes, not characters
  assert.equal(validCaptureFields("a".repeat(256), "pw"), true);
  assert.equal(validCaptureFields("a".repeat(257), "pw"), false);
  assert.equal(validCaptureFields("ada\n", "pw"), false);
  assert.equal(validCaptureFields("ada\u0085", "pw"), false);
  assert.equal(validCaptureFields(5, "pw"), false);
  assert.equal(validCaptureFields("ada", null), false);
});
