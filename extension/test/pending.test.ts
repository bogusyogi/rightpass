import assert from "node:assert/strict";
import { check } from "./harness.ts";
import { PENDING_TTL_MS, PendingStore } from "../src/pending.ts";

const ORIGIN = "https://login.example.com";
const CAPTURED = { origin: ORIGIN, username: "ada", password: "pw-synthetic-1", at: 1000 };

check("pending: a capture is readable for its tab and origin until the TTL", () => {
  const store = new PendingStore();
  store.set(1, CAPTURED);
  assert.equal(store.get(1, 1000, ORIGIN)?.username, "ada");
  assert.equal(store.get(1, 1000 + PENDING_TTL_MS - 1, ORIGIN)?.username, "ada");
  assert.equal(store.get(1, 1000 + PENDING_TTL_MS, ORIGIN), null);
  assert.equal(store.size, 0); // the expired one was dropped on the way
});

check("pending: another origin reads nothing and drops it", () => {
  const store = new PendingStore();
  store.set(1, CAPTURED);
  assert.equal(store.get(1, 1001, "https://evil.test"), null);
  assert.equal(store.size, 0);
});

check("pending: another tab reads nothing", () => {
  const store = new PendingStore();
  store.set(1, CAPTURED);
  assert.equal(store.get(2, 1001, ORIGIN), null);
  assert.equal(store.size, 1);
});

check("pending: a clock that went backwards expires it", () => {
  const store = new PendingStore();
  store.set(1, CAPTURED);
  assert.equal(store.get(1, 999, ORIGIN), null);
});

check("pending: navigation to another origin drops it, the same origin keeps it", () => {
  const store = new PendingStore();
  store.set(1, CAPTURED);
  assert.equal(store.navigated(1, ORIGIN), false);
  assert.equal(store.size, 1);
  assert.equal(store.navigated(1, "https://other.example.org"), true);
  assert.equal(store.size, 0);
  store.set(1, CAPTURED);
  assert.equal(store.navigated(1, null), true); // an origin that cannot be proposed (http, about:blank)
});

check("pending: clear drops every capture and names the tabs, as a lockdown does", () => {
  const store = new PendingStore();
  store.set(1, CAPTURED);
  store.set(7, CAPTURED);
  assert.deepEqual(store.clear().sort(), [1, 7]);
  assert.equal(store.size, 0);
  assert.deepEqual(store.clear(), []);
});

check("pending: expired lists only the old ones", () => {
  const store = new PendingStore();
  store.set(1, { ...CAPTURED, at: 0 });
  store.set(2, { ...CAPTURED, at: PENDING_TTL_MS });
  assert.deepEqual(store.expired(PENDING_TTL_MS), [1]);
});
