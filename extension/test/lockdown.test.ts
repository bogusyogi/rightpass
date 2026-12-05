import assert from "node:assert/strict";
import { check } from "./harness.ts";
import { banner, FRESH_MS, guard, INITIAL, mustPurge, next, parseReply, unchanged } from "../src/lockdown.ts";
import type { LockState, Operation } from "../src/lockdown.ts";

const OPEN = { locked: false, agent_sessions: 0, epoch: 4 };
const LOCKED = { locked: true, agent_sessions: 1, epoch: 5 };
const OPERATIONS: Operation[] = ["list", "fill", "reveal", "capture", "save"];

function open(at: number, epoch = 4): LockState {
  return { kind: "open", at, epoch };
}

check("parse: the exact three-field reply is accepted", () => {
  assert.deepEqual(parseReply(OPEN), { ok: true, locked: false, sessions: 0, epoch: 4 });
  assert.deepEqual(parseReply(LOCKED), { ok: true, locked: true, sessions: 1, epoch: 5 });
});

check("parse: anything else is not a confirmation", () => {
  const bad: unknown[] = [
    null,
    undefined,
    "open",
    5,
    [],
    {},
    { locked: false },
    { locked: false, agent_sessions: 0 },
    { ...OPEN, extra: 1 },
    { locked: "false", agent_sessions: 0, epoch: 1 },
    { locked: 0, agent_sessions: 0, epoch: 1 },
    { locked: false, agent_sessions: "0", epoch: 1 },
    { locked: false, agent_sessions: 0.5, epoch: 1 },
    { locked: false, agent_sessions: -1, epoch: 1 },
    { locked: false, agent_sessions: 0, epoch: -1 },
    { locked: false, agent_sessions: 0, epoch: 1.5 },
    { locked: false, agent_sessions: 0, epoch: Number.NaN },
    { locked: false, agent_sessions: 0, epoch: Infinity },
    { locked: false, agent_sessions: 0, epoch: 2 ** 60 },
    // Inconsistent: "not locked" with a session counted is NOT open, and "locked" with none is not a lock.
    { locked: false, agent_sessions: 1, epoch: 1 },
    { locked: true, agent_sessions: 0, epoch: 1 },
  ];
  for (const raw of bad) assert.equal(parseReply(raw).ok, false, JSON.stringify(raw));
});

check("initial state permits nothing: the extension never starts open", () => {
  assert.equal(INITIAL.kind, "unconfirmed");
  for (const op of OPERATIONS) assert.equal(guard(INITIAL, op, 0).allow, false, op);
});

check("a good reply opens, and a fresh open permits every operation", () => {
  const state = next(INITIAL, { type: "reply", raw: OPEN, at: 100 });
  assert.deepEqual(state, { kind: "open", at: 100, epoch: 4 });
  for (const op of OPERATIONS) assert.deepEqual(guard(state, op, 100 + FRESH_MS), { allow: true, epoch: 4 }, op);
});

check("an open confirmation goes stale, and a clock that went backwards is not fresh", () => {
  const state = open(100);
  assert.equal(guard(state, "fill", 100 + FRESH_MS + 1).allow, false);
  assert.equal(guard(state, "fill", 99).allow, false);
});

check("a locked reply refuses every operation, fresh or not", () => {
  const state = next(open(100), { type: "reply", raw: LOCKED, at: 200 });
  assert.deepEqual(state, { kind: "locked", at: 200, sessions: 1, epoch: 5 });
  for (const op of OPERATIONS) assert.deepEqual(guard(state, op, 200), { allow: false, reason: "locked" }, op);
  assert.equal(mustPurge(state), true);
  assert.equal(banner(state), "locked");
});

check("fail closed: every kind of failure leaves unconfirmed, from open and from locked", () => {
  for (const before of [open(100), next(open(100), { type: "reply", raw: LOCKED, at: 200 })]) {
    for (const code of ["host_unavailable", "timeout", "unknown_method", "engine_unavailable", "engine_refused", "engine_identity", "internal", "failed"]) {
      const after = next(before, { type: "failure", code });
      assert.deepEqual(after, { kind: "unconfirmed", reason: code });
      for (const op of OPERATIONS) assert.equal(guard(after, op, 300).allow, false);
      assert.equal(mustPurge(after), true);
    }
    assert.equal(next(before, { type: "host_lost" }).kind, "unconfirmed");
  }
});

check("fail closed: a malformed reply is unconfirmed, even from open", () => {
  for (const raw of [{}, null, { locked: false, agent_sessions: 1, epoch: 1 }, "ok"]) {
    assert.equal(next(open(100), { type: "reply", raw, at: 200 }).kind, "unconfirmed");
  }
});

check("an old reply never overwrites a newer state", () => {
  const locked = next(open(100), { type: "reply", raw: LOCKED, at: 200 });
  // A request sent at 150 answers late, saying open: ignored, the state stays locked.
  assert.deepEqual(next(locked, { type: "reply", raw: OPEN, at: 150 }), locked);
  // A request sent at 250 saying open is newer than the lock: the agent session ended.
  assert.deepEqual(next(locked, { type: "reply", raw: OPEN, at: 250 }), { kind: "open", at: 250, epoch: 4 });
});

check("an agent that starts after the check but before the answer is not missed", () => {
  // Sent at 100, answered at 130 with open. The state carries the SEND time, so it expires from 100, not from 130.
  const state = next(INITIAL, { type: "reply", raw: OPEN, at: 100 });
  assert.equal(guard(state, "fill", 100 + FRESH_MS).allow, true);
  assert.equal(guard(state, "fill", 100 + FRESH_MS + 1).allow, false);
});

check("recovery needs a new positive confirmation: unconfirmed never becomes open by itself", () => {
  const lost = next(open(100), { type: "host_lost" });
  assert.equal(guard(lost, "fill", 101).allow, false);
  assert.equal(next(lost, { type: "reply", raw: OPEN, at: 200 }).kind, "open");
});

check("before and after an operation: same epoch and open on both sides, or it is cancelled", () => {
  assert.equal(unchanged(open(1, 4), open(2, 4)), true);
  assert.equal(unchanged(open(1, 4), open(2, 5)), false); // a session came and went in between
  assert.equal(unchanged(open(1, 4), { kind: "locked", at: 2, sessions: 1, epoch: 5 }), false);
  assert.equal(unchanged(open(1, 4), { kind: "unconfirmed", reason: "timeout" }), false);
  assert.equal(unchanged({ kind: "unconfirmed", reason: "x" }, open(2, 4)), false);
});

check("banner: shown on pages only for a confirmed agent session", () => {
  assert.equal(banner(open(1)), "none");
  assert.equal(banner(INITIAL), "unconfirmed");
  assert.equal(mustPurge(open(1)), false);
});
