import { strict as assert } from "node:assert";
import { test } from "bun:test";
import { SessionRegistry } from "../src/session-registry.ts";

const limits = { idleMs: 100, capacity: 2, tombstones: 2 };

test("idle and capacity expiry return only inactive sessions that can be retired", () => {
  let now = 0;
  const registry = new SessionRegistry({ ...limits, tombstones: 4 }, () => now);
  assert.deepEqual(registry.use("first"), []);
  assert.deepEqual(registry.use("other"), []);
  assert.deepEqual(registry.use("third"), ["first"]);
  now = 101;
  assert.deepEqual(registry.use("busy"), ["other", "third"]);
  now = 201;
  assert.deepEqual(registry.expireIdle(), ["busy"]);
});

test("only vault-confirmed deletions expire; overflow denies all later work", () => {
  let now = 0;
  const registry = new SessionRegistry(limits, () => now);
  registry.use("first");
  registry.delete("first");
  now = 101;
  assert.equal(registry.isDeleted("first"), true);
  registry.confirmDeleted("first");
  now = 200;
  assert.equal(registry.isDeleted("first"), true);
  now = 201;
  assert.equal(registry.isDeleted("first"), false);
  assert.deepEqual(registry.use("first"), []);
  registry.delete("second");
  registry.delete("first");
  registry.delete("third");
  assert.equal(registry.canAdmit(), false);
  assert.equal(registry.isDeleted("first"), true);
  assert.equal(registry.use("unknown"), undefined);
});

test("idle expiry and capacity eviction cannot overflow deletion records", () => {
  let now = 0;
  const registry = new SessionRegistry({ ...limits, tombstones: 1 }, () => now);
  registry.delete("unrelated");
  registry.use("idle-one");
  registry.use("idle-two");
  now = 100;
  assert.deepEqual(registry.expireIdle(), []);
  assert.equal(registry.use("new-session"), undefined);
  assert.deepEqual(registry.activeSessions(), ["idle-one", "idle-two"]);
});

test("idle reuse resumes only after its own confirmed forget and drained work", () => {
  let now = 0;
  const busy = new Set(["first"]);
  const registry = new SessionRegistry(limits, () => now, busy);
  registry.use("first");
  now = 100;
  assert.deepEqual(registry.use("first"), ["first"]);
  assert.equal(registry.isDeleted("first"), true, "pending forget, regardless of a caller's in-flight marker");
  registry.confirmDeleted("first");
  assert.equal(registry.isDeleted("first"), true);
  busy.clear();
  assert.equal(registry.resumeAfterForget("first"), true);
  assert.deepEqual(registry.use("first"), []);
});

test("a second in-flight idle hook cannot create a re-admission", () => {
  let now = 0;
  const busy = new Set(["first"]);
  const registry = new SessionRegistry(limits, () => now, busy);
  registry.use("first");
  now = 100;
  assert.deepEqual(registry.use("first"), ["first"], "the first starter marks the stale scope");
  // The older original call and second hook are both still pending. The second
  // sees the retirement and now blocks, rather than becoming its own re-user.
  assert.deepEqual(registry.use("first"), undefined);
  assert.deepEqual(registry.expireIdle(), []);
  registry.confirmDeleted("first");
  assert.equal(registry.isDeleted("first"), true);
  busy.clear();
  assert.equal(registry.resumeAfterForget("first"), true);
  // A third ordinary hook may no longer implicitly clear bookkeeping either.
  assert.equal(registry.isDeleted("first"), false);
  assert.equal(registry.retire("first", now), true);
  busy.add("first");
  registry.confirmDeleted("first");
  assert.equal(registry.resumeAfterForget("first"), false);
});

test("a later host deletion always overrides successful idle forget permission", () => {
  let now = 0;
  const busy = new Set(["first"]);
  const registry = new SessionRegistry(limits, () => now, busy);
  registry.use("first");
  now = 100;
  assert.deepEqual(registry.use("first"), ["first"]);
  registry.confirmDeleted("first");
  assert.equal(registry.isDeleted("first"), true);
  registry.delete("first");
  registry.confirmDeleted("first");
  busy.clear();
  assert.equal(registry.resumeAfterForget("first"), false);
  assert.equal(registry.isDeleted("first"), true);
  assert.deepEqual(registry.use("first"), undefined);
});

test("idle resume preserves the active-session bound", () => {
  let now = 0;
  const busy = new Set<string>();
  const registry = new SessionRegistry(
    { capacity: 1, tombstones: 2, idleMs: 10 },
    () => now,
    busy,
  );
  assert.deepEqual(registry.use("first"), []);
  busy.add("first");
  now = 100;
  const retired = registry.use("first");
  assert.deepEqual(retired, ["first"]);
  if (!retired) throw new Error("missing retirement");
  for (const sessionID of retired) assert.equal(registry.retire(sessionID, now), true);
  assert.deepEqual(registry.use("second"), []);
  registry.confirmDeleted("first");
  assert.equal(registry.resumeAfterForget("first"), false);
  assert.equal(registry.isDeleted("first"), true);
  assert.deepEqual(registry.activeSessions(), ["second"]);
});

test("all-busy capacity fails admission without evicting a live session", () => {
  const busy = new Set(["first", "second"]);
  const registry = new SessionRegistry(limits, () => 0, busy);
  assert.deepEqual(registry.use("first"), []);
  assert.deepEqual(registry.use("second"), []);
  assert.equal(registry.use("third"), undefined);
  assert.deepEqual(registry.activeSessions(), ["first", "second"]);
  assert.deepEqual(registry.expireIdle(), []);
});

test("cleanup returns active sessions, never deleted tombstones", () => {
  const registry = new SessionRegistry(limits, () => 0);
  registry.use("active");
  registry.use("deleted");
  registry.delete("deleted");
  assert.deepEqual(registry.activeSessions(), ["active"]);
});
