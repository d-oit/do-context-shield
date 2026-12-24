import type { Context } from "@opencode/plugin/promise/plugin";
import type { SessionContext } from "@opencode/plugin/promise/session";

import type { AdapterConfig } from "./config.ts";
import { AdapterError } from "./errors.ts";
import { sanitizeContext } from "./context.ts";
import type { McpClient } from "./mcp-client.ts";
import { MAX_RECORDED_SESSIONS, SESSION_IDLE_MS, SessionRegistry } from "./session-registry.ts";

const FAILURE = new AdapterError();
type LifecycleClient = Pick<McpClient, "sanitize" | "forget" | "close"> & Partial<Pick<McpClient, "sanitizeBatch">>;
type StartClient = (command: string, detector: AdapterConfig["detector"]) => Promise<LifecycleClient>;

export async function setupAdapterLifecycle(
  ctx: Context,
  config: AdapterConfig | undefined,
  startClient: StartClient,
  now: () => number = Date.now,
): Promise<() => Promise<void>> {
  let healthy = true;
  let unloading = false;
  let clientPromise: Promise<LifecycleClient> | undefined;
  const inFlight = new Map<string, Set<Promise<void>>>();
  const busySessions = new Set<string>();
  const registry = new SessionRegistry(
    { capacity: MAX_RECORDED_SESSIONS, tombstones: MAX_RECORDED_SESSIONS, idleMs: SESSION_IDLE_MS },
    now,
    busySessions,
  );
  const abort = new AbortController();

  function assertSessionAvailable(sessionID: string): void {
    if (!healthy || unloading || !config || !registry.canAdmit() || registry.isDeleted(sessionID)) {
      throw FAILURE;
    }
  }

  async function drainSession(sessionID: string, current?: Promise<void>): Promise<void> {
    const active = inFlight.get(sessionID);
    if (active) {
      await Promise.all([...active].filter((promise) => promise !== current)).catch(() => {
        throw FAILURE;
      });
    }
  }

  await ctx.session.hook("context", async (event: SessionContext) => {
    assertSessionAvailable(event.sessionID);
    // Atomically record a stale scope before this call protects it from expiry.
    const retired = registry.use(event.sessionID);
    if (!retired || retired.some((id) => !registry.retire(id, now()))) throw FAILURE;
    let finishWork!: () => void;
    const finish = new Promise<void>((resolve) => {
      finishWork = resolve;
    });
    const active = inFlight.get(event.sessionID) ?? new Set<Promise<void>>();
    active.add(finish);
    inFlight.set(event.sessionID, active);
    busySessions.add(event.sessionID);
    try {
      if (!config) throw FAILURE;
      clientPromise ??= startClient(config.command, config.detector);
      const client = await clientPromise;
      for (const sessionID of retired) {
        if (sessionID === event.sessionID) await drainSession(sessionID, finish);
        try {
          await client.forget(sessionID);
          registry.confirmDeleted(sessionID);
          if (sessionID === event.sessionID && !registry.resumeAfterForget(sessionID)) throw FAILURE;
        } catch {
          healthy = false;
          await client.close();
          throw FAILURE;
        }
      }
      assertSessionAvailable(event.sessionID);
      const batchSanitizer = client.sanitizeBatch;
      await sanitizeContext(event, async (text, sessionID) => {
        assertSessionAvailable(sessionID);
        const sanitized = await client.sanitize(text, sessionID, config.context);
        assertSessionAvailable(sessionID);
        return sanitized;
      }, batchSanitizer && (async (texts, sessionID) => {
        assertSessionAvailable(sessionID);
        const sanitized = await batchSanitizer.call(client, texts, sessionID, config.context);
        assertSessionAvailable(sessionID);
        return sanitized;
      }));
      assertSessionAvailable(event.sessionID);
    } finally {
      active.delete(finish);
      finishWork();
      if (active.size === 0) {
        inFlight.delete(event.sessionID);
        busySessions.delete(event.sessionID);
      }
    }
  });

  const watcher = (async () => {
    try {
      for await (const event of ctx.event.subscribe({ types: ["session.deleted"], signal: abort.signal })) {
        if (event.type !== "session.deleted") continue;
        const sessionID = event.data.sessionID;
        const tracked = registry.activeSessions().includes(sessionID);
        registry.delete(sessionID);
        await drainSession(sessionID);
        if (!tracked) continue;
        try {
          await clientPromise?.then(async (client) => client.forget(sessionID));
          registry.confirmDeleted(sessionID);
        } catch {
          healthy = false;
          const client = await clientPromise?.catch(() => undefined);
          await client?.close();
          break;
        }
      }
    } catch {
      if (!abort.signal.aborted) healthy = false;
    } finally {
      if (!abort.signal.aborted) {
        healthy = false;
        const client = await clientPromise?.catch(() => undefined);
        await client?.close();
      }
    }
  })();

  return async () => {
    unloading = true;
    abort.abort();
    await Promise.allSettled([...inFlight.values()].flatMap((active) => [...active]));
    await watcher;
    const client = await clientPromise?.catch(() => undefined);
    for (const sessionID of registry.activeSessions()) {
      await drainSession(sessionID);
      try {
        await client?.forget(sessionID);
        registry.confirmDeleted(sessionID);
      } catch {
        break;
      }
    }
    await client?.close();
  };
}
