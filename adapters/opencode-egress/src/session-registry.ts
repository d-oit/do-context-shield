export const MAX_RECORDED_SESSIONS = 4096;
export const SESSION_IDLE_MS = 24 * 60 * 60 * 1000;

export interface RetentionLimits {
  capacity: number;
  tombstones: number;
  /** Inactivity before live mappings are retired, and cooldown after a confirmed deletion. */
  idleMs: number;
}

/** Bounded, value-free metadata with fail-closed, expiration-aware deletion. */
export class SessionRegistry {
  readonly #active = new Map<string, number>();
  readonly #deleted = new Map<string, { at: number; confirmed: boolean }>();
  readonly #idleReuse = new Set<string>();
  #exhausted = false;

  constructor(
    private readonly limits: RetentionLimits,
    private readonly now: () => number = Date.now,
    private readonly inFlight: Set<string> = new Set(),
  ) {
    if (
      !Number.isInteger(limits.capacity) || limits.capacity < 1 ||
      !Number.isInteger(limits.tombstones) || limits.tombstones < 1 ||
      !Number.isFinite(limits.idleMs) || limits.idleMs < 1
    ) throw new Error("invalid session retention bounds");
  }

  /** Atomically mark stale reuse before this call reserves an in-flight entry. */
  use(sessionID: string): string[] | undefined {
    const now = this.now();
    this.prune(now);
    if (this.#exhausted || this.#deleted.has(sessionID)) return undefined;
    const previous = this.#active.get(sessionID);
    if (previous !== undefined) {
      this.#active.delete(sessionID);
      this.#active.set(sessionID, now);
      this.#idleReuse.delete(sessionID);
      if (now - previous < this.limits.idleMs) return [];
      if (!this.retire(sessionID, now)) return undefined;
      this.#idleReuse.add(sessionID);
      return [sessionID];
    }
    const expired = this.expireIdle();
    while (this.#active.size >= this.limits.capacity) {
      const oldest = [...this.#active.keys()].find((id) => !this.inFlight.has(id));
      if (oldest === undefined || !this.retire(oldest, now)) return undefined;
      expired.push(oldest);
    }
    this.#active.set(sessionID, now);
    return expired;
  }

  /** A client deletion is different from idle recovery and always denies work. */
  delete(sessionID: string): void {
    this.#active.delete(sessionID);
    this.#idleReuse.delete(sessionID);
    if (this.#deleted.size >= this.limits.tombstones && !this.#deleted.has(sessionID)) {
      this.#exhausted = true;
      return;
    }
    this.#deleted.set(sessionID, { at: this.now(), confirmed: false });
  }

  /** Confirmation bounds storage but does not by itself permit reuse. */
  confirmDeleted(sessionID: string): void {
    this.#active.delete(sessionID);
    if (this.#deleted.has(sessionID)) this.#deleted.set(sessionID, { at: this.now(), confirmed: true });
  }

  canAdmit(): boolean {
    this.prune(this.now());
    return !this.#exhausted;
  }

  isDeleted(sessionID: string): boolean {
    this.prune(this.now());
    return this.#exhausted || this.#deleted.has(sessionID);
  }

  activeSessions(): string[] {
    return [...this.#active.keys()];
  }

  /** Retire only fully idle entries, within the total tombstone budget. */
  expireIdle(now: number = this.now()): string[] {
    const expired: string[] = [];
    for (const [id, seen] of this.#active) {
      if (now - seen >= this.limits.idleMs && !this.inFlight.has(id) && this.retire(id, now)) {
        expired.push(id);
      }
    }
    return expired;
  }

  /** Re-enter only after the caller drains earlier hooks and forgets successfully. */
  resumeAfterForget(sessionID: string): boolean {
    // A competing session may have consumed the retired entry's slot while
    // forget was pending. Never exceed the bound: this reuse fails closed.
    if (
      !this.#deleted.get(sessionID)?.confirmed ||
      !this.#idleReuse.has(sessionID) ||
      this.#active.has(sessionID) ||
      this.#active.size >= this.limits.capacity
    ) {
      return false;
    }
    this.#deleted.delete(sessionID);
    this.#active.delete(sessionID);
    this.#active.set(sessionID, this.now());
    this.#idleReuse.delete(sessionID);
    return true;
  }

  retire(sessionID: string, now: number): boolean {
    if (this.#deleted.has(sessionID)) {
      // The just-observed stale use has no await between this and the caller's
      // retirement list check. A later host deletion still clears #idleReuse.
      return !this.#deleted.get(sessionID)?.confirmed && !this.#active.has(sessionID);
    }
    if (this.#exhausted || this.#deleted.size >= this.limits.tombstones) return false;
    this.#active.delete(sessionID);
    this.#deleted.set(sessionID, { at: now, confirmed: false });
    return true;
  }

  private prune(now: number): void {
    for (const [id, entry] of this.#deleted) {
      if (entry.confirmed && now - entry.at >= this.limits.idleMs) {
        this.#deleted.delete(id);
        this.#idleReuse.delete(id);
      }
    }
  }
}
