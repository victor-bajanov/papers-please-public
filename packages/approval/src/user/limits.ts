// SPDX-License-Identifier: BUSL-1.1
/**
 * Rate limits, cool-down and fatigue controls (§5.5, Q13). All counters live
 * in the requester's UserDO, so they are exact; windows are rolling (each
 * creation or denial is an event row keyed by its millisecond), with no Rate
 * Limiting binding (§2.2). Time is always passed in.
 *
 * Table `counter (scope, window, count, until)`: `scope` is a JSON array (so
 * composite keys cannot collide), `window` is the event time for event rows
 * and 0 for state rows, `until` is when the row stops mattering (NULL for the
 * expired streak, which only a decision clears).
 *
 * The create service (P1-08) calls these inside the UserDO; nothing here is
 * exposed over RPC, so this module has no `Rpc` interface.
 *
 * Device approvals (P4B-22, plan D64): a `pp` device's `sessionRef` derives
 * from a recipient key it picks per run, so the session scopes alone never
 * hold a device back. A key with a `device` part is checked and recorded under
 * the device scopes as well, on top of the session scopes (never instead):
 * a denial cools down `(deviceId, ref)` for each ref the denied request named,
 * and counts towards a lock of the whole device. Both live in this user's
 * object, so they are per (user, device).
 */
import { refusal } from "../util/errors";

export interface LimitsPolicy {
  openPerUser: number;
  createdPer10Min: number;
  createdPerDay: number;
  createdPerDeploymentPer10Min: number;
  denyCoolDownSeconds: number;
  sessionLockAfterDenials: number;
  sessionLockSeconds: number;
  expiredStreakPause: number;
  expiredPauseSeconds: number;
}

/** §3.5 `limits` plus Q13's additions. */
export const DEFAULT_LIMITS: Readonly<LimitsPolicy> = Object.freeze({
  openPerUser: 3,
  createdPer10Min: 10,
  createdPerDay: 60,
  createdPerDeploymentPer10Min: 6,
  denyCoolDownSeconds: 600,
  sessionLockAfterDenials: 3,
  sessionLockSeconds: 3600,
  expiredStreakPause: 3,
  expiredPauseSeconds: 900,
});

/**
 * The tenant policy's `limits.liveReleasedHostsPerSession` (#70 D3, plan RS19): how many distinct hosts a provider
 * session may hold live at once. Its default and ceiling live here with the other limits, but it is not a creation
 * limit, so it is not part of `LimitsPolicy` or `DEFAULT_LIMITS` and `checkLimits` never reads it; the release verify
 * enforces it.
 */
export const LIVE_HOSTS_DEFAULT = 5;
/** The highest `limits.liveReleasedHostsPerSession` a policy may set (the lowest is 1). */
export const LIVE_HOSTS_MAX = 100;

const TEN_MIN = 10 * 60_000;
const DAY = 24 * 3_600_000;
/** Denials count towards a session lock for this long. */
const DENIAL_MEMORY = DAY;
/** Retry hint when the caller gives no expiry for its open approvals (the minimum approval TTL). */
const OPEN_RETRY_FALLBACK_SECONDS = 30;

/** The device part of a `pp` device request: its id and the refs of the entries it asks for. */
export interface DeviceLimitKey {
  deviceId: string;
  refs: string[];
}

export interface CreateKey {
  deployment: string;
  sessionRef: string;
  capability: string;
  targetKey: string;
  /** Present for a `pp` device request only (D64). */
  device?: DeviceLimitKey;
}

export interface CreateCheckInput extends CreateKey {
  /** Open (pending) approvals of this user, counted by the caller from the approvals table. */
  openApprovals: number;
  /** Earliest `expiresAt` among those open approvals, for the retry hint. */
  openNextExpiresAt?: number;
}

export type LimitStatus = "rate_limited" | "cooling_down" | "session_locked";
export type CreateCheck = { ok: true } | { ok: false; status: LimitStatus; retryAfterSeconds: number };

const scope = (...parts: string[]): string => JSON.stringify(parts);
const CREATED = scope("created");
const createdFor = (deployment: string) => scope("created-deployment", deployment);
const coolFor = (k: Pick<CreateKey, "capability" | "targetKey" | "sessionRef">) =>
  scope("cool", k.capability, k.targetKey, k.sessionRef);
const deniedIn = (sessionRef: string) => scope("denied", sessionRef);
const lockOf = (sessionRef: string) => scope("lock", sessionRef);
const deviceCoolFor = (deviceId: string, ref: string) => scope("device-cool", deviceId, ref);
const deviceDeniedIn = (deviceId: string) => scope("device-denied", deviceId);
const deviceLockOf = (deviceId: string) => scope("device-lock", deviceId);
const STREAK = scope("expired-streak");
const PAUSE = scope("push-pause");

/**
 * Creates the table on every call (cheap, idempotent). Not memoised: a memo
 * set inside a transaction that later rolls back would outlive the table.
 */
function ensureSchema(storage: DurableObjectStorage): void {
  storage.sql.exec(`CREATE TABLE IF NOT EXISTS counter (
    scope TEXT NOT NULL,
    "window" INTEGER NOT NULL,
    count INTEGER NOT NULL,
    until INTEGER,
    PRIMARY KEY (scope, "window")
  )`);
  storage.sql.exec(`CREATE INDEX IF NOT EXISTS counter_by_until ON counter (until)`);
}

const LIMIT_KEYS = Object.keys(DEFAULT_LIMITS) as (keyof LimitsPolicy)[];

/**
 * Every limit must be a positive safe integer, or the call is refused (never applied loosely). Exported for the
 * standing decision, which runs before `checkCreate` and must refuse what it refuses (Card E fix round 1).
 */
export function checkLimits(p: LimitsPolicy): void {
  if (typeof p !== "object" || p === null) throw refusal("invalid_request");
  for (const k of LIMIT_KEYS) {
    const v = p[k];
    if (!Number.isSafeInteger(v) || v < 1) throw refusal("invalid_request");
  }
}

const isStr = (x: unknown): x is string => typeof x === "string" && x.length > 0;

function checkKey(k: Partial<CreateKey>, fields: (keyof CreateKey)[]): void {
  for (const f of fields) if (!isStr(k[f])) throw refusal("invalid_request");
}

/** The key's device part with its refs deduplicated, or null when it has none; a malformed one is refused. */
function deviceOf(k: Pick<CreateKey, "device">): DeviceLimitKey | null {
  if (k.device === undefined) return null;
  const d: unknown = k.device;
  if (typeof d !== "object" || d === null) throw refusal("invalid_request");
  const { deviceId, refs } = d as Record<string, unknown>;
  if (!isStr(deviceId) || !Array.isArray(refs) || refs.length === 0 || !refs.every(isStr)) throw refusal("invalid_request");
  return { deviceId, refs: [...new Set(refs as string[])] };
}

const seconds = (ms: number): number => Math.max(1, Math.ceil(ms / 1000));

/** A state row's `until` if it is still in force at `now`, else null. */
function activeUntil(storage: DurableObjectStorage, s: string, now: number): number | null {
  const row = storage.sql
    .exec<{ until: number }>(`SELECT until FROM counter WHERE scope = ? AND "window" = 0 AND until > ?`, s, now)
    .toArray()[0];
  return row === undefined ? null : row.until;
}

/** Sets a state row's `until`, never shortening one already in force. */
function extendUntil(storage: DurableObjectStorage, s: string, until: number): void {
  storage.sql.exec(
    `INSERT INTO counter (scope, "window", count, until) VALUES (?, 0, 1, ?)
     ON CONFLICT (scope, "window") DO UPDATE SET count = count + 1, until = MAX(until, excluded.until)`,
    s,
    until,
  );
}

/** Adds one event at `now`, remembered until `now + keepMs`. */
function addEvent(storage: DurableObjectStorage, s: string, now: number, keepMs: number): void {
  storage.sql.exec(
    `INSERT INTO counter (scope, "window", count, until) VALUES (?, ?, 1, ?)
     ON CONFLICT (scope, "window") DO UPDATE SET count = count + 1`,
    s,
    now,
    now + keepMs,
  );
}

/**
 * If the events of `s` in the rolling window `(now - spanMs, now]` number at
 * least `limit`, the seconds until enough of them leave it; else null.
 */
function windowFull(storage: DurableObjectStorage, s: string, spanMs: number, limit: number, now: number): number | null {
  const rows = storage.sql
    .exec<{ w: number; c: number }>(
      `SELECT "window" AS w, count AS c FROM counter WHERE scope = ? AND "window" > ? ORDER BY "window"`,
      s,
      now - spanMs,
    )
    .toArray();
  const total = rows.reduce((n, r) => n + r.c, 0);
  if (total < limit) return null;
  const mustLeave = total - limit + 1;
  let gone = 0;
  for (const r of rows) {
    gone += r.c;
    if (gone >= mustLeave) return seconds(r.w + spanMs - now);
  }
  return seconds(spanMs);
}

/**
 * Whether the request is held back by a lock or a cool-down, checking in
 * order: session lock, device lock, session cool-down, device cool-down (the
 * last two only for a key with a `device` part). Counts nothing and reads no
 * rate: a standing decision runs only after this answers ok (standing
 * approvals SA-R15, S10), and never counts toward the human-facing limits
 * (S12). `checkCreate` asks it first, so its answers are unchanged.
 */
export function checkHeld(storage: DurableObjectStorage, k: CreateKey, now: number): CreateCheck {
  ensureSchema(storage);
  checkKey(k, ["deployment", "sessionRef", "capability", "targetKey"]);
  const device = deviceOf(k);
  return heldOf(storage, k, device, now);
}

function heldOf(storage: DurableObjectStorage, k: CreateKey, device: DeviceLimitKey | null, now: number): CreateCheck {
  const lock = activeUntil(storage, lockOf(k.sessionRef), now);
  if (lock !== null) return { ok: false, status: "session_locked", retryAfterSeconds: seconds(lock - now) };
  const deviceLock = device === null ? null : activeUntil(storage, deviceLockOf(device.deviceId), now);
  if (deviceLock !== null) return { ok: false, status: "session_locked", retryAfterSeconds: seconds(deviceLock - now) };

  const cool = activeUntil(storage, coolFor(k), now);
  if (cool !== null) return { ok: false, status: "cooling_down", retryAfterSeconds: seconds(cool - now) };
  if (device !== null) {
    // the latest cool-down among the refs asked for: the request cannot pass before it ends
    let until: number | null = null;
    for (const ref of device.refs) {
      const u = activeUntil(storage, deviceCoolFor(device.deviceId, ref), now);
      if (u !== null && (until === null || u > until)) until = u;
    }
    if (until !== null) return { ok: false, status: "cooling_down", retryAfterSeconds: seconds(until - now) };
  }
  return { ok: true };
}

/**
 * Whether a new approval may be created, checking in order: the locks and
 * cool-downs (`checkHeld`), open approvals, per-user 10 min and per day, per
 * (user, deployment) 10 min. The first limit hit is the answer.
 */
export function checkCreate(
  storage: DurableObjectStorage,
  k: CreateCheckInput,
  limits: LimitsPolicy,
  now: number,
): CreateCheck {
  checkLimits(limits);
  ensureSchema(storage);
  checkKey(k, ["deployment", "sessionRef", "capability", "targetKey"]);
  const device = deviceOf(k);
  if (!Number.isSafeInteger(k.openApprovals) || k.openApprovals < 0) throw refusal("invalid_request");

  const held = heldOf(storage, k, device, now);
  if (!held.ok) return held;

  if (k.openApprovals >= limits.openPerUser) {
    const next = k.openNextExpiresAt;
    const retry = typeof next === "number" && next > now ? seconds(next - now) : OPEN_RETRY_FALLBACK_SECONDS;
    return { ok: false, status: "rate_limited", retryAfterSeconds: retry };
  }

  const checks: [string, number, number][] = [
    [CREATED, TEN_MIN, limits.createdPer10Min],
    [CREATED, DAY, limits.createdPerDay],
    [createdFor(k.deployment), TEN_MIN, limits.createdPerDeploymentPer10Min],
  ];
  for (const [s, span, limit] of checks) {
    const retry = windowFull(storage, s, span, limit, now);
    if (retry !== null) return { ok: false, status: "rate_limited", retryAfterSeconds: retry };
  }
  return { ok: true };
}

/** Counts a created approval towards the user and (user, deployment) windows. */
export function recordCreate(storage: DurableObjectStorage, k: Pick<CreateKey, "deployment">, now: number): void {
  ensureSchema(storage);
  checkKey(k, ["deployment"]);
  storage.transactionSync(() => {
    addEvent(storage, CREATED, now, DAY);
    addEvent(storage, createdFor(k.deployment), now, TEN_MIN);
  });
}

/**
 * A denial: cools down `(capability, targetKey, sessionRef)` and counts
 * towards the session's lock; at `sessionLockAfterDenials` denials within a
 * day the session is locked (each further denial re-locks it). With a
 * `device` part it also cools down `(deviceId, ref)` for each ref and counts
 * towards the device's lock the same way (D64). `deviceLocked` is true when
 * this denial (re)locks the device, so the caller can cancel its pending asks.
 */
export function recordDenied(
  storage: DurableObjectStorage,
  k: Pick<CreateKey, "capability" | "targetKey" | "sessionRef" | "device">,
  limits: LimitsPolicy,
  now: number,
): { deviceLocked: boolean } {
  checkLimits(limits);
  ensureSchema(storage);
  checkKey(k, ["capability", "targetKey", "sessionRef"]);
  const device = deviceOf(k);
  const coolUntil = now + limits.denyCoolDownSeconds * 1000;
  const lockUntil = now + limits.sessionLockSeconds * 1000;
  return storage.transactionSync(() => {
    extendUntil(storage, coolFor(k), coolUntil);
    addEvent(storage, deniedIn(k.sessionRef), now, DENIAL_MEMORY);
    if (windowFull(storage, deniedIn(k.sessionRef), DENIAL_MEMORY, limits.sessionLockAfterDenials, now) !== null) {
      extendUntil(storage, lockOf(k.sessionRef), lockUntil);
    }
    if (device === null) return { deviceLocked: false };
    for (const ref of device.refs) extendUntil(storage, deviceCoolFor(device.deviceId, ref), coolUntil);
    addEvent(storage, deviceDeniedIn(device.deviceId), now, DENIAL_MEMORY);
    if (windowFull(storage, deviceDeniedIn(device.deviceId), DENIAL_MEMORY, limits.sessionLockAfterDenials, now) === null) return { deviceLocked: false };
    extendUntil(storage, deviceLockOf(device.deviceId), lockUntil);
    return { deviceLocked: true };
  });
}

/** An approval expired undecided: extends the streak; at the threshold pushes pause. */
export function recordExpired(storage: DurableObjectStorage, limits: LimitsPolicy, now: number): void {
  checkLimits(limits);
  ensureSchema(storage);
  storage.transactionSync(() => {
    const { count } = storage.sql
      .exec<{ count: number }>(
        `INSERT INTO counter (scope, "window", count, until) VALUES (?, 0, 1, NULL)
         ON CONFLICT (scope, "window") DO UPDATE SET count = count + 1
         RETURNING count`,
        STREAK,
      )
      .one();
    if (count >= limits.expiredStreakPause) extendUntil(storage, PAUSE, now + limits.expiredPauseSeconds * 1000);
  });
}

/** The user decided an approval: the expired streak starts again. */
export function recordDecided(storage: DurableObjectStorage): void {
  ensureSchema(storage);
  storage.sql.exec(`DELETE FROM counter WHERE scope = ?`, STREAK);
}

/** Whether approval pushes are paused (expired streak, §5.5). */
export function pushesPaused(storage: DurableObjectStorage, now: number): boolean {
  ensureSchema(storage);
  return activeUntil(storage, PAUSE, now) !== null;
}

/** When `tidy` next has work, or null. */
export function nextDeadline(storage: DurableObjectStorage): number | null {
  ensureSchema(storage);
  return storage.sql.exec<{ m: number | null }>(`SELECT MIN(until) AS m FROM counter`).one().m;
}

/** Deletes rows that can no longer affect a decision. */
export function tidy(storage: DurableObjectStorage, now: number): void {
  ensureSchema(storage);
  storage.sql.exec(`DELETE FROM counter WHERE until IS NOT NULL AND until <= ?`, now);
}
