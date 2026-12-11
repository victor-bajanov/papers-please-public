// SPDX-License-Identifier: BUSL-1.1
/**
 * Push subscriptions of one user (§5.1 `push_subscription`, §5.6
 * "Subscription lifecycle", Q20). Keyed by `hex(SHA-256(endpoint))`.
 *
 * Only endpoints on the allow-listed push services are stored (no SSRF from
 * the Worker to an arbitrary host), with a 65-octet uncompressed P-256
 * `p256dh` and a 16-octet `auth`. Outcomes of a push update the row:
 * `ok` sets `lastOkAt` and resets `failures`; `retry` counts a failure;
 * `config` (a deployment fault) changes nothing; `gone` deletes the row and
 * hands back the `subscription.removed` audit event with `push-expired` (410)
 * or `push-not-found` (404) for the caller to write.
 *
 * Store functions touch SQL only and are synchronous, except `add`, which
 * digests the endpoint. The Rpc factory binds the object first (Q18) and
 * never returns endpoints or keys.
 */
import { cleanDialogText } from "../util/clean-text";
import { b64urlDecode, utf8 } from "../util/bytes";
import { refusal } from "../util/errors";
import { sha256Hex } from "../util/lp";
import { pushEndpoint } from "../push/hosts";
import type { NotifyResult, PushSubscriptionJSON, PushOutcome } from "../push/webpush";
import type { Effects } from "./approvals";
import { recordEvent } from "./history";
import { bindWho } from "./meta";
import type { UserState } from "./state";
import { isRecord } from "../util/record";

export { PUSH_HOST_SUFFIXES } from "../push/hosts";

/** Most subscriptions one user may hold. */
export const MAX_SUBSCRIPTIONS = 10;
/** Longest user agent label kept, in code points. */
const LABEL_MAX = 64;
const KEY_ID_RE = /^[0-9a-f]{16}$/;
const HASH_RE = /^[0-9a-f]{64}$/;

export interface StoredSubscription {
  endpointHash: string;
  endpoint: string;
  p256dh: string;
  auth: string;
  vapidKeyId: string;
  userAgentLabel: string;
  createdAt: number;
  lastOkAt: number | null;
  failures: number;
}

/** What `/devices` may show: no endpoint, no keys. */
export type SubscriptionSummary = Omit<StoredSubscription, "endpoint" | "p256dh" | "auth">;

export interface SubscriptionRemoved {
  event: "subscription.removed";
  /** The endpoint hash (written to `AUDIT` as `subscriptionRef`). */
  subscriptionId: string;
  reason: "push-expired" | "push-not-found";
}

function byteLength(s: unknown): number | null {
  if (typeof s !== "string") return null;
  try {
    return b64urlDecode(s).length;
  } catch {
    return null;
  }
}

/**
 * A fresh `{ endpoint, keys: { p256dh, auth } }` when `s` is a usable
 * subscription, else null. Unknown fields are dropped, never read. The
 * endpoint is returned in its canonical (parsed) spelling, so spellings of
 * one URL share a row; one with a fragment is refused. Whether `p256dh` is
 * on the curve needs WebCrypto and is checked by `addSubscription`.
 */
export function validSubscription(s: unknown): PushSubscriptionJSON | null {
  if (!isRecord(s) || !isRecord(s.keys)) return null;
  const u = pushEndpoint(s.endpoint);
  if (u === null) return null;
  const { p256dh, auth } = s.keys;
  if (byteLength(auth) !== 16 || byteLength(p256dh) !== 65) return null;
  if (b64urlDecode(p256dh as string)[0] !== 0x04) return null;
  return { endpoint: u.href, keys: { p256dh: p256dh as string, auth: auth as string } };
}

/** Whether a (65-octet, 0x04) `p256dh` is a P-256 point; an off-curve key could never be encrypted to. */
async function onCurve(p256dh: string): Promise<boolean> {
  try {
    await crypto.subtle.importKey("raw", b64urlDecode(p256dh), { name: "ECDH", namedCurve: "P-256" }, false, []);
    return true;
  } catch {
    return false;
  }
}

/** `hex(SHA-256(endpoint))`, the row key. */
export function endpointHash(endpoint: string): Promise<string> {
  return sha256Hex(utf8(endpoint));
}

/** The shape the notifier takes. */
export function toPushSubscription(s: StoredSubscription): PushSubscriptionJSON {
  return { endpoint: s.endpoint, keys: { p256dh: s.p256dh, auth: s.auth } };
}

function ensureTable(storage: DurableObjectStorage): void {
  storage.sql.exec(`CREATE TABLE IF NOT EXISTS push_subscription (
    endpointHash TEXT PRIMARY KEY,
    endpoint TEXT NOT NULL,
    p256dh TEXT NOT NULL,
    auth TEXT NOT NULL,
    vapidKeyId TEXT NOT NULL,
    userAgentLabel TEXT NOT NULL,
    createdAt INTEGER NOT NULL,
    lastOkAt INTEGER,
    failures INTEGER NOT NULL DEFAULT 0
  )`);
}

function cleanLabel(x: unknown): string {
  if (typeof x !== "string") return "";
  return [...cleanDialogText(x).trim()].slice(0, LABEL_MAX).join("").trim();
}

/**
 * Stores (or refreshes, keeping `createdAt` and resetting `failures`) a
 * subscription. Refuses `invalid_request` for an invalid subscription or
 * key id, and a new endpoint beyond `MAX_SUBSCRIPTIONS`.
 */
export async function addSubscription(
  state: UserState,
  raw: unknown,
  meta: { vapidKeyId: string; userAgentLabel: string },
): Promise<{ endpointHash: string; created: boolean }> {
  const sub = validSubscription(raw);
  if (sub === null || typeof meta?.vapidKeyId !== "string" || !KEY_ID_RE.test(meta.vapidKeyId)) throw refusal("invalid_request");
  if (!(await onCurve(sub.keys.p256dh))) throw refusal("invalid_request");
  const hash = await endpointHash(sub.endpoint);
  const label = cleanLabel(meta.userAgentLabel);
  const { storage } = state;
  ensureTable(storage);
  return storage.transactionSync(() => {
    const exists = storage.sql.exec("SELECT 1 FROM push_subscription WHERE endpointHash = ?", hash).toArray().length > 0;
    if (exists) {
      storage.sql.exec(
        "UPDATE push_subscription SET p256dh = ?, auth = ?, vapidKeyId = ?, userAgentLabel = ?, failures = 0 WHERE endpointHash = ?",
        sub.keys.p256dh,
        sub.keys.auth,
        meta.vapidKeyId,
        label,
        hash,
      );
      return { endpointHash: hash, created: false };
    }
    const count = storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM push_subscription").one().n;
    if (count >= MAX_SUBSCRIPTIONS) throw refusal("invalid_request");
    storage.sql.exec(
      "INSERT INTO push_subscription (endpointHash, endpoint, p256dh, auth, vapidKeyId, userAgentLabel, createdAt, lastOkAt, failures) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, 0)",
      hash,
      sub.endpoint,
      sub.keys.p256dh,
      sub.keys.auth,
      meta.vapidKeyId,
      label,
      state.now(),
    );
    return { endpointHash: hash, created: true };
  });
}

/** Deletes one subscription; whether it existed. */
export function removeSubscription(state: UserState, hash: string): boolean {
  if (typeof hash !== "string" || !HASH_RE.test(hash)) return false;
  ensureTable(state.storage);
  return state.storage.sql.exec("DELETE FROM push_subscription WHERE endpointHash = ?", hash).rowsWritten > 0;
}

/** Every subscription, oldest first, with endpoint and keys (for sending inside the object). */
export function listSubscriptions(state: UserState): StoredSubscription[] {
  ensureTable(state.storage);
  return state.storage.sql
    .exec<Record<string, SqlStorageValue>>(
      "SELECT endpointHash, endpoint, p256dh, auth, vapidKeyId, userAgentLabel, createdAt, lastOkAt, failures FROM push_subscription ORDER BY createdAt, endpointHash",
    )
    .toArray()
    .map((r) => ({
      endpointHash: String(r.endpointHash),
      endpoint: String(r.endpoint),
      p256dh: String(r.p256dh),
      auth: String(r.auth),
      vapidKeyId: String(r.vapidKeyId),
      userAgentLabel: String(r.userAgentLabel),
      createdAt: Number(r.createdAt),
      lastOkAt: r.lastOkAt === null ? null : Number(r.lastOkAt),
      failures: Number(r.failures),
    }));
}

/** Deletes every subscription (offboarding, recovery); how many there were. */
export function deleteAllSubscriptions(state: UserState): number {
  ensureTable(state.storage);
  return state.storage.sql.exec("DELETE FROM push_subscription").rowsWritten;
}

/**
 * Applies a push outcome to the row (§5.6 table). Returns the
 * `subscription.removed` event when `gone` deleted a row, else null.
 */
export function recordPushOutcome(
  state: UserState,
  hash: string,
  result: { outcome: PushOutcome; status: number | null },
): SubscriptionRemoved | null {
  if (typeof hash !== "string" || !HASH_RE.test(hash)) return null;
  ensureTable(state.storage);
  const sql = state.storage.sql;
  switch (result.outcome) {
    case "ok":
      sql.exec("UPDATE push_subscription SET lastOkAt = ?, failures = 0 WHERE endpointHash = ?", state.now(), hash);
      return null;
    case "retry":
      sql.exec("UPDATE push_subscription SET failures = failures + 1 WHERE endpointHash = ?", hash);
      return null;
    case "gone": {
      const deleted = sql.exec("DELETE FROM push_subscription WHERE endpointHash = ?", hash).rowsWritten > 0;
      if (!deleted) return null;
      return { event: "subscription.removed", subscriptionId: hash, reason: result.status === 410 ? "push-expired" : "push-not-found" };
    }
    default:
      return null; // config: a deployment fault, not the subscription's
  }
}

/**
 * Applies each push outcome in order, inside the caller's transaction (it
 * opens none and publishes nothing): `recordPushOutcome`, then for a deleted
 * row the `subscription.removed` history row, `fx.recorded++` and its line;
 * with `configFault`, a `config` outcome adds a `push.config-fault` line.
 * Lines carry the endpoint hash only, never the endpoint or keys. Returns
 * the subscriptions whose outcome was `retry`.
 */
export function applyPushOutcomesInTx(
  state: UserState,
  pairs: readonly (readonly [StoredSubscription, NotifyResult])[],
  fx: Effects,
  opts: { configFault: boolean },
): StoredSubscription[] {
  const retry: StoredSubscription[] = [];
  for (const [sub, result] of pairs) {
    const removed = recordPushOutcome(state, sub.endpointHash, result);
    if (removed !== null) {
      recordEvent(state.storage.sql, { event: "subscription.removed", ts: state.now(), state: removed.reason });
      fx.recorded++;
      fx.lines.push({ event: "subscription.removed", tenant: state.who.tenant, userId: state.who.userId, subscriptionId: removed.subscriptionId });
    }
    if (opts.configFault && result.outcome === "config") {
      fx.lines.push({ event: "push.config-fault", tenant: state.who.tenant, userId: state.who.userId, subscriptionId: sub.endpointHash });
    }
    if (result.outcome === "retry") retry.push(sub);
  }
  return retry;
}

/** The subscription methods the UserDO class exposes (§6). */
export interface SubscriptionsRpc {
  addSubscription(raw: unknown, meta: { vapidKeyId: string; userAgentLabel: string }): Promise<{ endpointHash: string; created: boolean }>;
  removeSubscription(endpointHash: string): Promise<boolean>;
  listSubscriptions(): Promise<SubscriptionSummary[]>;
  deleteAllSubscriptions(): Promise<number>;
}

export function subscriptionsRpc(state: UserState): SubscriptionsRpc {
  return {
    async addSubscription(raw, meta) {
      bindWho(state);
      return addSubscription(state, raw, meta);
    },
    async removeSubscription(hash) {
      bindWho(state);
      return removeSubscription(state, hash);
    },
    async listSubscriptions() {
      bindWho(state);
      return listSubscriptions(state).map(({ endpoint: _e, p256dh: _p, auth: _a, ...summary }) => summary);
    },
    async deleteAllSubscriptions() {
      bindWho(state);
      return deleteAllSubscriptions(state);
    },
  };
}
