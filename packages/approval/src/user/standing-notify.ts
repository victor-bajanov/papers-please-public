// SPDX-License-Identifier: BUSL-1.1
/**
 * Standing approval notifications (plan 2026-12-08 §4.4, S7; Card H; SA-R6).
 *
 * The level in force for one auto-approved use is the louder of the row's
 * `notify` and the tenant's **current** `standing.minNotify`; Card E
 * computes it from `chooseRow`'s limits into `autoApproved.notify`, and this
 * module uses that value as it is (an unknown value is treated as `push`,
 * the loudest: a notification is never dropped by a bad value, SA1).
 *
 * - `push`: one push per use, sent after the decision's transaction has
 *   committed (`notifyStandingUse`, called by `create-service.ts` beside
 *   today's `channel.start`), payload kind `standing-use`: fixed text, the
 *   only variable part the approval id (`/r/<approvalId>`), G8.
 * - `digest`: at most one push per user per day, sent by the `UserDO` alarm
 *   (`runDigest`), only when a digest-level use is waiting; payload kind
 *   `standing-digest`: fixed text, link `/grants`, where the counts are. No
 *   count, label, action, device, request text or standing id is ever in a
 *   payload (SA-R6).
 * - `history`: nothing here; the history row and audit line D1 and E write
 *   are the record at every level.
 *
 * **The digest's bookkeeping.** `standing_meta` (D1's `USER_SCHEMA` step 5,
 * one row `id = 0`, one column `digestWatermark`; no DDL here, SA9) holds
 * the digest state as one value: the row exists exactly while a digest is
 * waiting, and `digestWatermark` is then the time the first waiting
 * digest-level use was recorded ("pending since"). A digest-level use sets
 * it unless it is already set (`INSERT OR IGNORE`, so the earliest stays);
 * the alarm's digest step, once `pendingSince + 24 h` has passed, deletes
 * the row in one transaction and only then sends.
 *
 * - **Day boundary**: rolling, 24 h after the first use that waits, not a
 *   calendar day (the object knows no time zone). Each digest covers every
 *   digest-level use recorded before its clearing transaction. A use after
 *   it starts the next wait, so two digests are always at least 24 h apart
 *   (the next one is due 24 h after a use that came after the previous
 *   send). A quiet day sends nothing.
 * - **Exactly once at the boundary** (D1 nit 12): membership is by
 *   transaction order, not by comparing timestamps. A use committed before
 *   the clearing transaction is in that digest; one committed after it, even
 *   in the same millisecond, sets a new "pending since" and is in the next
 *   one. So `usesSince`'s inclusive bound is never relied on, and neither is
 *   any `standing_use` row (kept only 25 h): the digest's payload has no
 *   counts, and `/grants` shows them.
 * - Which uses count: only those whose level at use was `digest`. The
 *   level is not stored on `standing_use`, so it is recorded here, at use,
 *   from `autoApproved.notify`.
 *
 * The mark is written by `recordStandingUse`, which is synchronous and is
 * called in the decision commit's own turn, before any `await` (the seam E
 * left, `create-service.ts`; review rev-h N2): nothing can run between the
 * commit and the mark, so the mark is not lost to an interleaving or an
 * eviction between them. It is not inside E's transaction; a storage fault
 * in the mark itself loses that notice only, never the decision, its
 * history row or its audit line, which are the record. Then the caller
 * re-arms the alarm, and only then awaits `sendStandingUse` for `push`
 * (N1: the ordinary path's order, reschedule first).
 *
 * Sending is the existing push path's: every subscription of the user, the
 * shared notifier (`createNotifier`), one transaction applying the outcomes
 * (`applyPushOutcomesInTx`: a gone subscription is deleted and recorded, a
 * `config` outcome writes `push.config-fault`), and, as the approval push
 * (`SitePasskeyChannel.retry`, §5.6), one resend through `state.waitUntil`
 * of the subscriptions whose outcome was `retry` (N3); a second `retry` is
 * not resent. No subscription, no push; but a notice that reaches no
 * subscription (none, an unreadable host, or every send failed after the
 * resend) writes one fixed-text `standing.notice-undelivered` line (SA-R41)
 * to the owner's history and the tenant chain. Deprovision clears a waiting
 * digest; recovery keeps it, so the recovered owner still learns that
 * standing approvals were used (SA-R40). Nothing here
 * throws to its caller; a send never changes a decision. Pushes are sent
 * even while approval pushes are paused (§5.5's expired streak): these are
 * notices of decisions already taken without the owner, not requests for
 * one. A stale owner gets no auto-approval at all (SA-R30), so there is no
 * stale case here.
 */
import { isTenantHost, tenantBySlug } from "../config/tenants";
import type { Notifier, PushPayloadKind } from "../push/webpush";
import { createNotifier } from "../push/vapid";
import { NOTIFY_LEVELS, type NotifyLevel } from "../standing/spec";
import { ensureUserSchema } from "../storage/migrate";
import { isId } from "../util/ids";
import { ref12Sync } from "../util/lp";
import { effects, publish, type ServiceDeps } from "./approvals";
import { recordEvent } from "./history";
import type { UserState } from "./state";
import { applyPushOutcomesInTx, listSubscriptions, toPushSubscription } from "./subscriptions";

/** A digest is sent this long after the first use that waits for it (rolling day). */
export const DIGEST_PERIOD_MS = 86_400_000;
/** TTL of a standing notice at the push service (as the suspension notices). */
export const STANDING_PUSH_TTL_SECONDS = 86_400;

/** The level to act on: the value E computed, or `push` for anything that is not a level (fail loud). */
function levelOf(v: unknown): NotifyLevel {
  return typeof v === "string" && (NOTIFY_LEVELS as readonly string[]).includes(v) ? (v as NotifyLevel) : "push";
}

type Sub = ReturnType<typeof listSubscriptions>[number];

/** One round to `subs`: the outcomes applied and published; returns whether any was delivered and the subscriptions whose outcome was `retry`. */
async function sendRound(state: UserState, notifier: Notifier, subs: readonly Sub[], approvalId: string | undefined, deps: ServiceDeps): Promise<{ delivered: boolean; retry: Sub[] }> {
  const results = await Promise.all(
    subs.map(async (sub) => {
      try {
        return await notifier.notify(toPushSubscription(sub), { ...(approvalId !== undefined ? { approvalId } : {}), ttlSeconds: STANDING_PUSH_TTL_SECONDS });
      } catch {
        return { outcome: "retry" as const, status: null };
      }
    }),
  );
  const delivered = results.some((r) => r.outcome === "ok");
  const fx = effects();
  const retry = state.storage.transactionSync(() => applyPushOutcomesInTx(state, subs.map((s, i) => [s, results[i]!] as const), fx, { configFault: true }));
  publish(state, fx, deps);
  return { delivered, retry };
}

/** The audit event of a standing notice that reached no subscription (SA-R41). */
export const NOTICE_UNDELIVERED = "standing.notice-undelivered";

/**
 * SA-R41: one fixed-text line for a standing notice that reached no
 * subscription, to the owner's history and (outbox) the tenant chain, with
 * its `AUDIT` line. `state` is the kind (`use` or `digest`); a `use` line
 * also carries the approval's id (owner's history only) and its
 * `approvalRef` (the chain), as the auto-approval's own lines do. Nothing
 * else: no label, matcher, count, device, endpoint or request text (SA8).
 * Never throws.
 */
function recordUndelivered(state: UserState, kind: PushPayloadKind, approvalId: string | undefined, deps: ServiceDeps): void {
  try {
    const lineState = kind === "standing-use" ? "use" : "digest";
    const ids = lineState === "use" && isId(approvalId) ? { approvalId, approvalRef: ref12Sync(approvalId) } : {};
    const fx = effects();
    state.storage.transactionSync(() => {
      recordEvent(state.storage.sql, { event: NOTICE_UNDELIVERED, ts: state.now(), state: lineState, ...ids });
      fx.recorded++;
      fx.lines.push({ event: NOTICE_UNDELIVERED, tenant: state.who.tenant, userId: state.who.userId, state: lineState });
    });
    publish(state, fx, deps);
  } catch {
    // the line is best effort: it never changes a decision or stops the alarm
  }
}

/**
 * Sends `kind` to every subscription of the user, then resends once, via
 * `state.waitUntil`, to those whose outcome was `retry`. When no
 * subscription ends delivered (none exists, the host or id cannot be used,
 * or every send failed, after the resend when there is one), writes the
 * SA-R41 line exactly once: after the resend round, inside the
 * `waitUntil` work, when a resend is pending. Never throws.
 */
async function sendToAll(state: UserState, kind: PushPayloadKind, host: string, approvalId: string | undefined, deps: ServiceDeps): Promise<void> {
  let delivered = false;
  let resendPending = false;
  try {
    const usable = isTenantHost(host) && (kind !== "standing-use" || isId(approvalId));
    const subs = usable ? listSubscriptions(state) : [];
    if (subs.length > 0) {
      const notifier = await createNotifier(state.env, { host, payload: kind, now: () => state.now(), ...(deps.fetch ? { fetch: deps.fetch } : {}) });
      const first = await sendRound(state, notifier, subs, approvalId, deps);
      delivered = first.delivered;
      if (first.retry.length > 0) {
        const firstDelivered = delivered;
        // set before the resend starts: if `waitUntil` threw, the running resend still decides the line, never the catch below (at most one line)
        resendPending = true;
        state.waitUntil(
          (async () => {
            let again = false;
            try {
              again = (await sendRound(state, notifier, first.retry, approvalId, deps)).delivered;
            } catch {
              again = false;
            }
            if (!firstDelivered && !again) recordUndelivered(state, kind, approvalId, deps);
          })(),
        );
      }
    }
  } catch {
    // a notice never fails its caller
  }
  if (!delivered && !resendPending) recordUndelivered(state, kind, approvalId, deps);
}

/**
 * The synchronous half of S7 for one committed auto-approval: `digest`
 * records that a digest is waiting, `history` does nothing. Returns whether
 * a `standing-use` push is to be sent (`push`, or a value that is not a
 * level). Call it in the commit's turn, before any `await` (N2). Never throws.
 */
export function recordStandingUse(state: UserState, use: { notify: unknown }): boolean {
  try {
    const level = levelOf(use?.notify);
    if (level === "digest") markDigestPending(state);
    return level === "push";
  } catch {
    return false;
  }
}

/** The asynchronous half: one `standing-use` push (fixed text, `/r/<approvalId>`) to every subscription. Never throws. */
export async function sendStandingUse(state: UserState, approvalId: string, host: string, deps: ServiceDeps = {}): Promise<void> {
  await sendToAll(state, "standing-use", host, approvalId, deps);
}

/** Both halves, for a caller with nothing to do in between. Never throws. */
export async function notifyStandingUse(state: UserState, use: { approvalId: string; notify: unknown }, host: string, deps: ServiceDeps = {}): Promise<void> {
  if (recordStandingUse(state, use)) await sendStandingUse(state, use?.approvalId, host, deps);
}

/** Records that a digest is waiting since now, unless one already is (the earliest stays). */
function markDigestPending(state: UserState): void {
  const now = state.now();
  state.storage.transactionSync(() => {
    const sql = state.storage.sql;
    ensureUserSchema(sql);
    sql.exec("INSERT OR IGNORE INTO standing_meta (id, digestWatermark) VALUES (0, ?)", now);
  });
}

/** Since when a digest has been waiting, or null when none is. A stored value that is not a time reads as 0 (due at once). */
export function digestPendingSince(sql: SqlStorage): number | null {
  ensureUserSchema(sql);
  const rows = sql.exec<{ v: SqlStorageValue }>("SELECT digestWatermark AS v FROM standing_meta WHERE id = 0").toArray();
  if (rows.length === 0) return null;
  const v = rows[0]!.v;
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : 0;
}

/** When the alarm must send the waiting digest; null when none is waiting. */
export function nextDigestDeadline(sql: SqlStorage): number | null {
  const since = digestPendingSince(sql);
  return since === null ? null : since + DIGEST_PERIOD_MS;
}

/**
 * The alarm's digest step: when a digest is due, clears it in one
 * transaction and then sends one `standing-digest` push to every
 * subscription. Returns whether a due digest was taken (sent, or, with no
 * subscription or no readable tenant host, recorded as undelivered, SA-R41).
 * Throws only if the
 * clearing transaction fails, so the alarm retries it with backoff; never
 * sends twice for one wait.
 */
export async function runDigest(state: UserState, deps: ServiceDeps = {}): Promise<boolean> {
  const now = state.now();
  const taken = state.storage.transactionSync(() => {
    const sql = state.storage.sql;
    const due = nextDigestDeadline(sql);
    if (due === null || due > now) return false;
    sql.exec("DELETE FROM standing_meta WHERE id = 0");
    return true;
  });
  if (!taken) return false;
  let host: string | undefined;
  try {
    host = tenantBySlug(state.env, state.who.tenant)?.host;
  } catch {
    host = undefined;
  }
  // an unreadable host reaches no subscription: `sendToAll` writes the SA-R41 line
  await sendToAll(state, "standing-digest", host ?? "", undefined, deps);
  return true;
}
