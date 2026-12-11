// SPDX-License-Identifier: BUSL-1.1
/**
 * The `site-passkey` decision channel (§5.12): `start` sends the approval
 * push to each of the approver's devices; the decision itself arrives later
 * through the approval site's routes (P1-10), which verify a passkey (T2)
 * or a fresh session (T1) and hand a `Decision` to `applyDecision`. The
 * channel is not polled, so it has no `poll`.
 *
 * Pushes (Q20, §5.6): sent in parallel at create, each bounded by the
 * notifier's 1500 ms timeout; `notified` counts first-attempt `ok`s; a
 * `retry` outcome is retried once from `waitUntil`; `gone` deletes the
 * subscription and records `subscription.removed` (`push-expired` for 410,
 * `push-not-found` for 404); `config` writes a `push.config-fault` line and
 * is not counted as a failure. The payload is fixed text plus the approval
 * URL on the tenant host (G8). `start` never throws and never decides.
 */
import type { ApprovalRecord, DecisionChannel, DirectoryUser } from "@papers-please/contract";
import { createNotifier } from "../push/vapid";
import type { Notifier, NotifyResult } from "../push/webpush";
import { effects, publish, type Effects } from "../user/approvals";
import type { AuditPort } from "../user/history";
import type { UserState } from "../user/state";
import { applyPushOutcomesInTx, listSubscriptions, toPushSubscription, type StoredSubscription } from "../user/subscriptions";
import { isId } from "../util/ids";

export interface SitePasskeyOptions {
  state: UserState;
  /** The tenant host from `TENANTS`; the push opens `https://<host>/r/<id>`. */
  host: string;
  /** The push transport; global `fetch` by default. */
  fetch?: (r: Request) => Promise<Response>;
  /** Where the outbox goes; the tenant object by default. */
  auditPort?: AuditPort;
  /** A ready notifier (tests); built from the VAPID configuration by default. */
  notifier?: Notifier;
}

export interface SitePasskeyStart {
  /** Never set: the channel is not polled. */
  handle?: string;
  pollAfterSeconds?: number;
  /** Devices whose push service accepted the first attempt. */
  notified: number;
}

export class SitePasskeyChannel implements DecisionChannel {
  readonly kind = "site-passkey";

  constructor(private readonly opts: SitePasskeyOptions) {}

  async start(a: ApprovalRecord, approver: DirectoryUser): Promise<SitePasskeyStart> {
    try {
      return await this.send(a, approver);
    } catch {
      return { notified: 0 };
    }
  }

  private async send(a: ApprovalRecord, approver: DirectoryUser): Promise<SitePasskeyStart> {
    const { state } = this.opts;
    if (approver?.userId !== state.who.userId || !isId(a?.approvalId)) return { notified: 0 };
    const ttlSeconds = this.ttlSeconds(a);
    if (ttlSeconds === null) return { notified: 0 };
    const subs = listSubscriptions(state);
    if (subs.length === 0) return { notified: 0 };
    const notifier = await this.notifier();
    const results = await Promise.all(subs.map((s) => this.notifyOne(notifier, s, a.approvalId, ttlSeconds)));
    const retry = this.record(subs.map((s, i) => [s, results[i]!] as const));
    if (retry.length > 0) state.waitUntil(this.retry(notifier, retry, a));
    return { notified: results.filter((r) => r.outcome === "ok").length };
  }

  /** The approval's remaining lifetime in whole seconds, or null once under a second (nothing to send). */
  private ttlSeconds(a: ApprovalRecord): number | null {
    const ttlSeconds = Math.floor((a.expiresAt - this.opts.state.now()) / 1000);
    return Number.isSafeInteger(ttlSeconds) && ttlSeconds >= 1 ? ttlSeconds : null;
  }

  private async notifier(): Promise<Notifier> {
    if (this.opts.notifier !== undefined) return this.opts.notifier;
    const { state, host } = this.opts;
    return createNotifier(state.env, {
      host,
      payload: "approval",
      now: () => state.now(),
      ...(this.opts.fetch !== undefined ? { fetch: this.opts.fetch } : {}),
    });
  }

  private async notifyOne(n: Notifier, s: StoredSubscription, approvalId: string, ttlSeconds: number): Promise<NotifyResult> {
    try {
      return await n.notify(toPushSubscription(s), { approvalId, ttlSeconds });
    } catch {
      return { outcome: "retry", status: null };
    }
  }

  /** Applies outcomes to the subscription rows in one transaction; returns the subscriptions to retry. */
  private record(outcomes: readonly (readonly [StoredSubscription, NotifyResult])[]): StoredSubscription[] {
    const { state } = this.opts;
    const fx: Effects = effects();
    const retry = state.storage.transactionSync(() => applyPushOutcomesInTx(state, outcomes, fx, { configFault: true }));
    publish(state, fx, this.opts.auditPort === undefined ? {} : { auditPort: this.opts.auditPort });
    return retry;
  }

  /** The single retry of `retry` outcomes (Q20), with the remaining lifetime at that time. */
  private async retry(n: Notifier, subs: StoredSubscription[], a: ApprovalRecord): Promise<void> {
    try {
      const ttlSeconds = this.ttlSeconds(a);
      if (ttlSeconds === null) return;
      const results = await Promise.all(subs.map((s) => this.notifyOne(n, s, a.approvalId, ttlSeconds)));
      this.record(subs.map((s, i) => [s, results[i]!] as const));
    } catch {
      // a retry is best effort; the approval stays on the user's pending list
    }
  }
}
