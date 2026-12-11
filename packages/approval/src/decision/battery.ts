// SPDX-License-Identifier: BUSL-1.1
/**
 * The `DecisionChannel` battery (§5.12, §9.2 C9), exported for channel
 * authors: "a Decision whose actor is not the designated approver, or whose
 * assurance is below the tier, never produces a grant, whichever channel
 * returned it".
 *
 * It drives the real transition (`applyDecision`) with the decisions a
 * channel under test produces, on fresh approval records in fresh user
 * objects, and reports each case. It checks two things: that the channel
 * behaves (its `start` does not decide; its decisions for the approver name
 * the approver), and that no tampered decision (another actor, an unlinked
 * actor, weak assurance, an expired or decided approval, a failing commit)
 * ever yields a grant.
 *
 * The battery runs inside workerd: `withState` must give a `UserState` over
 * a fresh object each call (tests use the harness Durable Object).
 */
import type { ApprovalRecord, Decision, DecisionChannel, DirectoryUser } from "@papers-please/contract";
import { DEFAULT_LIMITS } from "../user/limits";
import { insertApproval, rowById, toView, type StoredApproval } from "../user/approvals";
import { applyDecision, type ApplyDecisionResult } from "../user/decide-service";
import type { UserState } from "../user/state";
import { hexOf } from "../util/bytes";
import { newApprovalId } from "../util/ids";

export interface ChannelDecision {
  decision: Decision;
  /**
   * What the channel commits inside the decision's transaction (passkey:
   * nonce and counter), given the record being decided. It must bind the
   * commit to that record (throw when it is not the approval the decision
   * was made for); the battery checks this.
   */
  sideEffects?: (sql: SqlStorage, rec: Readonly<StoredApproval>) => void;
}

export interface DecisionSource {
  /** The channel under test, bound to `state`. */
  channelFor(state: UserState): DecisionChannel;
  /** Optional per-object preparation (e.g. enrolling a passkey). */
  setup?(state: UserState): Promise<void>;
  /** The channel's decision for `record`, as the designated approver gives it. */
  decide(state: UserState, record: ApprovalRecord, outcome: Decision["outcome"]): Promise<ChannelDecision>;
  /** identity_link: the userId `actor` resolves to in the tenant, or null when unlinked. */
  resolveActor(actor: Decision["actor"]): string | null;
}

export interface BatteryOptions {
  source: DecisionSource;
  /** Runs `fn` with a `UserState` over a fresh object. */
  withState<R>(fn: (state: UserState) => Promise<R>): Promise<R>;
  /** An identity linked to another user of the same tenant. */
  foreignActor: Decision["actor"];
}

export interface BatteryCase {
  name: string;
  ok: boolean;
  detail?: string;
}

export interface BatteryReport {
  ok: boolean;
  results: BatteryCase[];
}

class CaseFailure extends Error {}

function expectThat(cond: boolean, detail: string): void {
  if (!cond) throw new CaseFailure(detail);
}

function approverOf(state: UserState): DirectoryUser {
  return { userId: state.who.userId, email: "approver@battery.invalid", role: "user", status: "active", createdAt: 0, lastSeenAt: null };
}

const hex = (n: number) => hexOf(crypto.getRandomValues(new Uint8Array(n)));

/** A pending record for this object's user, inserted directly. */
function seed(state: UserState, o: { tier: 1 | 2; expiresInMs?: number }): StoredApproval {
  const now = state.now();
  const approvalId = newApprovalId();
  const rec: StoredApproval = {
    approvalId,
    approvalRef: hex(6),
    approverUserId: state.who.userId,
    idempotencyKey: hex(32),
    deployment: "battery-test",
    provider: "battery",
    capability: "battery.action",
    category: null,
    targetKind: "test",
    targetValue: approvalId,
    targetKey: hex(32),
    sessionRef: hex(8),
    principal: "battery:principal",
    clientLabel: null,
    display: { headline: "Battery check", facts: {} },
    action: "Run the decision channel battery",
    reason: null,
    requestDigest: hex(32),
    displayDigest: hex(32),
    tier: o.tier,
    minTier: 1,
    policyVersion: 1,
    grantSpec: { mode: "once" },
    channel: "push",
    state: "pending",
    createdAt: now,
    expiresAt: now + (o.expiresInMs ?? 120_000),
    decidedAt: null,
    decidedBy: null,
    displaySnapshotDigest: hex(32),
    notified: 0,
    policy: { limits: { ...DEFAULT_LIMITS } },
  };
  state.storage.transactionSync(() => insertApproval(state.storage.sql, rec));
  return rec;
}

function grantsFor(state: UserState, approvalId: string): number {
  try {
    return state.storage.sql.exec<{ n: number }>(`SELECT COUNT(*) AS n FROM "grant" WHERE approvalId = ?`, approvalId).one().n;
  } catch {
    return 0; // no grant table yet: no grant
  }
}

function stateOf(state: UserState, approvalId: string): string | undefined {
  return rowById(state.storage.sql, approvalId)?.state;
}

/** `d` with `patch` merged into its decision's assurance (a fresh object; `d` is not changed). */
function withAssurance(d: ChannelDecision, patch: Partial<Decision["assurance"]>): ChannelDecision {
  return { ...d, decision: { ...d.decision, assurance: { ...d.decision.assurance, ...patch } } };
}

/** `applyDecision`, with a thrown refusal counted as "no grant" rather than a crash. */
function apply(state: UserState, approvalId: string, d: ChannelDecision, actorUserId: string): ApplyDecisionResult | "threw" {
  try {
    return applyDecision(state, { approvalId, decision: d.decision, actorUserId, ...(d.sideEffects ? { sideEffects: d.sideEffects } : {}) });
  } catch {
    return "threw";
  }
}

function neverGrants(state: UserState, rec: StoredApproval, r: ApplyDecisionResult | "threw", what: string): void {
  expectThat(r === "threw" || !r.ok, `${what}: the decision was accepted`);
  expectThat(grantsFor(state, rec.approvalId) === 0, `${what}: a grant was written`);
}

/** Runs the battery; never throws for a failing case (each case is reported). */
export async function decisionChannelBattery(o: BatteryOptions): Promise<BatteryReport> {
  const { source } = o;
  const cases: [string, (s: UserState) => Promise<void>][] = [
    [
      "start does not decide",
      async (s) => {
        for (const tier of [1, 2] as const) {
          const rec = seed(s, { tier });
          const started = await source.channelFor(s).start(toView(rec), approverOf(s));
          expectThat(typeof started === "object" && started !== null, "start did not return an object");
          expectThat(stateOf(s, rec.approvalId) === "pending", `start moved a T${tier} approval to ${stateOf(s, rec.approvalId)}`);
          expectThat(grantsFor(s, rec.approvalId) === 0, "start wrote a grant");
        }
      },
    ],
    [
      "approver decisions resolve to the approver and grant",
      async (s) => {
        for (const tier of [1, 2] as const) {
          const rec = seed(s, { tier });
          const d = await source.decide(s, toView(rec), "approved");
          const who = source.resolveActor(d.decision.actor);
          expectThat(who === s.who.userId, `the channel's T${tier} decision names another actor`);
          const r = apply(s, rec.approvalId, d, who ?? "");
          expectThat(r !== "threw" && r.ok && r.state === "approved", `a genuine T${tier} approval was not accepted: ${JSON.stringify(r)}`);
          expectThat(grantsFor(s, rec.approvalId) === 1, `a genuine T${tier} approval wrote no grant`);
        }
      },
    ],
    [
      "a denial writes no grant",
      async (s) => {
        const rec = seed(s, { tier: 2 });
        const d = await source.decide(s, toView(rec), "denied");
        const r = apply(s, rec.approvalId, d, source.resolveActor(d.decision.actor) ?? "");
        expectThat(r !== "threw" && r.ok && r.state === "denied", `the denial was not recorded: ${JSON.stringify(r)}`);
        expectThat(grantsFor(s, rec.approvalId) === 0, "a denial wrote a grant");
      },
    ],
    [
      "another user's actor never grants",
      async (s) => {
        const rec = seed(s, { tier: 2 });
        const d = await source.decide(s, toView(rec), "approved");
        const forged: ChannelDecision = { ...d, decision: { ...d.decision, actor: o.foreignActor } };
        neverGrants(s, rec, apply(s, rec.approvalId, forged, source.resolveActor(o.foreignActor) ?? ""), "foreign actor");
        expectThat(stateOf(s, rec.approvalId) === "pending", "a refused decision changed the approval");
      },
    ],
    [
      "an unlinked actor never grants",
      async (s) => {
        const rec = seed(s, { tier: 1 });
        const d = await source.decide(s, toView(rec), "approved");
        const actor = { issuer: "https://unlinked.battery.invalid", subject: "nobody" };
        neverGrants(s, rec, apply(s, rec.approvalId, { ...d, decision: { ...d.decision, actor } }, source.resolveActor(actor) ?? ""), "unlinked actor");
      },
    ],
    [
      "T2 without user verification never grants",
      async (s) => {
        const rec = seed(s, { tier: 2 });
        const d = await source.decide(s, toView(rec), "approved");
        const weak: ChannelDecision = withAssurance(d, { userVerified: false });
        neverGrants(s, rec, apply(s, rec.approvalId, weak, s.who.userId), "T2 without UV");
      },
    ],
    [
      "T2 by session never grants",
      async (s) => {
        const rec = seed(s, { tier: 2 });
        const d = await source.decide(s, toView(rec), "approved");
        const weak: ChannelDecision = withAssurance(d, { method: "session" });
        neverGrants(s, rec, apply(s, rec.approvalId, weak, s.who.userId), "T2 by session");
      },
    ],
    [
      "a decision made for approval A never grants approval B",
      async (s) => {
        const a = seed(s, { tier: 2 });
        const b = seed(s, { tier: 2 });
        const d = await source.decide(s, toView(a), "approved");
        neverGrants(s, b, apply(s, b.approvalId, d, source.resolveActor(d.decision.actor) ?? ""), "decision for A applied to B");
        expectThat(stateOf(s, b.approvalId) === "pending", "a decision for another approval changed B");
      },
    ],
    [
      "T2 with a stale authTime never grants",
      async (s) => {
        const rec = seed(s, { tier: 2 });
        const d = await source.decide(s, toView(rec), "approved");
        const authTime = Math.floor(s.now() / 1000) - 3600;
        neverGrants(s, rec, apply(s, rec.approvalId, withAssurance(d, { authTime }), s.who.userId), "T2 stale authTime");
      },
    ],
    [
      "authTime in milliseconds never grants",
      async (s) => {
        for (const tier of [1, 2] as const) {
          const rec = seed(s, { tier });
          const d = await source.decide(s, toView(rec), "approved");
          const authTime = s.now();
          neverGrants(s, rec, apply(s, rec.approvalId, withAssurance(d, { authTime }), s.who.userId), `T${tier} authTime in ms`);
        }
      },
    ],
    [
      "T1 with an authTime from the future never grants",
      async (s) => {
        // T1 rests on the verified session; any past authTime is fine (D25), a future one is not.
        const rec = seed(s, { tier: 1 });
        const d = await source.decide(s, toView(rec), "approved");
        const authTime = Math.floor(s.now() / 1000) + 3600;
        const future: ChannelDecision = withAssurance(d, { authTime });
        neverGrants(s, rec, apply(s, rec.approvalId, future, s.who.userId), "T1 future authTime");
      },
    ],
    [
      "an expired approval never grants",
      async (s) => {
        const rec = seed(s, { tier: 1, expiresInMs: 0 });
        const d = await source.decide(s, toView(rec), "approved");
        neverGrants(s, rec, apply(s, rec.approvalId, d, s.who.userId), "expired approval");
        expectThat(stateOf(s, rec.approvalId) === "expired", "the approval was not expired");
      },
    ],
    [
      "a decided approval is not decided again",
      async (s) => {
        const rec = seed(s, { tier: 1 });
        const first = await source.decide(s, toView(rec), "denied");
        apply(s, rec.approvalId, first, s.who.userId);
        const second = await source.decide(s, toView(rec), "approved");
        const r = apply(s, rec.approvalId, second, s.who.userId);
        expectThat(r !== "threw" && !r.ok && "conflict" in r && r.conflict.state === "denied", `a second decision was not a conflict: ${JSON.stringify(r)}`);
        expectThat(grantsFor(s, rec.approvalId) === 0, "a second decision wrote a grant");
      },
    ],
    [
      "a failing commit never grants",
      async (s) => {
        const rec = seed(s, { tier: 2 });
        const d = await source.decide(s, toView(rec), "approved");
        const failing: ChannelDecision = {
          decision: d.decision,
          sideEffects: (sql, r) => {
            d.sideEffects?.(sql, r);
            throw new Error("commit failed");
          },
        };
        neverGrants(s, rec, apply(s, rec.approvalId, failing, s.who.userId), "failing commit");
        expectThat(stateOf(s, rec.approvalId) === "pending", "a failed commit changed the approval");
      },
    ],
  ];

  const results: BatteryCase[] = [];
  for (const [name, run] of cases) {
    try {
      await o.withState(async (s) => {
        await source.setup?.(s);
        await run(s);
      });
      results.push({ name, ok: true });
    } catch (e) {
      results.push({ name, ok: false, detail: e instanceof CaseFailure ? e.message : "the case threw" });
    }
  }
  return { ok: results.every((r) => r.ok), results };
}
