// SPDX-License-Identifier: BUSL-1.1
/**
 * Card S3: the review runner, the standing gate, the chain facts and the
 * fallback push (script-review plan SR-D12, SR-D14, SR-D15, SR-D19, SR-D21,
 * SR-D25, SR-D28, SR-D37, SR-D39, SR-D41, SR-D42). Every case goes through
 * `createApprovalFor` with stored rows; the REVIEW binding is a fake that
 * records its input and answers what the test says. No model is called.
 */
import { b64urlEncode, buildDeviceDisplay, deviceIdOf, requestDigestHex, scriptDigestInputV2, utf8, validateBinding, type DirectoryUser, type ReviewInput } from "@papers-please/contract";
import { afterEach, describe, expect, it, vi } from "vitest";
import * as vapid from "../../src/push/vapid";
import { DEFAULT_POLICY, DEFAULT_REVIEW_POLICY, type ReviewPolicy, type StandingPolicy, type TenantPolicy } from "../../src/tenant/policy";
import { rowById } from "../../src/user/approvals";
import { runUserAlarm, nextUserDeadline } from "../../src/user/alarm";
import { createApprovalFor, ownerViewOf, type CreateApprovalInput, type StandingInput } from "../../src/user/create-service";
import { applyDecision } from "../../src/user/decide-service";
import { createDeviceApproval, type CreateDeviceApprovalArgs, type DeviceServiceDeps } from "../../src/user/device-service";
import { insertDevice } from "../../src/user/devices";
import { listHistory, outboxRows } from "../../src/user/history";
import { completeReview, holdKey, ownerReviewOf, prepareReview, REVIEW_DEADLINE_MS, sawEverything } from "../../src/user/review-runner";
import { insertReviewInTx, readReview, REVIEW_PURGE_BATCH, REVIEW_RETENTION_MS } from "../../src/user/review-store";
import { revokeInTx, STANDING_ISSUER } from "../../src/user/standing";
import { effects } from "../../src/user/approvals";
import type { UserState } from "../../src/user/state";
import { ref12Sync } from "../../src/util/lp";
import { APPROVER, clock, enrolled, fakePush, HOST, makeInput, PRINCIPAL, recordingPort, type InputOverrides, type RecordingPort } from "./approval-fixtures";
import { configuredRaw, makeRow } from "./standing-fixtures";
import { inUserDo, testEnv } from "./support";
import v3Json from "../../../../clients/pp/testdata/wire/approvals-v3.json";

vi.mock("../../src/push/vapid", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../src/push/vapid")>();
  return { ...real, createNotifier: vi.fn(real.createNotifier) };
});
const notifierSpy = vi.mocked(vapid.createNotifier);
/** The payload kinds the notifiers created so far were built for. */
const payloadKinds = (): string[] => notifierSpy.mock.calls.map((c) => c[1].payload);

afterEach(() => {
  notifierSpy.mockClear();
});

// ---------------------------------------------------------------------------
// Fixtures

const INTENT = "Delete the one message the user named";
const DESCRIPTION = "MARKDESC deletes a message from the mailbox";
const REASON_TEXT = "MARKREASON the code also forwards the message";

const ON: StandingPolicy = Object.freeze({ enabled: true, maxDays: 90, minNotify: "history", minAssurance: "tpm", usesPerHour: 30, neverEntries: Object.freeze([]) as readonly string[] });
const ROOMY = { openPerUser: 50, createdPer10Min: 50, createdPerDay: 500, createdPerDeploymentPer10Min: 50 };

const RP = (o: Partial<ReviewPolicy> = {}): ReviewPolicy => ({
  ...structuredClone(DEFAULT_REVIEW_POLICY),
  enabled: true,
  standingGate: true,
  providerCapabilities: ["gmail.messages.delete"],
  ...o,
});

const MATCHES = { status: "reviewed", description: DESCRIPTION, accuracy: "matches", dangerous: false, reasons: [], remoteSeen: [], model: "test-model", promptVersion: "rv1", cacheHit: false } as const;
const INCOMPLETE = { ...MATCHES, accuracy: "incomplete", reasons: [{ code: "undisclosed-action", text: REASON_TEXT }] } as const;
const CONTRADICTS = { ...MATCHES, accuracy: "contradicts", reasons: [{ code: "undisclosed-action", text: REASON_TEXT }] } as const;
const DANGEROUS = { ...MATCHES, dangerous: true, reasons: [{ code: "persistence", text: REASON_TEXT }] } as const;
/** A match that releases a secret nothing reads: the amber caution box, which a person decides. */
const UNUSED_SECRET = { ...MATCHES, reasons: [{ code: "unused-secret", text: REASON_TEXT }] } as const;

/** A fake REVIEW binding: records each input; answers `answer` (a value, a throw, or never). */
interface FakeReview {
  calls: ReviewInput[];
  answer: unknown | (() => Promise<unknown>);
  review(input: ReviewInput): Promise<unknown>;
}
function fakeReview(answer: FakeReview["answer"] = MATCHES): FakeReview {
  const f: FakeReview = {
    calls: [],
    answer,
    async review(input) {
      f.calls.push(structuredClone(input));
      return typeof f.answer === "function" ? (f.answer as () => Promise<unknown>)() : structuredClone(f.answer);
    },
  };
  return f;
}
/** An answer the test releases itself (at its end, so the harness's settle can drain it). */
function later(): { answer: () => Promise<unknown>; release(v?: unknown): void } {
  const waiting: ((v: unknown) => void)[] = [];
  return {
    answer: () => new Promise((r) => waiting.push(r)),
    release: (v: unknown = MATCHES) => {
      for (const r of waiting.splice(0)) r(structuredClone(v));
    },
  };
}

let seq = 0;
const dig = (): string => (++seq).toString(16).padStart(64, "0");
const deps = (port: RecordingPort = recordingPort(), push = fakePush()) => ({ fetch: push.fetch, auditPort: port });

async function input(reviewPolicy: ReviewPolicy | null | undefined, st: Partial<StandingInput> | null = {}, o: InputOverrides = {}): Promise<CreateApprovalInput> {
  const i = await makeInput({ requestDigest: dig(), reason: INTENT, ...o, limits: { ...ROOMY, ...(o.limits ?? {}) } });
  if (st !== null) i.standing = { policy: ON, alwaysAsk: false, ...st };
  if (reviewPolicy !== undefined) i.reviewPolicy = reviewPolicy;
  return i;
}

const CRED_REF = ref12Sync("Y3JlZC0x");
const PM = { callerKind: "provider", deployment: "gmail-test", principal: PRINCIPAL, capability: { eq: "gmail.messages.delete" }, targetKind: "message", targetValue: { eq: "msg-1" } };
const pRow = (s: UserState) => makeRow(s, configuredRaw(PM, {}), { credentialRef: CRED_REF });

const stateOf = (s: UserState, id: string): string => rowById(s.storage.sql, id)!.state;
const events = (s: UserState, ev: string) => listHistory(s, 500).filter((h) => h.event === ev);
const useCount = (s: UserState, id: string): number => s.storage.sql.exec<{ uses: number }>("SELECT uses FROM standing WHERE standingId = ?", id).one().uses;

async function create(s: UserState, i: CreateApprovalInput, d = deps()) {
  const r = await createApprovalFor(s, i, d);
  if (r.status !== "pending") throw new Error(`expected pending, got ${r.status}`);
  return r;
}

const envWith = (review: FakeReview | undefined) => testEnv(review === undefined ? {} : ({ REVIEW: review } as never));

async function sha256Hex(s: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return Array.from(new Uint8Array(d), (b) => b.toString(16).padStart(2, "0")).join("");
}

// ---------------------------------------------------------------------------
// The gate off: a review still runs, the row decides as today

describe("standing gate off (SR-D13)", () => {
  it("a matching row decides at once; the review still runs and records standing-decided", async () => {
    const f = fakeReview(MATCHES);
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const row = await pRow(s);
        const r = await create(s, await input(RP({ standingGate: false })));
        expect(stateOf(s, r.approvalId)).toBe("approved");
        expect(r.notified).toBe(0);
        await t.settle();
        expect(f.calls).toHaveLength(1);
        expect(f.calls[0]!.callerKind).toBe("provider");
        expect(f.calls[0]!.intent).toBe(INTENT);
        const rv = readReview(s.storage.sql, r.approvalId)!;
        expect(rv).toMatchObject({ state: "done", status: "reviewed", accuracy: "matches", called: true, standingHold: null });
        const done = events(s, "review.completed");
        expect(done).toHaveLength(1);
        expect(done[0]!.entry.displaySnapshot).toMatchObject({ review: { result: "matches", path: "standing-decided" } });
        const approved = events(s, "approval.approved")[0]!;
        expect(approved.entry.actor).toMatchObject({ issuer: STANDING_ISSUER, subject: row.standingId });
        expect(approved.entry.displaySnapshot).toMatchObject({ standingId: row.standingId, review: { path: "standing-decided" } });
      },
      { clock: clock(), env: envWith(f) },
    );
  });
});

// ---------------------------------------------------------------------------
// The gate on (SR-D14, SR-D15)

describe("standing gate on (SR-D14, SR-D15)", () => {
  it("matching row + review: pending, no push, notified 0; matches → approved by the standing actor, one use", async () => {
    let release!: (v: unknown) => void;
    const f = fakeReview(() => new Promise((r) => (release = r)));
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const row = await pRow(s);
        const push = fakePush();
        const r = await create(s, await input(RP()), deps(recordingPort(), push));
        expect(r.notified).toBe(0);
        expect(stateOf(s, r.approvalId)).toBe("pending");
        expect(readReview(s.storage.sql, r.approvalId)).toMatchObject({ state: "reviewing", standingHold: row.standingId, called: true });
        expect(push.requests).toHaveLength(0);
        release(structuredClone(MATCHES));
        await t.settle();
        expect(stateOf(s, r.approvalId)).toBe("approved");
        expect(rowById(s.storage.sql, r.approvalId)!.decidedBy).toMatchObject({ issuer: STANDING_ISSUER, subject: row.standingId });
        expect(useCount(s, row.standingId)).toBe(1);
        expect(events(s, "standing.excluded")).toHaveLength(0);
        expect(payloadKinds()).not.toContain("review-fallback");
        expect(events(s, "review.completed")[0]!.entry.displaySnapshot).toMatchObject({ review: { result: "matches", path: "standing-decided" } });
      },
      { clock: clock(), env: envWith(f) },
    );
  });

  const fallbacks: [string, unknown, string, string | undefined][] = [
    ["incomplete", INCOMPLETE, "reviewMismatch", undefined],
    ["contradicts", CONTRADICTS, "reviewMismatch", undefined],
    ["dangerous", DANGEROUS, "reviewDangerous", undefined],
    ["unused-secret", UNUSED_SECRET, "reviewMismatch", undefined],
    ["not-reviewed", { status: "not-reviewed", why: "unavailable" }, "reviewUnavailable", "unavailable"],
  ];
  for (const [name, answer, exclusion, why] of fallbacks) {
    it(`${name} → standing.excluded ${exclusion}, one review-fallback push, a human may still approve`, async () => {
      const f = fakeReview(answer);
      await inUserDo(
        async (s, t) => {
          await enrolled(s);
          const row = await pRow(s);
          const push = fakePush();
          const r = await create(s, await input(RP()), deps(recordingPort(), push));
          expect(push.requests).toHaveLength(0);
          await t.settle();
          expect(stateOf(s, r.approvalId)).toBe("pending");
          expect(useCount(s, row.standingId)).toBe(0);
          const ex = events(s, "standing.excluded");
          expect(ex).toHaveLength(1);
          expect(ex[0]!.entry).toMatchObject({ state: exclusion, actor: { subject: row.standingId } });
          if (why !== undefined) expect(ex[0]!.entry.displaySnapshot).toMatchObject({ why });
          else expect(ex[0]!.entry.displaySnapshot).not.toHaveProperty("why");
          expect(push.requests).toHaveLength(1);
          expect(payloadKinds()).toEqual(["review-fallback"]);
          expect(rowById(s.storage.sql, r.approvalId)!.notified).toBe(1);
          expect(events(s, "review.completed")[0]!.entry.displaySnapshot).toMatchObject({ review: { path: "standing-fell-back" } });
          const d = applyDecision(s, {
            approvalId: r.approvalId,
            actorUserId: s.who.userId,
            decision: { outcome: "approved", actor: { issuer: "https://idp.example", subject: "alice" }, assurance: { userVerified: true, authTime: Math.floor(s.now() / 1000), method: "passkey" }, evidence: null },
          });
          expect(d.ok).toBe(true);
          const expected = name === "dangerous" ? "human-approved-dangerous" : name === "not-reviewed" || name === "unused-secret" ? "human-approved" : "human-approved-red";
          expect(events(s, "approval.approved")[0]!.entry.displaySnapshot).toMatchObject({ review: { path: expected } });
        },
        { clock: clock(), env: envWith(f) },
      );
    });
  }

  it("unused-secret and a held row made from a caution page (allowUnusedSecrets) → the row decides it: approved by the standing actor, one use, no approval or fallback push", async () => {
    const f = fakeReview(UNUSED_SECRET);
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const row = await pRow(s);
        s.storage.sql.exec("UPDATE standing SET allowUnusedSecrets = 1 WHERE standingId = ?", row.standingId);
        const push = fakePush();
        const r = await create(s, await input(RP()), deps(recordingPort(), push));
        await t.settle();
        expect(stateOf(s, r.approvalId)).toBe("approved");
        expect(rowById(s.storage.sql, r.approvalId)!.decidedBy).toMatchObject({ issuer: STANDING_ISSUER, subject: row.standingId });
        expect(useCount(s, row.standingId)).toBe(1);
        expect(events(s, "standing.excluded")).toHaveLength(0);
        expect(payloadKinds()).not.toContain("review-fallback");
        expect(payloadKinds()).not.toContain("approval");
        expect(events(s, "review.completed")[0]!.entry.displaySnapshot).toMatchObject({ review: { result: "matches", path: "standing-decided" } });
      },
      { clock: clock(), env: envWith(f) },
    );
  });

  it("allowUnusedSecrets covers only the note: a dangerous or incomplete review that also carries it still falls back", async () => {
    const answers: [unknown, string][] = [
      [{ ...DANGEROUS, reasons: [...DANGEROUS.reasons, { code: "unused-secret", text: REASON_TEXT }] }, "reviewDangerous"],
      [{ ...INCOMPLETE, reasons: [...INCOMPLETE.reasons, { code: "unused-secret", text: REASON_TEXT }] }, "reviewMismatch"],
    ];
    for (const [answer, exclusion] of answers) {
      const f = fakeReview(answer);
      await inUserDo(
        async (s, t) => {
          await enrolled(s);
          const row = await pRow(s);
          s.storage.sql.exec("UPDATE standing SET allowUnusedSecrets = 1 WHERE standingId = ?", row.standingId);
          const r = await create(s, await input(RP()));
          await t.settle();
          expect(stateOf(s, r.approvalId), exclusion).toBe("pending");
          expect(useCount(s, row.standingId)).toBe(0);
          expect(events(s, "standing.excluded")[0]!.entry, exclusion).toMatchObject({ state: exclusion, actor: { subject: row.standingId } });
        },
        { clock: clock(), env: envWith(f) },
      );
    }
  });

  it("unused-secret: when the held row (allowUnusedSecrets) ended during the review, a later row without the flag never decides it: excluded reviewMismatch, one review-fallback push", async () => {
    let release!: (v: unknown) => void;
    const f = fakeReview(() => new Promise((r) => (release = r)));
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const held = await pRow(s);
        s.storage.sql.exec("UPDATE standing SET allowUnusedSecrets = 1 WHERE standingId = ?", held.standingId);
        t.clock.advance(1000);
        const other = await pRow(s);
        const push = fakePush();
        const r = await create(s, await input(RP()), deps(recordingPort(), push));
        expect(readReview(s.storage.sql, r.approvalId)).toMatchObject({ standingHold: held.standingId });
        s.storage.transactionSync(() => revokeInTx(s, effects(), held.standingId, "user", s.now()));
        release(structuredClone(UNUSED_SECRET));
        await t.settle();
        expect(stateOf(s, r.approvalId)).toBe("pending");
        expect(useCount(s, other.standingId)).toBe(0);
        const ex = events(s, "standing.excluded");
        expect(ex).toHaveLength(1);
        expect(ex[0]!.entry).toMatchObject({ state: "reviewMismatch", actor: { subject: other.standingId } });
        expect(payloadKinds()).toEqual(["review-fallback"]);
      },
      { clock: clock(), env: envWith(f) },
    );
  });

  it("an evicted DO: the alarm completes the review as timeout and falls back", async () => {
    const l = later();
    const f = fakeReview(l.answer);
    const c = clock();
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const row = await pRow(s);
        const push = fakePush();
        const r = await create(s, await input(RP()), deps(recordingPort(), push));
        // the deadline is on the alarm schedule
        expect(nextUserDeadline(s)).toBeLessThanOrEqual(s.now() + REVIEW_DEADLINE_MS);
        // eviction: the in-memory hold context is gone
        s.memory.clear();
        c.advance(REVIEW_DEADLINE_MS);
        await runUserAlarm(s, deps(recordingPort(), push));
        expect(readReview(s.storage.sql, r.approvalId)).toMatchObject({ state: "done", status: "not-reviewed", why: "timeout" });
        expect(stateOf(s, r.approvalId)).toBe("pending");
        const ex = events(s, "standing.excluded");
        expect(ex).toHaveLength(1);
        expect(ex[0]!.entry).toMatchObject({ state: "reviewUnavailable", actor: { subject: row.standingId }, displaySnapshot: { why: "timeout" } });
        expect(payloadKinds()).toContain("review-fallback");
        // the Worker's late answer is a second completion: ignored
        l.release();
        await new Promise((r) => setTimeout(r, 0));
        expect(readReview(s.storage.sql, r.approvalId)).toMatchObject({ why: "timeout" });
      },
      { clock: c, env: envWith(f) },
    );
  });

  it("a second completion is ignored", async () => {
    const f = fakeReview(INCOMPLETE);
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        await pRow(s);
        const r = await create(s, await input(RP()));
        await t.settle();
        expect(await completeReview(s, r.approvalId, structuredClone(MATCHES) as never)).toBe(false);
        await t.settle();
        expect(readReview(s.storage.sql, r.approvalId)).toMatchObject({ accuracy: "incomplete" });
        expect(stateOf(s, r.approvalId)).toBe("pending");
        expect(events(s, "review.completed")).toHaveLength(1);
        expect(events(s, "standing.excluded")).toHaveLength(1);
      },
      { clock: clock(), env: envWith(f) },
    );
  });

  it("a review policy that could not be read never lets a row decide unattended (coordinator condition)", async () => {
    const f = fakeReview(MATCHES);
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const row = await pRow(s);
        const push = fakePush();
        const r = await create(s, await input(null), deps(recordingPort(), push));
        await t.settle();
        expect(stateOf(s, r.approvalId)).toBe("pending");
        expect(f.calls).toHaveLength(0);
        expect(events(s, "standing.excluded")[0]!.entry).toMatchObject({ state: "reviewUnavailable", actor: { subject: row.standingId }, displaySnapshot: { why: "disabled" } });
        expect(push.requests).toHaveLength(1);
        expect(payloadKinds()).toEqual(["review-fallback"]);
      },
      { clock: clock(), env: envWith(f) },
    );
  });

  it("a Worker answer outside the contract, or a Worker-only why it may not give, is malformed; a throw is unavailable", async () => {
    const answers: [unknown, string][] = [
      [{ status: "not-reviewed", why: "budget" }, "malformed"],
      [{ status: "not-reviewed", why: "disabled" }, "malformed"],
      [{ status: "not-reviewed", why: "unverified" }, "malformed"],
      [{ status: "not-reviewed", why: "no-intent" }, "malformed"],
      [{ ...MATCHES, extra: 1 }, "malformed"],
      [{ ...MATCHES, reasons: [{ code: "undisclosed-action", text: "x" }] }, "malformed"],
      ["reviewed", "malformed"],
    ];
    for (const [answer, why] of answers) {
      const f = fakeReview(answer);
      await inUserDo(
        async (s, t) => {
          await enrolled(s);
          const r = await create(s, await input(RP(), null));
          await t.settle();
          expect(readReview(s.storage.sql, r.approvalId), JSON.stringify(answer)).toMatchObject({ status: "not-reviewed", why });
        },
        { clock: clock(), env: envWith(f) },
      );
    }
    // an RPC answer carries the runtime's own disposer (a symbol key): it is released and dropped, the data validated
    let disposed = 0;
    const withDisposer = fakeReview(async () => Object.assign(structuredClone(MATCHES) as Record<PropertyKey, unknown>, { [Symbol.dispose]: () => void disposed++ }));
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const r = await create(s, await input(RP(), null));
        await t.settle();
        expect(readReview(s.storage.sql, r.approvalId)).toMatchObject({ status: "reviewed", accuracy: "matches" });
        expect(disposed).toBe(1);
      },
      { clock: clock(), env: envWith(withDisposer) },
    );
    // an accessor, or an own __proto__ key, is still malformed
    const getter = fakeReview(async () => Object.defineProperty({ ...MATCHES }, "description", { get: () => DESCRIPTION, enumerable: true }));
    const protoKey = fakeReview(async () => JSON.parse(`{"__proto__":{"x":1},${JSON.stringify(MATCHES).slice(1)}`));
    for (const f2 of [getter, protoKey]) {
      await inUserDo(
        async (s, t) => {
          await enrolled(s);
          const r = await create(s, await input(RP(), null));
          await t.settle();
          expect(readReview(s.storage.sql, r.approvalId)).toMatchObject({ status: "not-reviewed", why: "malformed" });
        },
        { clock: clock(), env: envWith(f2) },
      );
    }
    const thrower = fakeReview(() => Promise.reject(new Error("MARKERR boom")));
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const r = await create(s, await input(RP(), null));
        await t.settle();
        expect(readReview(s.storage.sql, r.approvalId)).toMatchObject({ status: "not-reviewed", why: "unavailable" });
      },
      { clock: clock(), env: envWith(thrower) },
    );
  });
});

// ---------------------------------------------------------------------------
// No call: disabled, unbound, budget, no intent, out of scope

describe("no call to the reviewer", () => {
  it("review disabled, or REVIEW unbound → disabled, no call", async () => {
    const f = fakeReview();
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const r = await create(s, await input(RP({ enabled: false }), null));
        expect(readReview(s.storage.sql, r.approvalId)).toMatchObject({ state: "done", status: "not-reviewed", why: "disabled", called: false });
        expect(f.calls).toHaveLength(0);
      },
      { clock: clock(), env: envWith(f) },
    );
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const r = await create(s, await input(RP(), null));
        expect(readReview(s.storage.sql, r.approvalId)).toMatchObject({ status: "not-reviewed", why: "disabled", called: false });
      },
      { clock: clock(), env: envWith(undefined) },
    );
  });

  it("over budget → budget, no call; concurrent creates never exceed the hourly limit", async () => {
    const l = later();
    const f = fakeReview(l.answer);
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const policy = RP({ budget: { perDevicePerHour: 30, perUserPerHour: 2, inputBytesPerUserPerDay: 33_554_432 } });
        const ids = await Promise.all([1, 2, 3, 4].map(async () => (await create(s, await input(policy, null))).approvalId));
        expect(f.calls).toHaveLength(2);
        const whys = ids.map((id) => readReview(s.storage.sql, id)!.why);
        expect(whys.filter((w) => w === "budget")).toHaveLength(2);
        l.release();
      },
      { clock: clock(), env: envWith(f) },
    );
  });

  it("an in-scope provider request without a usable reason → no-intent, no call; outside the list → no review row", async () => {
    const f = fakeReview();
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const i = await input(RP(), null);
        delete i.request.reason;
        const r = await create(s, i);
        expect(readReview(s.storage.sql, r.approvalId)).toMatchObject({ status: "not-reviewed", why: "no-intent", intentDigest: null });
        const bad = await create(s, await input(RP(), null, { reason: " padded " }));
        expect(readReview(s.storage.sql, bad.approvalId)).toMatchObject({ why: "no-intent" });
        const out = await create(s, await input(RP(), null, { capability: "gmail.messages.list" }));
        expect(readReview(s.storage.sql, out.approvalId)).toBeNull();
        expect(f.calls).toHaveLength(0);
      },
      { clock: clock(), env: envWith(f) },
    );
  });

  it("a provider request must not carry device review material", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const i = await input(RP(), null);
        (i as { review?: unknown }).review = { kind: "device", revision: 2, verdict: { review: true, reasons: [], unverified: false, unverifiedFiles: [] } };
        await expect(createApprovalFor(s, i, deps())).rejects.toThrow("invalid_request");
      },
      { clock: clock() },
    );
  });
});

// ---------------------------------------------------------------------------
// The chain (SR-D21, SR-D39, invariant 5)

describe("chain facts", () => {
  it("every listed event carries the SR-D21 object; intentDigest is SHA-256 of the intent; no row holds the intent, a description or a reason text", async () => {
    const f = fakeReview(INCOMPLETE);
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const port = recordingPort();
        const d = deps(port);
        const a = await create(s, await input(RP(), null), d);
        const b = await create(s, await input(RP(), null), d);
        await t.settle();
        applyDecision(s, {
          approvalId: a.approvalId,
          actorUserId: s.who.userId,
          decision: { outcome: "denied", actor: { issuer: "https://idp.example", subject: "alice" }, assurance: { userVerified: false, authTime: Math.floor(s.now() / 1000), method: "session" }, evidence: null },
        });
        const { cancel } = await import("../../src/user/approvals");
        await cancel(s, { deployment: "gmail-test", principal: PRINCIPAL, sessionRef: rowById(s.storage.sql, b.approvalId)!.sessionRef, approvalId: b.approvalId }, d);
        await t.settle();
        const digest = await sha256Hex(INTENT);
        const hist = listHistory(s, 500);
        for (const ev of ["review.completed", "approval.denied", "approval.cancelled"]) {
          const rows = hist.filter((h) => h.event === ev);
          expect(rows.length, ev).toBeGreaterThan(0);
          for (const h of rows) expect(h.entry.displaySnapshot, ev).toMatchObject({ review: { result: "incomplete", dangerous: false, reasonCodes: ["undisclosed-action"], model: "test-model", promptVersion: "rv1", intentDigest: digest } });
        }
        expect(hist.find((h) => h.event === "approval.denied")!.entry.displaySnapshot).toMatchObject({ review: { path: "human-declined" } });
        // the stored rows themselves (history entries, outbox, tenant chain); the owner's join below is read-time only
        const stored = s.storage.sql.exec<{ entry: string }>("SELECT entry FROM history").toArray().map((r) => r.entry);
        const all = JSON.stringify([stored, hist.map((h) => h.entry), outboxRows(s.storage.sql, 500), port.rows]);
        for (const marker of [INTENT, DESCRIPTION, REASON_TEXT]) expect(all, marker).not.toContain(marker);
        // the owner's history joins the review on approvalId while retained (SR-D20): the history rows themselves hold no text
        const joined = listHistory(s, 500).find((h) => h.event === "approval.denied")!;
        expect(joined.review).toMatchObject({ facts: { result: "incomplete" }, intent: INTENT, description: DESCRIPTION });
        // the owner's view still shows the intent and the review while retained
        const view = ownerViewOf(s.storage.sql, rowById(s.storage.sql, a.approvalId)!);
        expect(view.reason).toBe(INTENT);
        expect(view.review).toMatchObject({ result: "incomplete", description: DESCRIPTION });
      },
      { clock: clock(), env: envWith(f) },
    );
  });

  it("the review.completed AUDIT line carries fixed fields only, why only when not reviewed", async () => {
    const lines: string[] = [];
    vi.spyOn(console, "log").mockImplementation((...a: unknown[]) => void lines.push(a.map(String).join(" ")));
    const f = fakeReview(INCOMPLETE);
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        await create(s, await input(RP(), null));
        await t.settle();
      },
      { clock: clock(), env: envWith(f) },
    );
    vi.restoreAllMocks();
    const line = lines.find((l) => l.includes('"review.completed"'));
    expect(line).toBeDefined();
    const o = JSON.parse(line!.slice("AUDIT ".length)) as Record<string, unknown>;
    expect(o).toMatchObject({ event: "review.completed", result: "incomplete", dangerous: false });
    expect(o).not.toHaveProperty("why");
    for (const marker of [INTENT, DESCRIPTION, REASON_TEXT]) expect(line).not.toContain(marker);
  });
});

// ---------------------------------------------------------------------------
// The alarm: deadline sweep and purge (SR-D20, SR-D39)

describe("alarm", () => {
  it("purges in batches and re-arms at once while a batch is full; history renders a purged review", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const sql = s.storage.sql;
        s.storage.transactionSync(() => {
          for (let i = 0; i < REVIEW_PURGE_BATCH + 1; i++) {
            insertReviewInTx(sql, { approvalId: `gone${i}`, kind: "provider", state: "out-of-scope", intentDigest: null, files: [], inline: [], unresolved: [], remote: [], contents: [], inputBytes: 0, deviceId: null, standingHold: null, deadline: null, createdAt: s.now() });
          }
        });
        c.advance(REVIEW_RETENTION_MS + 1);
        await runUserAlarm(s, deps());
        const purged = sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM review WHERE purgedAt IS NOT NULL").one().n;
        expect(purged).toBe(REVIEW_PURGE_BATCH);
        // a full batch: the next alarm is due at once (back-off floor), not in a day
        expect(nextUserDeadline(s)).toBeLessThanOrEqual(s.now());
        await runUserAlarm(s, deps());
        expect(sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM review WHERE purgedAt IS NOT NULL").one().n).toBe(REVIEW_PURGE_BATCH + 1);
      },
      { clock: c },
    );
  });
});

describe("purge reaches the reason and the history join", () => {
  it("30 days after an ended approval: no intent, description or reason text anywhere; history still renders the facts", async () => {
    const f = fakeReview(INCOMPLETE);
    const c = clock();
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const a = await create(s, await input(RP(), null));
        await t.settle();
        applyDecision(s, {
          approvalId: a.approvalId,
          actorUserId: s.who.userId,
          decision: { outcome: "denied", actor: { issuer: "https://idp.example", subject: "alice" }, assurance: { userVerified: false, authTime: Math.floor(s.now() / 1000), method: "session" }, evidence: null },
        });
        c.advance(REVIEW_RETENTION_MS + 1);
        await runUserAlarm(s, deps());
        expect(rowById(s.storage.sql, a.approvalId)?.reason ?? null).toBeNull();
        const h = listHistory(s, 500).find((x) => x.event === "approval.denied")!;
        expect(h.review).toMatchObject({ facts: { result: "incomplete" }, intent: null, description: null, reasons: null });
        const view = ownerReviewOf(s.storage.sql, a.approvalId)!;
        expect(view).toMatchObject({ purged: true, description: null, contents: [] });
        // card UI round 2: a readable row carries no unreadable marker
        expect(Object.hasOwn(view, "unreadable")).toBe(false);
        const dump = JSON.stringify(s.storage.sql.exec("SELECT * FROM review").toArray()) + JSON.stringify(listHistory(s, 500)) + JSON.stringify(s.storage.sql.exec("SELECT * FROM approval").toArray());
        for (const marker of [INTENT, DESCRIPTION, REASON_TEXT]) expect(dump, marker).not.toContain(marker);
      },
      { clock: c, env: envWith(f) },
    );
  });
});

// ---------------------------------------------------------------------------
// Device requests (SR-D28, SR-D41, SR-D42, `review: "always"`)

interface Key {
  deviceId: string;
  publicKey: string;
}
async function newKey(): Promise<Key> {
  const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const point = new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
  return { deviceId: await deviceIdOf(point), publicKey: b64urlEncode(point) };
}
function seedDevice(s: UserState, key: Key, assurance: "software" | "tpm" | "enclave-app-bound"): void {
  const r = insertDevice(s, { deviceId: key.deviceId, publicKey: key.publicKey, name: "build-box", assurance, platform: "linux", assertionRef: "Y3JlZC0x", expiryDays: null, allowedRefs: ["*"] });
  if (!r.ok) throw new Error(r.code);
}
type Raw = Record<string, unknown>;
const V3 = v3Json.request.body as unknown as { binding: Raw; review: Raw };
const V3_INTENT = V3.binding.intent as string;

async function v3Body(key: Key, edit: (b: { binding: Raw; review?: Raw }) => void = () => undefined): Promise<Raw> {
  const b = structuredClone({ binding: V3.binding, review: V3.review }) as { binding: Raw; review?: Raw };
  b.binding.deviceId = key.deviceId;
  edit(b);
  const v = validateBinding(structuredClone(b.binding), { allowCodeLoadingPassEnv: true });
  const requestDigest = v.ok ? await requestDigestHex(v.binding) : "0".repeat(64);
  return { binding: b.binding, requestDigest, ...(b.review !== undefined ? { review: b.review } : {}) };
}

/** A plain binary binding (one binary program record, no runner): out of scope at `enclave-app-bound`. */
async function plainBody(key: Key): Promise<Raw> {
  const sha = new Uint8Array(32).fill(7);
  const hexOf = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
  const prog = { path: utf8("/usr/bin/gh"), real: utf8("/usr/bin/gh"), role: "program" as const, executable: true, size: 1000n, kind: "binary" as const, binding: "content" as const, sha256: sha };
  const digestInput = b64urlEncode(await scriptDigestInputV2({ argc: 4, files: [prog], inline: [], unresolved: [], remote: [] }));
  const binding: Raw = {
    deviceId: key.deviceId,
    recipientKey: (await newKey()).publicKey,
    cwd: "/home/u/proj",
    program: "/usr/bin/gh",
    argv: ["gh", "issue", "view", "1"],
    env: [{ name: "TOKEN", ref: "gh-token", field: "credential" }],
    passEnv: [],
    context: [{ name: "script", status: "collected", digestInput, facts: [["script files", `1 file, program ${hexOf(sha).slice(0, 12)}`]] }],
    intent: "View issue one",
  };
  const v = validateBinding(structuredClone(binding));
  if (!v.ok) throw new Error(v.code);
  const files = [{ path: b64urlEncode(prog.path), real: b64urlEncode(prog.real), role: "program", size: "1000", x: true, kind: "binary", binding: "content", sha256: hexOf(sha) }];
  return { binding, requestDigest: await requestDigestHex(v.binding), review: { files, inline: [], unresolved: [], remote: [] } };
}

async function requestLineOf(binding: Raw, assurance: string): Promise<string> {
  const v = validateBinding(structuredClone(binding), { allowCodeLoadingPassEnv: true });
  if (!v.ok) throw new Error(v.code);
  const shown = await buildDeviceDisplay(v.binding, { name: "build-box", assurance });
  if (!shown.ok) throw new Error("display");
  return shown.display.requestLine as string;
}

async function deviceRow(s: UserState, key: Key, binding: Raw, assurance: string, extra: Raw = {}) {
  return makeRow(
    s,
    configuredRaw(
      {
        callerKind: "device",
        deviceId: key.deviceId,
        cwd: { eq: binding.cwd },
        program: { eq: binding.program },
        requestLine: { eq: await requestLineOf(binding, assurance) },
        env: binding.env,
        passEnv: [],
        conditions: [],
        ...extra,
      },
      {},
    ),
    { credentialRef: CRED_REF },
  );
}

function devicePolicy(review: ReviewPolicy | undefined): TenantPolicy {
  const p = structuredClone(DEFAULT_POLICY) as TenantPolicy;
  return {
    ...p,
    version: 1,
    limits: { ...p.limits, ...ROOMY },
    standing: { ...ON, minAssurance: "software" } as StandingPolicy,
    device: { ...p.device, minAssurance: "software" },
    ...(review !== undefined ? { review } : {}),
  } as TenantPolicy;
}
function createArgs(s: UserState, key: Key, body: unknown, policy: TenantPolicy): CreateDeviceApprovalArgs {
  const nonce = b64urlEncode(crypto.getRandomValues(new Uint8Array(16)));
  return { verified: { keyid: key.deviceId, nonce, created: Math.floor(s.now() / 1000) }, body, tenant: { slug: "acme", host: HOST }, policy, approver: APPROVER as DirectoryUser, approverStale: false };
}
const ddeps = (edit?: (i: CreateApprovalInput) => void): DeviceServiceDeps => ({
  fetch: fakePush().fetch,
  auditPort: recordingPort(),
  ...(edit !== undefined
    ? {
        createApprovalFor: (s, i, d) => {
          edit(i);
          return createApprovalFor(s, i, d);
        },
      }
    : {}),
});

describe("the sent text's UTF-8 check (one module-level decoder)", () => {
  it("a text that is not UTF-8 is unverified, and the next valid text through the same decoder is read whole (no state carried over)", async () => {
    await inUserDo(
      async (s) => {
        const v = validateBinding(structuredClone(V3.binding), { allowCodeLoadingPassEnv: true });
        if (!v.ok) throw new Error(v.code);
        const plan = (content: Uint8Array) => {
          const files = [
            { path: b64urlEncode(utf8("/usr/bin/bash")), real: b64urlEncode(utf8("/usr/bin/bash")), role: "program" as const, size: "1000", x: true, kind: "binary" as const, binding: "content" as const, sha256: "0".repeat(64), language: "unknown" as const },
            { path: b64urlEncode(utf8("/home/dev/site/deploy.sh")), real: b64urlEncode(utf8("/home/dev/site/deploy.sh")), role: "argument" as const, size: String(content.length), x: false, kind: "text" as const, binding: "content" as const, sha256: "0".repeat(64), language: "shell" as const },
          ];
          const review = { kind: "device", revision: 3, verdict: { review: true, reasons: ["text-file"], unverified: false, unverifiedFiles: [] }, material: { files, contents: [{ idx: 1, content }], inline: [], unresolved: [], remote: [] } };
          return prepareReview(s, { review, reviewPolicy: RP(), isDevice: true, isSign: false, binding: v.binding, capability: "device", reason: V3_INTENT, display: null, target: { kind: "device", value: "x" }, deviceId: "dev-1" });
        };
        const text = (r: Awaited<ReturnType<typeof plan>>) => (r?.input as { files?: { text: string }[] } | null)?.files?.[0]?.text;
        // a truncated multi-byte sequence first (a streaming decoder would hold it back), then a BOM-led valid text
        const bad = await plan(new Uint8Array([0x65, 0x63, 0x68, 0x6f, 0xe2, 0x82]));
        expect(bad?.early).toBe("unverified");
        const good = await plan(new Uint8Array([0xef, 0xbb, 0xbf, ...utf8("echo \u20ac\n")]));
        expect(good?.early).not.toBe("unverified");
        expect(text(good)).toBe("echo \u20ac\n");
        const again = await plan(new Uint8Array([0xff]));
        expect(again?.early).toBe("unverified");
        expect(text(await plan(utf8("echo ok\n")))).toBe("echo ok\n");
      },
      { clock: clock() },
    );
  });
});

describe("device requests", () => {
  it("revision 3 in scope: the Worker receives the intent, the files' text and the unresolved list; out of scope: an out-of-scope row and no call", async () => {
    const f = fakeReview(MATCHES);
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const key = await newKey();
        seedDevice(s, key, "enclave-app-bound");
        const r = (await createDeviceApproval(s, createArgs(s, key, await v3Body(key), devicePolicy(RP())), ddeps())) as { status: string; approvalId: string };
        expect(r.status).toBe("pending");
        await t.settle();
        expect(f.calls).toHaveLength(1);
        const call = f.calls[0]!;
        expect(call.callerKind).toBe("device");
        expect(call.intent).toBe(V3_INTENT);
        expect(call.context.program).toBe("/usr/bin/bash");
        expect(call.files.map((x) => x.role)).toEqual(["argument", "import"]);
        expect(call.files.every((x) => x.text.length > 0)).toBe(true);
        expect(call.unresolved.length).toBeGreaterThan(0);
        expect(readReview(s.storage.sql, r.approvalId)).toMatchObject({ kind: "device", status: "reviewed", accuracy: "matches", deviceId: key.deviceId });
        // device rows carry no content in history (B7): no intent there either
        expect(JSON.stringify(listHistory(s, 500).map((h) => h.entry))).not.toContain(V3_INTENT);
        const plain = (await createDeviceApproval(s, createArgs(s, key, await plainBody(key), devicePolicy(RP())), ddeps())) as { approvalId: string };
        expect(readReview(s.storage.sql, plain.approvalId)).toMatchObject({ state: "out-of-scope" });
        expect(f.calls).toHaveLength(1);
        expect(listHistory(s, 500).find((h) => h.event === "approval.created" && h.approvalId === plain.approvalId)?.entry.displaySnapshot).toMatchObject({ review: { result: "out-of-scope" } });
      },
      { clock: clock(), env: envWith(f) },
    );
  });

  it("an unverified file (below enclave-app-bound) → not-reviewed / unverified, no call", async () => {
    const f = fakeReview(MATCHES);
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const key = await newKey();
        seedDevice(s, key, "tpm");
        // the import's text withheld: below enclave-app-bound the server cannot classify it
        const body = await v3Body(key, (b) => void delete ((b.review!.files as Raw[])[2]!).content);
        const r = (await createDeviceApproval(s, createArgs(s, key, body, devicePolicy(RP())), ddeps())) as { approvalId: string };
        expect(readReview(s.storage.sql, r.approvalId)).toMatchObject({ status: "not-reviewed", why: "unverified", called: false });
        expect(f.calls).toHaveLength(0);
      },
      { clock: clock(), env: envWith(f) },
    );
  });

  it("gate on: matches with a non-empty unresolved list is reviewMismatch (SR-D41); with it empty the row decides", async () => {
    for (const emptyUnresolved of [false, true]) {
      const f = fakeReview(MATCHES);
      await inUserDo(
        async (s, t) => {
          await enrolled(s);
          const key = await newKey();
          seedDevice(s, key, "enclave-app-bound");
          const body = await v3Body(key);
          const row = await deviceRow(s, key, body.binding as Raw, "enclave-app-bound");
          const edit = emptyUnresolved
            ? (i: CreateApprovalInput) => {
                if (i.review?.revision === 3) i.review.material.unresolved = [];
              }
            : undefined;
          const r = (await createDeviceApproval(s, createArgs(s, key, body, devicePolicy(RP())), ddeps(edit))) as { status: string; approvalId: string; notified: number };
          expect(r.notified).toBe(0);
          await t.settle();
          expect(f.calls).toHaveLength(1);
          if (emptyUnresolved) {
            expect(stateOf(s, r.approvalId)).toBe("approved");
            expect(useCount(s, row.standingId)).toBe(1);
          } else {
            expect(stateOf(s, r.approvalId)).toBe("pending");
            expect(events(s, "standing.excluded")[0]!.entry).toMatchObject({ state: "reviewMismatch" });
          }
        },
        { clock: clock(), env: envWith(f) },
      );
    }
  });

  it("a review row the store refuses never escapes the create transaction: the approval is created with a bare not-reviewed / malformed row (invariant 4)", async () => {
    const f = fakeReview(MATCHES);
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const key = await newKey();
        seedDevice(s, key, "enclave-app-bound");
        const edit = (i: CreateApprovalInput) => {
          if (i.review?.revision === 3) i.review.material.files[1]!.size = "not a size";
        };
        const r = (await createDeviceApproval(s, createArgs(s, key, await v3Body(key), devicePolicy(RP())), ddeps(edit))) as { status: string; approvalId: string };
        expect(r.status).toBe("pending");
        expect(readReview(s.storage.sql, r.approvalId)).toMatchObject({ state: "done", status: "not-reviewed", why: "malformed", files: [], called: false });
        expect(f.calls).toHaveLength(0);
      },
      { clock: clock(), env: envWith(f) },
    );
  });

  it("revision 2 body in scope → reviewMissing, no Worker call", async () => {
    const f = fakeReview(MATCHES);
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const key = await newKey();
        seedDevice(s, key, "enclave-app-bound");
        const body = await v3Body(key, (b) => {
          delete b.binding.intent;
          delete b.review;
        });
        const row = await deviceRow(s, key, body.binding as Raw, "enclave-app-bound");
        const r = (await createDeviceApproval(s, createArgs(s, key, body, devicePolicy(RP())), ddeps())) as { approvalId: string };
        await t.settle();
        expect(stateOf(s, r.approvalId)).toBe("pending");
        expect(f.calls).toHaveLength(0);
        expect(events(s, "standing.excluded")[0]!.entry).toMatchObject({ state: "reviewMissing", actor: { subject: row.standingId } });
        expect(payloadKinds()).toEqual(["review-fallback"]);
      },
      { clock: clock(), env: envWith(f) },
    );
  });

  it('a review: "always" row reviews a request the trigger leaves out of scope', async () => {
    const l = later();
    const f = fakeReview(l.answer);
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const key = await newKey();
        seedDevice(s, key, "enclave-app-bound");
        const body = await plainBody(key);
        const row = await deviceRow(s, key, body.binding as Raw, "enclave-app-bound", { review: "always" });
        const r = (await createDeviceApproval(s, createArgs(s, key, body, devicePolicy(RP())), ddeps())) as { approvalId: string };
        expect(stateOf(s, r.approvalId)).toBe("pending");
        expect(readReview(s.storage.sql, r.approvalId)).toMatchObject({ state: "reviewing", standingHold: row.standingId });
        l.release();
        await t.settle();
        expect(f.calls).toHaveLength(1);
        expect(stateOf(s, r.approvalId)).toBe("approved");
      },
      { clock: clock(), env: envWith(f) },
    );
  });
});

// ---------------------------------------------------------------------------
// Round 2 (sec-S3 findings)

describe("sec-S3 round 2", () => {
  it("MAJOR-1: a retry of a held request with a reuse offer answers the same pending approval, before and after the fallback", async () => {
    const l = later();
    const f = fakeReview(l.answer);
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        await pRow(s);
        const i = await input(RP(), {}, { grant: { reuseSeconds: 600 } });
        const r = await create(s, i);
        expect(readReview(s.storage.sql, r.approvalId)).toMatchObject({ state: "reviewing" });
        // the held approval keeps the terms a person would be offered
        expect(rowById(s.storage.sql, r.approvalId)!.grantSpec).toEqual({ mode: "reusable", reuseSeconds: 600 });
        const again = await create(s, i);
        expect(again.approvalId).toBe(r.approvalId);
        l.release(INCOMPLETE);
        await t.settle();
        expect(events(s, "standing.excluded")).toHaveLength(1);
        const third = await create(s, i);
        expect(third.approvalId).toBe(r.approvalId);
        expect(stateOf(s, r.approvalId)).toBe("pending");
      },
      { clock: clock(), env: envWith(f) },
    );
  });

  it("MAJOR-1: a held request with a reuse offer that the row then decides is approved as once (SA-R31)", async () => {
    const l = later();
    const f = fakeReview(l.answer);
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const row = await pRow(s);
        const r = await create(s, await input(RP(), {}, { grant: { reuseSeconds: 600 } }));
        const before = rowById(s.storage.sql, r.approvalId)!;
        expect(before.grantSpec).toEqual({ mode: "reusable", reuseSeconds: 600 });
        l.release(MATCHES);
        await t.settle();
        const after = rowById(s.storage.sql, r.approvalId)!;
        expect(after.state).toBe("approved");
        expect(after.decidedBy).toMatchObject({ issuer: STANDING_ISSUER, subject: row.standingId });
        expect(after.grantSpec).toEqual({ mode: "once" });
        expect(after.displaySnapshotDigest).not.toBe(before.displaySnapshotDigest);
        const grant = s.storage.sql.exec<{ mode: string }>('SELECT mode FROM "grant" WHERE approvalId = ?', r.approvalId).toArray();
        expect(grant.map((g) => g.mode)).toEqual(["once"]);
      },
      { clock: clock(), env: envWith(f) },
    );
  });
});

describe("sec-S3 round 2: minors", () => {
  const human = (s: UserState, id: string, outcome: "approved" | "denied" = "approved") =>
    applyDecision(s, {
      approvalId: id,
      actorUserId: s.who.userId,
      decision: { outcome, actor: { issuer: "https://idp.example", subject: "alice" }, assurance: { userVerified: true, authTime: Math.floor(s.now() / 1000), method: "passkey" }, evidence: null },
    });

  it("MINOR-2: a held approval whose TTL is shorter than the review deadline falls back before it expires", async () => {
    const l = later();
    const f = fakeReview(l.answer);
    const c = clock();
    await inUserDo(
      async (s) => {
        await enrolled(s);
        await pRow(s);
        const push = fakePush();
        const r = await create(s, await input(RP(), {}, { ttlSeconds: 30 }), deps(recordingPort(), push));
        const expiresAt = rowById(s.storage.sql, r.approvalId)!.expiresAt;
        const deadline = readReview(s.storage.sql, r.approvalId)!.deadline!;
        expect(deadline).toBeLessThan(expiresAt);
        expect(deadline).toBeGreaterThan(s.now());
        expect(nextUserDeadline(s)).toBeLessThanOrEqual(deadline);
        c.advance(deadline - s.now());
        await runUserAlarm(s, deps(recordingPort(), push));
        expect(stateOf(s, r.approvalId)).toBe("pending");
        expect(events(s, "standing.excluded")[0]!.entry).toMatchObject({ state: "reviewUnavailable", displaySnapshot: { why: "timeout" } });
        expect(payloadKinds()).toEqual(["review-fallback"]);
        expect(push.requests).toHaveLength(1);
        l.release();
        await new Promise((x) => setTimeout(x, 0));
      },
      { clock: c, env: envWith(f) },
    );
  });

  it("MINOR-3: a fault while resolving the hold still falls back with one push", async () => {
    const l = later();
    const f = fakeReview(l.answer);
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const row = await pRow(s);
        const push = fakePush();
        const r = await create(s, await input(RP()), deps(recordingPort(), push));
        const boom = () => {
          throw new Error("fault");
        };
        s.memory.set(holdKey(r.approvalId), new Proxy({}, { get: boom, has: boom, getPrototypeOf: boom, ownKeys: boom }));
        l.release(MATCHES);
        await t.settle();
        expect(stateOf(s, r.approvalId)).toBe("pending");
        expect(useCount(s, row.standingId)).toBe(0);
        // the review passed; the standing step faulted: the row is excluded `unavailable` (as for a lost context)
        expect(events(s, "standing.excluded")[0]!.entry).toMatchObject({ state: "unavailable", actor: { subject: row.standingId } });
        expect(payloadKinds()).toEqual(["review-fallback"]);
        expect(push.requests).toHaveLength(1);
      },
      { clock: clock(), env: envWith(f) },
    );
  });

  it("MINOR-3: a fault in the completion's transaction completes the review as unavailable, falls back with one push, and the alarm adds none", async () => {
    const l = later();
    const f = fakeReview(l.answer);
    const c = clock();
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const row = await pRow(s);
        const push = fakePush();
        const r = await create(s, await input(RP()), deps(recordingPort(), push));
        const get = s.memory.get.bind(s.memory);
        let once = true;
        s.memory.get = (k: string) => {
          if (once && k === holdKey(r.approvalId)) {
            once = false;
            throw new Error("fault");
          }
          return get(k);
        };
        l.release(MATCHES);
        await t.settle();
        expect(readReview(s.storage.sql, r.approvalId)).toMatchObject({ state: "done", status: "not-reviewed", why: "unavailable" });
        expect(stateOf(s, r.approvalId)).toBe("pending");
        expect(useCount(s, row.standingId)).toBe(0);
        expect(events(s, "standing.excluded")[0]!.entry).toMatchObject({ state: "reviewUnavailable", displaySnapshot: { why: "unavailable" } });
        expect(push.requests).toHaveLength(1);
        c.advance(REVIEW_DEADLINE_MS + 1000);
        await runUserAlarm(s, deps(recordingPort(), push));
        expect(push.requests).toHaveLength(1);
        expect(events(s, "standing.excluded")).toHaveLength(1);
      },
      { clock: c, env: envWith(f) },
    );
  });

  it("MINOR-4: a hold dropped at create (the review row cannot be written) is excluded with its why and pushed once as a fallback", async () => {
    const f = fakeReview(MATCHES);
    const c = clock();
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const key = await newKey();
        seedDevice(s, key, "enclave-app-bound");
        const body = await v3Body(key);
        const row = await deviceRow(s, key, body.binding as Raw, "enclave-app-bound");
        const edit = (i: CreateApprovalInput) => {
          if (i.review?.revision === 3) i.review.material.files[1]!.size = "not a size";
        };
        const push = fakePush();
        const d: DeviceServiceDeps = { ...ddeps(edit), fetch: push.fetch };
        const r = (await createDeviceApproval(s, createArgs(s, key, body, devicePolicy(RP())), d)) as { status: string; approvalId: string };
        expect(r.status).toBe("pending");
        expect(f.calls).toHaveLength(0);
        expect(readReview(s.storage.sql, r.approvalId)).toMatchObject({ state: "done", status: "not-reviewed", why: "malformed", standingHold: null });
        const ex = events(s, "standing.excluded");
        expect(ex).toHaveLength(1);
        expect(ex[0]!.entry).toMatchObject({ state: "reviewUnavailable", actor: { subject: row.standingId }, displaySnapshot: { why: "malformed" } });
        expect(events(s, "review.completed")[0]!.entry.displaySnapshot).toMatchObject({ review: { result: "not-reviewed", path: "standing-fell-back" } });
        expect(payloadKinds()).toEqual(["review-fallback"]);
        expect(push.requests).toHaveLength(1);
        c.advance(REVIEW_DEADLINE_MS + 1000);
        await runUserAlarm(s, { fetch: push.fetch, auditPort: recordingPort() });
        expect(push.requests).toHaveLength(1);
      },
      { clock: c, env: envWith(f) },
    );
  });

  it("MINOR-6: sawEverything is false for a device row whose file list cannot be read or holds a null entry", async () => {
    const f = fakeReview(MATCHES);
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const key = await newKey();
        seedDevice(s, key, "enclave-app-bound");
        const edit = (i: CreateApprovalInput) => {
          if (i.review?.revision === 3) i.review.material.unresolved = [];
        };
        const r = (await createDeviceApproval(s, createArgs(s, key, await v3Body(key), devicePolicy(RP())), ddeps(edit))) as { approvalId: string };
        await t.settle();
        const sql = s.storage.sql;
        expect(sawEverything(sql, readReview(sql, r.approvalId)!)).toBe(true);
        const files = sql.exec<{ filesJson: string }>("SELECT filesJson FROM review WHERE approvalId = ?", r.approvalId).one().filesJson;
        for (const damaged of ["not json", "{}", JSON.stringify([...JSON.parse(files), null])]) {
          sql.exec("UPDATE review SET filesJson = ? WHERE approvalId = ?", damaged, r.approvalId);
          expect(sawEverything(sql, readReview(sql, r.approvalId)!), damaged).toBe(false);
        }
      },
      { clock: clock(), env: envWith(f) },
    );
  });

  it("MINOR-7: a human approval during the hold stands; the passing review after it decides nothing", async () => {
    const l = later();
    const f = fakeReview(l.answer);
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const row = await pRow(s);
        const push = fakePush();
        const r = await create(s, await input(RP()), deps(recordingPort(), push));
        expect(human(s, r.approvalId).ok).toBe(true);
        l.release(MATCHES);
        await t.settle();
        const rec = rowById(s.storage.sql, r.approvalId)!;
        expect(rec.state).toBe("approved");
        expect(rec.decidedBy).toMatchObject({ subject: "alice" });
        expect(useCount(s, row.standingId)).toBe(0);
        expect(readReview(s.storage.sql, r.approvalId)).toMatchObject({ state: "done", accuracy: "matches" });
        const approved = events(s, "approval.approved");
        expect(approved).toHaveLength(1);
        expect(approved[0]!.entry.displaySnapshot).toMatchObject({ review: { path: "human-approved" } });
        expect(events(s, "standing.excluded")).toHaveLength(0);
        expect(push.requests).toHaveLength(0);
      },
      { clock: clock(), env: envWith(f) },
    );
  });

  it("MINOR-7: a row revoked during the hold decides nothing after a passing review; the request goes to a person", async () => {
    const l = later();
    const f = fakeReview(l.answer);
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const row = await pRow(s);
        const push = fakePush();
        const r = await create(s, await input(RP()), deps(recordingPort(), push));
        s.storage.transactionSync(() => revokeInTx(s, effects(), row.standingId, "user", s.now()));
        l.release(MATCHES);
        await t.settle();
        expect(stateOf(s, r.approvalId)).toBe("pending");
        expect(useCount(s, row.standingId)).toBe(0);
        expect(push.requests).toHaveLength(1);
        expect(payloadKinds()).not.toContain("review-fallback");
      },
      { clock: clock(), env: envWith(f) },
    );
  });

  it("MINOR-7: approval.expired carries the SR-D21 object without a path", async () => {
    const f = fakeReview(INCOMPLETE);
    const c = clock();
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const r = await create(s, await input(RP(), null));
        await t.settle();
        c.advance(121_000);
        await runUserAlarm(s, deps());
        expect(stateOf(s, r.approvalId)).toBe("expired");
        const ex = events(s, "approval.expired");
        expect(ex).toHaveLength(1);
        expect(ex[0]!.entry.displaySnapshot).toMatchObject({ review: { result: "incomplete", intentDigest: await sha256Hex(INTENT) } });
        expect((ex[0]!.entry.displaySnapshot as { review: object }).review).not.toHaveProperty("path");
      },
      { clock: c, env: envWith(f) },
    );
  });

  it("MINOR-7: a device request under a review section that cannot be read never lets a row decide (coordinator condition)", async () => {
    const f = fakeReview(MATCHES);
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const key = await newKey();
        seedDevice(s, key, "enclave-app-bound");
        const body = await v3Body(key);
        const row = await deviceRow(s, key, body.binding as Raw, "enclave-app-bound");
        // what device-service passes when resolveReviewPolicy throws (reviewPolicyOrNull): null
        const r = (await createDeviceApproval(s, createArgs(s, key, body, devicePolicy(RP())), ddeps((i) => (i.reviewPolicy = null)))) as { status: string; approvalId: string };
        await t.settle();
        expect(r.status).toBe("pending");
        expect(stateOf(s, r.approvalId)).toBe("pending");
        expect(f.calls).toHaveLength(0);
        expect(events(s, "standing.excluded")[0]!.entry).toMatchObject({ state: "reviewUnavailable", actor: { subject: row.standingId }, displaySnapshot: { why: "disabled" } });
      },
      { clock: clock(), env: envWith(f) },
    );
  });

  it("MINOR-7: on the device path no stored row, outbox row or audit line holds the intent, a file path, a description or a reason text", async () => {
    const f = fakeReview(INCOMPLETE);
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const key = await newKey();
        seedDevice(s, key, "enclave-app-bound");
        const port = recordingPort();
        const r = (await createDeviceApproval(s, createArgs(s, key, await v3Body(key), devicePolicy(RP())), { ...ddeps(), auditPort: port })) as { approvalId: string };
        await t.settle();
        expect(readReview(s.storage.sql, r.approvalId)).toMatchObject({ accuracy: "incomplete" });
        human(s, r.approvalId, "denied");
        await t.settle();
        const stored = s.storage.sql.exec<{ entry: string }>("SELECT entry FROM history").toArray().map((x) => x.entry);
        const all = JSON.stringify([stored, outboxRows(s.storage.sql, 500), port.rows]);
        expect(all).toContain("review.completed");
        for (const marker of [V3_INTENT, DESCRIPTION, REASON_TEXT, "/home/dev/site/deploy.sh", "/home/dev/site/lib/common.sh", "deploy.sh", "common.sh"]) expect(all, marker).not.toContain(marker);
      },
      { clock: clock(), env: envWith(f) },
    );
  });
});

// ---------------------------------------------------------------------------
// Card UI round 2 (SR-D49): a review row that cannot be read fails closed

describe("ownerReviewOf: a read fault (card UI, SR-D49)", () => {
  it("is the marked unreadable view, never 'no review'", () => {
    const broken = { exec: () => { throw new Error("storage fault"); } } as unknown as SqlStorage;
    const v = ownerReviewOf(broken, "QUJDREVGR0hJSktMTU5PUA");
    expect(v).not.toBeNull();
    expect(v).toMatchObject({ unreadable: true, state: "done", result: "not-reviewed", dangerous: false, description: null, reasons: null, files: [], contents: [] });
  });

  it("no row is still null", async () => {
    await inUserDo(async (s) => {
      expect(ownerReviewOf(s.storage.sql, "QUJDREVGR0hJSktMTU5PUA")).toBeNull();
    });
  });
});
