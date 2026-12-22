// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import {
  GRANT_TIDY_AFTER_MS,
  LEASE_SECONDS,
  MAX_REUSE_SECONDS,
  ONCE_GRANT_TTL_MS,
  check,
  grantsRpc,
  listOwn,
  liveHostsOf,
  nextDeadline,
  redeem,
  releaseHostsOf,
  releaseSession,
  reportOutcome,
  revoke,
  revokeAll,
  tidy,
  writeGrant,
  type GrantSpec,
  type WriteGrantInput,
} from "../../src/user/grants";
import { rowById } from "../../src/user/approvals";
import { listGrantUses, listHistory, OUTBOX_RETRY_MS, outboxRows } from "../../src/user/history";
import { ref12 } from "../../src/util/lp";
import { recordingPort } from "./approval-fixtures";
import type { UserState } from "../../src/user/state";
import { isRefusal } from "../../src/util/errors";
import { newApprovalId, newUserId } from "../../src/util/ids";
import { clock as fixtureClock, newPending } from "./approval-fixtures";
import { inUserDo, newHarnessStub, TEST_WHO } from "./support";

const D1 = "a".repeat(64);
const D2 = "b".repeat(64);
const D3 = "c".repeat(64);

const BASE: { deployment: string; principal: string; sessionRef: string; capability: string; targetKey: string } = {
  deployment: "gmail-test",
  principal: "user@example.com",
  sessionRef: "0123456789abcdef",
  capability: "gmail:delete",
  targetKey: "f".repeat(64),
};

function grant(state: UserState, mode: GrantSpec, over: Partial<WriteGrantInput> = {}) {
  return writeGrant(state.storage, {
    ...BASE,
    approvalId: newApprovalId(),
    requestDigest: D1,
    displayDigest: D2,
    grant: mode,
    approvedAt: state.now(),
    ...over,
  });
}

function ask(over: Partial<Parameters<typeof redeem>[1]> = {}) {
  return { ...BASE, requestDigest: D1, displayDigest: D2, ...over };
}

const who = (grantId: string, over: Partial<typeof BASE> = {}) => ({
  deployment: over.deployment ?? BASE.deployment,
  principal: over.principal ?? BASE.principal,
  sessionRef: over.sessionRef ?? BASE.sessionRef,
  grantId,
});

describe("grants: once", () => {
  it("a once grant redeems once; the second redeem is ok:false", async () => {
    await inUserDo((s) => {
      const g = grant(s, "once");
      const first = redeem(s.storage, ask(), s.now());
      expect(first).toEqual({
        ok: true,
        grantId: g.grantId,
        mode: "once",
        expiresAt: new Date(s.now() + ONCE_GRANT_TTL_MS).toISOString(),
        leaseSeconds: 15,
      });
      expect(redeem(s.storage, ask(), s.now())).toEqual({ ok: false });
    });
  });

  it("two redeems in one tick (Promise.all through the Rpc factory) succeed exactly once", async () => {
    await inUserDo(async (s) => {
      grant(s, "once");
      const rpc = grantsRpc(s);
      const results = await Promise.all([rpc.redeemGrant(ask()), rpc.redeemGrant(ask()), rpc.redeemGrant(ask())]);
      expect(results.filter((r) => r.ok).length).toBe(1);
    });
  });

  it("once grant with a different requestDigest or displayDigest is ok:false", async () => {
    await inUserDo((s) => {
      const g = grant(s, "once");
      expect(redeem(s.storage, ask({ requestDigest: D3 }), s.now())).toEqual({ ok: false });
      expect(redeem(s.storage, ask({ displayDigest: D3 }), s.now())).toEqual({ ok: false });
      expect(redeem(s.storage, ask({ requestDigest: D2, displayDigest: D1 }), s.now())).toEqual({ ok: false });
      // the mismatches did not consume it
      expect(redeem(s.storage, ask(), s.now())).toMatchObject({ ok: true, grantId: g.grantId });
    });
  });

  it("unused once grant expires 5 minutes after approval", async () => {
    await inUserDo((s, { clock }) => {
      const t0 = s.now();
      grant(s, "once", { requestDigest: D1 });
      grant(s, "once", { requestDigest: D3 });
      expect(ONCE_GRANT_TTL_MS).toBe(300_000);
      clock.set(t0 + 300_000 - 1);
      expect(redeem(s.storage, ask({ requestDigest: D1 }), s.now()).ok).toBe(true);
      clock.set(t0 + 300_000);
      expect(redeem(s.storage, ask({ requestDigest: D3 }), s.now())).toEqual({ ok: false });
    });
  });

  it("onceLifeMs sets a once grant's redeem/check life; absent is the 5-minute default; out of bounds is refused (item 107)", async () => {
    await inUserDo((s, { clock }) => {
      const t0 = s.now();
      const g = grant(s, "once", { requestDigest: D1, onceLifeMs: 120_000 });
      expect(g.expiresAt).toBe(t0 + 120_000);
      clock.set(t0 + 120_000);
      expect(redeem(s.storage, ask({ requestDigest: D1 }), s.now())).toEqual({ ok: false });
      clock.set(t0);
      expect(grant(s, "once", { requestDigest: D3 }).expiresAt).toBe(t0 + ONCE_GRANT_TTL_MS);
      expect(grant(s, "once", { requestDigest: D3, onceLifeMs: 60_000 }).expiresAt).toBe(t0 + 60_000);
      expect(grant(s, "once", { requestDigest: D3, onceLifeMs: 900_000 }).expiresAt).toBe(t0 + 900_000);
      // a reusable grant ignores it
      expect(grant(s, { reuseSeconds: 3600 }, { onceLifeMs: 120_000 }).expiresAt).toBe(t0 + 3_600_000);
      for (const bad of [59_999, 900_001, 120_000.5, 0, -1, Number.NaN, "120000"]) {
        let thrown: unknown;
        try {
          grant(s, "once", { onceLifeMs: bad as number });
        } catch (e) {
          thrown = e;
        }
        expect(isRefusal(thrown, "invalid_request"), String(bad)).toBe(true);
      }
    });
  });

  it("each redeem adds to the grant's use summary in the same transaction (item 107 part B)", async () => {
    await inUserDo(async (s) => {
      const g = grant(s, { reuseSeconds: 3600 });
      for (let i = 0; i < 3; i++) expect(redeem(s.storage, ask(), s.now()).ok).toBe(true);
      expect(redeem(s.storage, ask({ capability: "other" }), s.now())).toEqual({ ok: false });
      expect(listGrantUses(s)).toEqual([{ grantRef: await ref12(g.grantId), capability: BASE.capability, uses: 3, releases: 0, lastUsedAt: s.now() }]);
    });
  });

  it("after consumption checkGrant stays valid until the same expiry", async () => {
    await inUserDo((s, { clock }) => {
      const t0 = s.now();
      const g = grant(s, "once");
      // before redeem a once grant is not checkable
      expect(check(s.storage, who(g.grantId), s.now()).valid).toBe(false);
      redeem(s.storage, ask(), s.now());
      clock.set(t0 + 300_000 - 1);
      expect(check(s.storage, who(g.grantId), s.now())).toEqual({ valid: true, leaseSeconds: 15 });
      clock.set(t0 + 300_000);
      expect(check(s.storage, who(g.grantId), s.now()).valid).toBe(false);
    });
  });

  it("a once grant matching both digests is preferred over a reusable grant", async () => {
    await inUserDo((s) => {
      const r = grant(s, { reuseSeconds: 600 });
      const o = grant(s, "once");
      expect(redeem(s.storage, ask(), s.now())).toMatchObject({ ok: true, grantId: o.grantId, mode: "once" });
      expect(redeem(s.storage, ask(), s.now())).toMatchObject({ ok: true, grantId: r.grantId, mode: "reusable" });
    });
  });
});

describe("grants: reusable", () => {
  it("reusable grant redeems repeatedly until expiry and ignores digests", async () => {
    await inUserDo((s, { clock }) => {
      const t0 = s.now();
      const g = grant(s, { reuseSeconds: 600 });
      expect(g.expiresAt).toBe(t0 + 600_000);
      for (const [rd, dd] of [[D1, D2], [D3, D3], [D2, D1]] as const) {
        expect(redeem(s.storage, ask({ requestDigest: rd, displayDigest: dd }), s.now())).toEqual({
          ok: true,
          grantId: g.grantId,
          mode: "reusable",
          expiresAt: new Date(t0 + 600_000).toISOString(),
          leaseSeconds: 15,
        });
      }
      clock.set(t0 + 600_000 - 1);
      expect(redeem(s.storage, ask(), s.now()).ok).toBe(true);
      clock.set(t0 + 600_000);
      expect(redeem(s.storage, ask(), s.now())).toEqual({ ok: false });
    });
  });

  it("an invalid reuseSeconds is refused and writes nothing", async () => {
    await inUserDo((s) => {
      for (const bad of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
        expect(() => grant(s, { reuseSeconds: bad })).toThrow("papers-please: invalid_request");
      }
      expect(listOwn(s.storage, s.now())).toEqual([]);
    });
  });
});

describe("grants: binding (G6)", () => {
  it("a grant of another deployment, principal or session is ok:false", async () => {
    await inUserDo((s) => {
      grant(s, "once");
      grant(s, { reuseSeconds: 600 });
      for (const over of [
        { deployment: "xero-test" },
        { principal: "other@example.com" },
        { sessionRef: "fedcba9876543210" },
        { capability: "gmail:send" },
        { targetKey: "e".repeat(64) },
        { principal: "USER@example.com" },
      ]) {
        expect(redeem(s.storage, ask(over), s.now())).toEqual({ ok: false });
      }
      // both still intact for the rightful caller
      expect(redeem(s.storage, ask(), s.now())).toMatchObject({ ok: true, mode: "once" });
    });
  });

  it("malformed redeem input is ok:false, never a throw", async () => {
    await inUserDo((s) => {
      grant(s, { reuseSeconds: 600 });
      const bad = [
        { ...ask(), deployment: undefined },
        { ...ask(), sessionRef: 1 },
        { ...ask(), capability: null },
        { ...ask(), targetKey: { toString: () => BASE.targetKey } },
      ] as unknown as Parameters<typeof redeem>[1][];
      for (const a of bad) expect(redeem(s.storage, a, s.now())).toEqual({ ok: false });
    });
  });

  it("checkGrant of another deployment, principal or session is invalid", async () => {
    await inUserDo((s) => {
      const g = grant(s, { reuseSeconds: 600 });
      expect(check(s.storage, who(g.grantId), s.now()).valid).toBe(true);
      for (const over of [{ deployment: "xero-test" }, { principal: "x" }, { sessionRef: "fedcba9876543210" }]) {
        expect(check(s.storage, who(g.grantId, over), s.now())).toEqual({ valid: false, leaseSeconds: 15 });
      }
      expect(check(s.storage, who("not-an-id"), s.now()).valid).toBe(false);
      expect(check(s.storage, who(newApprovalId()), s.now()).valid).toBe(false);
    });
  });

  it("writeGrant refuses a second grant for the same approval", async () => {
    await inUserDo((s) => {
      const approvalId = newApprovalId();
      grant(s, "once", { approvalId });
      expect(() => grant(s, "once", { approvalId })).toThrow();
      expect(listOwn(s.storage, s.now()).length).toBe(1);
    });
  });

  it("the Rpc refuses an object bound to another user", async () => {
    const stub = newHarnessStub();
    await inUserDo(async (s) => {
      await grantsRpc(s).listGrants();
    }, { stub });
    await inUserDo(
      async (s) => {
        const err = await grantsRpc(s).redeemGrant(ask()).catch((e: unknown) => e);
        expect(isRefusal(err, "wrong_object")).toBe(true);
      },
      { stub, who: { tenant: TEST_WHO.tenant, userId: newUserId() } },
    );
  });
});

describe("grants: revocation, outcome and tidy", () => {
  it("checkGrant after revoke is false; lease is 15", async () => {
    await inUserDo((s) => {
      expect(LEASE_SECONDS).toBe(15);
      const g = grant(s, { reuseSeconds: 600 });
      expect(check(s.storage, who(g.grantId), s.now())).toEqual({ valid: true, leaseSeconds: 15 });
      expect(revoke(s.storage, g.grantId, "user", s.now())).toBe(true);
      expect(check(s.storage, who(g.grantId), s.now())).toEqual({ valid: false, leaseSeconds: 15 });
      expect(redeem(s.storage, ask(), s.now())).toEqual({ ok: false });
      expect(revoke(s.storage, g.grantId, "user", s.now())).toBe(false);
    });
  });

  it("releaseSession revokes only that session's grants", async () => {
    await inUserDo((s) => {
      const a = grant(s, { reuseSeconds: 600 });
      const b = grant(s, { reuseSeconds: 600 }, { capability: "gmail:send" });
      const other = grant(s, { reuseSeconds: 600 }, { sessionRef: "fedcba9876543210" });
      const otherDep = grant(s, { reuseSeconds: 600 }, { deployment: "xero-test" });
      const id = { deployment: BASE.deployment, principal: BASE.principal, sessionRef: BASE.sessionRef };
      // a grantIds list naming another session's grant revokes only this session's
      expect(releaseSession(s.storage, { ...id, grantIds: [a.grantId, other.grantId] }, s.now())).toBe(1);
      expect(check(s.storage, who(a.grantId), s.now()).valid).toBe(false);
      expect(check(s.storage, who(b.grantId), s.now()).valid).toBe(true);
      expect(releaseSession(s.storage, id, s.now())).toBe(1);
      expect(check(s.storage, who(b.grantId), s.now()).valid).toBe(false);
      expect(check(s.storage, who(other.grantId, { sessionRef: "fedcba9876543210" }), s.now()).valid).toBe(true);
      expect(check(s.storage, who(otherDep.grantId, { deployment: "xero-test" }), s.now()).valid).toBe(true);
    });
  });

  it("reportOutcome with a foreign grantId changes nothing", async () => {
    await inUserDo((s) => {
      const mine = grant(s, { reuseSeconds: 600 });
      const foreign = grant(s, { reuseSeconds: 600 }, { sessionRef: "fedcba9876543210" });
      const id = { deployment: BASE.deployment, principal: BASE.principal, sessionRef: BASE.sessionRef };
      expect(reportOutcome(s.storage, { ...id, grantId: foreign.grantId, outcome: "executed" })).toBe(false);
      expect(reportOutcome(s.storage, { ...id, grantId: newApprovalId(), outcome: "executed" })).toBe(false);
      expect(reportOutcome(s.storage, { ...id, grantId: mine.grantId, outcome: "failed", upstreamStatus: 502 })).toBe(true);
      const rows = listOwn(s.storage, s.now());
      expect(rows.find((r) => r.grantId === foreign.grantId)).toMatchObject({ outcome: null, upstreamStatus: null });
      expect(rows.find((r) => r.grantId === mine.grantId)).toMatchObject({ outcome: "failed", upstreamStatus: 502 });
      expect(() =>
        reportOutcome(s.storage, { ...id, grantId: mine.grantId, outcome: "maybe" as "executed" }),
      ).toThrow("papers-please: invalid_request");
      expect(() =>
        reportOutcome(s.storage, { ...id, grantId: mine.grantId, outcome: "executed", upstreamStatus: 99.5 }),
      ).toThrow("papers-please: invalid_request");
    });
  });

  it("revokeAll revokes every live grant", async () => {
    await inUserDo((s) => {
      const a = grant(s, { reuseSeconds: 600 });
      const b = grant(s, "once", { sessionRef: "fedcba9876543210" });
      expect(revokeAll(s.storage, "deprovisioned", s.now())).toBe(2);
      expect(check(s.storage, who(a.grantId), s.now()).valid).toBe(false);
      expect(redeem(s.storage, ask({ sessionRef: "fedcba9876543210" }), s.now())).toEqual({ ok: false });
      expect(listOwn(s.storage, s.now()).map((r) => r.grantId)).not.toContain(b.grantId);
    });
  });

  it("listOwn shows live grants only", async () => {
    await inUserDo((s, { clock }) => {
      const t0 = s.now();
      const live = grant(s, { reuseSeconds: 900 });
      const short = grant(s, "once");
      const gone = grant(s, { reuseSeconds: 900 });
      revoke(s.storage, gone.grantId, "user", s.now());
      expect(listOwn(s.storage, s.now()).map((r) => r.grantId).sort()).toEqual([live.grantId, short.grantId].sort());
      clock.set(t0 + 300_000);
      expect(listOwn(s.storage, s.now()).map((r) => r.grantId)).toEqual([live.grantId]);
    });
  });

  it("tidy deletes 24 h after expiry", async () => {
    await inUserDo((s, { clock }) => {
      const t0 = s.now();
      expect(nextDeadline(s.storage)).toBeNull();
      const g = grant(s, "once");
      const r = grant(s, { reuseSeconds: 900 });
      expect(GRANT_TIDY_AFTER_MS).toBe(86_400_000);
      expect(nextDeadline(s.storage)).toBe(t0 + 300_000 + 86_400_000);
      clock.set(t0 + 300_000 + 86_400_000 - 1);
      expect(tidy(s.storage, s.now())).toBe(0);
      clock.set(t0 + 300_000 + 86_400_000);
      expect(tidy(s.storage, s.now())).toBe(1);
      expect(nextDeadline(s.storage)).toBe(t0 + 900_000 + 86_400_000);
      // the deleted grant can no longer be revoked or checked
      expect(revoke(s.storage, g.grantId, "user", s.now())).toBe(false);
      clock.set(t0 + 900_000 + 86_400_000);
      expect(tidy(s.storage, s.now())).toBe(1);
      expect(revoke(s.storage, r.grantId, "user", s.now())).toBe(false);
      expect(nextDeadline(s.storage)).toBeNull();
    });
  });
});

describe("grants: fix round 1", () => {
  it("a decide transaction that rolls back after the first writeGrant leaves grants usable", async () => {
    await inUserDo((s) => {
      expect(() =>
        s.storage.transactionSync(() => {
          grant(s, "once");
          throw new Error("later step of the decide transition failed");
        }),
      ).toThrow("later step");
      const g = grant(s, "once");
      expect(redeem(s.storage, ask(), s.now())).toMatchObject({ ok: true, grantId: g.grantId });
    });
  });

  it("reuseSeconds above a day is refused", async () => {
    await inUserDo((s) => {
      expect(MAX_REUSE_SECONDS).toBe(86_400);
      expect(() => grant(s, { reuseSeconds: 86_401 })).toThrow("papers-please: invalid_request");
      expect(() => grant(s, { reuseSeconds: Number.MAX_SAFE_INTEGER })).toThrow("papers-please: invalid_request");
      expect(grant(s, { reuseSeconds: 86_400 }).mode).toBe("reusable");
    });
  });

  it("a second grant for the same approval is a refusal, not a raw SQLite error", async () => {
    await inUserDo((s) => {
      const approvalId = newApprovalId();
      grant(s, "once", { approvalId });
      expect(() => grant(s, "once", { approvalId })).toThrow(/^papers-please: invalid_request$/);
    });
  });

  it("an unredeemed once grant takes no outcome, and the first outcome is kept", async () => {
    await inUserDo((s) => {
      const id = { deployment: BASE.deployment, principal: BASE.principal, sessionRef: BASE.sessionRef };
      const o = grant(s, "once");
      expect(reportOutcome(s.storage, { ...id, grantId: o.grantId, outcome: "executed" })).toBe(false);
      redeem(s.storage, ask(), s.now());
      expect(reportOutcome(s.storage, { ...id, grantId: o.grantId, outcome: "executed", upstreamStatus: 200 })).toBe(true);
      expect(reportOutcome(s.storage, { ...id, grantId: o.grantId, outcome: "failed", upstreamStatus: 500 })).toBe(false);
      expect(listOwn(s.storage, s.now()).find((r) => r.grantId === o.grantId)).toMatchObject({
        outcome: "executed",
        upstreamStatus: 200,
      });
    });
  });
});

describe("grants: fix round 2 (target shown on /grants)", () => {
  it("listOwn shows a live grant's target, looked up from its approval", async () => {
    await inUserDo(
      async (s) => {
        const approvalId = await newPending(s, { targetValue: "msg-42" });
        const a = rowById(s.storage.sql, approvalId);
        expect(a?.targetValue).toBe("msg-42");
        const g = grant(s, { reuseSeconds: 600 }, { approvalId });
        expect(listOwn(s.storage, s.now()).find((r) => r.grantId === g.grantId)).toMatchObject({
          targetKind: a?.targetKind,
          targetValue: "msg-42",
        });
      },
      { clock: fixtureClock() },
    );
  });

  it("target is null when the approval row is missing", async () => {
    await inUserDo(
      async (s) => {
        // P3-17: the approval and grant tables are one schema (USER_SCHEMA), so the approval table exists
        // with the first grant; it holds no row yet: assert it, so this case cannot pass vacuously
        const approvalRows = () => s.storage.sql.exec<{ n: number }>(`SELECT COUNT(*) AS n FROM approval`).one().n;
        const lone = grant(s, "once");
        expect(approvalRows()).toBe(0);
        expect(listOwn(s.storage, s.now())).toEqual([expect.objectContaining({ grantId: lone.grantId, targetKind: null, targetValue: null })]);
        // the table holds rows, but none for this grant's approval
        await newPending(s);
        expect(approvalRows()).toBe(1);
        const orphan = grant(s, { reuseSeconds: 600 });
        expect(listOwn(s.storage, s.now()).find((r) => r.grantId === orphan.grantId)).toMatchObject({
          targetKind: null,
          targetValue: null,
        });
      },
      { clock: fixtureClock() },
    );
  });
});

describe("grants: release (P3-02, Q29)", () => {
  const REL = "e".repeat(64);
  const releaseRefOf = (s: UserState, grantId: string) =>
    s.storage.sql.exec<{ releaseRef: string | null; expiresAt: number }>(`SELECT releaseRef, expiresAt FROM "grant" WHERE grantId = ?`, grantId).one();

  const notAfterOf = (s: UserState, grantId: string) =>
    s.storage.sql.exec<{ releaseNotAfter: number | null }>(`SELECT releaseNotAfter FROM "grant" WHERE grantId = ?`, grantId).toArray()[0]?.releaseNotAfter ?? null;

  it("a once release grant keeps the 5-minute redeem/check life; the window end is stored separately (CR#1)", async () => {
    await inUserDo((s, { clock }) => {
      const t0 = s.now();
      const g = grant(s, "once", { release: { releaseRef: REL, windowMs: 600_000 } });
      expect(g.expiresAt).toBe(t0 + ONCE_GRANT_TTL_MS);
      expect(releaseRefOf(s, g.grantId)).toEqual({ releaseRef: REL, expiresAt: t0 + ONCE_GRANT_TTL_MS });
      expect(notAfterOf(s, g.grantId)).toBe(t0 + 600_000);
      // redeem is refused at 300 s, whatever the window
      clock.set(t0 + ONCE_GRANT_TTL_MS);
      expect(redeem(s.storage, ask(), s.now())).toEqual({ ok: false });
      // redeemed in time: it answers the 5-minute expiry, and checkGrant ends there
      clock.set(t0 + ONCE_GRANT_TTL_MS - 1);
      expect(redeem(s.storage, ask(), s.now())).toMatchObject({ ok: true, grantId: g.grantId, expiresAt: new Date(t0 + ONCE_GRANT_TTL_MS).toISOString() });
      expect(check(s.storage, who(g.grantId), s.now()).valid).toBe(true);
      clock.set(t0 + ONCE_GRANT_TTL_MS);
      expect(check(s.storage, who(g.grantId), s.now()).valid).toBe(false);
      // the window bounds are accepted; with no once life given, a window shorter than 5 min caps the
      // legacy default, so checkGrant never outlives the release window (Mythos P315 L3)
      clock.set(t0);
      const short = grant(s, "once", { requestDigest: D3, release: { releaseRef: REL, windowMs: 60_000 } });
      expect(short.expiresAt).toBe(t0 + 60_000);
      expect(notAfterOf(s, short.grantId)).toBe(t0 + 60_000);
      const long = grant(s, "once", { release: { releaseRef: REL, windowMs: 900_000 } });
      expect([long.expiresAt, notAfterOf(s, long.grantId)]).toEqual([t0 + ONCE_GRANT_TTL_MS, t0 + 900_000]);
      // a reusable release grant keeps its reuse expiry, which is also its release limit
      const r = grant(s, { reuseSeconds: 3600 }, { release: { releaseRef: REL, windowMs: 600_000 } });
      expect(r).toMatchObject({ mode: "reusable", expiresAt: t0 + 3_600_000 });
      expect(releaseRefOf(s, r.grantId).releaseRef).toBe(REL);
      expect(notAfterOf(s, r.grantId)).toBe(t0 + 3_600_000);
      // a plain grant has no window row
      expect(notAfterOf(s, grant(s, "once", { requestDigest: "9".repeat(64) }).grantId)).toBeNull();
    });
  });

  it("a once release grant whose given life exceeds its window is refused at mint (fail closed, Mythos P315 L3)", async () => {
    await inUserDo((s) => {
      const t0 = s.now();
      let thrown: unknown;
      try {
        grant(s, "once", { release: { releaseRef: REL, windowMs: 120_000 }, onceLifeMs: 120_001 });
      } catch (e) {
        thrown = e;
      }
      expect(isRefusal(thrown, "invalid_request")).toBe(true);
      expect(grant(s, "once", { release: { releaseRef: REL, windowMs: 120_000 }, onceLifeMs: 120_000 }).expiresAt).toBe(t0 + 120_000);
      // a reusable release grant ignores the once life
      expect(grant(s, { reuseSeconds: 60 }, { release: { releaseRef: REL, windowMs: 120_000 }, onceLifeMs: 900_000 }).expiresAt).toBe(t0 + 60_000);
    });
  });

  it("listOwn keeps showing an unreleased once release grant until its window ends, so the user can still revoke it (CR#1)", async () => {
    await inUserDo((s, { clock }) => {
      const t0 = s.now();
      const g = grant(s, "once", { release: { releaseRef: REL, windowMs: 600_000 } });
      redeem(s.storage, ask(), s.now());
      clock.set(t0 + ONCE_GRANT_TTL_MS + 1);
      expect(listOwn(s.storage, s.now()).map((r) => [r.grantId, r.expiresAt])).toEqual([[g.grantId, t0 + 600_000]]);
      clock.set(t0 + 600_000);
      expect(listOwn(s.storage, s.now())).toEqual([]);
      // tidy removes the window row with its grant
      clock.set(t0 + 600_000 + GRANT_TIDY_AFTER_MS);
      expect(tidy(s.storage, s.now())).toBe(1);
      expect(notAfterOf(s, g.grantId)).toBeNull();
    });
  });

  it("windowMs outside 60 s..900 s is invalid_request", async () => {
    await inUserDo((s) => {
      const bads: unknown[] = [59_999, 900_001, 0, -1, 600_000.5, Number.NaN, "600000", null, undefined];
      for (const windowMs of bads) {
        let thrown: unknown;
        try {
          grant(s, "once", { release: { releaseRef: REL, windowMs } as never });
        } catch (e) {
          thrown = e;
        }
        expect(isRefusal(thrown, "invalid_request"), String(windowMs)).toBe(true);
      }
      for (const releaseRef of ["", "E".repeat(64), "e".repeat(63), 42, null]) {
        let thrown: unknown;
        try {
          grant(s, "once", { release: { releaseRef, windowMs: 600_000 } as never });
        } catch (e) {
          thrown = e;
        }
        expect(isRefusal(thrown, "invalid_request"), String(releaseRef)).toBe(true);
      }
      expect(listOwn(s.storage, s.now())).toEqual([]);
    });
  });

  it("a non-release grant is unchanged (5-minute once TTL)", async () => {
    await inUserDo((s) => {
      const t0 = s.now();
      const g = grant(s, "once");
      expect(g.expiresAt).toBe(t0 + ONCE_GRANT_TTL_MS);
      expect(releaseRefOf(s, g.grantId)).toEqual({ releaseRef: null, expiresAt: t0 + ONCE_GRANT_TTL_MS });
      const r = grant(s, { reuseSeconds: 60 });
      expect(releaseRefOf(s, r.grantId)).toEqual({ releaseRef: null, expiresAt: t0 + 60_000 });
    });
  });
});

describe("grants: every redeem is a history row (owner decision, plan item 105)", () => {
  const APPROVAL_REF = "0a1b2c3d4e5f";
  const redeemed = (s: UserState) => listHistory(s, 500).filter((h) => h.event === "grant.redeemed");

  it("a once redeem writes one grant.redeemed history row and its outbox row (same seq), refs and digests only", async () => {
    await inUserDo(async (s) => {
      const g = grant(s, "once", { approvalRef: APPROVAL_REF });
      expect(redeem(s.storage, ask(), s.now())).toMatchObject({ ok: true, grantId: g.grantId });
      const hist = listHistory(s, 50);
      expect(hist).toHaveLength(1);
      const h = hist[0]!;
      expect(h.event).toBe("grant.redeemed");
      expect(h.approvalId).toBeNull();
      expect(h.entry).toEqual({
        event: "grant.redeemed",
        ts: s.now(),
        approvalRef: APPROVAL_REF,
        grantRef: await ref12(g.grantId),
        deployment: BASE.deployment,
        capability: BASE.capability,
        targetKey: BASE.targetKey,
        sessionRef: BASE.sessionRef,
        state: "once",
      });
      expect(outboxRows(s.storage.sql)).toEqual([{ seq: h.seq, entry: h.entry }]);
      const json = JSON.stringify(h.entry);
      for (const clear of [BASE.principal, g.grantId, D1, D2]) expect(json).not.toContain(clear);
    });
  });

  it("a reusable grant redeemed three times writes three rows; no approvalRef when the grant has none", async () => {
    await inUserDo(async (s, { clock }) => {
      const g = grant(s, { reuseSeconds: 600 });
      const t0 = s.now();
      for (let i = 0; i < 3; i++) {
        clock.set(t0 + i * 1000);
        expect(redeem(s.storage, ask(), s.now())).toMatchObject({ ok: true, mode: "reusable" });
      }
      const rows = redeemed(s);
      expect(rows).toHaveLength(3);
      expect(rows.map((r) => r.ts).sort()).toEqual([t0, t0 + 1000, t0 + 2000]);
      for (const r of rows) {
        expect(r.entry).toMatchObject({ event: "grant.redeemed", grantRef: await ref12(g.grantId), state: "reusable" });
        expect("approvalRef" in r.entry).toBe(false);
      }
      expect(outboxRows(s.storage.sql).map((o) => o.seq)).toEqual(rows.map((r) => r.seq).sort((a, b) => a - b));
    });
  });

  it("a failed redeem writes nothing: no grant, mismatch, malformed, a spent once grant, an expired grant", async () => {
    await inUserDo((s, { clock }) => {
      expect(redeem(s.storage, ask(), s.now())).toEqual({ ok: false });
      grant(s, "once");
      expect(redeem(s.storage, ask({ requestDigest: D3 }), s.now())).toEqual({ ok: false });
      expect(redeem(s.storage, ask({ principal: "other@example.com" }), s.now())).toEqual({ ok: false });
      expect(redeem(s.storage, { ...ask(), capability: "" }, s.now())).toEqual({ ok: false });
      expect(listHistory(s, 50)).toEqual([]);
      expect(redeem(s.storage, ask(), s.now()).ok).toBe(true);
      expect(redeem(s.storage, ask(), s.now())).toEqual({ ok: false });
      grant(s, { reuseSeconds: 60 });
      clock.advance(60_000);
      expect(redeem(s.storage, ask({ requestDigest: D3 }), s.now())).toEqual({ ok: false });
      expect(listHistory(s, 50)).toHaveLength(1);
      expect(outboxRows(s.storage.sql)).toHaveLength(1);
    });
  });

  it("a rolled-back transaction around a redeem leaves no history or outbox row and the grant unconsumed", async () => {
    await inUserDo((s) => {
      grant(s, "once");
      expect(() =>
        s.storage.transactionSync(() => {
          expect(redeem(s.storage, ask(), s.now()).ok).toBe(true);
          throw new Error("rolled back");
        }),
      ).toThrow("rolled back");
      expect(listHistory(s, 50)).toEqual([]);
      expect(outboxRows(s.storage.sql)).toEqual([]);
      expect(redeem(s.storage, ask(), s.now()).ok).toBe(true);
      expect(listHistory(s, 50)).toHaveLength(1);
    });
  });

  it("checkGrant is a liveness check, not a use: it writes no row", async () => {
    await inUserDo((s) => {
      const once = grant(s, "once");
      const re = grant(s, { reuseSeconds: 600 }, { capability: "gmail:read" });
      expect(redeem(s.storage, ask(), s.now()).ok).toBe(true);
      const before = listHistory(s, 50).length;
      for (let i = 0; i < 3; i++) {
        expect(check(s.storage, who(once.grantId), s.now()).valid).toBe(true);
        expect(check(s.storage, who(re.grantId), s.now()).valid).toBe(true);
      }
      expect(listHistory(s, 50)).toHaveLength(before);
    });
  });

  it("redeemGrant through the Rpc forwards the row to the tenant after the commit; a failed one forwards nothing", async () => {
    await inUserDo(async (s, t) => {
      const port = recordingPort();
      const rpc = grantsRpc(s, { auditPort: port });
      expect(await rpc.redeemGrant(ask())).toEqual({ ok: false });
      await t.settle();
      expect(port.rows).toEqual([]);
      const g = grant(s, { reuseSeconds: 600 }, { approvalRef: APPROVAL_REF });
      expect((await rpc.redeemGrant(ask())).ok).toBe(true);
      expect((await rpc.redeemGrant(ask())).ok).toBe(true);
      await t.settle();
      expect(port.rows).toHaveLength(2);
      for (const row of port.rows) {
        expect(row).toMatchObject({
          event: "grant.redeemed",
          userId: TEST_WHO.userId,
          approvalRef: APPROVAL_REF,
          deployment: BASE.deployment,
          capability: BASE.capability,
          targetKey: BASE.targetKey,
          sessionRef: BASE.sessionRef,
          state: "reusable",
        });
        for (const clear of [BASE.principal, g.grantId]) expect(JSON.stringify(row)).not.toContain(clear);
      }
      expect(port.rows.map((r) => r.sourceSeq)).toEqual(redeemed(s).map((h) => h.seq).sort((a, b) => a - b));
      expect(outboxRows(s.storage.sql)).toEqual([]);
    });
  });

  it("the row records the matched grant's stored values, read in the same transaction (review L1)", async () => {
    await inUserDo((s) => {
      // a lone surrogate: SQL matches it, but the stored text is not the caller's JS string
      const odd = { capability: "gmail:\ud800x", targetKey: "t\udfffk" };
      const g = grant(s, "once", odd);
      expect(redeem(s.storage, ask(odd), s.now())).toMatchObject({ ok: true, grantId: g.grantId });
      const stored = s.storage.sql
        .exec<{ deployment: string; capability: string; targetKey: string; sessionRef: string }>(
          `SELECT deployment, capability, targetKey, sessionRef FROM "grant" WHERE grantId = ?`,
          g.grantId,
        )
        .one();
      const h = listHistory(s, 5)[0]!;
      // compared as JSON (which escapes lone surrogates): a raw lone surrogate in a failure message breaks the test pool
      const esc = (o: Record<string, unknown>) => JSON.stringify([o.deployment, o.capability, o.targetKey, o.sessionRef]);
      expect(esc(h.entry as Record<string, unknown>)).toBe(esc(stored));
      for (const v of [h.entry.capability, h.entry.targetKey]) expect(/\p{Cs}/u.test(v as string)).toBe(false);
    });
  });

  it("a recordEvent that throws rolls the redeem back: no row, the once grant is not consumed (review L3)", async () => {
    await inUserDo((s) => {
      const g = grant(s, "once");
      let thrown: unknown;
      try {
        // a non-integer time makes recordEvent refuse inside the redeem's transaction
        redeem(s.storage, ask(), s.now() + 0.5);
      } catch (e) {
        thrown = e;
      }
      expect(isRefusal(thrown, "invalid_request")).toBe(true);
      expect(listHistory(s, 5)).toEqual([]);
      expect(outboxRows(s.storage.sql)).toEqual([]);
      const consumed = s.storage.sql.exec<{ c: number | null }>(`SELECT consumedAt AS c FROM "grant" WHERE grantId = ?`, g.grantId).one().c;
      expect(consumed).toBeNull();
      expect(redeem(s.storage, ask(), s.now())).toMatchObject({ ok: true, grantId: g.grantId });
    });
  });

  it("a redeem whose forward fails keeps the outbox row and arms the alarm for the retry (review M2)", async () => {
    await inUserDo(async (s, t) => {
      const port = recordingPort();
      port.fail = true;
      grant(s, { reuseSeconds: 600 });
      expect(await s.storage.getAlarm()).toBeNull();
      expect((await grantsRpc(s, { auditPort: port }).redeemGrant(ask())).ok).toBe(true);
      await t.settle();
      expect(outboxRows(s.storage.sql)).toHaveLength(1);
      expect(await s.storage.getAlarm()).toBe(s.now() + OUTBOX_RETRY_MS);
      // far-future clock: an alarm in the wall-clock past would fire on the harness object
    }, { clock: fixtureClock() });
  });

  it("grantRef stays in the user's history: it is stripped from the row sent to the tenant (review I1)", async () => {
    await inUserDo(async (s, t) => {
      const port = recordingPort();
      grant(s, "once");
      expect((await grantsRpc(s, { auditPort: port }).redeemGrant(ask())).ok).toBe(true);
      await t.settle();
      expect(port.rows).toHaveLength(1);
      expect("grantRef" in port.rows[0]!).toBe(false);
      expect(listHistory(s, 5)[0]!.entry).toHaveProperty("grantRef");
    });
  });
});

describe("listOwn: the expiry bound (simplify A9c)", () => {
  const REL = "e".repeat(64);
  it("a once release grant with the shortest life and the longest window stays listed until its window ends; expired grants without a window are not", async () => {
    await inUserDo((s, { clock }) => {
      const t0 = s.now();
      const edge = grant(s, "once", { release: { releaseRef: REL, windowMs: 900_000 }, onceLifeMs: 60_000 });
      expect(edge.expiresAt).toBe(t0 + 60_000);
      redeem(s.storage, ask(), s.now());
      const plain = grant(s, { reuseSeconds: 60 }, { requestDigest: "9".repeat(64) });
      clock.set(t0 + 900_000 - 1);
      expect(listOwn(s.storage, s.now()).map((r) => [r.grantId, r.expiresAt])).toEqual([[edge.grantId, t0 + 900_000]]);
      expect(listOwn(s.storage, s.now()).some((r) => r.grantId === plain.grantId)).toBe(false);
      clock.set(t0 + 900_000);
      expect(listOwn(s.storage, s.now())).toEqual([]);
    });
  });
});

describe("listOwn: a release grant with a NULL releaseNotAfter (Mythos P317 L3)", () => {
  const REL = "e".repeat(64);
  it("a redeemed once release grant whose window is NULL is listed only until its own expiry, showing that expiry", async () => {
    await inUserDo((s, { clock }) => {
      const t0 = s.now();
      const g = grant(s, "once", { release: { releaseRef: REL, windowMs: 600_000 } });
      expect(redeem(s.storage, ask(), s.now())).toMatchObject({ ok: true, grantId: g.grantId });
      s.storage.sql.exec(`UPDATE "grant" SET releaseNotAfter = NULL WHERE grantId = ?`, g.grantId);
      clock.set(t0 + ONCE_GRANT_TTL_MS - 1);
      expect(listOwn(s.storage, s.now()).map((r) => [r.grantId, r.expiresAt])).toEqual([[g.grantId, t0 + ONCE_GRANT_TTL_MS]]);
      clock.set(t0 + ONCE_GRANT_TTL_MS);
      expect(listOwn(s.storage, s.now())).toEqual([]);
      clock.set(t0 + 600_000 - 1);
      expect(listOwn(s.storage, s.now())).toEqual([]);
    });
  });
});

describe("listOwn: an unredeemed once release grant (Mythos final I2)", () => {
  const REL = "e".repeat(64);
  it("is listed only until its own expiry, showing that expiry, since it can no longer be redeemed or released", async () => {
    await inUserDo((s, { clock }) => {
      const t0 = s.now();
      const g = grant(s, "once", { release: { releaseRef: REL, windowMs: 600_000 } });
      // before its once life ends it is live, and the page shows the once life, not the window end
      clock.set(t0 + ONCE_GRANT_TTL_MS - 1);
      expect(listOwn(s.storage, s.now()).map((r) => [r.grantId, r.expiresAt])).toEqual([[g.grantId, t0 + ONCE_GRANT_TTL_MS]]);
      // past it, never redeemed: dead, though the window runs on
      clock.set(t0 + ONCE_GRANT_TTL_MS);
      expect(listOwn(s.storage, s.now())).toEqual([]);
      clock.set(t0 + 600_000 - 1);
      expect(listOwn(s.storage, s.now())).toEqual([]);
    });
  });

  it("a redeemed but unreleased once grant stays listed until the window end", async () => {
    await inUserDo((s, { clock }) => {
      const t0 = s.now();
      const g = grant(s, "once", { release: { releaseRef: REL, windowMs: 600_000 } });
      clock.set(t0 + ONCE_GRANT_TTL_MS - 1);
      expect(redeem(s.storage, ask(), s.now())).toMatchObject({ ok: true, grantId: g.grantId });
      expect(listOwn(s.storage, s.now()).map((r) => [r.grantId, r.expiresAt])).toEqual([[g.grantId, t0 + 600_000]]);
      clock.set(t0 + 600_000 - 1);
      expect(listOwn(s.storage, s.now()).map((r) => r.grantId)).toEqual([g.grantId]);
      clock.set(t0 + 600_000);
      expect(listOwn(s.storage, s.now())).toEqual([]);
    });
  });
});

describe("grants: release hosts and live hosts (RS-04, RS13, RS14)", () => {
  const REL = "e".repeat(64);
  const LEASE_MS = LEASE_SECONDS * 1000;
  const hostsOf = (s: UserState, grantId: string) =>
    s.storage.sql.exec<{ releaseHosts: string | null }>(`SELECT releaseHosts FROM "grant" WHERE grantId = ?`, grantId).one().releaseHosts;
  const binding = { deployment: BASE.deployment, principal: BASE.principal, sessionRef: BASE.sessionRef };
  /** A once release grant on `hosts` (each grant its own digest, so redeems never cross). */
  let n = 0;
  const releaseGrant = (s: UserState, hosts: string[] | undefined, over: Partial<WriteGrantInput> = {}) =>
    grant(s, "once", { requestDigest: (++n).toString(16).padStart(64, "0"), release: { releaseRef: REL, windowMs: 600_000, ...(hosts === undefined ? {} : { hosts }) }, ...over });
  /** The release window end of a once `releaseGrant`: the `notAfter` the verify answers to the vault (cross-note B). */
  const windowEnd = (s: UserState, grantId: string) =>
    s.storage.sql.exec<{ r: number }>(`SELECT releaseNotAfter AS r FROM "grant" WHERE grantId = ?`, grantId).one().r;
  /** Marks a grant released at `at`, as `verifyForRelease` does. */
  const markReleased = (s: UserState, grantId: string, at: number) => s.storage.sql.exec(`UPDATE "grant" SET releasedAt = ? WHERE grantId = ?`, at, grantId);
  const refusedWith = (fn: () => unknown): unknown => {
    try {
      fn();
    } catch (e) {
      return e;
    }
    return undefined;
  };

  it("writeGrant stores the sorted release hosts", async () => {
    await inUserDo((s) => {
      const one = releaseGrant(s, ["mail.example.com"]);
      expect(hostsOf(s, one.grantId)).toBe('["mail.example.com"]');
      const set = releaseGrant(s, ["a.example.com", "b.example.com", "example.com"]);
      expect(JSON.parse(hostsOf(s, set.grantId)!)).toEqual(["a.example.com", "b.example.com", "example.com"]);
      // absent hosts store NULL: a plain grant, and a release grant written without them (a device approval)
      expect(hostsOf(s, grant(s, "once", { requestDigest: D3 }).grantId)).toBeNull();
      expect(hostsOf(s, releaseGrant(s, undefined).grantId)).toBeNull();
      const sixteen = Array.from({ length: 16 }, (_, i) => `h${i.toString().padStart(2, "0")}.example.com`);
      expect(JSON.parse(hostsOf(s, releaseGrant(s, sixteen).grantId)!)).toEqual(sixteen);
    });
  });

  it("writeGrant refuses unsorted, duplicate, empty or seventeen hosts", async () => {
    await inUserDo((s) => {
      const seventeen = Array.from({ length: 17 }, (_, i) => `h${i.toString().padStart(2, "0")}.example.com`);
      const bads: unknown[] = [
        [],
        ["b.example.com", "a.example.com"],
        ["a.example.com", "a.example.com"],
        [""],
        ["A.example.com"],
        ["example.com."],
        ["example.com:443"],
        ["a.example.com", 7],
        seventeen,
        "a.example.com",
        null,
        { 0: "a.example.com", length: 1 },
      ];
      for (const hosts of bads) {
        const thrown = refusedWith(() => releaseGrant(s, hosts as never));
        expect(isRefusal(thrown, "invalid_request"), JSON.stringify(hosts)).toBe(true);
      }
      expect(s.storage.sql.exec(`SELECT COUNT(*) AS n FROM "grant" WHERE releaseHosts IS NOT NULL`).one()).toEqual({ n: 0 });
    });
  });

  it("liveHostsOf counts a released, unrevoked grant until its release window end, past its own expiry", async () => {
    await inUserDo((s) => {
      const t0 = s.now();
      const g = releaseGrant(s, ["a.example.com", "b.example.com"]);
      markReleased(s, g.grantId, t0);
      const end = windowEnd(s, g.grantId);
      // a once grant's window (600 s) outlasts its own redeem/check life (300 s): the vault is told the window end
      expect(end).toBe(t0 + 600_000);
      expect(end).toBeGreaterThan(g.expiresAt);
      const live = liveHostsOf(s.storage.sql, binding, "none", t0 + 1);
      expect([...live.hosts].sort()).toEqual(["a.example.com", "b.example.com"]);
      expect(live.legacy).toBe(0);
      expect(live.earliestEndMs).toBe(end);
      // the grant being released is left out
      expect(liveHostsOf(s.storage.sql, binding, g.grantId, t0 + 1)).toEqual({ hosts: new Set(), legacy: 0 });
      // at and after its own expiry it still counts, until the window end; at the window end it does not
      expect(liveHostsOf(s.storage.sql, binding, "none", g.expiresAt).hosts.size).toBe(2);
      expect(liveHostsOf(s.storage.sql, binding, "none", end - 1).hosts.size).toBe(2);
      expect(liveHostsOf(s.storage.sql, binding, "none", end).hosts.size).toBe(0);
    });
  });

  it("liveHostsOf falls back to the grant's expiry for a released row without a release window end", async () => {
    await inUserDo((s) => {
      const t0 = s.now();
      const g = releaseGrant(s, ["a.example.com"]);
      markReleased(s, g.grantId, t0);
      s.storage.sql.exec(`UPDATE "grant" SET releaseNotAfter = NULL WHERE grantId = ?`, g.grantId);
      // a NULL window end never drops the row (SQLite's MAX would be NULL): it counts until its expiry
      expect(liveHostsOf(s.storage.sql, binding, "none", g.expiresAt - 1)).toEqual({ hosts: new Set(["a.example.com"]), legacy: 0, earliestEndMs: g.expiresAt });
      expect(liveHostsOf(s.storage.sql, binding, "none", g.expiresAt).hosts.size).toBe(0);
    });
  });

  it("liveHostsOf ignores an approved but unreleased grant", async () => {
    await inUserDo((s) => {
      const g = releaseGrant(s, ["a.example.com"]);
      redeem(s.storage, ask({ requestDigest: n.toString(16).padStart(64, "0") }), s.now());
      expect(s.storage.sql.exec<{ c: number | null }>(`SELECT consumedAt AS c FROM "grant" WHERE grantId = ?`, g.grantId).one().c).not.toBeNull();
      expect(liveHostsOf(s.storage.sql, binding, "none", s.now())).toEqual({ hosts: new Set(), legacy: 0 });
    });
  });

  it("liveHostsOf ignores a revoked grant", async () => {
    await inUserDo((s) => {
      const g = releaseGrant(s, ["a.example.com"]);
      markReleased(s, g.grantId, s.now());
      expect(revoke(s.storage, g.grantId, "user", s.now())).toBe(true);
      expect(liveHostsOf(s.storage.sql, binding, "none", s.now())).toEqual({ hosts: new Set(), legacy: 0 });
    });
  });

  it("liveHostsOf ignores a grant past its expiry, its release window end and the 15 s lease floor", async () => {
    await inUserDo((s) => {
      const t0 = s.now();
      const g = releaseGrant(s, ["a.example.com"]);
      markReleased(s, g.grantId, t0);
      const end = Math.max(g.expiresAt, windowEnd(s, g.grantId), t0 + LEASE_MS);
      expect(end).toBe(t0 + 600_000);
      expect(liveHostsOf(s.storage.sql, binding, "none", end - 1).hosts.size).toBe(1);
      expect(liveHostsOf(s.storage.sql, binding, "none", end)).toEqual({ hosts: new Set(), legacy: 0 });
      expect(liveHostsOf(s.storage.sql, binding, "none", end + 3_600_000)).toEqual({ hosts: new Set(), legacy: 0 });
    });
  });

  it("liveHostsOf counts a grant released just before its window end for 15 s", async () => {
    await inUserDo((s) => {
      const g = releaseGrant(s, ["a.example.com"]);
      // released inside the window, after the once grant's own expiry, 1 s before the window end
      const at = windowEnd(s, g.grantId) - 1_000;
      expect(at).toBeGreaterThan(g.expiresAt);
      markReleased(s, g.grantId, at);
      const live = liveHostsOf(s.storage.sql, binding, "none", at + LEASE_MS - 1);
      expect([...live.hosts]).toEqual(["a.example.com"]);
      expect(live.earliestEndMs).toBe(at + LEASE_MS);
      expect(liveHostsOf(s.storage.sql, binding, "none", at + LEASE_MS).hosts.size).toBe(0);
    });
  });

  it("liveHostsOf counts a NULL releaseHosts row as one legacy host", async () => {
    await inUserDo((s) => {
      const t0 = s.now();
      const legacy = releaseGrant(s, undefined);
      markReleased(s, legacy.grantId, t0);
      const other = releaseGrant(s, undefined);
      markReleased(s, other.grantId, t0);
      expect(liveHostsOf(s.storage.sql, binding, "none", t0)).toEqual({ hosts: new Set(), legacy: 2, earliestEndMs: windowEnd(s, legacy.grantId) });
      // a stored value that is not a readable host list counts as legacy too (fail closed)
      for (const bad of ["not json", "{}", "[]", "[1]", '["A.example.com"]', '"a.example.com"', "null"]) {
        s.storage.sql.exec(`UPDATE "grant" SET releaseHosts = ? WHERE grantId = ?`, bad, other.grantId);
        expect(liveHostsOf(s.storage.sql, binding, "none", t0), bad).toEqual({ hosts: new Set(), legacy: 2, earliestEndMs: windowEnd(s, legacy.grantId) });
      }
    });
  });

  it("liveHostsOf ignores grants on another sessionRef or deployment", async () => {
    await inUserDo((s) => {
      const t0 = s.now();
      for (const over of [{ sessionRef: "fedcba9876543210" }, { deployment: "pp-device" }, { principal: "other@example.com" }]) {
        const g = releaseGrant(s, ["a.example.com"], over);
        markReleased(s, g.grantId, t0);
      }
      expect(liveHostsOf(s.storage.sql, binding, "none", t0)).toEqual({ hosts: new Set(), legacy: 0 });
      expect(liveHostsOf(s.storage.sql, { ...binding, deployment: "pp-device" }, "none", t0).hosts.size).toBe(1);
    });
  });

  it("earliestEndMs is the smallest live lease end", async () => {
    await inUserDo((s, { clock }) => {
      const t0 = s.now();
      const early = releaseGrant(s, ["a.example.com"]);
      markReleased(s, early.grantId, t0);
      clock.set(t0 + 10_000);
      const late = releaseGrant(s, ["a.example.com", "b.example.com"]);
      markReleased(s, late.grantId, t0 + 10_000);
      const live = liveHostsOf(s.storage.sql, binding, "none", t0 + 10_000);
      expect([...live.hosts].sort()).toEqual(["a.example.com", "b.example.com"]);
      expect(live.earliestEndMs).toBe(windowEnd(s, early.grantId));
      expect(liveHostsOf(s.storage.sql, binding, early.grantId, t0 + 10_000).earliestEndMs).toBe(windowEnd(s, late.grantId));
    });
  });

  it("releaseHostsOf reads a stored host list, and null for NULL or anything unreadable", () => {
    expect(releaseHostsOf('["a.example.com","b.example.com"]')).toEqual(["a.example.com", "b.example.com"]);
    for (const bad of [null, "not json", "[]", '["b.example.com","a.example.com"]', '["a.example.com","a.example.com"]', "[1]", "{}", 7, JSON.stringify(Array.from({ length: 17 }, (_, i) => `h${i.toString().padStart(2, "0")}.example.com`))]) {
      expect(releaseHostsOf(bad as never), String(bad)).toBeNull();
    }
  });
});
