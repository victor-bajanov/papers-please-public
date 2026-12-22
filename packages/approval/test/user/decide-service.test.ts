// SPDX-License-Identifier: BUSL-1.1
/** The decision transition (§5.2, §5.12; G2, G4, C9, Y8, Y9). */
import type { Decision } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { getForOwner } from "../../src/user/approvals";
import { applyDecision, grantReleaseHostsOf, type ApplyDecisionInput } from "../../src/user/decide-service";
import { approvalsRpc, createApproval, type CreateApprovalInput } from "../../src/user/create-service";
import { check, listOwn, redeem } from "../../src/user/grants";
import { listHistory, outboxRows } from "../../src/user/history";
import { checkCreate } from "../../src/user/limits";
import { DEFAULT_POLICY } from "../../src/tenant/policy";
import { ref12, ref12Sync } from "../../src/util/lp";
import { waitForChange } from "../../src/user/waiters";
import { clock, DISPLAY, makeInput, newPending, PRINCIPAL, REQUEST_DIGEST, SESSION } from "./approval-fixtures";
import { inUserDo } from "./support";
import { approverRefOf } from "../../src/user/approver-ref";
import { releaseRefOf, verifyForRelease } from "../../src/user/release";
import {
  b64urlEncode,
  buildDeviceDisplay,
  deviceIdOf,
  displayDigestHex,
  PP_CAPABILITY,
  PP_DEPLOYMENT,
  PP_PROVIDER,
  PP_TARGET_KIND,
  releaseSetRefOf,
  requestDigestHex,
  sessionRefOf,
  SITE_TARGET_KIND,
  siteReleaseSetRefOf,
  validateBinding,
  type SiteReleaseEntry,
} from "@papers-please/contract";
import { scriptStateOf } from "../../src/device/binding-state";
import { createDeviceApproval } from "../../src/user/device-service";
import { insertDevice } from "../../src/user/devices";
import { APPROVER, enrolled, fakePush, recordingPort } from "./approval-fixtures";
import { isRefusal } from "../../src/util/errors";
import { countUsable } from "../../src/user/credentials";

const refusedWith = (fn: () => unknown): unknown => {
  try {
    fn();
  } catch (e) {
    return e;
  }
  return undefined;
};

const ACTOR = { issuer: "https://idp.example", subject: "alice-subject" };

function decision(s: { now(): number }, o: Omit<Partial<Decision>, "assurance"> & { assurance?: Partial<Decision["assurance"]> } = {}): Decision {
  return {
    outcome: o.outcome ?? "approved",
    actor: o.actor ?? ACTOR,
    assurance: { userVerified: true, authTime: Math.floor(s.now() / 1000), method: "passkey", ...(o.assurance ?? {}) },
    evidence: o.evidence ?? { credentialRef: "abcdefabcdef" },
  };
}

function input(s: { who: { userId: string }; now(): number }, approvalId: string, o: Partial<ApplyDecisionInput> = {}): ApplyDecisionInput {
  return { approvalId, decision: decision(s), actorUserId: s.who.userId, ...o };
}

const grantCount = (s: { storage: DurableObjectStorage }) => {
  try {
    return s.storage.sql.exec<{ n: number }>(`SELECT COUNT(*) AS n FROM "grant"`).one().n;
  } catch {
    return 0;
  }
};

describe("applyDecision", () => {
  it("approve writes a grant and history in one transaction", async () => {
    await inUserDo(
      async (s) => {
        const id = await newPending(s);
        const r = applyDecision(s, input(s, id));
        expect(r).toEqual({ ok: true, state: "approved", decidedAt: s.now(), grantId: expect.stringMatching(/^[A-Za-z0-9_-]{22}$/) });
        const rec = getForOwner(s, id)!;
        expect(rec.state).toBe("approved");
        expect(rec.decidedAt).toBe(s.now());
        expect(rec.decidedBy).toEqual({ ...ACTOR, credentialRef: "abcdefabcdef" });
        const grants = listOwn(s.storage, s.now());
        expect(grants).toHaveLength(1);
        expect(grants[0]).toMatchObject({ approvalId: id, mode: "once", sessionRef: SESSION, principal: PRINCIPAL, deployment: "gmail-test" });
        expect(s.storage.sql.exec<{ approvalRef: string }>(`SELECT approvalRef FROM "grant"`).one().approvalRef).toBe(await ref12(id));
        const h = listHistory(s, 10);
        expect(h[0]?.event).toBe("approval.approved");
        expect(outboxRows(s.storage.sql).at(-1)?.entry.event).toBe("approval.approved");
        // the grant redeems for the exact request
        const i = await makeInput();
        const ok = redeem(
          s.storage,
          { deployment: "gmail-test", principal: PRINCIPAL, sessionRef: SESSION, capability: i.request.capability, targetKey: rec.targetKey, requestDigest: REQUEST_DIGEST, displayDigest: await displayDigestHex(DISPLAY, i.request.action) },
          s.now(),
        );
        expect(ok.ok).toBe(true);
      },
      { clock: clock() },
    );
  });

  it("a reusable grant spec writes a reusable grant", async () => {
    await inUserDo(
      async (s) => {
        const id = await newPending(s, { grant: { reuseSeconds: 600 } });
        applyDecision(s, input(s, id));
        expect(listOwn(s.storage, s.now())[0]).toMatchObject({ mode: "reusable", expiresAt: s.now() + 600_000 });
      },
      { clock: clock() },
    );
  });

  it("sideEffects throwing leaves the record pending and no grant", async () => {
    await inUserDo(
      async (s) => {
        const id = await newPending(s);
        const histBefore = listHistory(s, 50).length;
        const r = applyDecision(
          s,
          input(s, id, {
            sideEffects: (sql) => {
              sql.exec("CREATE TABLE IF NOT EXISTS side_probe (x INTEGER)");
              sql.exec("INSERT INTO side_probe VALUES (1)");
              throw new Error("nonce already used");
            },
          }),
        );
        expect(r).toEqual({ ok: false, refused: "side_effects" });
        expect(getForOwner(s, id)?.state).toBe("pending");
        expect(grantCount(s)).toBe(0);
        expect(listHistory(s, 50)).toHaveLength(histBefore);
        // the side effect's own writes were rolled back too
        expect(s.storage.sql.exec(`SELECT name FROM sqlite_master WHERE name = 'side_probe'`).toArray()).toHaveLength(0);
        // and the approval can still be approved afterwards
        expect(applyDecision(s, input(s, id)).ok).toBe(true);
      },
      { clock: clock() },
    );
  });

  it("an exception after the side effects (grant write) rolls everything back (G2)", async () => {
    await inUserDo(
      async (s) => {
        const id = await newPending(s);
        // a grant row already holding this approvalId makes writeGrant fail (UNIQUE)
        let ran = false;
        const r = (() => {
          try {
            return applyDecision(
              s,
              input(s, id, {
                sideEffects: (sql) => {
                  ran = true;
                  // (the grant table exists: the alarm's deadline scan created it at create)
                  sql.exec(
                    `INSERT INTO "grant" (grantId, approvalId, deployment, principal, capability, targetKey, sessionRef, mode, createdAt, expiresAt)
                     VALUES ('x', ?, 'd', 'p', 'c', 't', 's', 'once', 0, 0)`,
                    id,
                  );
                },
              }),
            );
          } catch (e) {
            return e;
          }
        })();
        expect(ran).toBe(true);
        expect(r).toBeInstanceOf(Error);
        expect((r as Error).message).toBe("papers-please: unavailable");
        expect(getForOwner(s, id)?.state).toBe("pending");
        expect(grantCount(s)).toBe(0);
        expect(listHistory(s, 50).some((h) => h.event === "approval.approved")).toBe(false);
      },
      { clock: clock() },
    );
  });

  it("decline records denied and sets cool-down", async () => {
    await inUserDo(
      async (s) => {
        const id = await newPending(s);
        const r = applyDecision(s, input(s, id, { decision: decision(s, { outcome: "denied", assurance: { method: "session", userVerified: false } }) }));
        expect(r).toEqual({ ok: true, state: "denied", decidedAt: s.now(), grantId: null });
        expect(getForOwner(s, id)?.state).toBe("denied");
        expect(grantCount(s)).toBe(0);
        const rec = getForOwner(s, id)!;
        const c = checkCreate(s.storage, { deployment: "gmail-test", sessionRef: SESSION, capability: rec.capability, targetKey: rec.targetKey, openApprovals: 0 }, DEFAULT_POLICY.limits, s.now());
        expect(c).toEqual({ ok: false, status: "cooling_down", retryAfterSeconds: 600 });
        expect(listHistory(s, 5)[0]?.event).toBe("approval.denied");
      },
      { clock: clock() },
    );
  });

  it("actor not the approver -> refused, no grant (C9)", async () => {
    await inUserDo(
      async (s) => {
        const id = await newPending(s);
        for (const actorUserId of ["BBBBBBBBBBBBBBBBBBBBBB", "", "not-an-id"]) {
          expect(applyDecision(s, input(s, id, { actorUserId }))).toEqual({ ok: false, refused: "actor" });
        }
        // a denial by someone else is refused too
        expect(applyDecision(s, input(s, id, { actorUserId: "BBBBBBBBBBBBBBBBBBBBBB", decision: decision(s, { outcome: "denied" }) }))).toEqual({
          ok: false,
          refused: "actor",
        });
        expect(getForOwner(s, id)?.state).toBe("pending");
        expect(grantCount(s)).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("an object whose who differs from the record's approver refuses", async () => {
    await inUserDo(
      async (s) => {
        const id = await newPending(s);
        s.storage.sql.exec("UPDATE approval SET approverUserId = 'CCCCCCCCCCCCCCCCCCCCCC'");
        expect(applyDecision(s, input(s, id))).toEqual({ ok: false, refused: "actor" });
        expect(applyDecision(s, input(s, id, { actorUserId: "CCCCCCCCCCCCCCCCCCCCCC" }))).toEqual({ ok: false, refused: "actor" });
        expect(grantCount(s)).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("T2 with userVerified false -> refused", async () => {
    await inUserDo(
      async (s) => {
        const id = await newPending(s, { tier: 2 });
        for (const a of [{ userVerified: false }, { method: "session" }, { method: "ciba" }, { userVerified: "yes" as never }]) {
          expect(applyDecision(s, input(s, id, { decision: decision(s, { assurance: a }) })), JSON.stringify(a)).toEqual({ ok: false, refused: "assurance" });
        }
        expect(getForOwner(s, id)?.state).toBe("pending");
        expect(grantCount(s)).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("T2 needs an integer authTime in seconds from the last two minutes (S2)", async () => {
    await inUserDo(
      async (s) => {
        const id = await newPending(s, { tier: 2 });
        const nowS = Math.floor(s.now() / 1000);
        for (const authTime of [0, s.now(), s.now() / 1000 + 0.5, nowS - 121, nowS + 61, Number.NaN]) {
          expect(applyDecision(s, input(s, id, { decision: decision(s, { assurance: { authTime } }) })), String(authTime)).toEqual({ ok: false, refused: "assurance" });
        }
        expect(grantCount(s)).toBe(0);
        expect(applyDecision(s, input(s, id, { decision: decision(s, { assurance: { authTime: nowS - 120 } }) })).ok).toBe(true);
      },
      { clock: clock() },
    );
  });

  it("actor and shape are checked before the state: a non-approver learns nothing and expires nothing (N1)", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        const decided = await newPending(s);
        applyDecision(s, input(s, decided, { decision: decision(s, { outcome: "denied" }) }));
        expect(applyDecision(s, input(s, decided, { actorUserId: "BBBBBBBBBBBBBBBBBBBBBB" }))).toEqual({ ok: false, refused: "actor" });
        const due = await newPending(s, { ttlSeconds: 30, targetValue: "m2" });
        c.advance(30_000);
        expect(applyDecision(s, input(s, due, { decision: 42 as unknown as Decision }))).toEqual({ ok: false, refused: "malformed" });
        expect(applyDecision(s, input(s, due, { actorUserId: "BBBBBBBBBBBBBBBBBBBBBB" }))).toEqual({ ok: false, refused: "actor" });
        expect(s.storage.sql.exec<{ state: string }>("SELECT state FROM approval WHERE approvalId = ?", due).one().state).toBe("pending");
      },
      { clock: c },
    );
  });

  it("sideEffects receive the locked record being decided (S1)", async () => {
    await inUserDo(
      async (s) => {
        const a = await newPending(s);
        const b = await newPending(s, { targetValue: "m2" });
        let seen: string | undefined;
        applyDecision(
          s,
          input(s, b, {
            sideEffects: (_sql, rec) => {
              seen = rec.approvalId;
              if (rec.approvalId !== a) throw new Error("decision was made for A");
            },
          }),
        );
        expect(seen).toBe(b);
        expect(getForOwner(s, b)?.state).toBe("pending");
        expect(grantCount(s)).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("T1 rests on the verified session: any past authTime is accepted, a malformed or future one is refused", async () => {
    await inUserDo(
      async (s) => {
        const id = await newPending(s, { tier: 1 });
        const nowS = Math.floor(s.now() / 1000);
        const refused = [nowS + 3600, Number.NaN, -1, 1.5, "1"];
        for (const authTime of refused) {
          expect(applyDecision(s, input(s, id, { decision: decision(s, { assurance: { method: "session", userVerified: false, authTime } as never }) })), String(authTime)).toEqual({
            ok: false,
            refused: "assurance",
          });
        }
        expect(applyDecision(s, input(s, id, { decision: decision(s, { assurance: { method: "magic", authTime: nowS } }) }))).toEqual({ ok: false, refused: "assurance" });
        expect(grantCount(s)).toBe(0);
        // Access re-issues the app token silently, so iat is token issue time, not sign-in time (D25):
        // a token 13 h old that the adapter verified (signature, aud, exp) is a live session.
        const ok = applyDecision(s, input(s, id, { decision: decision(s, { assurance: { method: "session", userVerified: false, authTime: nowS - 13 * 3600 } }) }));
        expect(ok.ok).toBe(true);
      },
      { clock: clock() },
    );
  });

  it("malformed decisions are refused", async () => {
    await inUserDo(
      async (s) => {
        const id = await newPending(s);
        const bad: unknown[] = [
          null,
          { ...decision(s), outcome: "maybe" },
          { ...decision(s), actor: { issuer: "", subject: "x" } },
          { ...decision(s), actor: { issuer: "i", subject: "s".repeat(600) } },
          { ...decision(s), actor: null },
          { ...decision(s), assurance: null },
          { ...decision(s), actor: { issuer: "https://idp.example", subject: "alice \ud800" } },
          { ...decision(s), actor: { issuer: "\udc00", subject: "alice" } },
        ];
        for (const d of bad) expect(applyDecision(s, input(s, id, { decision: d as Decision })), JSON.stringify(d)).toEqual({ ok: false, refused: "malformed" });
        expect(applyDecision(s, input(s, "AAAAAAAAAAAAAAAAAAAAAB"))).toEqual({ ok: false, refused: "not_found" });
        expect(getForOwner(s, id)?.state).toBe("pending");
      },
      { clock: clock() },
    );
  });

  it("approve after expiresAt is refused even when the alarm has not fired (Y8)", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        const id = await newPending(s, { ttlSeconds: 60 });
        c.advance(60_000);
        let ran = false;
        const r = applyDecision(s, input(s, id, { sideEffects: () => void (ran = true) }));
        expect(r).toEqual({ ok: false, conflict: { state: "expired", decidedAt: c.now() } });
        expect(ran).toBe(false);
        expect(grantCount(s)).toBe(0);
        expect(getForOwner(s, id)?.state).toBe("expired");
      },
      { clock: c },
    );
  });

  it("second decision -> conflict with the first's state and time (Y9)", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        const id = await newPending(s);
        const first = applyDecision(s, input(s, id, { decision: decision(s, { outcome: "denied" }) }));
        expect(first.ok).toBe(true);
        const decidedAt = c.now();
        c.advance(5000);
        let ran = false;
        const second = applyDecision(s, input(s, id, { sideEffects: () => void (ran = true) }));
        expect(second).toEqual({ ok: false, conflict: { state: "denied", decidedAt } });
        expect(ran).toBe(false);
        expect(grantCount(s)).toBe(0);
      },
      { clock: c },
    );
  });

  it("concurrent approve and decline: exactly one terminal state", async () => {
    await inUserDo(
      async (s) => {
        const id = await newPending(s);
        const results = await Promise.all([
          Promise.resolve().then(() => applyDecision(s, input(s, id))),
          Promise.resolve().then(() => applyDecision(s, input(s, id, { decision: decision(s, { outcome: "denied" }) }))),
          Promise.resolve().then(() => applyDecision(s, input(s, id))),
        ]);
        expect(results.filter((r) => r.ok)).toHaveLength(1);
        const conflicts = results.filter((r) => !r.ok && "conflict" in r);
        expect(conflicts).toHaveLength(2);
        const final = getForOwner(s, id)!.state;
        for (const r of conflicts) expect((r as { conflict: { state: string } }).conflict.state).toBe(final);
        expect(grantCount(s)).toBe(final === "approved" ? 1 : 0);
      },
      { clock: clock() },
    );
  });

  it("a decision wakes a waiter", async () => {
    await inUserDo(
      async (s) => {
        const id = await newPending(s);
        const w = waitForChange(s, id, 20_000);
        applyDecision(s, input(s, id));
        expect(await w).toBe("changed");
      },
      { clock: clock() },
    );
  });
});

describe("grants and their approvals (fix round 3)", () => {
  const orphans = (s: { storage: DurableObjectStorage }) =>
    s.storage.sql.exec(`SELECT g.grantId FROM "grant" g LEFT JOIN approval a ON a.approvalId = g.approvalId WHERE a.approvalId IS NULL`).toArray();

  it("every grant minted by a decision has its approval row, written in the same transaction", async () => {
    await inUserDo(
      async (s) => {
        for (let i = 0; i < 3; i++) {
          const id = await newPending(s, { targetValue: `m${i}` });
          const r = applyDecision(s, input(s, id));
          expect(r.ok).toBe(true);
          const g = s.storage.sql.exec<{ approvalId: string }>(`SELECT approvalId FROM "grant" WHERE grantId = ?`, (r as { grantId: string }).grantId).one();
          expect(g.approvalId).toBe(id);
          expect(getForOwner(s, id)?.state).toBe("approved");
        }
        expect(orphans(s)).toEqual([]);
      },
      { clock: clock() },
    );
  });

  it("a rolled-back decide leaves neither a grant nor a decided approval", async () => {
    await inUserDo(
      async (s) => {
        const id = await newPending(s);
        expect(() =>
          s.storage.transactionSync(() => {
            expect(applyDecision(s, input(s, id)).ok).toBe(true);
            throw new Error("outer abort");
          }),
        ).toThrow("outer abort");
        expect(grantCount(s)).toBe(0);
        expect(getForOwner(s, id)?.state).toBe("pending");
        expect(orphans(s)).toEqual([]);
      },
      { clock: clock() },
    );
  });
});

describe("applyDecision: release grants (P3-02, Q29, Q30)", () => {
  const RELEASE = { ref: "ppdevitem00000000000000001", version: "7" };
  const grantRow = (s: { storage: DurableObjectStorage }, approvalId: string) =>
    s.storage.sql
      .exec<{ grantId: string; mode: string; releaseRef: string | null; createdAt: number; expiresAt: number; releasedAt: number | null }>(
        `SELECT grantId, mode, releaseRef, createdAt, expiresAt, releasedAt FROM "grant" WHERE approvalId = ?`,
        approvalId,
      )
      .toArray();

  it("approving a release approval writes grant.releaseRef, the 5-minute expiry and the separate window end (CR#1)", async () => {
    await inUserDo(
      async (s, { clock: c }) => {
        const id = await newPending(s, { release: RELEASE, releaseWindowSeconds: 600 });
        c.advance(5_000);
        const r = applyDecision(s, input(s, id));
        expect(r).toMatchObject({ ok: true, state: "approved" });
        const releaseRef = await releaseRefOf(RELEASE.ref, RELEASE.version);
        const rows = grantRow(s, id);
        expect(rows).toEqual([{ grantId: (r as { grantId: string }).grantId, mode: "once", releaseRef, createdAt: s.now(), expiresAt: s.now() + 300_000, releasedAt: null }]);
        expect(s.storage.sql.exec<{ releaseNotAfter: number }>('SELECT releaseNotAfter FROM "grant" WHERE grantId = ?', rows[0]!.grantId).one().releaseNotAfter).toBe(
          s.now() + 600_000,
        );
        // the grant verifies for that entry once redeemed (end to end in the object)
        const rec = getForOwner(s, id)!;
        const i = await makeInput();
        const binding = { deployment: "gmail-test", principal: PRINCIPAL, sessionRef: SESSION, capability: i.request.capability, targetKey: rec.targetKey };
        expect(redeem(s.storage, { ...binding, requestDigest: REQUEST_DIGEST, displayDigest: await displayDigestHex(DISPLAY, i.request.action) }, s.now()).ok).toBe(true);
        const v = await verifyForRelease(s.storage, { ...binding, grantId: rows[0]!.grantId, releaseRef, approverRef: await approverRefOf(s.who.tenant, s.who.userId), verifier: "vault-test", liveHostsCap: 5 }, s.now(), await approverRefOf(s.who.tenant, s.who.userId));
        expect(v).toEqual({ ok: true, leaseSeconds: 15, expiresAt: new Date(s.now() + 600_000).toISOString() });
        // a plain approval still gets a plain 5-minute grant
        const plain = await newPending(s, { sessionRef: "fedcba9876543210" });
        applyDecision(s, input(s, plain));
        expect(grantRow(s, plain)).toMatchObject([{ mode: "once", releaseRef: null, expiresAt: s.now() + 300_000 }]);
        // a reusable release approval keeps its reuse expiry and carries the ref
        const reuse = await newPending(s, { sessionRef: "00000000000000aa", release: RELEASE, grant: { reuseSeconds: 3600 } });
        applyDecision(s, input(s, reuse));
        expect(grantRow(s, reuse)).toMatchObject([{ mode: "reusable", releaseRef, expiresAt: s.now() + 3_600_000 }]);
      },
      { clock: clock() },
    );
  });

  it("a release approval with a half-set binding is not decided as a plain one: unavailable, no grant, still pending (Mythos P317 L1)", async () => {
    for (const col of ["releaseRef", "releaseWindowMs"] as const) {
      await inUserDo(
        async (s) => {
          const id = await newPending(s, { release: RELEASE });
          s.storage.sql.exec(`UPDATE approval SET ${col} = NULL WHERE approvalId = ?`, id);
          expect(isRefusal(refusedWith(() => applyDecision(s, input(s, id))), "unavailable"), col).toBe(true);
          expect(grantRow(s, id), col).toEqual([]);
          expect(s.storage.sql.exec<{ state: string }>("SELECT state FROM approval WHERE approvalId = ?", id).one().state, col).toBe("pending");
        },
        { clock: clock() },
      );
    }
  });

  it("a release grant whose approval is recorded below tier 2 (minted before P3-16) does not verify; nothing is marked (Mythos final L1)", async () => {
    await inUserDo(
      async (s) => {
        const releaseRef = await releaseRefOf(RELEASE.ref, RELEASE.version);
        const pin = await approverRefOf(s.who.tenant, s.who.userId);
        const i = await makeInput();
        const mint = async (sessionRef: string) => {
          const id = await newPending(s, { sessionRef, release: RELEASE, grant: { reuseSeconds: 3600 } });
          const r = applyDecision(s, input(s, id));
          expect(r.ok).toBe(true);
          const rec = getForOwner(s, id)!;
          const binding = { deployment: "gmail-test", principal: PRINCIPAL, sessionRef, capability: i.request.capability, targetKey: rec.targetKey };
          return { id, grantId: (r as { grantId: string }).grantId, binding };
        };
        // a legacy row: the approval was created at tier 1 before the floor existed (the probe's session-tap grant)
        const legacy = await mint("00000000000000a1");
        s.storage.sql.exec("UPDATE approval SET tier = 1 WHERE approvalId = ?", legacy.id);
        const v = await verifyForRelease(s.storage, { ...legacy.binding, grantId: legacy.grantId, releaseRef, approverRef: pin, verifier: "vault-test", liveHostsCap: 5 }, s.now(), pin);
        expect(v).toEqual({ ok: false });
        expect(grantRow(s, legacy.id)[0]!.releasedAt).toBeNull();
        // the tier-2 grant beside it verifies
        const t2 = await mint("00000000000000a2");
        const ok = await verifyForRelease(s.storage, { ...t2.binding, grantId: t2.grantId, releaseRef, approverRef: pin, verifier: "vault-test", liveHostsCap: 5 }, s.now(), pin);
        expect(ok.ok).toBe(true);
      },
      { clock: clock() },
    );
  });

  it("a tenant onceGrantSeconds of 120 mints once grants expiring at approval + 120 s; the release window end is unchanged (item 107)", async () => {
    await inUserDo(
      async (s, { clock: c }) => {
        const plain = await newPending(s, { onceGrantSeconds: 120 });
        c.advance(5_000);
        applyDecision(s, input(s, plain));
        expect(grantRow(s, plain)).toMatchObject([{ mode: "once", releaseRef: null, createdAt: s.now(), expiresAt: s.now() + 120_000 }]);
        const rel = await newPending(s, { sessionRef: "fedcba9876543210", release: RELEASE, releaseWindowSeconds: 600, onceGrantSeconds: 120 });
        applyDecision(s, input(s, rel));
        const rows = grantRow(s, rel);
        expect(rows).toMatchObject([{ mode: "once", expiresAt: s.now() + 120_000 }]);
        expect(s.storage.sql.exec<{ releaseNotAfter: number }>('SELECT releaseNotAfter FROM "grant" WHERE grantId = ?', rows[0]!.grantId).one().releaseNotAfter).toBe(
          s.now() + 600_000,
        );
        // a reusable grant ignores it
        const reuse = await newPending(s, { sessionRef: "00000000000000aa", grant: { reuseSeconds: 3600 }, onceGrantSeconds: 120 });
        applyDecision(s, input(s, reuse));
        expect(grantRow(s, reuse)).toMatchObject([{ mode: "reusable", expiresAt: s.now() + 3_600_000 }]);
      },
      { clock: clock() },
    );
  });

  it("an approval stored before item 107 (no onceGrantSeconds in its snapshot) gets the 300 s default", async () => {
    await inUserDo(
      async (s) => {
        const id = await newPending(s, { onceGrantSeconds: 120 });
        s.storage.sql.exec("UPDATE approval SET policy = json_remove(policy, '$.onceGrantSeconds') WHERE approvalId = ?", id);
        expect(getForOwner(s, id)!.policy.onceGrantSeconds).toBeUndefined();
        applyDecision(s, input(s, id));
        expect(grantRow(s, id)).toMatchObject([{ mode: "once", expiresAt: s.now() + 300_000 }]);
      },
      { clock: clock() },
    );
  });

  it("a legacy approval (no snapshot onceGrantSeconds) with a release window under 300 s gets min(300 s, window): checkGrant is never valid after the window (Mythos P315 L3)", async () => {
    await inUserDo(
      async (s, { clock: c }) => {
        const id = await newPending(s, { release: RELEASE, releaseWindowSeconds: 120, onceGrantSeconds: 120 });
        s.storage.sql.exec("UPDATE approval SET policy = json_remove(policy, '$.onceGrantSeconds') WHERE approvalId = ?", id);
        const t = s.now();
        const r = applyDecision(s, input(s, id)) as { grantId: string };
        expect(grantRow(s, id)).toMatchObject([{ mode: "once", expiresAt: t + 120_000 }]);
        const rec = getForOwner(s, id)!;
        const i = await makeInput();
        const binding = { deployment: "gmail-test", principal: PRINCIPAL, sessionRef: SESSION, capability: i.request.capability, targetKey: rec.targetKey };
        expect(redeem(s.storage, { ...binding, requestDigest: REQUEST_DIGEST, displayDigest: await displayDigestHex(DISPLAY, i.request.action) }, s.now()).ok).toBe(true);
        const who = { deployment: binding.deployment, principal: binding.principal, sessionRef: binding.sessionRef, grantId: r.grantId };
        c.set(t + 120_000 - 1);
        expect(check(s.storage, who, s.now()).valid).toBe(true);
        c.set(t + 120_000);
        expect(check(s.storage, who, s.now()).valid).toBe(false);
      },
      { clock: clock() },
    );
  });

  it("the owner's view of a legacy release approval with a window under 300 s shows the life the grant gets, min(300 s, window) (simplify A1)", async () => {
    await inUserDo(
      async (s) => {
        const id = await newPending(s, { release: RELEASE, releaseWindowSeconds: 120, onceGrantSeconds: 120 });
        s.storage.sql.exec("UPDATE approval SET policy = json_remove(policy, '$.onceGrantSeconds') WHERE approvalId = ?", id);
        const rpc = approvalsRpc(s);
        expect((await rpc.viewApproval(id))!.onceGrantSeconds).toBe(120);
        expect((await rpc.listPending()).find((a) => a.approvalId === id)!.onceGrantSeconds).toBe(120);
        const plain = await newPending(s, { sessionRef: "00000000000000ab", onceGrantSeconds: 120 });
        s.storage.sql.exec("UPDATE approval SET policy = json_remove(policy, '$.onceGrantSeconds') WHERE approvalId = ?", plain);
        expect((await rpc.viewApproval(plain))!.onceGrantSeconds).toBe(300);
      },
      { clock: clock() },
    );
  });

  it("a malformed snapshot onceGrantSeconds (null, string, float, out of bounds) fails the approval closed: no grant, still pending (Mythos P315 I2)", async () => {
    for (const bad of [null, "120", 120.5, 30, 901]) {
      await inUserDo(
        async (s) => {
          const id = await newPending(s);
          s.storage.sql.exec("UPDATE approval SET policy = json_set(policy, '$.onceGrantSeconds', json(?)) WHERE approvalId = ?", JSON.stringify(bad), id);
          expect(() => applyDecision(s, input(s, id)), JSON.stringify(bad)).toThrow("papers-please: unavailable");
          expect(getForOwner(s, id)!.state).toBe("pending");
          expect(grantCount(s)).toBe(0);
        },
        { clock: clock() },
      );
    }
  });

  it("declining writes no grant", async () => {
    await inUserDo(
      async (s) => {
        const id = await newPending(s, { release: RELEASE });
        const r = applyDecision(s, input(s, id, { decision: decision(s, { outcome: "denied" }) }));
        expect(r).toMatchObject({ ok: true, state: "denied", grantId: null });
        expect(grantCount(s)).toBe(0);
      },
      { clock: clock() },
    );
  });
});

// ---------------------------------------------------------------------------
// P4B-09: the decide path is unchanged; a device approval's grant carries its set's releaseRef and window end

describe("applyDecision: device approvals (P4B-09, D8, D26)", () => {
  it("a device approval's grant gets the set's releaseRef, the once life and releaseNotAfter; the old verifyForRelease path cannot release it", async () => {
    await inUserDo(
      async (s, { clock: c }) => {
        await enrolled(s);
        const kp = async () => {
          const k = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
          return new Uint8Array((await crypto.subtle.exportKey("raw", k.publicKey)) as ArrayBuffer);
        };
        const point = await kp();
        const deviceId = await deviceIdOf(point);
        const ins = insertDevice(s, { deviceId, publicKey: b64urlEncode(point), name: "laptop", assurance: "tpm", platform: "macos", assertionRef: "Y3JlZC0x", expiryDays: null, allowedRefs: ["*"] });
        expect(ins.ok).toBe(true);
        const env = [{ name: "TOKEN", ref: "cf-prod", field: "credential" }];
        const raw = { deviceId, recipientKey: b64urlEncode(await kp()), cwd: "/w", program: "/usr/bin/wrangler", argv: ["wrangler", "deploy"], env, passEnv: [], context: [] };
        const v = validateBinding(structuredClone(raw));
        if (!v.ok) throw new Error(v.code);
        const policy = { ...structuredClone(DEFAULT_POLICY), version: 1 };
        const created = await createDeviceApproval(
          s,
          {
            verified: { keyid: deviceId, nonce: b64urlEncode(crypto.getRandomValues(new Uint8Array(16))), created: Math.floor(s.now() / 1000) },
            body: { binding: raw, requestDigest: await requestDigestHex(v.binding) },
            tenant: { slug: "acme", host: "approve-acme.example.test" },
            policy,
            approver: APPROVER,
            approverStale: false,
          },
          { fetch: fakePush().fetch, auditPort: recordingPort() },
        );
        if (!("status" in created) || created.status !== "pending") throw new Error(JSON.stringify(created));
        c.advance(5_000);
        const r = applyDecision(s, input(s, created.approvalId), { auditPort: recordingPort() });
        expect(r).toMatchObject({ ok: true, state: "approved" });
        const g = s.storage.sql
          .exec<{ releaseRef: string; releaseNotAfter: number; expiresAt: number; mode: string; deployment: string; principal: string; consumedAt: number | null }>(
            'SELECT releaseRef, releaseNotAfter, expiresAt, mode, deployment, principal, consumedAt FROM "grant" WHERE approvalId = ?',
            created.approvalId,
          )
          .one();
        expect(g).toStrictEqual({
          releaseRef: await releaseSetRefOf(env),
          releaseNotAfter: s.now() + 600_000,
          expiresAt: s.now() + 300_000,
          mode: "once",
          deployment: "pp-device",
          principal: deviceId,
          consumedAt: null,
        });
        // a device approval writes no release hosts: its grant is never counted towards the provider cap (RS14, invariant 7)
        expect(s.storage.sql.exec<{ releaseHosts: string | null }>('SELECT releaseHosts FROM "grant" WHERE approvalId = ?', created.approvalId).one().releaseHosts).toBeNull();
        // the old path, presented every stored field of the device grant, refuses it and marks nothing
        const row = s.storage.sql
          .exec<{ grantId: string; sessionRef: string; capability: string; targetKey: string }>('SELECT grantId, sessionRef, capability, targetKey FROM "grant" WHERE approvalId = ?', created.approvalId)
          .one();
        const pin = await approverRefOf(s.who.tenant, s.who.userId);
        const old = await verifyForRelease(
          s.storage,
          { verifier: "vault-test", deployment: "pp-device", principal: deviceId, sessionRef: row.sessionRef, grantId: row.grantId, capability: row.capability, targetKey: row.targetKey, releaseRef: g.releaseRef, approverRef: pin, liveHostsCap: 5 },
          s.now(),
          pin,
        );
        expect(old.ok).toBe(false);
        expect(s.storage.sql.exec<{ consumedAt: number | null; releasedAt: number | null }>('SELECT consumedAt, releasedAt FROM "grant" WHERE approvalId = ?', created.approvalId).one()).toStrictEqual({
          consumedAt: null,
          releasedAt: null,
        });
      },
      { clock: clock() },
    );
  });
});

describe("applyDecision: release hosts (RS-08, RS14)", () => {
  const SITE = "example.com";
  const ENTRIES: SiteReleaseEntry[] = [
    { host: "example.com", ref: "ppdevitem00000000000000001" },
    { host: "login.example.com", ref: "ppdevitem00000000000000002", version: "3" },
    { host: "www.example.com", ref: "ppdevitem00000000000000003" },
  ];
  const grantOf = (s: { storage: DurableObjectStorage }, approvalId: string) =>
    s.storage.sql
      .exec<{ mode: string; releaseRef: string | null; releaseHosts: string | null; createdAt: number; expiresAt: number; releaseNotAfter: number | null }>(
        'SELECT mode, releaseRef, releaseHosts, createdAt, expiresAt, releaseNotAfter FROM "grant" WHERE approvalId = ?',
        approvalId,
      )
      .one();
  /** A pending approval of `i`, as `newPending` makes one. */
  async function pendingOf(s: Parameters<typeof createApproval>[0], i: CreateApprovalInput): Promise<string> {
    if (countUsable(s) === 0) await enrolled(s);
    const r = await createApproval(s, i, { fetch: fakePush().fetch, auditPort: recordingPort() });
    if (r.status !== "pending") throw new Error(`expected pending, got ${r.status}`);
    return r.approvalId;
  }
  async function withTarget(target: { kind: string; value: string }, o: Parameters<typeof makeInput>[0] = {}): Promise<CreateApprovalInput> {
    const i = await makeInput(o);
    return { ...i, request: { ...i.request, target } };
  }

  it("approving a set writes a once grant with the set ref and the entry hosts", async () => {
    await inUserDo(
      async (s, { clock: c }) => {
        const base = await makeInput({ releaseWindowSeconds: 600 });
        const id = await pendingOf(s, {
          ...base,
          request: { ...base.request, target: { kind: SITE_TARGET_KIND, value: SITE }, display: { headline: "Sign in", facts: {}, items: ENTRIES.map((e) => e.host) }, releases: ENTRIES },
        });
        c.advance(5_000);
        expect(applyDecision(s, input(s, id))).toMatchObject({ ok: true, state: "approved" });
        expect(grantOf(s, id)).toEqual({
          mode: "once",
          releaseRef: await siteReleaseSetRefOf(SITE, ENTRIES),
          releaseHosts: JSON.stringify(ENTRIES.map((e) => e.host)),
          createdAt: s.now(),
          expiresAt: s.now() + 300_000,
          releaseNotAfter: s.now() + 600_000,
        });
      },
      { clock: clock() },
    );
  });

  it("approving a single release writes the target host as its release hosts", async () => {
    await inUserDo(
      async (s) => {
        const id = await pendingOf(s, await withTarget({ kind: "host", value: "mail.example.com" }, { release: { ref: "ppdevitem00000000000000001" } }));
        expect(applyDecision(s, input(s, id))).toMatchObject({ ok: true, state: "approved" });
        expect(grantOf(s, id)).toMatchObject({ releaseRef: await releaseRefOf("ppdevitem00000000000000001", undefined), releaseHosts: JSON.stringify(["mail.example.com"]) });
      },
      { clock: clock() },
    );
  });

  it("a single release whose host target is not normaliseHost-stable is still approved, with no release hosts (one legacy host, fail closed)", async () => {
    await inUserDo(
      async (s) => {
        for (const [i, value] of ["Mail.Example.com", "mail.example.com.", "mail.example.com:443", "bücher.example"].entries()) {
          const id = await pendingOf(s, await withTarget({ kind: "host", value }, { release: { ref: "ppdevitem00000000000000001" }, sessionRef: `${i}`.repeat(16) }));
          expect(applyDecision(s, input(s, id)), value).toMatchObject({ ok: true, state: "approved" });
          expect(grantOf(s, id), value).toMatchObject({ mode: "once", releaseHosts: null });
          expect(grantOf(s, id).releaseRef, value).not.toBeNull();
        }
      },
      { clock: clock() },
    );
  });

  it("a site approval whose stored entries are missing is not approved: no grant, still pending (rev-rs08 F2)", async () => {
    await inUserDo(
      async (s) => {
        const base = await makeInput();
        const id = await pendingOf(s, {
          ...base,
          request: { ...base.request, target: { kind: SITE_TARGET_KIND, value: SITE }, display: { headline: "Sign in", facts: {}, items: ENTRIES.map((e) => e.host) }, releases: ENTRIES },
        });
        s.storage.sql.exec("UPDATE approval SET siteEntries = NULL WHERE approvalId = ?", id);
        expect(isRefusal(refusedWith(() => applyDecision(s, input(s, id))), "unavailable")).toBe(true);
        expect(grantCount(s)).toBe(0);
        // the row is still pending; reading it as an approval fails closed too (CR-PP 5)
        expect(s.storage.sql.exec<{ state: string }>("SELECT state FROM approval WHERE approvalId = ?", id).one().state).toBe("pending");
        expect(isRefusal(refusedWith(() => getForOwner(s, id)), "unavailable")).toBe(true);
        // the rule itself: a site release with no entries, or an empty list, never gets a grant that counts as one host
        const rec = { release: { releaseRef: "a".repeat(64), windowMs: 600_000 }, targetKind: SITE_TARGET_KIND, targetValue: SITE };
        for (const siteEntries of [undefined, []]) {
          expect(isRefusal(refusedWith(() => grantReleaseHostsOf(siteEntries === undefined ? rec : { ...rec, siteEntries })), "unavailable"), JSON.stringify(siteEntries)).toBe(true);
        }
      },
      { clock: clock() },
    );
  });

  it("a release on another target kind, and an approval without a release, write no release hosts", async () => {
    await inUserDo(
      async (s) => {
        const msg = await pendingOf(s, await makeInput({ release: { ref: "ppdevitem00000000000000001" } }));
        applyDecision(s, input(s, msg));
        expect(grantOf(s, msg)).toMatchObject({ releaseHosts: null });
        expect(grantOf(s, msg).releaseRef).not.toBeNull();
        const plainHost = await pendingOf(s, await withTarget({ kind: "host", value: "mail.example.com" }, { sessionRef: "fedcba9876543210" }));
        applyDecision(s, input(s, plainHost));
        expect(grantOf(s, plainHost)).toMatchObject({ releaseRef: null, releaseHosts: null });
      },
      { clock: clock() },
    );
  });
});

// NM10: a human decision of an unmasked device request carries the fixed flag on its rows
describe("applyDecision: pp run --no-masking (NM10)", () => {
  /** A create input as createDeviceApproval builds it (after its policy check), for a fresh seeded device. */
  async function deviceCreate(s: Parameters<typeof insertDevice>[0], masking?: "off"): Promise<CreateApprovalInput> {
    const kp = async () => {
      const k = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
      return new Uint8Array((await crypto.subtle.exportKey("raw", k.publicKey)) as ArrayBuffer);
    };
    const point = await kp();
    const deviceId = await deviceIdOf(point);
    const ins = insertDevice(s, { deviceId, publicKey: b64urlEncode(point), name: "laptop", assurance: "tpm", platform: "macos", assertionRef: "Y3JlZC0x", expiryDays: null, allowedRefs: ["*"] });
    if (!ins.ok) throw new Error(ins.code);
    const recipientKey = b64urlEncode(await kp());
    const v = validateBinding({
      deviceId,
      recipientKey,
      cwd: "/w",
      program: "/usr/bin/gh",
      argv: ["gh", "auth", "token"],
      env: [{ name: "GH_TOKEN", ref: "gh-ro", field: "token" }],
      passEnv: [],
      context: [],
      ...(masking !== undefined ? { masking } : {}),
    });
    if (!v.ok) throw new Error(v.code);
    const shown = await buildDeviceDisplay(v.binding, { name: "laptop", assurance: "tpm" });
    if (!shown.ok) throw new Error(shown.code);
    const requestDigest = await requestDigestHex(v.binding);
    const sessionRef = await sessionRefOf(deviceId, recipientKey);
    const base = await makeInput();
    return {
      ...base,
      request: {
        caller: { principal: deviceId, sessionRef },
        capability: PP_CAPABILITY,
        target: { kind: PP_TARGET_KIND, value: deviceId },
        display: shown.display,
        requestDigest,
        displayDigest: shown.displayDigest,
        tier: 2,
        minTier: 2,
        grant: "once",
        channel: "push",
        action: shown.action,
        idempotencyKey: requestDigest + shown.displayDigest + sessionRef,
      },
      deployment: PP_DEPLOYMENT,
      provider: PP_PROVIDER,
      terms: { tier: 2, approvalTtlSeconds: 120, grant: "once", policyVersion: 1, releaseWindowSeconds: 600, onceGrantSeconds: 300, alwaysAsk: false },
      deviceRelease: { binding: v.binding, contextState: "none", scriptState: scriptStateOf(v.binding) },
    };
  }

  it("a human approval of an unmasked device request records masking off on its approved row; a masked one's has no snapshot", async () => {
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const port = recordingPort();
        const ids: Record<"off" | "on", string> = { off: "", on: "" };
        for (const m of ["off", "on"] as const) {
          const r = await createApproval(s, await deviceCreate(s, m === "off" ? "off" : undefined), { fetch: fakePush().fetch, auditPort: port });
          if (r.status !== "pending") throw new Error(JSON.stringify(r));
          ids[m] = r.approvalId;
          expect(applyDecision(s, input(s, r.approvalId), { auditPort: port })).toMatchObject({ ok: true, state: "approved" });
        }
        await t.settle();
        const approved = (id: string) => listHistory(s, 50).find((h) => h.event === "approval.approved" && h.entry.approvalId === id)!.entry;
        expect(approved(ids.off).displaySnapshot).toStrictEqual({ masking: "off" });
        expect(approved(ids.off).actor).toMatchObject(ACTOR);
        expect(approved(ids.on)).not.toHaveProperty("displaySnapshot");
        // the tenant chain row (named by approvalRef) carries the same flag, and nothing else of the request
        const chain = (id: string) => port.rows.find((r) => r.event === "approval.approved" && r.approvalRef === ref12Sync(id))!;
        expect(chain(ids.off).displaySnapshot).toStrictEqual({ masking: "off" });
        expect(chain(ids.on)).not.toHaveProperty("displaySnapshot");
        const dump = JSON.stringify(port.rows);
        for (const text of ["gh-ro", "/usr/bin/gh", "auth token", "laptop"]) expect(dump).not.toContain(text);
      },
      { clock: clock() },
    );
  });
});
