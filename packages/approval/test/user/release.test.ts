// SPDX-License-Identifier: BUSL-1.1
/** Release grants in the user object (§5.10 "What verifyForRelease checks" 1–5; Q29, Q30; V6). */
import { describe, expect, it, vi } from "vitest";
import { siteReleaseSetRefOf, type SiteReleaseEntry, type VerifyForReleaseResult } from "@papers-please/contract";
import { targetKey } from "../../src/display/target";
import { redeem, revoke, writeGrant, type GrantSpec, type WriteGrantInput } from "../../src/user/grants";
import { listHistory, OUTBOX_RETRY_MS, outboxRows } from "../../src/user/history";
import { approverRefOf } from "../../src/user/approver-ref";
import { bindWho } from "../../src/user/meta";
import { RELEASE_REF_DOMAIN, releaseRefOf, releaseRpc, verifyForRelease, type VerifyReleaseInput } from "../../src/user/release";
import { insertApproval, rowById, tidy as tidyApprovals, type StoredApproval } from "../../src/user/approvals";
import { seedRow } from "../site/routes/approvals-support";
import type { UserState } from "../../src/user/state";
import { isRefusal } from "../../src/util/errors";
import { newApprovalId, newGrantId, newUserId } from "../../src/util/ids";
import { lp, opt, ref12, sha256Hex } from "../../src/util/lp";
import { clock as farClock, recordingPort } from "./approval-fixtures";
import { inUserDo, newHarnessStub, testClock, TEST_WHO } from "./support";

const D1 = "a".repeat(64);
const D2 = "b".repeat(64);
const WINDOW = 600_000;
const PRINCIPAL = "vault-user@example.com";

const BASE = {
  deployment: "vault-stub-consumer-test",
  principal: PRINCIPAL,
  sessionRef: "0123456789abcdef",
  capability: "stub-consumer:release",
  targetKey: "f".repeat(64),
} as const;

let REL = "";
/** TEST_WHO's approverRef: what its vault SCOPES entry pins (P3-14). */
let PIN = "";
const rel = async (): Promise<string> => {
  PIN ||= await approverRefOf(TEST_WHO.tenant, TEST_WHO.userId);
  return (REL ||= await releaseRefOf("ppdevitem00000000000000001", "7"));
};

/**
 * A release grant and the approval row it came from, recorded at `tier` (2 by default: credential release is at least
 * passkey, P3-16); `tier: null` writes no approval row.
 */
function grant(state: UserState, mode: GrantSpec, over: Partial<WriteGrantInput> = {}, tier: 1 | 2 | null = 2) {
  const approvalId = over.approvalId ?? newApprovalId();
  if (tier !== null) seedRow(state, { approvalId, tier });
  return writeGrant(state.storage, {
    ...BASE,
    approvalId,
    approvalRef: "0a1b2c3d4e5f",
    requestDigest: D1,
    displayDigest: D2,
    grant: mode,
    approvedAt: state.now(),
    release: { releaseRef: REL, windowMs: WINDOW },
    ...over,
  });
}

const redeemOnce = (s: UserState) => redeem(s.storage, { ...BASE, requestDigest: D1, displayDigest: D2 }, s.now());

const VERIFIER = "vault-test";

/** The tenant's live-hosts cap the verifier passes (RS-07, RS18); the policy default. */
const CAP = 5;

function args(grantId: string, over: Partial<VerifyReleaseInput> = {}): VerifyReleaseInput {
  return { ...BASE, grantId, releaseRef: REL, approverRef: PIN, verifier: VERIFIER, liveHostsCap: CAP, ...over };
}

const releasedAt = (s: UserState, grantId: string) =>
  s.storage.sql.exec<{ releasedAt: number | null }>(`SELECT releasedAt FROM "grant" WHERE grantId = ?`, grantId).one().releasedAt;

describe("releaseRefOf (Q30)", () => {
  it("releaseRef differs for (ab, c) and (a, bc) and for absent vs empty version", async () => {
    const abc = await releaseRefOf("ab", "c");
    const a_bc = await releaseRefOf("a", "bc");
    expect(abc).toMatch(/^[0-9a-f]{64}$/);
    expect(abc).not.toBe(a_bc);
    const absent = await releaseRefOf("ab");
    const empty = await releaseRefOf("ab", "");
    expect(absent).not.toBe(empty);
    expect(absent).not.toBe(abc);
    // the exact construction: hex(SHA-256(LP("papers-please-release-v1") ‖ LP(ref) ‖ OPT(version)))
    expect(RELEASE_REF_DOMAIN).toBe("papers-please-release-v1");
    expect(abc).toBe(await sha256Hex(lp(RELEASE_REF_DOMAIN), lp("ab"), opt("c")));
    expect(absent).toBe(await sha256Hex(lp(RELEASE_REF_DOMAIN), lp("ab"), opt(undefined)));
    // deterministic
    expect(await releaseRefOf("ab", "c")).toBe(abc);
  });

  it("refuses a non-string ref or version", async () => {
    for (const [ref, version] of [[1, undefined], [undefined, undefined], ["a", 1], ["a", null]] as const) {
      const e = await releaseRefOf(ref as never, version as never).catch((x: unknown) => x);
      expect(isRefusal(e, "invalid_request"), `${String(ref)}/${String(version)}`).toBe(true);
    }
  });
});

/** P3-17: the release binding is two columns of the approval row; `insertApproval` checks them (was `writeRelease`). */
const releaseFor = (s: UserState, approvalId: string) => rowById(s.storage.sql, approvalId)?.release ?? null;
const releaseEntryFor = (s: UserState, approvalId: string) => rowById(s.storage.sql, approvalId)?.releaseEntry ?? null;
const refusedWith = (fn: () => unknown): unknown => {
  try {
    fn();
  } catch (e) {
    return e;
  }
  return undefined;
};

describe("approval release columns (Q30; P3-17, were approval_release)", () => {
  it("insertApproval stores the release binding and rowById returns it; unknown ids are null; bad input is invalid_request and stores nothing", async () => {
    await rel();
    await inUserDo((s) => {
      const id = newApprovalId();
      expect(rowById(s.storage.sql, id)).toBeNull();
      seedRow(s, { approvalId: id, release: { releaseRef: REL, windowMs: WINDOW } });
      expect(releaseFor(s, id)).toEqual({ releaseRef: REL, windowMs: WINDOW });
      // a plain approval has none
      const plain = seedRow(s).approvalId;
      expect(releaseFor(s, plain)).toBeNull();
      expect(rowById(s.storage.sql, newApprovalId())).toBeNull();
      expect(rowById(s.storage.sql, "not-an-id")).toBeNull();
      const bad: [string, unknown, unknown][] = [
        ["nope", REL, WINDOW],
        [newApprovalId(), "E".repeat(64), WINDOW],
        [newApprovalId(), REL, 59_999],
        [newApprovalId(), REL, 900_001],
        [newApprovalId(), REL, 600_000.5],
        [newApprovalId(), REL, null],
        [newApprovalId(), null, WINDOW],
      ];
      for (const [a, r, w] of bad) {
        const thrown = refusedWith(() => seedRow(s, { approvalId: a, release: { releaseRef: r, windowMs: w } as never }));
        expect(isRefusal(thrown, "invalid_request"), `${String(a)} ${String(r)} ${String(w)}`).toBe(true);
        expect(rowById(s.storage.sql, a)).toBeNull();
      }
      // a second row for the same approval is refused (primary key), the first is unchanged
      expect(isRefusal(refusedWith(() => seedRow(s, { approvalId: id, release: { releaseRef: REL, windowMs: WINDOW } })), "invalid_request")).toBe(true);
      expect(releaseFor(s, id)).toEqual({ releaseRef: REL, windowMs: WINDOW });
    });
  });
});

describe("insertApproval failures (Mythos P317 I2)", () => {
  it("only a duplicate id is invalid_request; a storage fault on the insert is unavailable, with no SQLite text", async () => {
    await inUserDo((s) => {
      const first = seedRow(s);
      // a duplicate id: invalid_request, the first row unchanged
      const dup = refusedWith(() => s.storage.transactionSync(() => insertApproval(s.storage.sql, { ...first, idempotencyKey: "0".repeat(64) })));
      expect(isRefusal(dup, "invalid_request")).toBe(true);
      expect(rowById(s.storage.sql, first.approvalId)?.idempotencyKey).toBe(first.idempotencyKey);
      // a storage fault on the INSERT
      const faulty = new Proxy(s.storage.sql, {
        get(target, prop) {
          if (prop === "exec") {
            return (q: string, ...b: SqlStorageValue[]) => {
              if (q.trimStart().startsWith("INSERT INTO approval")) throw new Error("SQLITE_FULL: database or disk is full");
              return target.exec(q, ...b);
            };
          }
          return Reflect.get(target, prop, target) as unknown;
        },
      });
      const id = newApprovalId();
      const fault = refusedWith(() => insertApproval(faulty, { ...first, approvalId: id }));
      expect(isRefusal(fault, "unavailable")).toBe(true);
      expect(String((fault as Error).message)).not.toMatch(/SQLITE|disk/);
      expect(rowById(s.storage.sql, id)).toBeNull();
    });
  });
});

describe("a half-set release binding is refused on read (fail closed, Mythos P317 L1)", () => {
  it("a stored row with only one of releaseRef or releaseWindowMs, or an entry without both, reads as unavailable, never as a plain approval", async () => {
    await rel();
    const cases: [string, string][] = [
      ["releaseRef NULL", "UPDATE approval SET releaseRef = NULL WHERE approvalId = ?"],
      ["releaseWindowMs NULL", "UPDATE approval SET releaseWindowMs = NULL WHERE approvalId = ?"],
      ["entry without binding", "UPDATE approval SET releaseRef = NULL, releaseWindowMs = NULL WHERE approvalId = ?"],
      ["entry version without entry ref", "UPDATE approval SET releaseEntryRef = NULL WHERE approvalId = ?"],
    ];
    for (const [why, update] of cases) {
      await inUserDo((s) => {
        const id = seedRow(s, {
          release: { releaseRef: REL, windowMs: WINDOW },
          releaseEntry: { ref: "ppdevitem00000000000000001", version: "v-7" },
        }).approvalId;
        expect(rowById(s.storage.sql, id), why).not.toBeNull();
        s.storage.sql.exec(update, id);
        expect(isRefusal(refusedWith(() => rowById(s.storage.sql, id)), "unavailable"), why).toBe(true);
      });
    }
  });

  it("a plain approval (all four release columns NULL) still reads as plain", async () => {
    await inUserDo((s) => {
      const id = seedRow(s).approvalId;
      const row = rowById(s.storage.sql, id);
      expect(row?.release).toBeUndefined();
      expect(row?.releaseEntry).toBeUndefined();
    });
  });
});

describe("approval release entry columns (the page's plain entry name, Mythos final I1; P3-17, were approval_release_entry)", () => {
  it("insertApproval stores ref and optional version and rowById returns them; tidy deletes them with the row; bad input is invalid_request", async () => {
    await rel();
    await inUserDo((s) => {
      const relOf = { releaseRef: REL, windowMs: WINDOW };
      const a = seedRow(s, { release: relOf, releaseEntry: { ref: "ppdevitem00000000000000001", version: "v-7" } }).approvalId;
      const b = seedRow(s, { release: relOf, releaseEntry: { ref: "ppdevitem00000000000000002" } }).approvalId;
      expect(releaseEntryFor(s, a)).toEqual({ ref: "ppdevitem00000000000000001", version: "v-7" });
      expect(releaseEntryFor(s, b)).toEqual({ ref: "ppdevitem00000000000000002" });
      // the release binding itself is unchanged
      expect(releaseFor(s, a)).toEqual({ releaseRef: REL, windowMs: WINDOW });
      const bad: [Partial<StoredApproval>, string][] = [
        [{ release: relOf, releaseEntry: { ref: "" } }, "empty ref"],
        [{ release: relOf, releaseEntry: { ref: ".." } }, "dots"],
        [{ release: relOf, releaseEntry: { ref: 42 } as never }, "number ref"],
        [{ release: relOf, releaseEntry: { ref: "ppdevitem00000000000000003", version: "" } }, "empty version"],
        [{ release: relOf, releaseEntry: { ref: "ppdevitem00000000000000003", version: 1 } as never }, "number version"],
        [{ release: relOf, releaseEntry: null as never }, "null entry"],
        // an entry without a release binding
        [{ releaseEntry: { ref: "ppdevitem00000000000000003" } }, "entry alone"],
      ];
      for (const [o, why] of bad) {
        const id = newApprovalId();
        const thrown = refusedWith(() => seedRow(s, { approvalId: id, ...o }));
        expect(isRefusal(thrown, "invalid_request"), why).toBe(true);
        expect(rowById(s.storage.sql, id), why).toBeNull();
      }
      // tidy deletes the approval rows, entry columns and all
      for (const id of [a, b]) s.storage.sql.exec("UPDATE approval SET state = 'cancelled', decidedAt = ? WHERE approvalId = ?", s.now(), id);
      expect(tidyApprovals(s.storage.sql, s.now() + 91 * 86_400_000, 90 * 86_400_000).sort()).toEqual([a, b].sort());
      expect(releaseEntryFor(s, a)).toBeNull();
      expect(releaseEntryFor(s, b)).toBeNull();
    });
  });
});

describe("verifyForRelease (Q29, V6)", () => {
  it("a redeemed once release grant verifies once, then ok:false", async () => {
    await rel();
    await inUserDo(async (s, { clock }) => {
      const t0 = s.now();
      const g = grant(s, "once");
      expect(redeemOnce(s)).toMatchObject({ ok: true, grantId: g.grantId });
      clock.advance(1000);
      expect(await verifyForRelease(s.storage, args(g.grantId), s.now(), PIN)).toEqual({
        ok: true,
        leaseSeconds: 15,
        expiresAt: new Date(t0 + WINDOW).toISOString(),
      });
      expect(releasedAt(s, g.grantId)).toBe(t0 + 1000);
      clock.advance(1000);
      expect(await verifyForRelease(s.storage, args(g.grantId), s.now(), PIN)).toEqual({ ok: false });
      expect(releasedAt(s, g.grantId)).toBe(t0 + 1000);
    });
  });

  it("a grant whose approval is recorded at tier 1, or whose approval row is missing, does not verify and is not marked (P3-16)", async () => {
    await rel();
    for (const tier of [1, null] as const) {
      await inUserDo(async (s) => {
        // another approval exists, so the table is there and the EXISTS clause decides, not a missing table (Mythos P316 L2)
        seedRow(s, {});
        const g = grant(s, { reuseSeconds: 3600 }, {}, tier);
        expect(await verifyForRelease(s.storage, args(g.grantId), s.now(), PIN), String(tier)).toEqual({ ok: false });
        expect(releasedAt(s, g.grantId)).toBeNull();
      });
    }
  });

  it("a redeemed once grant behind a tier-1 approval is refused on verify and not burned (P3-16, Mythos P316 I5)", async () => {
    await rel();
    await inUserDo(async (s) => {
      const g = grant(s, "once", {}, 1);
      expect(redeemOnce(s)).toMatchObject({ ok: true, grantId: g.grantId });
      expect(await verifyForRelease(s.storage, args(g.grantId), s.now(), PIN)).toEqual({ ok: false });
      expect(releasedAt(s, g.grantId)).toBeNull();
      expect(s.storage.sql.exec<{ n: number }>(`SELECT COUNT(*) AS n FROM history WHERE event = 'grant.verified-for-release'`).one().n).toBe(0);
    });
  });

  it("a release approval recorded above tier 2 passes the floor (at least passkey, Mythos P316 I3)", async () => {
    await rel();
    await inUserDo(async (s) => {
      const approvalId = newApprovalId();
      seedRow(s, { approvalId });
      s.storage.sql.exec("UPDATE approval SET tier = 3 WHERE approvalId = ?", approvalId);
      const g = grant(s, { reuseSeconds: 3600 }, { approvalId }, null);
      expect((await verifyForRelease(s.storage, args(g.grantId), s.now(), PIN)).ok).toBe(true);
    });
  });

  it("an unredeemed once grant does not verify", async () => {
    await rel();
    await inUserDo(async (s) => {
      const g = grant(s, "once");
      expect(await verifyForRelease(s.storage, args(g.grantId), s.now(), PIN)).toEqual({ ok: false });
      expect(releasedAt(s, g.grantId)).toBeNull();
      // still redeemable and then verifiable: the refusal burned nothing
      redeemOnce(s);
      expect((await verifyForRelease(s.storage, args(g.grantId), s.now(), PIN)).ok).toBe(true);
    });
  });

  it("a release grant with a matching releaseRef but a NULL releaseNotAfter never verifies and is not marked (Mythos P317 L3)", async () => {
    await rel();
    await inUserDo(async (s) => {
      const once = grant(s, "once");
      const reuse = grant(s, { reuseSeconds: 3600 }, { requestDigest: "c".repeat(64) });
      expect(redeemOnce(s)).toMatchObject({ ok: true, grantId: once.grantId });
      const setWindow = (grantId: string, v: number | null) =>
        s.storage.sql.exec(`UPDATE "grant" SET releaseNotAfter = ? WHERE grantId = ?`, v, grantId);
      for (const g of [once, reuse]) setWindow(g.grantId, null);
      for (const g of [once, reuse]) {
        expect(await verifyForRelease(s.storage, args(g.grantId), s.now(), PIN), g.grantId).toEqual({ ok: false });
        expect(releasedAt(s, g.grantId)).toBeNull();
      }
      expect(s.storage.sql.exec<{ n: number }>(`SELECT COUNT(*) AS n FROM history WHERE event = 'grant.verified-for-release'`).one().n).toBe(0);
      // control: the same grants with their window back verify, so the NULL window alone refused them
      for (const g of [once, reuse]) setWindow(g.grantId, s.now() + WINDOW);
      for (const g of [once, reuse]) expect((await verifyForRelease(s.storage, args(g.grantId), s.now(), PIN)).ok, g.grantId).toBe(true);
    });
  });

  it("a once release grant does not verify at or after approvedAt + window", async () => {
    await rel();
    await inUserDo(async (s, { clock }) => {
      const t0 = s.now();
      const a = grant(s, "once");
      redeemOnce(s);
      const b = grant(s, "once", { requestDigest: "c".repeat(64) });
      redeem(s.storage, { ...BASE, requestDigest: "c".repeat(64), displayDigest: D2 }, s.now());
      clock.set(t0 + WINDOW - 1);
      expect((await verifyForRelease(s.storage, args(a.grantId), s.now(), PIN)).ok).toBe(true);
      clock.set(t0 + WINDOW);
      expect(await verifyForRelease(s.storage, args(b.grantId), s.now(), PIN)).toEqual({ ok: false });
      clock.set(t0 + WINDOW + 60_000);
      expect(await verifyForRelease(s.storage, args(b.grantId), s.now(), PIN)).toEqual({ ok: false });
      expect(releasedAt(s, b.grantId)).toBeNull();
    });
  });

  it("a reusable release grant verifies repeatedly until expiry and records the first releasedAt", async () => {
    await rel();
    await inUserDo(async (s, { clock }) => {
      const t0 = s.now();
      const g = grant(s, { reuseSeconds: 3600 });
      // a reusable grant needs no redeem first (Q29)
      for (let i = 0; i < 3; i++) {
        clock.set(t0 + i * 60_000);
        expect(await verifyForRelease(s.storage, args(g.grantId), s.now(), PIN)).toEqual({
          ok: true,
          leaseSeconds: 15,
          expiresAt: new Date(t0 + 3_600_000).toISOString(),
        });
      }
      expect(releasedAt(s, g.grantId)).toBe(t0);
      clock.set(t0 + 3_600_000 - 1);
      expect((await verifyForRelease(s.storage, args(g.grantId), s.now(), PIN)).ok).toBe(true);
      clock.set(t0 + 3_600_000);
      expect(await verifyForRelease(s.storage, args(g.grantId), s.now(), PIN)).toEqual({ ok: false });
      expect(releasedAt(s, g.grantId)).toBe(t0);
    });
  });

  it("each mismatch alone gives ok:false: deployment, principal, session, capability, targetKey, releaseRef, unknown grantId, revoked", async () => {
    await rel();
    const other = await releaseRefOf("ppdevitem00000000000000001", "8");
    await inUserDo(async (s) => {
      const g = grant(s, "once");
      redeemOnce(s);
      const mismatches: Partial<VerifyReleaseInput>[] = [
        { deployment: "vault-stub-consumer-other" },
        { principal: "someone-else@example.com" },
        { sessionRef: "fedcba9876543210" },
        { capability: "stub-consumer:other" },
        { targetKey: "e".repeat(64) },
        { releaseRef: other },
        { grantId: newGrantId() },
        // case and whitespace variants are mismatches too (exact comparison)
        { principal: PRINCIPAL.toUpperCase() },
        { deployment: `${BASE.deployment} ` },
      ];
      for (const m of mismatches) {
        expect(await verifyForRelease(s.storage, args(g.grantId, m), s.now(), PIN), JSON.stringify(m)).toEqual({ ok: false });
      }
      expect(releasedAt(s, g.grantId)).toBeNull();
      // revoked: nothing else differs
      const h = grant(s, { reuseSeconds: 600 });
      expect((await verifyForRelease(s.storage, args(h.grantId), s.now(), PIN)).ok).toBe(true);
      revoke(s.storage, h.grantId, "user", s.now());
      expect(await verifyForRelease(s.storage, args(h.grantId), s.now(), PIN)).toEqual({ ok: false });
      // the untouched once grant still verifies exactly once
      expect((await verifyForRelease(s.storage, args(g.grantId), s.now(), PIN)).ok).toBe(true);
    });
  });

  it("a grant with no releaseRef never verifies", async () => {
    await rel();
    await inUserDo(async (s) => {
      const once = writeGrant(s.storage, { ...BASE, approvalId: newApprovalId(), requestDigest: D1, displayDigest: D2, grant: "once", approvedAt: s.now() });
      redeemOnce(s);
      const reusable = writeGrant(s.storage, { ...BASE, approvalId: newApprovalId(), requestDigest: D1, displayDigest: D2, grant: { reuseSeconds: 600 }, approvedAt: s.now() });
      for (const id of [once.grantId, reusable.grantId]) {
        expect(await verifyForRelease(s.storage, args(id), s.now(), PIN)).toEqual({ ok: false });
        expect(releasedAt(s, id)).toBeNull();
      }
    });
  });

  it("two verifies in parallel on one once grant: exactly one ok", async () => {
    await rel();
    const stub = newHarnessStub();
    const clock = testClock();
    const grantId = await inUserDo(
      (s) => {
        const g = grant(s, "once");
        redeemOnce(s);
        return g.grantId;
      },
      { stub, clock },
    );
    const results = await Promise.all([
      inUserDo((s) => releaseRpc(s, { auditPort: recordingPort() }).verifyForRelease(args(grantId)), { stub, clock }),
      inUserDo((s) => releaseRpc(s, { auditPort: recordingPort() }).verifyForRelease(args(grantId)), { stub, clock }),
      inUserDo((s) => verifyForRelease(s.storage, args(grantId), s.now(), PIN), { stub, clock }),
    ]);
    expect(results.filter((r) => r.ok)).toHaveLength(1);
    expect(results.filter((r) => !r.ok)).toEqual([{ ok: false }, { ok: false }]);
    await inUserDo((s) => {
      expect(listHistory(s, 50).filter((h) => h.event === "grant.verified-for-release")).toHaveLength(1);
    }, { stub, clock });
  });

  it("verify writes a grant.verified-for-release history and outbox row with digests only", async () => {
    await rel();
    await inUserDo(async (s) => {
      const g = grant(s, "once");
      redeemOnce(s);
      // the redeem is its own row (plan item 105); a refused verify adds nothing
      const redeemed = listHistory(s, 50);
      expect(redeemed.map((r) => r.event)).toEqual(["grant.redeemed"]);
      expect(await verifyForRelease(s.storage, args(g.grantId, { principal: "nope@example.com" }), s.now(), PIN)).toEqual({ ok: false });
      expect(listHistory(s, 50)).toEqual(redeemed);
      expect((await verifyForRelease(s.storage, args(g.grantId), s.now(), PIN)).ok).toBe(true);
      const hist = listHistory(s, 50);
      expect(hist).toHaveLength(2);
      expect(hist[1]).toEqual(redeemed[0]);
      const h = hist[0]!;
      expect(h.event).toBe("grant.verified-for-release");
      expect(h.approvalId).toBeNull();
      expect(h.entry).toEqual({
        event: "grant.verified-for-release",
        ts: s.now(),
        approvalRef: "0a1b2c3d4e5f",
        grantRef: await ref12(g.grantId),
        deployment: BASE.deployment,
        capability: BASE.capability,
        targetKey: BASE.targetKey,
        sessionRef: BASE.sessionRef,
        state: "released",
        actor: { issuer: "papers-please:verifier", subject: VERIFIER },
      });
      const out = outboxRows(s.storage.sql);
      expect(out).toEqual([
        { seq: redeemed[0]!.seq, entry: redeemed[0]!.entry },
        { seq: h.seq, entry: h.entry },
      ]);
      const json = JSON.stringify(h.entry);
      for (const clear of [PRINCIPAL, g.grantId, REL]) expect(json).not.toContain(clear);
    });
  });

  it("a reusable release grant verified twice writes two grant.verified-for-release rows (plan item 105; was P3-02 I1)", async () => {
    await rel();
    await inUserDo(async (s, { clock }) => {
      const g = grant(s, { reuseSeconds: 3600 });
      const t0 = s.now();
      expect((await verifyForRelease(s.storage, args(g.grantId), s.now(), PIN)).ok).toBe(true);
      clock.set(t0 + 60_000);
      expect((await verifyForRelease(s.storage, args(g.grantId), s.now(), PIN)).ok).toBe(true);
      const rows = listHistory(s, 50).filter((h) => h.event === "grant.verified-for-release");
      expect(rows.map((r) => r.ts).sort()).toEqual([t0, t0 + 60_000]);
      for (const r of rows) expect(r.entry).toMatchObject({ grantRef: await ref12(g.grantId), approvalRef: "0a1b2c3d4e5f", state: "released" });
      expect(outboxRows(s.storage.sql).filter((o) => o.entry.event === "grant.verified-for-release")).toHaveLength(2);
    });
  });

  it("the verify row records the matched grant's stored deployment, capability, targetKey and sessionRef, not the caller's strings (as recordRedeem, plan item 105)", async () => {
    await rel();
    await inUserDo(async (s) => {
      // a lone surrogate: SQL matches it, but the stored text is not the caller's JS string
      const odd = { capability: "stub-consumer:\ud800x", targetKey: "t\udfffk", sessionRef: "s\ud800r" };
      const g = grant(s, { reuseSeconds: 3600 }, odd);
      expect((await verifyForRelease(s.storage, args(g.grantId, odd), s.now(), PIN)).ok).toBe(true);
      const stored = s.storage.sql
        .exec<{ deployment: string; capability: string; targetKey: string; sessionRef: string }>(
          `SELECT deployment, capability, targetKey, sessionRef FROM "grant" WHERE grantId = ?`,
          g.grantId,
        )
        .one();
      const h = listHistory(s, 50).find((r) => r.event === "grant.verified-for-release")!;
      // compared as JSON (which escapes lone surrogates): a raw lone surrogate in a failure message breaks the test pool
      const esc = (o: Record<string, unknown>) => JSON.stringify([o.deployment, o.capability, o.targetKey, o.sessionRef]);
      expect(esc(h.entry as Record<string, unknown>)).toBe(esc(stored));
      for (const v of [h.entry.capability, h.entry.targetKey, h.entry.sessionRef]) expect(/\p{Cs}/u.test(v as string)).toBe(false);
    });
  });

  it("a verify whose forward fails keeps the outbox row and arms the alarm for the retry (review M2)", async () => {
    await rel();
    await inUserDo(async (s, t) => {
      const port = recordingPort();
      port.fail = true;
      const g = grant(s, { reuseSeconds: 3600 });
      expect(await s.storage.getAlarm()).toBeNull();
      expect((await releaseRpc(s, { auditPort: port }).verifyForRelease(args(g.grantId))).ok).toBe(true);
      await t.settle();
      expect(outboxRows(s.storage.sql)).toHaveLength(1);
      expect(await s.storage.getAlarm()).toBe(s.now() + OUTBOX_RETRY_MS);
      // far-future clock: an alarm in the wall-clock past would fire on the harness object
    }, { clock: farClock() });
  });

  it("the verify row sent to the tenant carries no grantRef (review I1)", async () => {
    await rel();
    await inUserDo(async (s, t) => {
      const port = recordingPort();
      const g = grant(s, { reuseSeconds: 3600 });
      expect((await releaseRpc(s, { auditPort: port }).verifyForRelease(args(g.grantId))).ok).toBe(true);
      await t.settle();
      expect(port.rows).toHaveLength(1);
      expect("grantRef" in port.rows[0]!).toBe(false);
    });
  });

  it("a malformed approverRef is ok:false and marks nothing (P3-14)", async () => {
    await rel();
    await inUserDo(async (s) => {
      const g = grant(s, "once");
      redeemOnce(s);
      // the redeem's own row (plan item 105) is the only one; the refusals add none
      const before = listHistory(s, 50);
      expect(before.map((h) => h.event)).toEqual(["grant.redeemed"]);
      for (const approverRef of ["", PIN.toUpperCase(), PIN.slice(1), `${PIN}0`, "z".repeat(32), 1, undefined, null]) {
        expect(await verifyForRelease(s.storage, args(g.grantId, { approverRef } as never), s.now(), PIN), String(approverRef)).toEqual({ ok: false });
      }
      expect(releasedAt(s, g.grantId)).toBeNull();
      expect(listHistory(s, 50)).toEqual(before);
      expect((await verifyForRelease(s.storage, args(g.grantId), s.now(), PIN)).ok).toBe(true);
    });
  });

  it("the storage primitive takes the owner's pin and refuses any other well-formed pin, or a malformed owner, before marking anything (Mythos SP L4)", async () => {
    await rel();
    await inUserDo(async (s) => {
      const g = grant(s, "once");
      redeemOnce(s);
      const history = listHistory(s, 50);
      const stranger = await approverRefOf(TEST_WHO.tenant, newUserId());
      // the argument's pin is well formed but not the owner's
      expect(await verifyForRelease(s.storage, args(g.grantId, { approverRef: stranger }), s.now(), PIN)).toEqual({ ok: false });
      // the owner given is not a pin (fail closed: no "skip the check" value exists)
      for (const owner of ["", "PASTE_APPROVER_REF", PIN.toUpperCase(), null, undefined]) {
        expect(await verifyForRelease(s.storage, args(g.grantId), s.now(), owner as never), String(owner)).toEqual({ ok: false });
      }
      expect(releasedAt(s, g.grantId)).toBeNull();
      expect(listHistory(s, 50)).toEqual(history);
      expect((await verifyForRelease(s.storage, args(g.grantId), s.now(), PIN)).ok).toBe(true);
    });
  });

  it("releaseRpc answers { ok: false } and marks nothing when deriving its own pin faults (review I2: never a throw from the digest)", async () => {
    await rel();
    await inUserDo(async (s) => {
      const g = grant(s, "once");
      redeemOnce(s);
      const real = crypto.subtle.digest.bind(crypto.subtle);
      let calls = 0;
      const spy = vi.spyOn(crypto.subtle, "digest").mockImplementation(async (...a: Parameters<SubtleCrypto["digest"]>) => {
        if (calls++ === 0) throw new Error("digest fault");
        return real(...a);
      });
      try {
        expect(await releaseRpc(s, { auditPort: recordingPort() }).verifyForRelease(args(g.grantId))).toEqual({ ok: false });
      } finally {
        spy.mockRestore();
      }
      expect(calls).toBeGreaterThan(0);
      expect(releasedAt(s, g.grantId)).toBeNull();
      expect((await releaseRpc(s, { auditPort: recordingPort() }).verifyForRelease(args(g.grantId))).ok).toBe(true);
    });
  });

  it("releaseRpc refuses an approverRef that is not this user's before marking anything: the once grant stays unburned and then releases with the right ref (P3-14)", async () => {
    await rel();
    const lines: string[] = [];
    const orig = console.log;
    console.log = (...a: unknown[]) => {
      lines.push(a.map(String).join(" "));
    };
    try {
      await inUserDo(async (s, t) => {
        const port = recordingPort();
        const g = grant(s, "once");
        redeemOnce(s);
        // the redeem's own row (plan item 105) is the only one; the refusals add none
        const history = listHistory(s, 50);
        const outbox = outboxRows(s.storage.sql);
        expect(history.map((h) => h.event)).toEqual(["grant.redeemed"]);
        // the pin of another user of this tenant, of this user in another tenant, and a well-formed stranger
        const others = [await approverRefOf(TEST_WHO.tenant, newUserId()), await approverRefOf("beta", TEST_WHO.userId), "0".repeat(32)];
        for (const approverRef of others) {
          expect(await releaseRpc(s, { auditPort: port }).verifyForRelease(args(g.grantId, { approverRef })), approverRef).toEqual({ ok: false });
        }
        await t.settle();
        // nothing marked, recorded, forwarded or logged
        expect(releasedAt(s, g.grantId)).toBeNull();
        expect(listHistory(s, 50)).toEqual(history);
        expect(outboxRows(s.storage.sql)).toEqual(outbox);
        expect(port.rows).toEqual([]);
        expect(lines.filter((l) => l.startsWith("AUDIT "))).toEqual([]);
        // the right pin still releases the once grant, exactly once
        expect((await releaseRpc(s, { auditPort: port }).verifyForRelease(args(g.grantId))).ok).toBe(true);
        expect(await releaseRpc(s, { auditPort: port }).verifyForRelease(args(g.grantId))).toEqual({ ok: false });
      });
      // the same pin addressed to another user's object is refused there: the object, not the argument, decides
      await inUserDo(
        async (s) => {
          const g = grant(s, { reuseSeconds: 600 });
          expect(await releaseRpc(s, { auditPort: recordingPort() }).verifyForRelease(args(g.grantId))).toEqual({ ok: false });
          expect(releasedAt(s, g.grantId)).toBeNull();
          const own = await approverRefOf(s.who.tenant, s.who.userId);
          expect((await releaseRpc(s, { auditPort: recordingPort() }).verifyForRelease(args(g.grantId, { approverRef: own }))).ok).toBe(true);
        },
        { who: { tenant: TEST_WHO.tenant, userId: newUserId() } },
      );
    } finally {
      console.log = orig;
    }
  });

  it("releaseRpc forwards the row to the tenant and writes one AUDIT line with refs only", async () => {
    await rel();
    const lines: string[] = [];
    const orig = console.log;
    console.log = (...a: unknown[]) => {
      lines.push(a.map(String).join(" "));
    };
    try {
      await inUserDo(async (s, t) => {
        const port = recordingPort();
        const g = grant(s, "once");
        redeemOnce(s);
        expect(await releaseRpc(s, { auditPort: port }).verifyForRelease(args(g.grantId, { capability: "nope" }))).toEqual({ ok: false });
        await t.settle();
        expect(port.rows).toEqual([]);
        expect(lines.filter((l) => l.startsWith("AUDIT "))).toEqual([]);
        expect((await releaseRpc(s, { auditPort: port }).verifyForRelease(args(g.grantId))).ok).toBe(true);
        await t.settle();
        // the flush also carries the earlier redeem's row (plan item 105), in seq order
        expect(port.rows.map((r) => r.event)).toEqual(["grant.redeemed", "grant.verified-for-release"]);
        expect(port.rows[1]).toMatchObject({
          event: "grant.verified-for-release",
          userId: TEST_WHO.userId,
          approvalRef: "0a1b2c3d4e5f",
          targetKey: BASE.targetKey,
          // the verifier reaches the tenant chain through the existing actor column (no contentOf change)
          actor: { issuer: "papers-please:verifier", subject: VERIFIER },
        });
        expect(outboxRows(s.storage.sql)).toEqual([]);
        const audit = lines.filter((l) => l.startsWith("AUDIT "));
        expect(audit).toHaveLength(1);
        const line = JSON.parse(audit[0]!.slice(6)) as Record<string, unknown>;
        expect(line).toMatchObject({
          event: "grant.verified-for-release",
          tenant: TEST_WHO.tenant,
          caller: BASE.deployment,
          capability: BASE.capability,
          grantRef: await ref12(g.grantId),
          userRef: await ref12(TEST_WHO.userId),
          verifier: VERIFIER,
        });
        for (const clear of [PRINCIPAL, g.grantId, REL, BASE.targetKey]) expect(audit[0]).not.toContain(clear);
      });
    } finally {
      console.log = orig;
    }
  });

  it("malformed input is ok:false, never a throw", async () => {
    await rel();
    await inUserDo(async (s) => {
      const g = grant(s, "once");
      redeemOnce(s);
      const hostile = new Proxy({}, {
        get() {
          throw new Error("boom");
        },
      });
      const bad: unknown[] = [
        undefined,
        null,
        42,
        "x",
        [],
        {},
        hostile,
        { ...args(g.grantId), grantId: "short" },
        { ...args(g.grantId), grantId: 7 },
        { ...args(g.grantId), releaseRef: "E".repeat(64) },
        { ...args(g.grantId), releaseRef: undefined },
        { ...args(g.grantId), releaseRef: null },
        { ...args(g.grantId), deployment: "" },
        { ...args(g.grantId), principal: undefined },
        { ...args(g.grantId), sessionRef: 1 },
        { ...args(g.grantId), capability: {} },
        { ...args(g.grantId), targetKey: ["f"] },
        { ...args(g.grantId), verifier: undefined },
        { ...args(g.grantId), verifier: "" },
        { ...args(g.grantId), verifier: "Vault-Test" },
        { ...args(g.grantId), verifier: "vault test" },
        { ...args(g.grantId), verifier: "v".repeat(65) },
        { ...args(g.grantId), verifier: 7 },
      ];
      for (const b of bad) {
        expect(await verifyForRelease(s.storage, b as VerifyReleaseInput, s.now(), PIN)).toEqual({ ok: false });
        expect(await releaseRpc(s, { auditPort: recordingPort() }).verifyForRelease(b as VerifyReleaseInput)).toEqual({ ok: false });
      }
      // a non-finite clock is refused too
      expect(await verifyForRelease(s.storage, args(g.grantId), Number.NaN, PIN)).toEqual({ ok: false });
      expect(releasedAt(s, g.grantId)).toBeNull();
      expect((await verifyForRelease(s.storage, args(g.grantId), s.now(), PIN)).ok).toBe(true);
    });
  });

  it("a wrong object binding throws wrong_object", async () => {
    await rel();
    const stub = newHarnessStub();
    const grantId = await inUserDo(
      (s) => {
        const g = grant(s, "once");
        redeemOnce(s);
        return g.grantId;
      },
      { stub },
    );
    // bind the object to TEST_WHO
    await inUserDo((s) => bindWho(s), { stub });
    await inUserDo(
      async (s) => {
        const err = await releaseRpc(s).verifyForRelease(args(grantId)).catch((e: unknown) => e);
        expect(isRefusal(err, "wrong_object")).toBe(true);
        expect(releasedAt(s, grantId)).toBeNull();
      },
      { stub, who: { tenant: TEST_WHO.tenant, userId: newUserId() } },
    );
    // the right user still verifies
    await inUserDo(async (s) => {
      expect((await releaseRpc(s, { auditPort: recordingPort() }).verifyForRelease(args(grantId))).ok).toBe(true);
    }, { stub });
  });
});

describe("redeem and release grants (review L1)", () => {
  // the caller's requestDigest covers ref and version (§4.5); modelled here per (ref, version)
  const reqDigest = (ref?: string, version?: string) =>
    ref === undefined ? sha256Hex(lp("test-plain-request")) : sha256Hex(lp("test-release-request"), lp(ref), opt(version));
  const ENTRY_A = "ppdevitem00000000000000001";
  const ENTRY_B = "ppdevitem00000000000000002";
  const ask = (requestDigest: string) => ({ ...BASE, requestDigest, displayDigest: D2 });

  async function reusableRelease(s: UserState, ref: string, version?: string) {
    return grant(s, { reuseSeconds: 3600 }, {
      requestDigest: await reqDigest(ref, version),
      release: { releaseRef: await releaseRefOf(ref, version), windowMs: WINDOW },
    });
  }

  it("a reusable release grant is redeemed only by the request with its own digest", async () => {
    await inUserDo(async (s) => {
      const g = await reusableRelease(s, ENTRY_A, "7");
      expect(redeem(s.storage, ask(await reqDigest(ENTRY_A, "7")), s.now())).toMatchObject({ ok: true, grantId: g.grantId, mode: "reusable" });
      expect(redeem(s.storage, ask(await reqDigest(ENTRY_A, "7")), s.now())).toMatchObject({ ok: true, grantId: g.grantId });
    });
  });

  it("each crossing is ok:false: plain→release, release A→B, version 7→8, version present→absent", async () => {
    await inUserDo(async (s) => {
      await reusableRelease(s, ENTRY_A, "7");
      for (const [name, d] of [
        ["plain", await reqDigest()],
        ["A→B", await reqDigest(ENTRY_B, "7")],
        ["7→8", await reqDigest(ENTRY_A, "8")],
        ["present→absent", await reqDigest(ENTRY_A)],
      ] as const) {
        expect(redeem(s.storage, ask(d), s.now()), name).toEqual({ ok: false });
      }
    });
  });

  it("a release request for B does not pick A's longer-lived reusable grant; B's own grant is found", async () => {
    await inUserDo(async (s) => {
      await grant(s, { reuseSeconds: 7200 }, { requestDigest: await reqDigest(ENTRY_A, "7"), release: { releaseRef: await releaseRefOf(ENTRY_A, "7"), windowMs: WINDOW } });
      const b = await reusableRelease(s, ENTRY_B, "7");
      const r = redeem(s.storage, ask(await reqDigest(ENTRY_B, "7")), s.now());
      expect(r).toMatchObject({ ok: true, grantId: b.grantId });
      expect((await verifyForRelease(s.storage, args(b.grantId, { releaseRef: await releaseRefOf(ENTRY_B, "7") }), s.now(), PIN)).ok).toBe(true);
    });
  });

  it("a plain reusable grant keeps its behaviour: any digest on the binding redeems it", async () => {
    await inUserDo(async (s) => {
      const p = writeGrant(s.storage, { ...BASE, approvalId: newApprovalId(), requestDigest: D1, displayDigest: D2, grant: { reuseSeconds: 600 }, approvedAt: s.now() });
      expect(redeem(s.storage, ask(await reqDigest()), s.now())).toMatchObject({ ok: true, grantId: p.grantId });
      expect(redeem(s.storage, ask("9".repeat(64)), s.now())).toMatchObject({ ok: true, grantId: p.grantId });
    });
  });

  it("accepted residual: a release request may redeem a plain reusable grant, and verifyForRelease then refuses it", async () => {
    await inUserDo(async (s) => {
      const p = writeGrant(s.storage, { ...BASE, approvalId: newApprovalId(), requestDigest: D1, displayDigest: D2, grant: { reuseSeconds: 600 }, approvedAt: s.now() });
      const r = redeem(s.storage, ask(await reqDigest(ENTRY_A, "7")), s.now());
      expect(r).toMatchObject({ ok: true, grantId: p.grantId });
      expect(await verifyForRelease(s.storage, args(p.grantId, { releaseRef: await releaseRefOf(ENTRY_A, "7") }), s.now(), PIN)).toEqual({ ok: false });
      expect(releasedAt(s, p.grantId)).toBeNull();
    });
  });

  it("the once branch is unchanged: digest-bound, so another entry's request never redeems it", async () => {
    await inUserDo(async (s) => {
      const g = grant(s, "once", { requestDigest: await reqDigest(ENTRY_A, "7") });
      expect(redeem(s.storage, ask(await reqDigest(ENTRY_A, "8")), s.now())).toEqual({ ok: false });
      expect(redeem(s.storage, ask(await reqDigest(ENTRY_A, "7")), s.now())).toMatchObject({ ok: true, grantId: g.grantId, mode: "once" });
    });
  });
});

describe("verifyForRelease: review I4", () => {
  it("a once release grant revoked after redeem does not verify", async () => {
    await rel();
    await inUserDo(async (s) => {
      const g = grant(s, "once");
      expect(redeemOnce(s).ok).toBe(true);
      expect(revoke(s.storage, g.grantId, "user", s.now())).toBe(true);
      expect(await verifyForRelease(s.storage, args(g.grantId), s.now(), PIN)).toEqual({ ok: false });
      expect(releasedAt(s, g.grantId)).toBeNull();
      // only the redeem's own row (plan item 105); the refused verify adds nothing
      expect(listHistory(s, 10).map((h) => h.event)).toEqual(["grant.redeemed"]);
    });
  });
});

describe("redeem and release grants (review R1)", () => {
  it("a digest-matching release grant is chosen before a later-expiring plain reusable grant, and verifies", async () => {
    const reqDigest = await sha256Hex(lp("test-release-request"), lp("ppdevitem00000000000000001"), opt("7"));
    const releaseRef = await releaseRefOf("ppdevitem00000000000000001", "7");
    await inUserDo(async (s) => {
      // plain reusable grant, expiring later
      writeGrant(s.storage, { ...BASE, approvalId: newApprovalId(), requestDigest: D1, displayDigest: D2, grant: { reuseSeconds: 7200 }, approvedAt: s.now() });
      // matching release grant, expiring earlier
      const r = grant(s, { reuseSeconds: 600 }, { requestDigest: reqDigest, release: { releaseRef, windowMs: WINDOW } });
      expect(redeem(s.storage, { ...BASE, requestDigest: reqDigest, displayDigest: D2 }, s.now())).toMatchObject({ ok: true, grantId: r.grantId });
      expect((await verifyForRelease(s.storage, args(r.grantId, { releaseRef }), s.now(), PIN)).ok).toBe(true);
    });
  });
});

describe("the live-hosts cap in the release verify (RS-07; RS13-RS18, RS30)", () => {
  /** A distinct request digest per grant, so each once grant is redeemed by its own request. */
  const digestOf = (n: number) => n.toString(16).padStart(64, "0");
  let seq = 1;

  /** A reusable release grant for `hosts` on BASE's binding (no redeem needed), approved now. */
  const reusable = (s: UserState, hosts: string[], over: Partial<WriteGrantInput> = {}, reuseSeconds = 3600) =>
    grant(s, { reuseSeconds }, { requestDigest: digestOf(seq++), release: { releaseRef: REL, windowMs: WINDOW, hosts }, ...over });

  /** A once release grant for `hosts`, redeemed at once. */
  const redeemedOnce = (s: UserState, hosts: string[], over: Partial<WriteGrantInput> = {}) => {
    const requestDigest = digestOf(seq++);
    const g = grant(s, "once", { requestDigest, release: { releaseRef: REL, windowMs: WINDOW, hosts }, ...over });
    expect(redeem(s.storage, { ...BASE, ...pickBinding(over), requestDigest, displayDigest: D2 }, s.now())).toMatchObject({ ok: true, grantId: g.grantId });
    return g;
  };
  const pickBinding = (o: Partial<WriteGrantInput>) => ({
    ...(o.deployment !== undefined ? { deployment: o.deployment } : {}),
    ...(o.principal !== undefined ? { principal: o.principal } : {}),
    ...(o.sessionRef !== undefined ? { sessionRef: o.sessionRef } : {}),
    ...(o.capability !== undefined ? { capability: o.capability } : {}),
    ...(o.targetKey !== undefined ? { targetKey: o.targetKey } : {}),
  });

  const verify = (s: UserState, grantId: string, over: Partial<VerifyReleaseInput> = {}): Promise<VerifyForReleaseResult> =>
    verifyForRelease(s.storage, args(grantId, over), s.now(), PIN);
  const capped = (retryAfterSeconds: number) => ({ ok: false, code: "too_many_live_hosts", retryAfterSeconds });
  const releasedCount = (s: UserState) =>
    s.storage.sql.exec<{ n: number }>(`SELECT COUNT(*) AS n FROM history WHERE event = 'grant.verified-for-release'`).one().n;
  const host = (i: number) => `h${i}.example.com`;

  it("five single releases on five hosts succeed and a sixth host is refused with too_many_live_hosts", async () => {
    await rel();
    await inUserDo(async (s) => {
      for (let i = 1; i <= 5; i++) expect((await verify(s, reusable(s, [host(i)]).grantId)).ok, host(i)).toBe(true);
      const sixth = reusable(s, [host(6)]);
      const r = await verify(s, sixth.grantId);
      expect(r).toEqual(capped(3600));
      // exactly the coded shape: no lease, no expiry
      expect(Object.keys(r).sort()).toEqual(["code", "ok", "retryAfterSeconds"]);
    });
  });

  it("the refused sixth leaves its grant unreleased and writes no history row", async () => {
    await rel();
    await inUserDo(async (s) => {
      for (let i = 1; i <= 5; i++) expect((await verify(s, redeemedOnce(s, [host(i)]).grantId)).ok).toBe(true);
      const sixth = redeemedOnce(s, [host(6)]);
      expect((await verify(s, sixth.grantId)).ok).toBe(false);
      expect(releasedAt(s, sixth.grantId)).toBeNull();
      expect(releasedCount(s)).toBe(5);
      expect(outboxRows(s.storage.sql).filter((r) => r.entry.event === "grant.verified-for-release")).toHaveLength(5);
      // the refusal burned nothing: once a slot is free the same once grant releases
      const first = s.storage.sql.exec<{ grantId: string }>(`SELECT grantId FROM "grant" WHERE releasedAt IS NOT NULL ORDER BY releasedAt LIMIT 1`).one().grantId;
      revoke(s.storage, first, "user", s.now());
      expect((await verify(s, sixth.grantId)).ok).toBe(true);
    });
  });

  it("retryAfterSeconds is the earliest live lease end, at least 1", async () => {
    await rel();
    await inUserDo(async (s, { clock }) => {
      const t0 = s.now();
      // lease ends: t0 + 3600 s, t0 + 600 s (the earliest), t0 + 100 s + 3600 s
      expect((await verify(s, reusable(s, [host(1)]).grantId)).ok).toBe(true);
      expect((await verify(s, reusable(s, [host(2)], {}, 600).grantId)).ok).toBe(true);
      clock.set(t0 + 100_000);
      expect((await verify(s, reusable(s, [host(3)]).grantId)).ok).toBe(true);
      clock.set(t0 + 200_500);
      const over = reusable(s, [host(4)]);
      // (t0 + 600 000 - (t0 + 200 500)) / 1000 = 399.5, rounded up
      expect(await verify(s, over.grantId, { liveHostsCap: 3 })).toEqual(capped(400));
    });
    await inUserDo(async (s, { clock }) => {
      const t0 = s.now();
      // a once grant released just before its 600 s window end: its lease runs 15 s past the release
      const late = redeemedOnce(s, [host(1)]);
      clock.set(t0 + 599_500);
      expect((await verify(s, late.grantId)).ok).toBe(true);
      // 1 ms before that lease end (t0 + 614 500): never 0, the whole second is 1
      clock.set(t0 + 614_499);
      expect(await verify(s, reusable(s, [host(2)]).grantId, { liveHostsCap: 1 })).toEqual(capped(1));
      // at the lease end it no longer counts
      clock.set(t0 + 614_500);
      expect((await verify(s, reusable(s, [host(3)]).grantId, { liveHostsCap: 1 })).ok).toBe(true);
    });
  });

  it("retryAfterSeconds is when enough leases have ended, not the first end: freeing one grant is not enough (RS16)", async () => {
    await rel();
    await inUserDo(async (s) => {
      // lease ends: 600 s and 1200 s; a set of two new hosts at a cap of two fits only once both have ended
      expect((await verify(s, reusable(s, [host(1)], {}, 600).grantId)).ok).toBe(true);
      expect((await verify(s, reusable(s, [host(2)], {}, 1200).grantId)).ok).toBe(true);
      const pair = reusable(s, [host(3), host(4)]);
      expect(await verify(s, pair.grantId, { liveHostsCap: 2 })).toEqual(capped(1200));
      // control: one new host fits once the first lease has ended
      expect(await verify(s, reusable(s, [host(5)]).grantId, { liveHostsCap: 2 })).toEqual(capped(600));
    });
    await inUserDo(async (s) => {
      // a host held by two grants is freed only when the later of them ends: h1 by A (600 s) and B (1200 s)
      expect((await verify(s, reusable(s, [host(1)], {}, 600).grantId)).ok).toBe(true);
      expect((await verify(s, reusable(s, [host(1), host(2)], {}, 1200).grantId)).ok).toBe(true);
      expect(await verify(s, reusable(s, [host(3)]).grantId, { liveHostsCap: 2 })).toEqual(capped(1200));
    });
  });

  it("a retry-after is advice for a new request: this grant's own release deadline does not bound it (RS16)", async () => {
    await rel();
    await inUserDo(async (s) => {
      // the live lease ends at 1200 s; a once grant whose release window closes at 300 s is told 1200, not 3600: the
      // consumer revokes it and asks again with a new approval once room frees (SEC-PP finding 4)
      expect((await verify(s, reusable(s, [host(1)], {}, 1200).grantId)).ok).toBe(true);
      const short = redeemedOnce(s, [host(2)], { release: { releaseRef: REL, windowMs: 300_000, hosts: [host(2)] } });
      expect(await verify(s, short.grantId, { liveHostsCap: 1 })).toEqual(capped(1200));
      expect(releasedAt(s, short.grantId)).toBeNull();
      // a reusable grant's expiry before or after the lease end makes no difference
      expect(await verify(s, reusable(s, [host(3)], {}, 900).grantId, { liveHostsCap: 1 })).toEqual(capped(1200));
      expect(await verify(s, reusable(s, [host(3)], {}, 1201).grantId, { liveHostsCap: 1 })).toEqual(capped(1200));
    });
    await inUserDo(async (s, { clock }) => {
      const t0 = s.now();
      // the fit time t0 + 600 000 seen from t0 + 700: 599.3 s, rounded up to 600, whatever the grant's own window
      expect((await verify(s, reusable(s, [host(1)], {}, 600).grantId)).ok).toBe(true);
      clock.set(t0 + 700);
      const tight = redeemedOnce(s, [host(2)], { release: { releaseRef: REL, windowMs: 599_800, hosts: [host(2)] } });
      expect(await verify(s, tight.grantId, { liveHostsCap: 1 })).toEqual(capped(600));
    });
  });

  it("a retry-after more than an hour away is clamped to 3600, 'not within the hour' (RS16)", async () => {
    await rel();
    await inUserDo(async (s) => {
      // the only live lease ends in two hours, well before this day-long grant's own expiry; the earliest fit is then,
      // so the answer is the ceiling
      expect((await verify(s, reusable(s, [host(1)], {}, 7200).grantId)).ok).toBe(true);
      expect(await verify(s, reusable(s, [host(2)], {}, 86_400).grantId, { liveHostsCap: 1 })).toEqual(capped(3600));
      // one second inside the hour is still the real wait
      expect((await verify(s, reusable(s, [host(3)], {}, 3599).grantId)).ok).toBe(true);
      expect(await verify(s, reusable(s, [host(4)]).grantId, { liveHostsCap: 2 })).toEqual(capped(3599));
    });
  });

  it("a set larger than the cap answers 3600 even with a host live", async () => {
    await rel();
    await inUserDo(async (s) => {
      // a live host whose lease ends in 60 s: its end could never let a set of three through a cap of 2
      expect((await verify(s, reusable(s, [host(9)], {}, 60).grantId)).ok).toBe(true);
      const g = reusable(s, [host(1), host(2), host(3)]);
      expect(await verify(s, g.grantId, { liveHostsCap: 2 })).toEqual(capped(3600));
      expect(releasedAt(s, g.grantId)).toBeNull();
      // control: one that fits alone takes its retry-after from that lease end
      expect(await verify(s, reusable(s, [host(1), host(2)]).grantId, { liveHostsCap: 2 })).toEqual(capped(60));
    });
  });

  it("a once release counts until the notAfter answered to the vault, past its own expiry", async () => {
    await rel();
    await inUserDo(async (s, { clock }) => {
      const t0 = s.now();
      const g = redeemedOnce(s, [host(1)]);
      const r = await verify(s, g.grantId);
      // the vault is told the window end (600 s), not the grant's 300 s redeem/check life
      expect(r).toEqual({ ok: true, leaseSeconds: 15, expiresAt: new Date(t0 + WINDOW).toISOString() });
      clock.set(g.expiresAt + 1);
      expect(await verify(s, reusable(s, [host(2)]).grantId, { liveHostsCap: 1 })).toEqual(capped(Math.ceil((t0 + WINDOW - s.now()) / 1000)));
      clock.set(t0 + WINDOW);
      expect((await verify(s, reusable(s, [host(3)]).grantId, { liveHostsCap: 1 })).ok).toBe(true);
    });
  });

  it("at a full cap an unknown grant id, a wrong releaseRef and a revoked grant each answer exactly { ok: false }", async () => {
    await rel();
    const wrongRef = await releaseRefOf("ppdevitem00000000000000001", "8");
    await inUserDo(async (s) => {
      for (let i = 1; i <= CAP; i++) expect((await verify(s, reusable(s, [host(i)]).grantId)).ok).toBe(true);
      const g = reusable(s, [host(6)]);
      // control: this grant would be refused by the cap
      expect(await verify(s, g.grantId)).toEqual(capped(3600));
      expect(await verify(s, newGrantId())).toStrictEqual({ ok: false });
      expect(await verify(s, g.grantId, { releaseRef: wrongRef })).toStrictEqual({ ok: false });
      revoke(s.storage, g.grantId, "user", s.now());
      expect(await verify(s, g.grantId)).toStrictEqual({ ok: false });
      expect(releasedAt(s, g.grantId)).toBeNull();
    });
  });

  it("a damaged own releaseHosts value on a single-host grant takes one slot", async () => {
    await rel();
    for (const bad of ["x", "[]"]) {
      await inUserDo(async (s) => {
        expect((await verify(s, reusable(s, [host(1)]).grantId)).ok).toBe(true);
        const g = reusable(s, [host(1)]);
        s.storage.sql.exec(`UPDATE "grant" SET releaseHosts = ? WHERE grantId = ?`, bad, g.grantId);
        // read as host(1) it would add nothing; damaged, it is one host of its own
        expect(await verify(s, g.grantId, { liveHostsCap: 1 }), bad).toMatchObject({ ok: false, code: "too_many_live_hosts" });
        expect((await verify(s, g.grantId, { liveHostsCap: 2 })).ok, bad).toBe(true);
      });
    }
  });

  it("a site verify of a grant whose releaseHosts is unreadable, or not the set's hosts, is unavailable and marks nothing (SEC-PP finding 2)", async () => {
    await rel();
    const set = [host(1), host(2), host(3)];
    for (const bad of [null, "x", "[]", JSON.stringify([host(1)]), JSON.stringify([host(1), host(2), host(4)])]) {
      await inUserDo(async (s) => {
        const g = reusable(s, set);
        s.storage.sql.exec(`UPDATE "grant" SET releaseHosts = ? WHERE grantId = ?`, bad, g.grantId);
        // counted as one host it would fit a cap of 5 while releasing three: refused instead, whatever the cap
        await expect(verify(s, g.grantId, { siteHosts: set }), String(bad)).rejects.toThrow("papers-please: unavailable");
        expect(releasedAt(s, g.grantId), String(bad)).toBeNull();
        expect(releasedCount(s), String(bad)).toBe(0);
      });
    }
    await inUserDo(async (s) => {
      // control: the stored hosts are the set's, so it releases and counts three
      const g = reusable(s, set);
      expect((await verify(s, g.grantId, { siteHosts: set })).ok).toBe(true);
      expect(await verify(s, reusable(s, [host(9)]).grantId, { liveHostsCap: 3 })).toMatchObject({ code: "too_many_live_hosts" });
    });
  });

  it("a malformed siteHosts refuses with exactly { ok: false }", async () => {
    await rel();
    const many = Array.from({ length: 17 }, (_, i) => `h${String(i).padStart(2, "0")}.example.com`);
    const holey = [host(1)];
    holey.length = 2;
    for (const bad of ["x", [], [host(1)], many, [host(2), host(1)], [host(1), host(1)], [host(1), "Bad Host"], holey, [host(1), 7]]) {
      await inUserDo(async (s) => {
        const g = reusable(s, [host(1), host(2)]);
        expect(await verify(s, g.grantId, { siteHosts: bad as string[] }), JSON.stringify(bad)).toStrictEqual({ ok: false });
        expect(releasedAt(s, g.grantId)).toBeNull();
      });
    }
  });

  it("a set that alone exceeds the cap, with nothing live, is refused with the largest retry-after", async () => {
    await rel();
    await inUserDo(async (s) => {
      const g = reusable(s, [host(1), host(2), host(3)]);
      expect(await verify(s, g.grantId, { liveHostsCap: 2 })).toEqual(capped(3600));
      expect(releasedAt(s, g.grantId)).toBeNull();
    });
  });

  it("a set of three with three hosts live is refused; with two live it succeeds", async () => {
    await rel();
    await inUserDo(async (s) => {
      const live = [1, 2, 3].map((i) => reusable(s, [host(i)]));
      for (const g of live) expect((await verify(s, g.grantId)).ok).toBe(true);
      const set = reusable(s, ["a.example.org", "b.example.org", "c.example.org"]);
      expect((await verify(s, set.grantId)).ok).toBe(false);
      expect(await verify(s, set.grantId)).toMatchObject({ code: "too_many_live_hosts" });
      revoke(s.storage, live[0]!.grantId, "user", s.now());
      expect((await verify(s, set.grantId)).ok).toBe(true);
      expect(releasedAt(s, set.grantId)).toBe(s.now());
    });
  });

  it("releasing a host that is already live does not take a second slot", async () => {
    await rel();
    await inUserDo(async (s) => {
      for (let i = 1; i <= 5; i++) expect((await verify(s, reusable(s, [host(i)]).grantId)).ok).toBe(true);
      // the same host again, alone and inside a set of live hosts: no new host, so no new slot
      expect((await verify(s, reusable(s, [host(3)]).grantId)).ok).toBe(true);
      expect((await verify(s, reusable(s, [host(1), host(2)]).grantId)).ok).toBe(true);
      // a reusable grant verified again counts its own hosts once
      const again = reusable(s, [host(4)]);
      expect((await verify(s, again.grantId)).ok).toBe(true);
      expect((await verify(s, again.grantId)).ok).toBe(true);
      // one new host among live ones is still over
      expect((await verify(s, reusable(s, [host(1), host(6)]).grantId)).ok).toBe(false);
    });
  });

  it("revoking a live grant frees its hosts for the next release", async () => {
    await rel();
    await inUserDo(async (s) => {
      const set = reusable(s, [host(1), host(2), host(3)]);
      expect((await verify(s, set.grantId)).ok).toBe(true);
      expect((await verify(s, reusable(s, [host(4), host(5)]).grantId)).ok).toBe(true);
      const next = reusable(s, [host(6), host(7)]);
      expect((await verify(s, next.grantId)).ok).toBe(false);
      revoke(s.storage, set.grantId, "user", s.now());
      expect((await verify(s, next.grantId)).ok).toBe(true);
    });
  });

  it("an expired lease stops counting", async () => {
    await rel();
    await inUserDo(async (s, { clock }) => {
      const t0 = s.now();
      const short = reusable(s, [host(1)], {}, 60);
      expect((await verify(s, short.grantId)).ok).toBe(true);
      const g = reusable(s, [host(2)]);
      clock.set(t0 + 59_999);
      expect(await verify(s, g.grantId, { liveHostsCap: 1 })).toEqual(capped(1));
      clock.set(t0 + 60_000);
      expect((await verify(s, g.grantId, { liveHostsCap: 1 })).ok).toBe(true);
    });
  });

  it("an approved but unreleased grant never counts", async () => {
    await rel();
    await inUserDo(async (s) => {
      // approved (and redeemed or not) but never released
      for (let i = 1; i <= 3; i++) reusable(s, [host(i)]);
      redeemedOnce(s, [host(4)]);
      grant(s, "once", { requestDigest: digestOf(seq++), release: { releaseRef: REL, windowMs: WINDOW, hosts: [host(5)] } });
      expect((await verify(s, reusable(s, [host(6)]).grantId, { liveHostsCap: 1 })).ok).toBe(true);
    });
  });

  it("two once grants approved within the cap but over it together: the first verify succeeds, the second is refused", async () => {
    await rel();
    // in order
    await inUserDo(async (s) => {
      expect((await verify(s, reusable(s, [host(1)]).grantId, { liveHostsCap: 3 })).ok).toBe(true);
      const x = redeemedOnce(s, [host(2), host(3)]);
      const y = redeemedOnce(s, [host(4), host(5)]);
      expect((await verify(s, x.grantId, { liveHostsCap: 3 })).ok).toBe(true);
      expect(await verify(s, y.grantId, { liveHostsCap: 3 })).toMatchObject({ ok: false, code: "too_many_live_hosts" });
      expect(releasedAt(s, y.grantId)).toBeNull();
    });
    // in parallel through the object's RPC: exactly one wins
    const stub = newHarnessStub();
    const clock = testClock();
    const [x, y] = await inUserDo(
      (s) => [redeemedOnce(s, [host(2), host(3)]).grantId, redeemedOnce(s, [host(4), host(5)]).grantId] as const,
      { stub, clock },
    );
    const results = await Promise.all(
      [x, y].map((id) => inUserDo((s) => releaseRpc(s, { auditPort: recordingPort() }).verifyForRelease(args(id, { liveHostsCap: 3 })), { stub, clock })),
    );
    expect(results.filter((r) => r.ok)).toHaveLength(1);
    // the winner counts until the window end it answered (600 s), not its own 300 s once expiry; that is when a new
    // request for the loser's hosts would fit, whatever the loser's own window (RS16, SEC-PP finding 4)
    expect(results.filter((r) => !r.ok)).toEqual([{ ok: false, code: "too_many_live_hosts", retryAfterSeconds: 600 }]);
  });

  // That the device release path never reads the cap is structural (deviceRelease has its own statement and never
  // calls verify); the end-to-end proof is the RS-12 probe of the live-hosts attack suite.
  it("a released pp-device grant for the same principal and session ref does not count towards the provider session", async () => {
    await rel();
    await inUserDo(async (s) => {
      // a released device grant (pp-device deployment, no release hosts) for the same principal and session ref
      const device = reusable(s, [host(1)], { deployment: "pp-device" });
      s.storage.sql.exec(`UPDATE "grant" SET releasedAt = ?, releaseHosts = NULL WHERE grantId = ?`, s.now(), device.grantId);
      expect((await verify(s, reusable(s, [host(2)]).grantId, { liveHostsCap: 1 })).ok).toBe(true);
      // the provider session's grants are live now; the device grant still verifies only through its own path,
      // which takes no cap: VerifyReleaseInput is the only input with liveHostsCap, and the device release never
      // calls verifyForRelease (its grant is on the pp-device binding the provider verify never matches)
      expect(await verify(s, device.grantId)).toEqual({ ok: false });
    });
  });

  it("a cap of 1 allows one host and refuses a second", async () => {
    await rel();
    await inUserDo(async (s) => {
      expect((await verify(s, reusable(s, [host(1)]).grantId, { liveHostsCap: 1 })).ok).toBe(true);
      expect(await verify(s, reusable(s, [host(2)]).grantId, { liveHostsCap: 1 })).toMatchObject({ code: "too_many_live_hosts" });
      expect((await verify(s, reusable(s, [host(1)]).grantId, { liveHostsCap: 1 })).ok).toBe(true);
    });
  });

  it("a legacy grant (no release hosts) counts as one host of its own, live or being released", async () => {
    await rel();
    await inUserDo(async (s) => {
      const legacy = grant(s, { reuseSeconds: 3600 }, { requestDigest: digestOf(seq++) });
      expect((await verify(s, legacy.grantId, { liveHostsCap: 1 })).ok).toBe(true);
      expect((await verify(s, reusable(s, [host(1)]).grantId, { liveHostsCap: 1 })).ok).toBe(false);
      expect((await verify(s, reusable(s, [host(1)]).grantId, { liveHostsCap: 2 })).ok).toBe(true);
      const other = grant(s, { reuseSeconds: 3600 }, { requestDigest: digestOf(seq++) });
      expect((await verify(s, other.grantId, { liveHostsCap: 2 })).ok).toBe(false);
      expect((await verify(s, other.grantId, { liveHostsCap: 3 })).ok).toBe(true);
    });
  });

  it("a missing or out-of-range liveHostsCap refuses", async () => {
    await rel();
    await inUserDo(async (s) => {
      const g = reusable(s, [host(1)]);
      for (const cap of [undefined, null, 0, -1, 101, 1.5, Number.NaN, Number.POSITIVE_INFINITY, "5", 5n]) {
        expect(await verify(s, g.grantId, { liveHostsCap: cap as never }), String(cap)).toEqual({ ok: false });
        expect(releasedAt(s, g.grantId)).toBeNull();
      }
      const { liveHostsCap: _, ...without } = args(g.grantId);
      expect(await verifyForRelease(s.storage, without as never, s.now(), PIN)).toEqual({ ok: false });
      expect(releasedAt(s, g.grantId)).toBeNull();
      expect((await verify(s, g.grantId, { liveHostsCap: 100 })).ok).toBe(true);
    });
  });

  const SITE = "example.com";
  const ENTRIES: SiteReleaseEntry[] = [
    { host: "a.example.com", ref: "ppdevitem00000000000000001" },
    { host: "b.example.com", ref: "ppdevitem00000000000000002", version: "3" },
    { host: "example.com", ref: "ppdevitem00000000000000003" },
  ].sort((p, q) => (p.host < q.host ? -1 : 1));
  const setGrant = async (s: UserState, mode: GrantSpec) => {
    const releaseRef = await siteReleaseSetRefOf(SITE, ENTRIES);
    const siteKey = await targetKey({ kind: "site", value: SITE });
    const g = grant(s, mode, { targetKey: siteKey, requestDigest: digestOf(seq++), release: { releaseRef, windowMs: WINDOW, hosts: ENTRIES.map((e) => e.host) } });
    return { g, releaseRef, siteKey };
  };

  it("a set grant is matched only by its set ref and site target key; a single release ref for one of its hosts is refused", async () => {
    await rel();
    await inUserDo(async (s) => {
      const { g, releaseRef, siteKey } = await setGrant(s, { reuseSeconds: 3600 });
      for (const e of ENTRIES) {
        const single = await releaseRefOf(e.ref, e.version);
        const hostKey = await targetKey({ kind: "host", value: e.host });
        for (const over of [{ releaseRef: single, targetKey: hostKey }, { releaseRef: single, targetKey: siteKey }, { releaseRef, targetKey: hostKey }]) {
          expect(await verify(s, g.grantId, over), e.host).toEqual({ ok: false });
        }
      }
      expect(releasedAt(s, g.grantId)).toBeNull();
      expect(await verify(s, g.grantId, { releaseRef, targetKey: siteKey })).toMatchObject({ ok: true, leaseSeconds: 15 });
    });
  });

  it("a once set grant released once is refused on reuse", async () => {
    await rel();
    await inUserDo(async (s) => {
      const { g, releaseRef, siteKey } = await setGrant(s, "once");
      const requestDigest = s.storage.sql.exec<{ requestDigest: string }>(`SELECT requestDigest FROM "grant" WHERE grantId = ?`, g.grantId).one().requestDigest;
      expect(redeem(s.storage, { ...BASE, targetKey: siteKey, requestDigest, displayDigest: D2 }, s.now())).toMatchObject({ ok: true, grantId: g.grantId });
      expect((await verify(s, g.grantId, { releaseRef, targetKey: siteKey })).ok).toBe(true);
      expect(await verify(s, g.grantId, { releaseRef, targetKey: siteKey })).toEqual({ ok: false });
      expect(releasedCount(s)).toBe(1);
    });
  });

  it("a set ref computed from changed, reordered or extra entries does not match", async () => {
    await rel();
    await inUserDo(async (s) => {
      const { g, siteKey } = await setGrant(s, { reuseSeconds: 3600 });
      const variants: SiteReleaseEntry[][] = [
        ENTRIES.map((e, i) => (i === 0 ? { ...e, ref: "ppdevitem00000000000000009" } : e)),
        ENTRIES.map((e, i) => (i === 1 ? { host: e.host, ref: e.ref } : e)),
        ENTRIES.map((e, i) => (i === 0 ? { ...e, version: "1" } : e)),
        [...ENTRIES, { host: "c.example.com", ref: "ppdevitem00000000000000004" }].sort((p, q) => (p.host < q.host ? -1 : 1)),
        ENTRIES.slice(0, 2),
      ];
      for (const v of variants) {
        expect(await verify(s, g.grantId, { releaseRef: await siteReleaseSetRefOf(SITE, v), targetKey: siteKey }), JSON.stringify(v)).toEqual({ ok: false });
      }
      // a reordered set has no ref at all: the encoding refuses it
      await expect(siteReleaseSetRefOf(SITE, [...ENTRIES].reverse())).rejects.toThrow();
      expect(releasedAt(s, g.grantId)).toBeNull();
    });
  });

  it("releaseRpc passes the cap refusal through and writes no AUDIT line and no history row", async () => {
    await rel();
    const lines: string[] = [];
    const orig = console.log;
    console.log = (...a: unknown[]) => {
      lines.push(a.map(String).join(" "));
    };
    try {
      await inUserDo(async (s, t) => {
        expect((await verify(s, reusable(s, [host(1)]).grantId, { liveHostsCap: 1 })).ok).toBe(true);
        const port = recordingPort();
        const g = reusable(s, [host(2)]);
        lines.length = 0;
        expect(await releaseRpc(s, { auditPort: port }).verifyForRelease(args(g.grantId, { liveHostsCap: 1 }))).toEqual(capped(3600));
        await t.settle();
        expect(lines.filter((l) => l.startsWith("AUDIT "))).toEqual([]);
        expect(port.rows.filter((r) => r.event === "grant.verified-for-release")).toHaveLength(0);
        expect(releasedCount(s)).toBe(1);
      });
    } finally {
      console.log = orig;
    }
  });
});
