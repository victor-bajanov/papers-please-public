// SPDX-License-Identifier: BUSL-1.1
/**
 * Card S2 (SR-D18): the review budget, counted exactly in the UserDO over the
 * `review` table: reviews per device and per user in a rolling hour, input
 * bytes per user in a rolling day; cache hits, out-of-scope rows and reviews
 * that never reached the model are not counted.
 */
import { describe, expect, it } from "vitest";
import { budgetVerdict } from "../../src/review/budget";
import { ensureUserSchema } from "../../src/storage/migrate";
import { DEFAULT_REVIEW_POLICY, type ReviewPolicy } from "../../src/tenant/policy";
import { completeReviewInTx, insertReviewInTx, markReviewCalledInTx, type NewReview, type ReviewOutcome } from "../../src/user/review-store";
import { inUserDo } from "../user/support";

const T0 = Date.UTC(2026, 11, 19, 12, 0, 0);
const HOUR = 3_600_000;
const DAY = 86_400_000;

const policy = (budget: Partial<ReviewPolicy["budget"]> = {}): ReviewPolicy => ({
  ...DEFAULT_REVIEW_POLICY,
  enabled: true,
  budget: { perDevicePerHour: 2, perUserPerHour: 3, inputBytesPerUserPerDay: 1000, ...budget },
});

let n = 0;
function review(over: Partial<NewReview> = {}): NewReview {
  n++;
  return {
    approvalId: `r${n}`,
    kind: "device",
    state: "reviewing",
    intentDigest: null,
    files: [],
    inline: [],
    unresolved: [],
    remote: [],
    contents: [],
    inputBytes: 10,
    deviceId: "dev1",
    standingHold: null,
    deadline: T0 + 75_000,
    createdAt: T0,
    ...over,
  };
}

const REVIEWED = (cacheHit: boolean): ReviewOutcome => ({
  status: "reviewed",
  description: "d",
  accuracy: "matches",
  dangerous: false,
  reasons: [],
  remoteSeen: [],
  model: "test-model",
  promptVersion: "rv1",
  cacheHit,
});

/** Inserts `r`; marks it called (SR-D39) unless `called` is false; completes it with `outcome` when given. */
function add(sql: SqlStorage, r: NewReview, outcome?: ReviewOutcome, called = true): void {
  insertReviewInTx(sql, r);
  if (called) markReviewCalledInTx(sql, r.approvalId);
  if (outcome !== undefined) completeReviewInTx(sql, r.approvalId, outcome, r.createdAt + 1);
}

describe("budgetVerdict (SR-D18)", () => {
  it("an empty store is within budget; a request alone over the byte budget is not", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      expect(budgetVerdict(sql, policy(), "dev1", T0, 1000)).toEqual({ ok: true });
      expect(budgetVerdict(sql, policy(), "dev1", T0, 1001)).toEqual({ ok: false, exceeded: "inputBytesPerUserPerDay" });
    });
  });

  it("per device per hour: the Nth review in the rolling hour is the last allowed; another device is unaffected", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      add(sql, review({ createdAt: T0 }));
      expect(budgetVerdict(sql, policy(), "dev1", T0 + 1, 10)).toEqual({ ok: true });
      add(sql, review({ createdAt: T0 + 1 }));
      expect(budgetVerdict(sql, policy(), "dev1", T0 + 2, 10)).toEqual({ ok: false, exceeded: "perDevicePerHour" });
      expect(budgetVerdict(sql, policy(), "dev2", T0 + 2, 10)).toEqual({ ok: true });
      // rolling: the first review leaves the window exactly one hour after it was created
      expect(budgetVerdict(sql, policy(), "dev1", T0 + HOUR - 1, 10)).toEqual({ ok: false, exceeded: "perDevicePerHour" });
      expect(budgetVerdict(sql, policy(), "dev1", T0 + HOUR, 10)).toEqual({ ok: true });
    });
  });

  it("per user per hour counts every device and provider reviews; a provider request has no device budget", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      add(sql, review({ deviceId: "dev1" }));
      add(sql, review({ deviceId: "dev2" }));
      expect(budgetVerdict(sql, policy(), null, T0 + 1, 10)).toEqual({ ok: true });
      add(sql, review({ kind: "provider", deviceId: null }));
      expect(budgetVerdict(sql, policy(), "dev3", T0 + 1, 10)).toEqual({ ok: false, exceeded: "perUserPerHour" });
      expect(budgetVerdict(sql, policy(), null, T0 + 1, 10)).toEqual({ ok: false, exceeded: "perUserPerHour" });
      expect(budgetVerdict(sql, policy({ perUserPerHour: 4 }), null, T0 + 1, 10)).toEqual({ ok: true });
      expect(budgetVerdict(sql, policy(), null, T0 + HOUR, 10)).toEqual({ ok: true });
    });
  });

  it("bytes per user per day: the running sum plus this request may reach the limit, not pass it; the window rolls at 24 h", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      const p = policy({ perDevicePerHour: 100, perUserPerHour: 100 });
      add(sql, review({ inputBytes: 600, createdAt: T0 }));
      add(sql, review({ inputBytes: 300, createdAt: T0 + 2 * HOUR }));
      expect(budgetVerdict(sql, p, "dev1", T0 + 3 * HOUR, 100)).toEqual({ ok: true });
      expect(budgetVerdict(sql, p, "dev1", T0 + 3 * HOUR, 101)).toEqual({ ok: false, exceeded: "inputBytesPerUserPerDay" });
      expect(budgetVerdict(sql, p, "dev1", T0 + DAY - 1, 101)).toEqual({ ok: false, exceeded: "inputBytesPerUserPerDay" });
      expect(budgetVerdict(sql, p, "dev1", T0 + DAY, 700)).toEqual({ ok: true });
      expect(budgetVerdict(sql, p, "dev1", T0 + DAY, 701)).toEqual({ ok: false, exceeded: "inputBytesPerUserPerDay" });
    });
  });

  it("cache hits are not counted, for reviews or bytes; a cache miss is", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      const p = policy({ perDevicePerHour: 1, perUserPerHour: 1, inputBytesPerUserPerDay: 100 });
      for (let i = 0; i < 5; i++) add(sql, review({ inputBytes: 100 }), REVIEWED(true));
      expect(budgetVerdict(sql, p, "dev1", T0 + 1, 100)).toEqual({ ok: true });
      add(sql, review({ inputBytes: 1 }), REVIEWED(false));
      expect(budgetVerdict(sql, p, "dev1", T0 + 1, 1)).toEqual({ ok: false, exceeded: "perDevicePerHour" });
    });
  });

  it("SR-D39: only rows the UserDO called the reviewer for count, whatever why came back; out-of-scope and uncalled rows never do", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      const p = policy({ perDevicePerHour: 1, perUserPerHour: 1, inputBytesPerUserPerDay: 10_000 });
      add(sql, review({ state: "out-of-scope", deadline: null }), undefined, false);
      for (const why of ["budget", "disabled", "unverified", "no-intent", "too-large", "timeout"] as const) add(sql, review(), { status: "not-reviewed", why }, false);
      add(sql, review(), undefined, false); // reviewing, not called yet
      add(sql, review(), REVIEWED(false), false);
      expect(budgetVerdict(sql, p, "dev1", T0 + 1, 10)).toEqual({ ok: true });
      // a called row counts even when the reviewer answered budget, disabled or too-large (MINOR-2)
      for (const why of ["unavailable", "timeout", "refused", "malformed", "too-large", "budget", "disabled", "unverified", "no-intent"] as const) {
        const r = review();
        add(sql, r, { status: "not-reviewed", why });
        expect(budgetVerdict(sql, p, "dev1", T0 + 1, 10), why).toEqual({ ok: false, exceeded: "perDevicePerHour" });
        sql.exec("DELETE FROM review WHERE approvalId = ?", r.approvalId);
      }
      add(sql, review()); // called, in flight: counted
      expect(budgetVerdict(sql, p, "dev1", T0 + 1, 10)).toEqual({ ok: false, exceeded: "perDevicePerHour" });
    });
  });

  it("MINOR-1: a store fault is over budget, never thrown", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      const broken = new Proxy(sql, {
        get(target, prop) {
          if (prop === "exec") {
            return (q: string, ...b: SqlStorageValue[]) => {
              if (q.includes("FROM review")) throw new Error("storage fault");
              return target.exec(q, ...b);
            };
          }
          return Reflect.get(target, prop, target) as unknown;
        },
      });
      expect(budgetVerdict(broken, policy(), "dev1", T0, 1)).toEqual({ ok: false, exceeded: "invalid" });
      expect(budgetVerdict(sql, policy(), "dev1", T0, 67_108_865)).toEqual({ ok: false, exceeded: "invalid" });
    });
  });

  it("fails closed: a malformed budget or request size is over budget, never thrown", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      for (const b of [{ perDevicePerHour: 0 }, { perUserPerHour: -1 }, { inputBytesPerUserPerDay: 1.5 }, { perDevicePerHour: Number.NaN }, { perUserPerHour: "3" as never }]) {
        expect(budgetVerdict(sql, policy(b), "dev1", T0, 1), JSON.stringify(b)).toEqual({ ok: false, exceeded: "invalid" });
      }
      expect(budgetVerdict(sql, null as never, "dev1", T0, 1)).toEqual({ ok: false, exceeded: "invalid" });
      for (const bytes of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
        expect(budgetVerdict(sql, policy(), "dev1", T0, bytes), String(bytes)).toEqual({ ok: false, exceeded: "invalid" });
      }
      expect(budgetVerdict(sql, policy(), "dev1", Number.NaN, 1)).toEqual({ ok: false, exceeded: "invalid" });
    });
  });
});
