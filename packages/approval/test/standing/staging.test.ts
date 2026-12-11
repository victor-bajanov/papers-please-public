// SPDX-License-Identifier: BUSL-1.1
/**
 * Card D2: ceremony staging of a standing spec (`standing/staging.ts`) over
 * D1's `standing_begin` table. A spec is staged under a live nonce minted in
 * the same transaction; it is read (peek) without consuming and taken once,
 * in the caller's transaction, only for the approval (timed) or none
 * (configured) it was staged for, only before it expires, only under the
 * digest the ceremony verified, and only when it still re-reads and hashes to
 * the digest stored with it.
 */
import { describe, expect, it } from "vitest";
import { canonicalSpec, specDigest, specDigestSync, validateSpec, type StandingSpec } from "../../src/standing/spec";
import { STAGE_MAX_LIVE, STAGE_TTL_MS, stageSpecInTx, stagedDigest, takeStagedSpecInTx } from "../../src/standing/staging";
import { ensureUserSchema } from "../../src/storage/migrate";
import { isCurrentPasskeyCeremony, mint } from "../../src/user/nonces";
import type { UserState } from "../../src/user/state";
import { hexOf } from "../../src/util/bytes";
import { newApprovalId } from "../../src/util/ids";
import { CEIL, configuredRaw, providerMatcher, timedRaw } from "../user/standing-fixtures";
import { inUserDo } from "../user/support";

const A = newApprovalId();
const B = newApprovalId();
const S1 = "1".repeat(64);

function randomHex64(): string {
  return hexOf(crypto.getRandomValues(new Uint8Array(32)));
}

interface Fixture {
  spec: StandingSpec;
  digest: string;
}

async function configured(now: number, limits: Record<string, unknown> = {}): Promise<Fixture> {
  const spec = validateSpec(configuredRaw(providerMatcher(), limits), CEIL, now);
  return { spec, digest: await specDigest(spec) };
}

async function timed(now: number, limits: Record<string, unknown> = {}): Promise<Fixture> {
  const spec = validateSpec(timedRaw(limits), CEIL, now);
  return { spec, digest: await specDigest(spec) };
}

/** Mints the ceremony's nonce (approval for a timed spec, `standing-create` for a configured one) and stages in one transaction. */
function begin(s: UserState, approvalId: string | null, f: Fixture, identityRef = randomHex64(), now = s.now()): string {
  const sql = s.storage.sql;
  return s.storage.transactionSync(() => {
    const nonce =
      approvalId === null
        ? mint(sql, { purpose: "standing-create", identityRef, bindingDigest: f.digest }, now)
        : mint(sql, { approvalId, identityRef, bindingDigest: "c".repeat(64) }, now);
    stageSpecInTx(sql, nonce, approvalId, f.spec, f.digest, now);
    return nonce;
  });
}

function rows(sql: SqlStorage): number {
  ensureUserSchema(sql);
  return sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM standing_begin").one().n;
}

function err(fn: () => unknown): string {
  try {
    fn();
    return "ok";
  } catch (e) {
    return (e as Error).message;
  }
}

describe("ceremony staging (Card D2)", () => {
  it("specDigestSync (used inside the transaction) is B1's specDigest for both kinds", async () => {
    const now = Date.UTC(2026, 10, 23, 12);
    for (const f of [await configured(now), await timed(now)]) expect(specDigestSync(f.spec)).toBe(f.digest);
  });

  it("a staged spec is taken once", async () => {
    await inUserDo(async (s) => {
      const sql = s.storage.sql;
      const now = s.now();
      // the two legal pairs: a timed spec on an approval, a configured one on none
      for (const [approvalId, f] of [
        [A, await timed(now)],
        [null, await configured(now)],
      ] as [string | null, Fixture][]) {
        const nonce = begin(s, approvalId, f);
        expect(rows(sql)).toBe(1);
        const got = s.storage.transactionSync(() => takeStagedSpecInTx(sql, nonce, approvalId, f.digest, now + 1));
        expect(got).not.toBeNull();
        expect(got!.specDigest).toBe(f.digest);
        // a spec B1 parsed afresh: B1's functions accept it, and it is the same spec
        expect(canonicalSpec(got!.spec)).toBe(canonicalSpec(f.spec));
        expect(await specDigest(got!.spec)).toBe(f.digest);
        expect(Object.isFrozen(got!.spec)).toBe(true);
        // deleted when taken: a second take (or read) finds nothing
        expect(rows(sql)).toBe(0);
        expect(s.storage.transactionSync(() => takeStagedSpecInTx(sql, nonce, approvalId, f.digest, now + 1))).toBeNull();
        expect(stagedDigest(sql, nonce, approvalId, now + 1)).toBeNull();
      }
    });
  });

  it("the spec kind is tied to the slot: timed on an approval, configured on none", async () => {
    await inUserDo(async (s) => {
      const sql = s.storage.sql;
      const now = s.now();
      const t = await timed(now);
      const c = await configured(now);
      // the two illegal pairs are refused at stage
      expect(err(() => begin(s, null, t))).toBe("papers-please: invalid_request");
      expect(err(() => begin(s, A, c))).toBe("papers-please: invalid_request");
      expect(rows(sql)).toBe(0);
      // a stored row that breaks the rule is null for the read and the take
      const n1 = begin(s, A, t);
      sql.exec("UPDATE standing_begin SET spec = ?, specDigest = ? WHERE nonce = ?", canonicalSpec(c.spec), c.digest, n1);
      expect(stagedDigest(sql, n1, A, now)).toBeNull();
      expect(takeStagedSpecInTx(sql, n1, A, c.digest, now)).toBeNull();
      const n2 = begin(s, null, c);
      sql.exec("UPDATE standing_begin SET spec = ?, specDigest = ? WHERE nonce = ?", canonicalSpec(t.spec), t.digest, n2);
      expect(stagedDigest(sql, n2, null, now)).toBeNull();
      expect(takeStagedSpecInTx(sql, n2, null, t.digest, now)).toBeNull();
    });
  });

  it("an expired or foreign staged spec is null", async () => {
    await inUserDo(async (s, { clock }) => {
      const sql = s.storage.sql;
      const now = s.now();
      const t = await timed(now);
      const c = await configured(now);
      // unknown nonce
      const unknown = mint(sql, { purpose: "admin", identityRef: S1, bindingDigest: c.digest }, now);
      expect(takeStagedSpecInTx(sql, unknown, null, c.digest, now)).toBeNull();
      expect(stagedDigest(sql, unknown, null, now)).toBeNull();
      // foreign: staged for A, never taken for B or for no approval; staged for none, never taken for A
      const na = begin(s, A, t);
      expect(takeStagedSpecInTx(sql, na, B, t.digest, now)).toBeNull();
      expect(takeStagedSpecInTx(sql, na, null, t.digest, now)).toBeNull();
      const nn = begin(s, null, c);
      expect(takeStagedSpecInTx(sql, nn, A, c.digest, now)).toBeNull();
      // a foreign take does not spend it: the right caller still takes it, once
      expect(takeStagedSpecInTx(sql, na, A, t.digest, now)?.specDigest).toBe(t.digest);
      expect(takeStagedSpecInTx(sql, nn, null, c.digest, now)?.specDigest).toBe(c.digest);
      // expired: at expiresAt (now + 60 s) and after it is null, and the row is gone
      const ne = begin(s, A, t);
      expect(takeStagedSpecInTx(sql, ne, A, t.digest, now + STAGE_TTL_MS)).toBeNull();
      expect(rows(sql)).toBe(0);
      const ne2 = begin(s, null, c);
      expect(takeStagedSpecInTx(sql, ne2, null, c.digest, now + STAGE_TTL_MS + 5000)).toBeNull();
      expect(rows(sql)).toBe(0);
      // a take with the wrong approvalId on an expired row is null too (the expired row is deleted)
      const ne3 = begin(s, A, t);
      expect(takeStagedSpecInTx(sql, ne3, B, t.digest, now + STAGE_TTL_MS)).toBeNull();
      expect(rows(sql)).toBe(0);
      // malformed arguments are null, never a throw, and never spend the row
      clock.set(now);
      const nm = begin(s, A, t);
      for (const [n, a, d, at] of [
        ["short", A, t.digest, now],
        [nm, "x", t.digest, now],
        [nm, undefined, t.digest, now],
        [nm, A, t.digest, Number.NaN],
        [nm, A, t.digest, 1.5],
        [null, A, t.digest, now],
        [nm, A, "", now],
        [nm, A, t.digest.toUpperCase(), now],
        [nm, A, undefined, now],
      ] as [string, string | null, string, number][]) {
        expect(takeStagedSpecInTx(sql, n, a, d, at)).toBeNull();
        expect(stagedDigest(sql, n, a, at)).toBe(n === nm && a === A && at === now ? t.digest : null);
      }
      expect(takeStagedSpecInTx(sql, nm, A, t.digest, now)?.specDigest).toBe(t.digest);
    });
  });

  it("take with another digest is null and leaves the row", async () => {
    await inUserDo(async (s) => {
      const sql = s.storage.sql;
      const now = s.now();
      const c = await configured(now);
      const other = await configured(now, { usesPerHour: 5 });
      const n = begin(s, null, c);
      expect(takeStagedSpecInTx(sql, n, null, other.digest, now)).toBeNull();
      expect(takeStagedSpecInTx(sql, n, null, "0".repeat(64), now)).toBeNull();
      expect(rows(sql)).toBe(1);
      expect(takeStagedSpecInTx(sql, n, null, c.digest, now)?.specDigest).toBe(c.digest);
    });
  });

  it("the read does not consume and applies the same expiry, approvalId and tamper rules", async () => {
    await inUserDo(async (s) => {
      const sql = s.storage.sql;
      const now = s.now();
      const t = await timed(now);
      const n = begin(s, A, t);
      // repeated reads answer the digest and spend nothing
      for (let i = 0; i < 3; i++) expect(stagedDigest(sql, n, A, now)).toBe(t.digest);
      expect(rows(sql)).toBe(1);
      // the same approvalId rule, both ways
      expect(stagedDigest(sql, n, B, now)).toBeNull();
      expect(stagedDigest(sql, n, null, now)).toBeNull();
      // the same expiry
      expect(stagedDigest(sql, n, A, now + STAGE_TTL_MS - 1)).toBe(t.digest);
      expect(stagedDigest(sql, n, A, now + STAGE_TTL_MS)).toBeNull();
      expect(rows(sql)).toBe(1);
      // the same tamper rule (and the read deletes nothing)
      const other = await timed(now, { usesPerHour: 5 });
      sql.exec("UPDATE standing_begin SET spec = ? WHERE nonce = ?", canonicalSpec(other.spec), n);
      expect(stagedDigest(sql, n, A, now)).toBeNull();
      expect(rows(sql)).toBe(1);
      expect(takeStagedSpecInTx(sql, n, A, t.digest, now)).toBeNull();
    });
  });

  it("a tampered staged row is never taken, and is deleted", async () => {
    await inUserDo(async (s) => {
      const sql = s.storage.sql;
      const now = s.now();
      const c = await configured(now);
      const other = await configured(now, { usesPerHour: 5 });
      const canonical = canonicalSpec(c.spec);
      const tampers: [string, (n: string) => void][] = [
        // another valid spec under the first one's digest
        ["spec swapped", (n) => sql.exec("UPDATE standing_begin SET spec = ? WHERE nonce = ?", canonicalSpec(other.spec), n)],
        // the digest of another spec
        ["digest swapped", (n) => sql.exec("UPDATE standing_begin SET specDigest = ? WHERE nonce = ?", other.digest, n)],
        // the same spec, not in canonical form
        ["not canonical", (n) => sql.exec("UPDATE standing_begin SET spec = ? WHERE nonce = ?", JSON.stringify(JSON.parse(canonical), null, 1), n)],
        ["not JSON", (n) => sql.exec("UPDATE standing_begin SET spec = ? WHERE nonce = ?", canonical.slice(0, -1), n)],
        ["does not parse", (n) => sql.exec("UPDATE standing_begin SET spec = ? WHERE nonce = ?", JSON.stringify({ kind: "timed" }), n)],
        ["digest upper-case", (n) => sql.exec("UPDATE standing_begin SET specDigest = ? WHERE nonce = ?", c.digest.toUpperCase(), n)],
        ["expiry not a number", (n) => sql.exec("UPDATE standing_begin SET expiresAt = ? WHERE nonce = ?", "soon", n)],
      ];
      for (const [name, tamper] of tampers) {
        const n = begin(s, null, c);
        tamper(n);
        expect(takeStagedSpecInTx(sql, n, null, c.digest, now), name).toBeNull();
        expect(rows(sql), name).toBe(0);
      }
    });
  });

  it("stage stores only a spec B1 parsed, under its own digest, for a live nonce, and never replaces a staged row", async () => {
    await inUserDo(async (s) => {
      const sql = s.storage.sql;
      const now = s.now();
      const c = await configured(now);
      const other = await configured(now, { usesPerHour: 5 });
      const n = mint(sql, { purpose: "standing-create", identityRef: S1, bindingDigest: c.digest }, now);
      // a plain object (even one equal to a parsed spec) is not a spec B1 parsed
      for (const fake of [configuredRaw(providerMatcher()), JSON.parse(canonicalSpec(c.spec)), { ...c.spec }, null]) {
        expect(err(() => stageSpecInTx(sql, n, null, fake as StandingSpec, c.digest, now))).toBe("papers-please: unavailable");
      }
      // a digest that is not this spec's
      for (const d of [other.digest, c.digest.toUpperCase(), "", "0".repeat(64)]) {
        expect(err(() => stageSpecInTx(sql, n, null, c.spec, d, now))).toBe("papers-please: invalid_request");
      }
      expect(rows(sql)).toBe(0);
      // the row holds B1's canonical spec and digest, and expires with the nonce (now + 60 s)
      stageSpecInTx(sql, n, null, c.spec, c.digest, now);
      const row = sql
        .exec<{ approvalId: string | null; spec: string; specDigest: string; expiresAt: number }>("SELECT approvalId, spec, specDigest, expiresAt FROM standing_begin WHERE nonce = ?", n)
        .one();
      expect(STAGE_TTL_MS).toBe(60_000);
      expect(row).toEqual({ approvalId: null, spec: canonicalSpec(c.spec), specDigest: c.digest, expiresAt: now + STAGE_TTL_MS });
      // a second stage on the same nonce is refused, whatever it carries, and the first row is unchanged
      expect(err(() => stageSpecInTx(sql, n, null, other.spec, other.digest, now))).toBe("papers-please: invalid_request");
      expect(err(() => stageSpecInTx(sql, n, null, c.spec, c.digest, now))).toBe("papers-please: invalid_request");
      expect(takeStagedSpecInTx(sql, n, null, c.digest, now)?.specDigest).toBe(c.digest);
      // a nonce that was never minted, or has expired, is refused
      expect(err(() => stageSpecInTx(sql, "N".repeat(43), null, c.spec, c.digest, now))).toBe("papers-please: invalid_request");
      const old = mint(sql, { purpose: "standing-create", identityRef: "2".repeat(64), bindingDigest: c.digest }, now - STAGE_TTL_MS);
      expect(err(() => stageSpecInTx(sql, old, null, c.spec, c.digest, now))).toBe("papers-please: invalid_request");
      expect(rows(sql)).toBe(0);
    });
  });

  it("stage refuses a malformed nonce, approval id or time", async () => {
    await inUserDo(async (s) => {
      const sql = s.storage.sql;
      const now = s.now();
      const t = await timed(now);
      const n = mint(sql, { approvalId: A, identityRef: S1, bindingDigest: "c".repeat(64) }, now);
      const bad: [unknown, unknown, unknown][] = [
        ["short", A, now],
        [null, A, now],
        [n, "x", now],
        [n, undefined, now],
        [n, A, Number.NaN],
        [n, A, now + 0.5],
        [n, A, -1],
        [n, A, String(now)],
      ];
      for (const [nn, a, at] of bad) {
        expect(err(() => stageSpecInTx(sql, nn as string, a as string | null, t.spec, t.digest, at as number)), String([nn, a, at])).toBe("papers-please: invalid_request");
      }
      expect(rows(sql)).toBe(0);
    });
  });

  it("stage deletes expired, damaged and orphaned rows, and bounds the live ones", async () => {
    await inUserDo(async (s, { clock }) => {
      const sql = s.storage.sql;
      const c = await configured(s.now());
      const t = await timed(s.now());
      // 16 live ceremonies (distinct approvals) fill the table
      for (let i = 0; i < STAGE_MAX_LIVE; i++) begin(s, newApprovalId(), t, S1);
      expect(rows(sql)).toBe(STAGE_MAX_LIVE);
      // at the cap, another stage is refused (nothing is evicted silently)
      expect(err(() => begin(s, null, c))).toBe("papers-please: invalid_request");
      expect(rows(sql)).toBe(STAGE_MAX_LIVE);
      // once they expire, the next stage deletes them all and stores its own
      clock.advance(STAGE_TTL_MS);
      begin(s, null, c);
      expect(rows(sql)).toBe(1);
      // a damaged expiry (TEXT, or beyond now + 60 s) is swept by the next stage
      const d1 = begin(s, B, t);
      const d2 = begin(s, A, t);
      sql.exec("UPDATE standing_begin SET expiresAt = ? WHERE nonce = ?", "soon", d1);
      sql.exec("UPDATE standing_begin SET expiresAt = ? WHERE nonce = ?", s.now() + 10 * STAGE_TTL_MS, d2);
      expect(rows(sql)).toBe(3);
      begin(s, null, c);
      expect(rows(sql)).toBe(2);
    });
  });

  it("17 begins for the same identity, each superseding the last, never reach the cap", async () => {
    await inUserDo(async (s) => {
      const sql = s.storage.sql;
      const c = await configured(s.now());
      const t = await timed(s.now());
      for (let i = 0; i < STAGE_MAX_LIVE + 1; i++) begin(s, null, c, S1);
      // each mint replaced the previous nonce, so its staged row was an orphan and was swept
      expect(rows(sql)).toBe(1);
      for (let i = 0; i < STAGE_MAX_LIVE + 1; i++) begin(s, A, t, S1);
      expect(rows(sql)).toBe(2);
    });
  });

  it("a stage refused at the cap rolls back the mint made in the same transaction", async () => {
    await inUserDo(async (s) => {
      const sql = s.storage.sql;
      const c = await configured(s.now());
      const t = await timed(s.now());
      let last = "";
      for (let i = 0; i < STAGE_MAX_LIVE; i++) last = begin(s, newApprovalId(), t, S1);
      expect(isCurrentPasskeyCeremony(sql, last, s.now())).toBe(true);
      const before = sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM nonce").one().n;
      let minted = "";
      expect(
        err(() =>
          s.storage.transactionSync(() => {
            minted = mint(sql, { purpose: "standing-create", identityRef: S1, bindingDigest: c.digest }, s.now());
            stageSpecInTx(sql, minted, null, c.spec, c.digest, s.now());
          }),
        ),
      ).toBe("papers-please: invalid_request");
      // the nonce is gone and the ceremony slot is still the last committed one
      expect(sql.exec("SELECT 1 FROM nonce WHERE nonce = ?", minted).toArray()).toHaveLength(0);
      expect(sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM nonce").one().n).toBe(before);
      expect(isCurrentPasskeyCeremony(sql, last, s.now())).toBe(true);
      expect(rows(sql)).toBe(STAGE_MAX_LIVE);
    });
  });

  it("take runs in the caller's transaction: a rollback keeps the staged row", async () => {
    await inUserDo(async (s) => {
      const sql = s.storage.sql;
      const now = s.now();
      const t = await timed(now);
      const n = begin(s, A, t);
      expect(() =>
        s.storage.transactionSync(() => {
          expect(takeStagedSpecInTx(sql, n, A, t.digest, now)).not.toBeNull();
          throw new Error("later step failed");
        }),
      ).toThrow("later step failed");
      expect(rows(sql)).toBe(1);
      expect(s.storage.transactionSync(() => takeStagedSpecInTx(sql, n, A, t.digest, now))?.specDigest).toBe(t.digest);
    });
  });
});
