// SPDX-License-Identifier: BUSL-1.1
/**
 * P4B-03 (plan D16, D47, B5): the device nonce store, in workerd over a real
 * Durable Object SQLite storage. A `(keyid, nonce)` pair is recorded once and
 * is `replayed` while its row exists. The row is live (counted by the caps)
 * until `(created + 61) × 1000` ms and deleted only `NONCE_PRUNE_SLACK_MS`
 * after that, so a clock that steps forward and back by up to the slack never
 * frees a live pair. A keyid at its own limit, or a store at its cap, is
 * `full` and nothing is evicted; a `created` outside the step-5 window of the
 * object's clock is `stale` and nothing is recorded.
 */
import { runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
  ensureNonceTable,
  NONCE_PRUNE_BATCH,
  NONCE_PRUNE_SLACK_MS,
  NONCE_STORE_CAP,
  recordNonce,
  TENANT_NONCE_PER_KEY,
  USER_NONCE_PER_KEY,
} from "../../src/device/nonce-store";
import { newHarnessStub } from "../user/support";

/** Two keyids and nonces of the PROTOCOL §9.1 forms (public test values). */
const K1 = "ppd_76qBQ2XleSQ6hSoFpM8SJjTFUgWt4_zeO0BEtaT1r0w";
const K2 = "ppd_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const N1 = "AAAAAAAAAAAAAAAAAAAAAA";
const N2 = "BBBBBBBBBBBBBBBBBBBBBA";

/** Real time for the tests: 2026-11-24T12:00:00Z, in ms; `T` is the same in seconds. */
const NOW = Date.UTC(2026, 10, 24, 12, 0, 0);
const T = NOW / 1000;
/** Seconds after a row's expiry at which it is deleted. */
const S = 121;

/** A nonce of the §9.1 form for index `i` (22 base64url characters, the last in [AQgw]). */
function nonceOf(i: number): string {
  return i.toString(36).padStart(21, "x").slice(-21) + "A";
}

/** `recordNonce` with the user-store limits unless given. */
function rec(sql: SqlStorage, k: string, n: string, created: number, now: number, cap = NONCE_STORE_CAP, perKey = USER_NONCE_PER_KEY) {
  return recordNonce(sql, k, n, created, now, perKey, cap);
}

async function inStore<R>(fn: (storage: DurableObjectStorage) => R | Promise<R>): Promise<R> {
  const stub = newHarnessStub() as DurableObjectStub<import("../harness/harness-worker").HarnessDO>;
  return runInDurableObject(stub, (_i, ctx) => fn(ctx.storage));
}

const rowsOf = (sql: SqlStorage) =>
  sql.exec<{ keyid: string; nonce: string; expiresAt: number }>("SELECT keyid, nonce, expiresAt FROM device_nonce ORDER BY keyid, nonce").toArray();

describe("device nonce store (P4B-03, D16, D47, B5)", () => {
  it("the limits: 10 000 per store, 64 per pending key in a tenant, 256 per device in a user, rows kept 121 s past expiry", () => {
    expect(NONCE_STORE_CAP).toBe(10_000);
    expect(TENANT_NONCE_PER_KEY).toBe(64);
    expect(USER_NONCE_PER_KEY).toBe(256);
    // D13: at most 100 pending enrolments per tenant; D18: at most 20 devices per user
    expect(100 * TENANT_NONCE_PER_KEY).toBeLessThan(NONCE_STORE_CAP);
    expect(20 * USER_NONCE_PER_KEY).toBeLessThan(NONCE_STORE_CAP);
    expect(NONCE_PRUNE_SLACK_MS).toBe(S * 1000);
    expect(NONCE_PRUNE_BATCH).toBe(200);
  });

  it("a pair is recorded once and replayed after", async () => {
    await inStore((storage) => {
      const sql = storage.sql;
      expect(rec(sql, K1, N1, T, NOW)).toBe("recorded");
      expect(rowsOf(sql)).toEqual([{ keyid: K1, nonce: N1, expiresAt: (T + 61) * 1000 }]);
      expect(rec(sql, K1, N1, T, NOW)).toBe("replayed");
      // a replay with another created value (a re-signed request reusing the nonce) is still a replay
      expect(rec(sql, K1, N1, T + 5, NOW + 5_000)).toBe("replayed");
      expect(rec(sql, K1, N1, T - 30, NOW)).toBe("replayed");
      // the last millisecond the pair can still pass step 5 (floor(now / 1000) = created + 60)
      expect(rec(sql, K1, N1, T + 60, (T + 61) * 1000 - 1)).toBe("replayed");
      // the pair is the key: another nonce of the same key, or the same nonce of another key, is new
      expect(rec(sql, K1, N2, T, NOW)).toBe("recorded");
      expect(rec(sql, K2, N1, T, NOW)).toBe("recorded");
      expect(rowsOf(sql)).toHaveLength(3);
      // a replay writes nothing
      expect(rowsOf(sql)[0]).toEqual({ keyid: K1, nonce: N1, expiresAt: (T + 61) * 1000 });
    });
  });

  it("a clock that steps forward and back within the slack never frees a live pair (review finding 1, steps up to 182 s)", async () => {
    await inStore((storage) => {
      const sql = storage.sql;
      expect(rec(sql, K1, N1, T, NOW)).toBe("recorded");
      // one call while the object's clock reads ahead: 182 s is the largest step that keeps a row
      // recorded at NOW (expiry NOW + 61 s, deleted at expiry + 121 s); the reviewer's 600 s exceeds the slack
      const AHEAD = 61 + S;
      expect(rec(sql, K2, N2, T + AHEAD, NOW + AHEAD * 1000 - 1)).toBe("recorded");
      // the clock is back: the first pair, captured and replayed inside its own window, is still a replay
      expect(rec(sql, K1, N1, T, NOW + 5_000)).toBe("replayed");
      expect(rowsOf(sql).map((r) => [r.keyid, r.nonce])).toEqual([
        [K1, N1],
        [K2, N2],
      ]);
    });
  });

  it("a row is deleted only 121 s after its expiry; then its pair can be recorded again", async () => {
    await inStore((storage) => {
      const sql = storage.sql;
      expect(rec(sql, K1, N1, T, NOW)).toBe("recorded");
      const expiry = (T + 61) * 1000;
      // expired but inside the slack: kept, still a replay, but no longer counted by the caps
      expect(rec(sql, K1, N1, T + 61, expiry)).toBe("replayed");
      expect(rec(sql, K1, N1, T + 61 + S, expiry + S * 1000 - 1)).toBe("replayed");
      expect(rec(sql, K2, N2, T + 61, expiry, 1, 1)).toBe("recorded");
      // at expiry + slack it is deleted and the pair is free
      const gone = expiry + S * 1000;
      expect(rec(sql, K1, N1, T + 61 + S, gone)).toBe("recorded");
      expect(rowsOf(sql)).toEqual([
        { keyid: K1, nonce: N1, expiresAt: (T + 61 + S + 61) * 1000 },
        { keyid: K2, nonce: N2, expiresAt: (T + 122) * 1000 },
      ]);
    });
  });

  it("deletable rows are pruned at most 200 per call, oldest first, and expired rows never count against a cap", async () => {
    await inStore((storage) => {
      const sql = storage.sql;
      for (let i = 0; i < 250; i++) expect(rec(sql, K1, nonceOf(i), T, NOW, 250, 250)).toBe("recorded");
      expect(rec(sql, K1, nonceOf(999), T, NOW, 250, 250)).toBe("full");
      // all 250 have expired: the caps count live rows only, even caps smaller than the expired backlog
      expect(rec(sql, K1, N1, T + 61, (T + 61) * 1000, 10, 10)).toBe("recorded");
      expect(rowsOf(sql)).toHaveLength(251);
      // once deletable, 200 go per call
      const later = (T + 61 + S) * 1000;
      expect(rec(sql, K2, N1, T + 61 + S, later, 10, 10)).toBe("recorded");
      expect(rowsOf(sql)).toHaveLength(251 - 200 + 1);
      expect(rec(sql, K2, N2, T + 61 + S, later, 10, 10)).toBe("recorded");
      expect(rowsOf(sql).map((r) => [r.keyid, r.nonce])).toEqual([
        [K1, N1],
        [K2, N1],
        [K2, N2],
      ]);
    });
  });

  it("a pair's own deletable row is freed even when the batch prune has not reached it", async () => {
    await inStore((storage) => {
      const sql = storage.sql;
      for (let i = 0; i < NONCE_PRUNE_BATCH; i++) expect(rec(sql, K1, nonceOf(i), T, NOW)).toBe("recorded");
      // the pair expires last, so the oldest-first batch of 200 leaves it in place
      expect(rec(sql, K2, N1, T + 1, NOW + 1_000)).toBe("recorded");
      const at = (T + 62 + S) * 1000;
      expect(rec(sql, K2, N1, T + 62 + S, at)).toBe("recorded");
      expect(rowsOf(sql)).toEqual([{ keyid: K2, nonce: N1, expiresAt: (T + 123 + S) * 1000 }]);
    });
  });

  it("the cap refuses as full and never evicts a live pair", async () => {
    await inStore((storage) => {
      const sql = storage.sql;
      const cap = 3;
      expect(rec(sql, K1, nonceOf(1), T, NOW, cap)).toBe("recorded");
      expect(rec(sql, K1, nonceOf(2), T + 1, NOW + 1_000, cap)).toBe("recorded");
      expect(rec(sql, K2, nonceOf(3), T + 2, NOW + 2_000, cap)).toBe("recorded");
      const before = rowsOf(sql);
      // full: refused, nothing inserted, nothing evicted (not even the oldest)
      expect(rec(sql, K2, nonceOf(4), T + 3, NOW + 3_000, cap)).toBe("full");
      expect(rec(sql, K1, nonceOf(5), T + 3, NOW + 3_000, cap)).toBe("full");
      expect(rowsOf(sql)).toEqual(before);
      // a live pair stays a replay whether or not the store is full
      expect(rec(sql, K1, nonceOf(1), T + 3, NOW + 3_000, cap)).toBe("replayed");
      // the refused pair was not recorded: once a slot frees up (the first pair's expiry), it is accepted
      const freed = (T + 61) * 1000;
      expect(rec(sql, K2, nonceOf(4), T + 61, freed, cap)).toBe("recorded");
      expect(rec(sql, K1, nonceOf(5), T + 61, freed, cap)).toBe("full");
      expect(rowsOf(sql).map((r) => r.nonce)).toEqual([nonceOf(1), nonceOf(2), nonceOf(3), nonceOf(4)]);
    });
  });

  it("one keyid at its own limit is full while another keyid still records (D47)", async () => {
    await inStore((storage) => {
      const sql = storage.sql;
      for (let i = 0; i < TENANT_NONCE_PER_KEY; i++) expect(recordNonce(sql, K1, nonceOf(i), T, NOW, TENANT_NONCE_PER_KEY, NONCE_STORE_CAP)).toBe("recorded");
      expect(recordNonce(sql, K1, nonceOf(999), T, NOW, TENANT_NONCE_PER_KEY, NONCE_STORE_CAP)).toBe("full");
      expect(recordNonce(sql, K2, N1, T, NOW, TENANT_NONCE_PER_KEY, NONCE_STORE_CAP)).toBe("recorded");
      // a live pair of the full keyid is still a replay, and nothing was evicted
      expect(recordNonce(sql, K1, nonceOf(0), T, NOW, TENANT_NONCE_PER_KEY, NONCE_STORE_CAP)).toBe("replayed");
      expect(rowsOf(sql)).toHaveLength(TENANT_NONCE_PER_KEY + 1);
      // the keyid's own rows expire and it records again
      expect(recordNonce(sql, K1, nonceOf(999), T + 61, (T + 61) * 1000, TENANT_NONCE_PER_KEY, NONCE_STORE_CAP)).toBe("recorded");
      // the store-wide cap still fails closed across keyids, under the per-key limit
      expect(recordNonce(sql, K2, N2, T + 61, (T + 61) * 1000, TENANT_NONCE_PER_KEY, 1)).toBe("full");
    });
  });

  it("a far-future created is bounded by its own expiry, and the store accepts honest pairs afterwards", async () => {
    await inStore((storage) => {
      const sql = storage.sql;
      // the server clock steps a year ahead, a request signed for that time is recorded, then the clock is corrected
      const FUTURE = NOW + 365 * 86_400_000;
      const F = FUTURE / 1000;
      expect(rec(sql, K1, N1, F + 60, FUTURE, 2)).toBe("recorded");
      expect(rowsOf(sql)).toEqual([{ keyid: K1, nonce: N1, expiresAt: (F + 121) * 1000 }]);
      // no high-water mark: honest pairs at real time are recorded, not taken as replays
      expect(rec(sql, K1, N2, T, NOW, 2)).toBe("recorded");
      expect(rec(sql, K1, N2, T, NOW, 2)).toBe("replayed");
      // the far-future row keeps exactly one slot until its own expiry
      expect(rec(sql, K2, N1, T + 61, (T + 61) * 1000, 2)).toBe("recorded");
      expect(rec(sql, K2, N2, T + 62, (T + 62) * 1000, 2)).toBe("full");
      expect(rec(sql, K2, N2, F + 121, (F + 121) * 1000, 2)).toBe("recorded");
      // and is deleted once the slack has passed too
      expect(rec(sql, K1, nonceOf(7), F + 121 + S, (F + 121 + S) * 1000, 2)).toBe("recorded");
      expect(rowsOf(sql).map((r) => r.nonce)).not.toContain(N1);
    });
  });

  it("a created outside the step-5 window of now is stale and records nothing, at the created + 61 boundary too", async () => {
    await inStore((storage) => {
      const sql = storage.sql;
      // verified by the Worker at second created + 60, recorded by the object one second later
      expect(rec(sql, K1, N1, T, (T + 61) * 1000 - 1)).toBe("recorded");
      expect(rec(sql, K1, N2, T, (T + 61) * 1000)).toBe("stale");
      expect(rec(sql, K1, N2, T + 61, NOW)).toBe("stale");
      expect(rec(sql, K1, N2, T - 61, NOW)).toBe("stale");
      expect(rec(sql, K1, N2, T + 10 * 365 * 86_400, NOW)).toBe("stale");
      // stale is answered before the replay check and writes nothing
      expect(rec(sql, K1, N1, T, (T + 61) * 1000)).toBe("stale");
      expect(rowsOf(sql)).toEqual([{ keyid: K1, nonce: N1, expiresAt: (T + 61) * 1000 }]);
      // so no row can be live beyond now + 121 s
      expect(rec(sql, K2, N1, T + 60, NOW)).toBe("recorded");
      expect(Math.max(...rowsOf(sql).map((r) => r.expiresAt))).toBe(NOW + 121_000);
    });
  });

  it("a failing transaction leaves the pair unrecorded", async () => {
    await inStore((storage) => {
      const sql = storage.sql;
      ensureNonceTable(sql);
      expect(() =>
        storage.transactionSync(() => {
          expect(rec(sql, K1, N1, T, NOW)).toBe("recorded");
          throw new Error("the operation the nonce authorises failed");
        }),
      ).toThrow("the operation the nonce authorises failed");
      expect(rowsOf(sql)).toEqual([]);
      // the same pair is accepted by the next, successful operation, inside its transaction
      expect(storage.transactionSync(() => rec(sql, K1, N1, T, NOW))).toBe("recorded");
      expect(storage.transactionSync(() => rec(sql, K1, N1, T, NOW))).toBe("replayed");
    });
  });

  it("malformed arguments are refused before anything is read or written", async () => {
    await inStore((storage) => {
      const sql = storage.sql;
      const bad: [unknown, unknown, unknown, unknown, unknown, unknown][] = [
        ["pps_PxDiCqUOOjoNgfsTI7ypO6QhPDWUk5Pt2EiOhWUUOmY", N1, T, NOW, 10, 10],
        [K1.slice(0, -1), N1, T, NOW, 10, 10],
        [K1, "AAAAAAAAAAAAAAAAAAAAAB", T, NOW, 10, 10],
        [K1, "AAAAAAAAAAAAAAAAAAAAA", T, NOW, 10, 10],
        [K1, "AAAAAAAAAAAAAAAAAAAA+A", T, NOW, 10, 10],
        [K1, N1, T + 0.5, NOW, 10, 10],
        [K1, N1, String(T), NOW, 10, 10],
        [K1, N1, -1, NOW, 10, 10],
        [K1, N1, T, NOW + 0.5, 10, 10],
        [K1, N1, T, Number.NaN, 10, 10],
        [K1, N1, T, NOW, 10, 0],
        [K1, N1, T, NOW, 10, -1],
        [K1, N1, T, NOW, 10, 1.5],
        [K1, N1, T, NOW, 10, Number.POSITIVE_INFINITY],
        [K1, N1, T, NOW, 0, 10],
        [K1, N1, T, NOW, 1.5, 10],
        [K1, N1, T, NOW, undefined, 10],
        [K1, N1, T, NOW, "64", 10],
        [undefined, N1, T, NOW, 10, 10],
        [K1, undefined, T, NOW, 10, 10],
      ];
      for (const [k, n, c, now, perKey, cap] of bad) {
        expect(
          () => recordNonce(sql, k as string, n as string, c as number, now as number, perKey as number, cap as number),
          JSON.stringify([k, n, c, now, perKey, cap]),
        ).toThrow("papers-please: invalid_request");
      }
      expect(sql.exec("SELECT name FROM sqlite_master WHERE name = 'device_nonce'").toArray()).toEqual([]);
    });
  });

  it("ensureNonceTable creates the D16 table once and is a no-op after", async () => {
    await inStore((storage) => {
      const sql = storage.sql;
      ensureNonceTable(sql);
      ensureNonceTable(sql);
      const cols = sql.exec<{ name: string; pk: number }>(`PRAGMA table_info("device_nonce")`).toArray();
      expect(cols.map((c) => [c.name, c.pk])).toEqual([
        ["keyid", 1],
        ["nonce", 2],
        ["expiresAt", 0],
      ]);
    });
  });
});
