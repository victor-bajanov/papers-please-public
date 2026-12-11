// SPDX-License-Identifier: BUSL-1.1
/** Long-poll waiters for getApproval (§5.1 "memory only", §4.2 waitMs ≤ 25000). */
import { describe, expect, it } from "vitest";
import { applyDecision } from "../../src/user/decide-service";
import { getApproval } from "../../src/user/approvals";
import { MAX_WAIT_MS, waitForChange, waiterCount } from "../../src/user/waiters";
import { newPending, PRINCIPAL, SESSION, T0 } from "./approval-fixtures";
import { inUserDo, type TestClock } from "./support";

/** A clock that follows real time from T0 (timers move it), and can be jumped. */
function liveClock(): TestClock {
  const realStart = Date.now();
  let offset = T0;
  return {
    now: () => offset + (Date.now() - realStart),
    set: (ms) => {
      offset = ms - (Date.now() - realStart);
    },
    advance: (ms) => {
      offset += ms;
    },
  };
}

const args = (approvalId: string, waitMs?: number) => ({
  deployment: "gmail-test",
  principal: PRINCIPAL,
  sessionRef: SESSION,
  approvalId,
  ...(waitMs === undefined ? {} : { waitMs }),
});

const approve = (s: Parameters<typeof applyDecision>[0], id: string) =>
  applyDecision(s, {
    approvalId: id,
    actorUserId: s.who.userId,
    decision: {
      outcome: "approved",
      actor: { issuer: "https://idp.example", subject: "alice" },
      assurance: { userVerified: true, authTime: Math.floor(s.now() / 1000), method: "passkey" },
      evidence: null,
    },
  });

describe("waiters", () => {
  it("getApproval with waitMs resolves on approve before the timeout", async () => {
    await inUserDo(
      async (s) => {
        const id = await newPending(s);
        const started = Date.now();
        const p = getApproval(s, args(id, 20_000));
        await new Promise((r) => setTimeout(r, 20));
        expect(waiterCount(s, id)).toBe(1);
        expect(approve(s, id).ok).toBe(true);
        const r = await p;
        expect(r.status).toBe("approved");
        expect(Date.now() - started).toBeLessThan(5000);
        expect(waiterCount(s, id)).toBe(0);
      },
      { clock: liveClock() },
    );
  });

  it("resolves at expiry", async () => {
    const c = liveClock();
    await inUserDo(
      async (s) => {
        const id = await newPending(s, { ttlSeconds: 30 });
        // jump to 150 ms before expiry
        c.advance(30_000 - 150);
        const started = Date.now();
        const r = await getApproval(s, args(id, 20_000));
        expect(r.status).toBe("expired");
        expect(Date.now() - started).toBeLessThan(5000);
      },
      { clock: c },
    );
  });

  it("returns pending after waitMs", async () => {
    await inUserDo(
      async (s) => {
        const id = await newPending(s);
        const started = Date.now();
        const r = await getApproval(s, args(id, 100));
        expect(r).toEqual({ status: "pending", expiresAt: expect.any(String) });
        expect(Date.now() - started).toBeGreaterThanOrEqual(90);
        expect(waiterCount(s, id)).toBe(0);
      },
      { clock: liveClock() },
    );
  });

  it("waitMs above 25000 is clamped", async () => {
    expect(MAX_WAIT_MS).toBe(25_000);
    await inUserDo(
      async (s) => {
        const id = await newPending(s);
        const seen: number[] = [];
        const realSetTimeout = globalThis.setTimeout;
        globalThis.setTimeout = ((fn: () => void, ms?: number) => {
          seen.push(ms ?? 0);
          return realSetTimeout(fn, 1);
        }) as typeof setTimeout;
        try {
          const r = await waitForChange(s, id, 600_000);
          expect(r).toBe("timeout");
        } finally {
          globalThis.setTimeout = realSetTimeout;
        }
        expect(Math.max(...seen)).toBe(25_000);
      },
      { clock: liveClock() },
    );
  });

  it("no wait, unknown id or another session's approval: an immediate answer", async () => {
    await inUserDo(
      async (s) => {
        const id = await newPending(s);
        expect(await getApproval(s, args(id))).toMatchObject({ status: "pending" });
        expect(await getApproval(s, args("AAAAAAAAAAAAAAAAAAAAAB", 20_000))).toEqual({ status: "not_found" });
        expect(await getApproval(s, { ...args(id, 20_000), sessionRef: "fedcba9876543210" })).toEqual({ status: "not_found" });
        expect(await getApproval(s, args(id, -5))).toMatchObject({ status: "pending" });
        expect(waiterCount(s, id)).toBe(0);
      },
      { clock: liveClock() },
    );
  });

  it("a decided approval answers at once with its state", async () => {
    await inUserDo(
      async (s) => {
        const id = await newPending(s);
        approve(s, id);
        const started = Date.now();
        expect(await getApproval(s, args(id, 20_000))).toMatchObject({ status: "approved" });
        expect(Date.now() - started).toBeLessThan(1000);
      },
      { clock: liveClock() },
    );
  });
});
