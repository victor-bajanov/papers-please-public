// SPDX-License-Identifier: BUSL-1.1
/** util/within.ts: the one time limit both release paths use (S6 alt-1). */
import { describe, expect, it } from "vitest";
import { TIMED_OUT, within } from "../../src/util/within";

const never = (): Promise<never> => new Promise<never>(() => undefined);

describe("util/within", () => {
  it("answers fn's result inside the window", async () => {
    const waited: Promise<unknown>[] = [];
    await expect(within(async () => 7, 100, (p) => waited.push(p))).resolves.toBe(7);
    expect(waited.length).toBe(1);
  });

  it("rejects with TIMED_OUT after ms", async () => {
    const started = Date.now();
    await expect(within(never, 40, () => undefined)).rejects.toBe(TIMED_OUT);
    expect(Date.now() - started).toBeGreaterThanOrEqual(30);
  });

  it("a synchronous throw of fn is a rejection, not a throw", async () => {
    const boom = new Error("boom");
    let p: Promise<unknown> | undefined;
    expect(() => {
      p = within(
        () => {
          throw boom;
        },
        100,
        () => undefined,
      );
    }).not.toThrow();
    await expect(p).rejects.toBe(boom);
  });

  it("hands waitUntil the abandoned promise exactly once, with its late rejection swallowed", async () => {
    const waited: Promise<unknown>[] = [];
    let fail: (e: unknown) => void = () => undefined;
    const late = new Promise<never>((_, reject) => {
      fail = reject;
    });
    await expect(within(() => late, 20, (p) => waited.push(p))).rejects.toBe(TIMED_OUT);
    expect(waited.length).toBe(1);
    fail(new Error("late"));
    await expect(waited[0]).resolves.toBeUndefined();
  });

  it("a waitUntil that throws is swallowed", async () => {
    const thrower = (): void => {
      throw new Error("no context");
    };
    await expect(within(async () => "ok", 100, thrower)).resolves.toBe("ok");
    await expect(within(never, 20, thrower)).rejects.toBe(TIMED_OUT);
  });

  it("a pause is cut with false when the window closes, and true when it ends inside it", async () => {
    let cut: boolean | undefined;
    const started = Date.now();
    await expect(
      within(
        async (limit) => {
          cut = await limit.pause(1000);
          return never();
        },
        50,
        () => undefined,
      ),
    ).rejects.toBe(TIMED_OUT);
    // the pause was ended by the race, not by its own 1000 ms timer
    await new Promise((r) => setTimeout(r, 0));
    expect(cut).toBe(false);
    expect(Date.now() - started).toBeLessThan(500);
    let whole: boolean | undefined;
    await within(
      async (limit) => {
        whole = await limit.pause(10);
      },
      200,
      () => undefined,
    );
    expect(whole).toBe(true);
  });

  it("a pause asked after the window closed answers false at once, with no timer of its own (M1-vault N1)", async () => {
    let asked: { answer: boolean; tookMs: number } | undefined;
    let done: () => void = () => undefined;
    const finished = new Promise<void>((r) => {
      done = r;
    });
    const late = new Promise<void>((r) => setTimeout(r, 60));
    await expect(
      within(
        async (limit) => {
          await late;
          const at = Date.now();
          const answer = await limit.pause(1000);
          asked = { answer, tookMs: Date.now() - at };
          done();
          return never();
        },
        20,
        () => undefined,
      ),
    ).rejects.toBe(TIMED_OUT);
    await finished;
    expect(asked?.answer).toBe(false);
    expect(asked?.tookMs).toBeLessThan(100);
  });

  it("remaining() reads the given clock against the window's end", async () => {
    let t = 1000;
    let left: number | undefined;
    await within(
      (limit) => {
        t += 30;
        left = limit.remaining();
      },
      100,
      () => undefined,
      () => t,
    );
    expect(left).toBe(70);
  });
});
