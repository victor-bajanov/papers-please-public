// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { readCapped } from "../../src/util/stream";

function countingStream(totalChunks: number, chunkSize: number) {
  const state = { pulled: 0, cancelled: false };
  let n = 0;
  const stream = new ReadableStream<Uint8Array>(
    {
      pull(c) {
        if (n++ >= totalChunks) return c.close();
        state.pulled += chunkSize;
        c.enqueue(new Uint8Array(chunkSize).fill(0x61));
      },
      cancel() {
        state.cancelled = true;
      },
    },
    { highWaterMark: 0 },
  );
  return { stream, state };
}

describe("readCapped", () => {
  it("returns the bytes of a body within the cap", async () => {
    const { stream } = countingStream(3, 10);
    const r = await readCapped(stream, 30);
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.bytes.length).toBe(30);
  });

  it("stops and cancels once past the cap", async () => {
    const { stream, state } = countingStream(8 * 1024, 1024);
    const r = await readCapped(stream, 64 * 1024);
    expect(r).toEqual({ ok: false, reason: "too_large" });
    expect(state.pulled).toBeLessThanOrEqual(66 * 1024);
    expect(state.cancelled).toBe(true);
  });

  it("a null body is empty; a failing stream is an error", async () => {
    expect(await readCapped(null, 10)).toEqual({ ok: true, bytes: new Uint8Array(0) });
    const broken = new ReadableStream({ pull(c) { c.error(new Error("x")); } });
    expect(await readCapped(broken, 10)).toEqual({ ok: false, reason: "error" });
  });
});
