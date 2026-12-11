// SPDX-License-Identifier: BUSL-1.1
// The shared capped body reader (S6 reuse-2): the cap is checked before a
// chunk is kept, the reader is cancelled past it, and a stream error or a
// chunk that is not a Uint8Array throws a fixed text.
import { describe, expect, it } from "vitest";
import { discard, readCappedBytes, TOO_LARGE } from "../../src/util/read-capped";

/** A stream that enqueues `chunks` one per pull, then closes; records a cancel and every pull. */
function streamOf(chunks: unknown[]) {
  const state = { cancelled: false, pulls: 0 };
  let i = 0;
  const stream = new ReadableStream<Uint8Array>(
    {
      pull: (c) => {
        state.pulls++;
        if (i < chunks.length) c.enqueue(chunks[i++] as Uint8Array);
        else c.close();
      },
      cancel: () => void (state.cancelled = true),
    },
    { highWaterMark: 0 },
  );
  return { stream, state };
}

async function rejection(p: Promise<unknown>): Promise<Error> {
  try {
    await p;
  } catch (e) {
    expect(e).toBeInstanceOf(Error);
    return e as Error;
  }
  throw new Error("expected a rejection");
}

describe("util/read-capped", () => {
  it("reads a body exactly at the cap and joins its chunks", async () => {
    const { stream, state } = streamOf([Uint8Array.of(1, 2), Uint8Array.of(3), Uint8Array.of(4, 5)]);
    const out = await readCappedBytes(stream, 5);
    expect(out).toBeInstanceOf(Uint8Array);
    expect(Array.from(out as Uint8Array)).toEqual([1, 2, 3, 4, 5]);
    expect(state.cancelled).toBe(false);
  });

  it("one byte over the cap is TOO_LARGE, cancels the reader and reads no further", async () => {
    const { stream, state } = streamOf([Uint8Array.of(1, 2, 3), Uint8Array.of(4, 5, 6), Uint8Array.of(7)]);
    expect(await readCappedBytes(stream, 5)).toBe(TOO_LARGE);
    expect(state.cancelled).toBe(true);
    expect(state.pulls).toBe(2);
    const one = streamOf([new Uint8Array(6)]);
    expect(await readCappedBytes(one.stream, 5)).toBe(TOO_LARGE);
    expect(one.state.cancelled).toBe(true);
  });

  it("a body of very many empty or tiny chunks is read whole, never a RangeError (fix round 1)", async () => {
    const stream = new ReadableStream<Uint8Array>({
      start: (c) => {
        for (let i = 0; i < 250_000; i++) c.enqueue(new Uint8Array(0));
        c.enqueue(Uint8Array.of(1, 2));
        for (let i = 0; i < 250_000; i++) c.enqueue(new Uint8Array(0));
        c.enqueue(Uint8Array.of(3));
        c.close();
      },
    });
    const out = await readCappedBytes(stream, 5);
    expect(Array.from(out as Uint8Array)).toEqual([1, 2, 3]);
    const tiny = new ReadableStream<Uint8Array>({
      start: (c) => {
        for (let i = 0; i < 300_000; i++) c.enqueue(Uint8Array.of(i & 0xff));
        c.close();
      },
    });
    const all = (await readCappedBytes(tiny, 300_000)) as Uint8Array;
    expect(all.length).toBe(300_000);
    expect([all[0], all[255], all[256], all[299_999]]).toEqual([0, 255, 0, 299_999 & 0xff]);
  });

  it("an empty body is empty bytes", async () => {
    const { stream } = streamOf([]);
    const out = await readCappedBytes(stream, 5);
    expect(out).toBeInstanceOf(Uint8Array);
    expect((out as Uint8Array).length).toBe(0);
  });

  it("a stream error throws a fixed text, never the stream's own", async () => {
    const stream = new ReadableStream<Uint8Array>({ start: (c) => c.error(new Error("pp-stream-secret-text")) });
    const e = await rejection(readCappedBytes(stream, 5));
    expect(e.message).not.toContain("pp-stream-secret-text");
    expect(e.message).toBe("body unreadable");
  });

  it("a chunk that is not a Uint8Array throws the same fixed text and cancels the reader", async () => {
    for (const chunk of ["abc", 7, new ArrayBuffer(2), new DataView(new ArrayBuffer(2)), new Uint16Array(1), null, undefined, { byteLength: 1 }]) {
      const { stream, state } = streamOf([Uint8Array.of(1), chunk]);
      const e = await rejection(readCappedBytes(stream, 5));
      expect(e.message, String(chunk)).toBe("body unreadable");
      expect(state.cancelled, String(chunk)).toBe(true);
    }
  });

  it("discard cancels a body unread and never throws", async () => {
    const { stream, state } = streamOf([Uint8Array.of(1)]);
    discard(new Response(stream));
    await Promise.resolve();
    expect(state.cancelled).toBe(true);
    expect(state.pulls).toBe(0);
    expect(() => discard(new Response(null))).not.toThrow();
    const locked = new Response(streamOf([]).stream);
    locked.body?.getReader();
    expect(() => discard(locked)).not.toThrow();
  });
});
