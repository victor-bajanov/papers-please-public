// SPDX-License-Identifier: BUSL-1.1
/** Reading a byte stream under a size cap. */

export type CappedRead = { ok: true; bytes: Uint8Array } | { ok: false; reason: "too_large" | "error" };

/**
 * Reads `body` to the end, but stops and cancels the stream at the first
 * chunk that takes the total past `max` bytes, so an oversized body is never
 * held in memory. A null body is empty.
 */
export async function readCapped(body: ReadableStream<Uint8Array> | null, max: number): Promise<CappedRead> {
  if (body === null) return { ok: true, bytes: new Uint8Array(0) };
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > max) {
        await reader.cancel().catch(() => undefined);
        return { ok: false, reason: "too_large" };
      }
      chunks.push(value);
    }
  } catch {
    return { ok: false, reason: "error" };
  }
  const bytes = new Uint8Array(size);
  let at = 0;
  for (const c of chunks) {
    bytes.set(c, at);
    at += c.byteLength;
  }
  return { ok: true, bytes };
}
