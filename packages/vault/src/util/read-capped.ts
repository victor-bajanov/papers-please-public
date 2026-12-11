// SPDX-License-Identifier: BUSL-1.1
/**
 * A body reader with a byte cap (S6 reuse-2). The running total is compared
 * before a chunk is kept; past the cap the reader is cancelled and nothing is
 * joined. A stream error or a chunk that is not a `Uint8Array` throws one
 * fixed text (never the stream's own), after cancelling the reader. Empty
 * chunks are skipped and the join is a loop (no argument spread, so no
 * RangeError however many chunks a body has). Callers
 * map the answer to their own refusal and surface no thrown text.
 */
/** The answer for a body over the cap. */
export const TOO_LARGE: unique symbol = Symbol("too large");

const UNREADABLE = "body unreadable";

function cancel(reader: ReadableStreamDefaultReader<unknown>): void {
  try {
    void reader.cancel().catch(() => undefined);
  } catch {
    // Nothing to do: the body is abandoned either way.
  }
}

/** Every byte of `stream` if it holds at most `max`, else `TOO_LARGE`. */
export async function readCappedBytes(stream: ReadableStream<Uint8Array>, max: number): Promise<Uint8Array | typeof TOO_LARGE> {
  const reader = stream.getReader() as ReadableStreamDefaultReader<unknown>;
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    let step: ReadableStreamReadResult<unknown>;
    try {
      step = await reader.read();
    } catch {
      throw new Error(UNREADABLE);
    }
    if (step.done) break;
    const value = step.value;
    if (!(value instanceof Uint8Array)) {
      cancel(reader);
      throw new Error(UNREADABLE);
    }
    if (value.byteLength === 0) continue;
    size += value.byteLength;
    if (size > max) {
      cancel(reader);
      return TOO_LARGE;
    }
    chunks.push(value);
  }
  const out = new Uint8Array(size);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.byteLength;
  }
  return out;
}

/** Drops a body unread. Never throws. */
export function discard(response: Response): void {
  try {
    void response.body?.cancel().catch(() => undefined);
  } catch {
    // Nothing to do: the body is not read either way.
  }
}
