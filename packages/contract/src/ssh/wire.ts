// SPDX-License-Identifier: Apache-2.0
/**
 * The SSH wire encoding (RFC 4251 §5) as a bounded reader: `byte`,
 * `uint32`, `string` and `name-list`-style ASCII names. Every length is
 * checked against the bytes that remain **and** against the caller's cap
 * before anything is sliced (caps before allocation), and a read that fails
 * spends the reader: every later read fails too, so a parser cannot carry on
 * past a fault by accident. Nothing here throws; a refusal is `null`.
 */

/** Printable ASCII without space (RFC 4251 §6 algorithm and key type names). */
const NAME = /^[\x21-\x7e]+$/;

function isBytes(b: unknown): b is Uint8Array {
  return b instanceof Uint8Array;
}

/** The big-endian u32 at `at`, read byte by byte (no DataView over a caller's buffer), or `null`. */
function readU32(b: Uint8Array, at: number, end: number): number | null {
  if (at + 4 > end) return null;
  return ((b[at]! << 24) >>> 0) + (b[at + 1]! << 16) + (b[at + 2]! << 8) + b[at + 3]!;
}

/**
 * One SSH `string` at `offset`: `{ value, next }` with `value` a fresh copy
 * of at most `max` bytes, or `null` when the length field is truncated, the
 * length exceeds the bytes that remain or `max`, or the input is not bytes.
 */
export function readSshString(bytes: Uint8Array, offset: number, max: number): { value: Uint8Array; next: number } | null {
  if (!isBytes(bytes) || !Number.isSafeInteger(offset) || offset < 0 || !Number.isSafeInteger(max) || max < 0) return null;
  const end = bytes.length;
  if (offset > end) return null;
  const n = readU32(bytes, offset, end);
  if (n === null) return null;
  const start = offset + 4;
  if (n > max || n > end - start) return null;
  return { value: Uint8Array.prototype.slice.call(bytes, start, start + n), next: start + n };
}

/** A bounded cursor over SSH wire bytes. */
export class SshReader {
  readonly #bytes: Uint8Array;
  readonly #end: number;
  #at = 0;
  #spent = false;

  constructor(bytes: Uint8Array) {
    if (isBytes(bytes)) {
      this.#bytes = bytes;
      this.#end = bytes.length;
    } else {
      this.#bytes = new Uint8Array(0);
      this.#end = 0;
      this.#spent = true;
    }
  }

  /** Bytes not yet read (0 once the reader is spent). */
  get remaining(): number {
    return this.#spent ? 0 : this.#end - this.#at;
  }

  /** Whether every byte was read and no read failed. */
  done(): boolean {
    return !this.#spent && this.#at === this.#end;
  }

  #fail(): null {
    this.#spent = true;
    return null;
  }

  u8(): number | null {
    if (this.#spent || this.#at + 1 > this.#end) return this.#fail();
    return this.#bytes[this.#at++]!;
  }

  u32(): number | null {
    if (this.#spent) return null;
    const n = readU32(this.#bytes, this.#at, this.#end);
    if (n === null) return this.#fail();
    this.#at += 4;
    return n;
  }

  /** Exactly `n` raw bytes (a copy), `n` checked against what remains first. */
  raw(n: number): Uint8Array | null {
    if (this.#spent || !Number.isSafeInteger(n) || n < 0 || n > this.#end - this.#at) return this.#fail();
    const out = this.#bytes.slice(this.#at, this.#at + n);
    this.#at += n;
    return out;
  }

  /** An SSH `string` of at most `max` bytes (a copy). */
  string(max: number): Uint8Array | null {
    if (this.#spent) return null;
    const r = readSshString(this.#bytes, this.#at, max);
    if (r === null) return this.#fail();
    this.#at = r.next;
    return r.value;
  }

  /** An SSH `string` that is a non-empty name of printable ASCII without space or NUL, at most `max` bytes. */
  name(max: number): string | null {
    const b = this.string(max);
    if (b === null) return null;
    let s = "";
    for (const x of b) s += String.fromCharCode(x);
    if (!NAME.test(s)) return this.#fail();
    return s;
  }
}
