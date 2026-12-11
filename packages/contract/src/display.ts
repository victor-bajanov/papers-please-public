// SPDX-License-Identifier: Apache-2.0
/**
 * The canonical encoding of a Display and its action sentence, and the
 * `displayDigest` over it (Q9). WebCrypto only; no dependency.
 *
 *   LP("papers-please-display-v1") ‖ LP(action) ‖ LP(headline)
 *   ‖ U32(items.length) ‖ LP(item)…
 *   ‖ OPT(requestLine) ‖ OPT(query)
 *   ‖ U32(factCount) ‖ (LP(label) ‖ TAG ‖ LP(String(value)))…
 *   ‖ OPT(attachments) ‖ OPT(opaqueBody)
 *
 * LP(x) is a 4-byte big-endian length then the UTF-8 bytes; OPT(x) is 0x00
 * when absent or 0x01 ‖ LP(x); TAG is "s", "n" or "b"; non-finite numbers
 * are refused.
 *
 * Facts are in `Object.entries` order: integer-like keys ("0", "1", "42",
 * up to 2^32 - 2) first in ascending numeric order, then the other keys in
 * insertion order. So `{"2":"a","1":"b"}` and `{"1":"b","2":"a"}` encode
 * identically. JavaScript callers and the page agree on this automatically;
 * a non-JavaScript encoder must reproduce it.
 *
 * Refused with `papers-please: invalid_request`: a `display` that is not an
 * object, `facts` that is not a plain object (an array, a string, null, a
 * Map, a class instance), `items` that is neither absent nor an array, a
 * field of the wrong type, and any string that is not well-formed UTF-16 (a
 * lone surrogate would otherwise encode as U+FFFD and collide with a real
 * U+FFFD).
 */
import type { Display } from "./provider.js";

export const DISPLAY_DOMAIN = "papers-please-display-v1";

const TAG_STRING = 0x73; // "s"
const TAG_NUMBER = 0x6e; // "n"
const TAG_BOOLEAN = 0x62; // "b"

/** A high surrogate not followed by a low one, or a low surrogate not preceded by a high one. */
const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;

function invalid(): Error {
  return new Error("papers-please: invalid_request");
}

function isPlainObject(x: unknown): x is Record<string, unknown> {
  if (typeof x !== "object" || x === null || Array.isArray(x)) return false;
  const proto: unknown = Object.getPrototypeOf(x);
  return proto === Object.prototype || proto === null;
}

class Writer {
  private readonly parts: Uint8Array[] = [];
  private readonly encoder = new TextEncoder();
  private size = 0;

  bytes(b: Uint8Array): void {
    this.parts.push(b);
    this.size += b.length;
  }
  byte(n: number): void {
    this.bytes(Uint8Array.of(n));
  }
  u32(n: number): void {
    if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) throw invalid();
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, n, false);
    this.bytes(b);
  }
  lp(s: string): void {
    if (typeof s !== "string" || LONE_SURROGATE.test(s)) throw invalid();
    const b = this.encoder.encode(s);
    this.u32(b.length);
    this.bytes(b);
  }
  opt(s: string | undefined): void {
    if (s === undefined) {
      this.byte(0);
      return;
    }
    this.byte(1);
    this.lp(s);
  }
  done(): Uint8Array<ArrayBuffer> {
    const out = new Uint8Array(this.size);
    let at = 0;
    for (const p of this.parts) {
      out.set(p, at);
      at += p.length;
    }
    return out;
  }
}

/**
 * The canonical bytes of `display` and `action`. Throws
 * `papers-please: invalid_request` on a wrongly shaped or typed field, a
 * non-finite number or a string with a lone surrogate.
 *
 * Declared as plain `Uint8Array` so the published types do not need
 * TypeScript 5.7's generic `Uint8Array<ArrayBuffer>`.
 */
export function canonicalDisplayBytes(display: Display, action: string): Uint8Array {
  return encode(display, action);
}

function encode(display: Display, action: string): Uint8Array<ArrayBuffer> {
  const d: unknown = display;
  if (typeof d !== "object" || d === null || Array.isArray(d)) throw invalid();
  const items: unknown = display.items;
  if (items !== undefined && !Array.isArray(items)) throw invalid();
  if (!isPlainObject(display.facts)) throw invalid();
  const w = new Writer();
  w.lp(DISPLAY_DOMAIN);
  w.lp(action);
  w.lp(display.headline);
  const list = (items ?? []) as string[];
  w.u32(list.length);
  for (const item of list) w.lp(item);
  w.opt(display.requestLine);
  w.opt(display.query);
  const facts = Object.entries(display.facts);
  w.u32(facts.length);
  for (const [label, value] of facts) {
    w.lp(label);
    switch (typeof value) {
      case "string":
        w.byte(TAG_STRING);
        w.lp(value);
        break;
      case "number":
        if (!Number.isFinite(value)) throw invalid();
        w.byte(TAG_NUMBER);
        w.lp(String(value));
        break;
      case "boolean":
        w.byte(TAG_BOOLEAN);
        w.lp(String(value));
        break;
      default:
        throw invalid();
    }
  }
  w.opt(display.attachments);
  w.opt(display.opaqueBody);
  return w.done();
}

/** `displayDigest`: lower-case hex SHA-256 of `canonicalDisplayBytes(display, action)`. */
export async function displayDigestHex(display: Display, action: string): Promise<string> {
  const bytes = encode(display, action);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  let hex = "";
  for (const b of digest) hex += b.toString(16).padStart(2, "0");
  return hex;
}
