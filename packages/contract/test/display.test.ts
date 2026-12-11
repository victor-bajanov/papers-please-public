// SPDX-License-Identifier: Apache-2.0
import { describe, expect, expectTypeOf, it } from "vitest";
import { canonicalDisplayBytes, displayDigestHex, type Display } from "../src/index";

const base: Display = {
  headline: "Delete 3 messages",
  items: ["Invoice March", "Re: lunch"],
  requestLine: "POST /gmail/v1/users/me/messages/batchDelete",
  query: "q=from:bob",
  facts: { count: 3, permanent: true, mailbox: "me" },
  attachments: "none",
  opaqueBody: "binary body, 12 KiB",
};
const action = "Permanently delete Gmail messages";

describe("display digest (Q9)", () => {
  it("same display and action give the same digest", async () => {
    const a = await displayDigestHex(base, action);
    const b = await displayDigestHex(structuredClone(base), action);
    expect(a).toBe(b);
    expect(a).toMatch(/^[0-9a-f]{64}$/);
  });

  it("a one-character change in any field changes the digest", async () => {
    const ref = await displayDigestHex(base, action);
    const variants: Array<[Display, string]> = [
      [{ ...base, headline: "Delete 4 messages" }, action],
      [{ ...base, items: ["Invoice Marcg", "Re: lunch"] }, action],
      [{ ...base, requestLine: base.requestLine + "x" }, action],
      [{ ...base, query: "q=from:bot" }, action],
      [{ ...base, facts: { ...base.facts, mailbox: "mf" } }, action],
      [{ ...base, facts: { count: 3, permanent: true, mailboy: "me" } }, action],
      [{ ...base, attachments: "nonf" }, action],
      [{ ...base, opaqueBody: "binary body, 13 KiB" }, action],
      [base, action + "."],
    ];
    const digests = await Promise.all(variants.map(([d, a]) => displayDigestHex(d, a)));
    for (const d of digests) expect(d).not.toBe(ref);
    expect(new Set(digests).size).toBe(digests.length);
  });

  it("field-boundary shift (headline 'ab' + item 'c' vs 'a' + 'bc') changes the digest", async () => {
    const x = await displayDigestHex({ headline: "ab", items: ["c"], facts: {} }, action);
    const y = await displayDigestHex({ headline: "a", items: ["bc"], facts: {} }, action);
    expect(x).not.toBe(y);
    const p = await displayDigestHex({ headline: "h", items: ["a", "b"], facts: {} }, action);
    const q = await displayDigestHex({ headline: "h", items: ["ab"], facts: {} }, action);
    expect(p).not.toBe(q);
  });

  it("absent vs empty optional fields differ", async () => {
    const absent = await displayDigestHex({ headline: "h", facts: {} }, action);
    for (const field of ["requestLine", "query", "attachments", "opaqueBody"] as const) {
      const empty = await displayDigestHex({ headline: "h", facts: {}, [field]: "" }, action);
      expect(empty).not.toBe(absent);
    }
    // items: absent and [] are both "no items" (U32 count 0), but [""] is one empty item.
    const noItems = await displayDigestHex({ headline: "h", items: [], facts: {} }, action);
    const oneEmpty = await displayDigestHex({ headline: "h", items: [""], facts: {} }, action);
    expect(noItems).toBe(absent);
    expect(oneEmpty).not.toBe(absent);
  });

  it("fact order is significant", async () => {
    const a = await displayDigestHex({ headline: "h", facts: { a: "1", b: "2" } }, action);
    const b = await displayDigestHex({ headline: "h", facts: { b: "2", a: "1" } }, action);
    expect(a).not.toBe(b);
  });

  it("number 1 and string '1' differ", async () => {
    const n = await displayDigestHex({ headline: "h", facts: { x: 1 } }, action);
    const s = await displayDigestHex({ headline: "h", facts: { x: "1" } }, action);
    const t = await displayDigestHex({ headline: "h", facts: { x: true } }, action);
    const ts = await displayDigestHex({ headline: "h", facts: { x: "true" } }, action);
    expect(n).not.toBe(s);
    expect(t).not.toBe(ts);
  });

  it("NaN and Infinity throw", async () => {
    for (const v of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      expect(() => canonicalDisplayBytes({ headline: "h", facts: { x: v } }, action)).toThrow();
      await expect(displayDigestHex({ headline: "h", facts: { x: v } }, action)).rejects.toThrow();
    }
  });

  it("canonical bytes follow the Q9 layout", () => {
    const bytes = canonicalDisplayBytes({ headline: "H", facts: { k: 1 } }, "A");
    const enc = (s: string) => [...new TextEncoder().encode(s)];
    const lp = (s: string) => {
      const b = enc(s);
      return [0, 0, (b.length >> 8) & 0xff, b.length & 0xff, ...b];
    };
    const expected = [
      ...lp("papers-please-display-v1"),
      ...lp("A"),
      ...lp("H"),
      0, 0, 0, 0, // items count
      0, // requestLine absent
      0, // query absent
      0, 0, 0, 1, // fact count
      ...lp("k"),
      "n".charCodeAt(0),
      ...lp("1"),
      0, // attachments absent
      0, // opaqueBody absent
    ];
    expect([...bytes]).toEqual(expected);
  });

  it("wrongly shaped facts or items are refused with invalid_request, not coerced (S6)", () => {
    const bad: unknown[] = [
      { headline: "h", facts: ["x"] },
      { headline: "h", facts: "ab" },
      { headline: "h", facts: undefined },
      { headline: "h", facts: null },
      { headline: "h", facts: new Map([["a", "b"]]) },
      { headline: "h", facts: new (class F { a = "b"; })() },
      { headline: "h", facts: {}, items: null },
      { headline: "h", facts: {}, items: "ab" },
      { headline: "h", facts: {}, items: { 0: "a", length: 1 } },
    ];
    for (const d of bad) {
      expect(() => canonicalDisplayBytes(d as Display, action), JSON.stringify(d) ?? String(d)).toThrow(
        "papers-please: invalid_request",
      );
    }
    // A null-prototype object is a plain object.
    const np = Object.assign(Object.create(null) as Record<string, string>, { a: "b" });
    expect(() => canonicalDisplayBytes({ headline: "h", facts: np }, action)).not.toThrow();
  });

  it("a display that is not an object is refused with invalid_request (N-a)", async () => {
    for (const d of [null, undefined, "h", 1, ["h"]]) {
      expect(() => canonicalDisplayBytes(d as unknown as Display, action), String(d)).toThrow("papers-please: invalid_request");
      await expect(displayDigestHex(d as unknown as Display, action)).rejects.toThrow("papers-please: invalid_request");
    }
  });

  it("strings with lone surrogates are refused anywhere they are encoded (N2)", () => {
    const lone = ["\ud800", "a\udc00", "\udbff\ud800"];
    for (const s of lone) {
      const cases: Array<[Display, string]> = [
        [{ headline: s, facts: {} }, action],
        [{ headline: "h", items: [s], facts: {} }, action],
        [{ headline: "h", query: s, facts: {} }, action],
        [{ headline: "h", facts: { [s]: "v" } }, action],
        [{ headline: "h", facts: { k: s } }, action],
        [{ headline: "h", facts: {} }, s],
      ];
      for (const [d, a] of cases) expect(() => canonicalDisplayBytes(d, a)).toThrow("papers-please: invalid_request");
    }
    // A proper pair is fine.
    expect(() => canonicalDisplayBytes({ headline: "\ud83d\ude00", facts: {} }, action)).not.toThrow();
  });

  it("facts follow Object.entries order: integer-like keys first, ascending, then insertion order (N2)", async () => {
    const a = await displayDigestHex({ headline: "h", facts: { "2": "a", "1": "b" } }, action);
    const b = await displayDigestHex({ headline: "h", facts: { "1": "b", "2": "a" } }, action);
    expect(a).toBe(b);
    const c = await displayDigestHex({ headline: "h", facts: { z: "1", "1": "b" } }, action);
    const d = await displayDigestHex({ headline: "h", facts: { "1": "b", z: "1" } }, action);
    expect(c).toBe(d);
  });

  it("the public return type is plain Uint8Array (N1)", () => {
    expectTypeOf(canonicalDisplayBytes).returns.toEqualTypeOf<Uint8Array>();
  });

  it("known vector: a fixed display hashes to a fixed hex", async () => {
    expect(await displayDigestHex(base, action)).toBe(
      "e879d84a3beb0d2db9b3ccc77f5f2588fcf0cced11d66b327c622f86ea27b5c9", // cross-checked with an independent Node encoder
    );
  });
});
