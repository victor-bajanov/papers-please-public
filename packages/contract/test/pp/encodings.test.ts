// SPDX-License-Identifier: Apache-2.0
/**
 * The pp byte primitives, base64url, strict JSON, sessionRef, approvalRef and
 * the release-set ref (PROTOCOL.md §1, §2, §12, §14.2; plan D5, D8). The
 * vectors are read in place from clients/pp/testdata (D4) and consumed in
 * full: each test counts the cases it ran against the file's own count.
 */
import { createHash } from "node:crypto";
import { readFileSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import {
  approvalRef,
  b64Decode,
  b64Encode,
  b64urlDecode,
  b64urlEncode,
  concat,
  hex,
  lp,
  opt,
  parseStrictJson,
  releaseSetRefOf,
  STRICT_JSON_MAX_DEPTH,
  sessionRefOf,
  sha256,
  u32,
  u64,
  utf8,
} from "../../src/index";

const contractRoot = fileURLToPath(new URL("../..", import.meta.url));
/**
 * clients/pp/testdata, found through the real path of node_modules: the
 * repository's own even when publish.node.test.ts runs this suite in a sandbox
 * copy (whose node_modules is a symlink to the repository's). Never skipped.
 */
const TESTDATA = resolve(realpathSync(join(contractRoot, "node_modules")), "../../../clients/pp/testdata");
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function vector(name: string): any {
  const v = JSON.parse(readFileSync(join(TESTDATA, name), "utf8"));
  expect(v.spdx, name).toBe("Apache-2.0");
  expect(v.version, name).toBe(1);
  return v;
}

const fromHex = (s: string) => new Uint8Array(Buffer.from(s, "hex"));

describe("pp byte primitives (PROTOCOL.md §2)", () => {
  it("every lp-primitives vector encodes byte for byte", () => {
    const v = vector("lp-primitives.json");
    let ran = 0;
    for (const c of v.cases) {
      let got: Uint8Array;
      switch (c.op) {
        case "u32":
          got = u32(c.value);
          break;
        case "u64":
          got = u64(BigInt(c.value));
          break;
        case "lp":
          got = lp("utf8" in c.input ? c.input.utf8 : fromHex(c.input.hex));
          break;
        case "opt":
          got = opt(c.input === null ? undefined : "utf8" in c.input ? c.input.utf8 : fromHex(c.input.hex));
          break;
        default:
          throw new Error(`unknown op ${c.op}`);
      }
      expect(hex(got), c.name).toBe(c.hex);
      ran++;
    }
    expect(ran).toBe(v.cases.length);
    expect(ran).toBe(25);
  });

  it("u32 and u64 refuse values out of range, and lp refuses a lone surrogate", () => {
    for (const n of [-1, 2 ** 32, 1.5, Number.NaN]) expect(() => u32(n), String(n)).toThrow("papers-please: invalid_request");
    for (const n of [-1n, 2n ** 64n]) expect(() => u64(n), String(n)).toThrow("papers-please: invalid_request");
    expect(() => lp("a\ud800")).toThrow("papers-please: invalid_request");
    expect(() => utf8("\udc00b")).toThrow("papers-please: invalid_request");
    expect(hex(utf8("a😀"))).toBe("61f09f9880");
    expect(hex(concat(Uint8Array.of(1), Uint8Array.of(2, 3)))).toBe("010203");
  });

  it("sha256 is SHA-256 and hex is lower case", async () => {
    expect(hex(await sha256(new Uint8Array(0)))).toBe("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    expect(hex(Uint8Array.of(0, 0xab, 0xff))).toBe("00abff");
  });
});

describe("base64url and base64 (PROTOCOL.md §1)", () => {
  it("base64url refuses padding, '+', and non-canonical trailing bits", () => {
    const bytes = Uint8Array.of(0xfb, 0xff, 0xbf);
    expect(b64urlEncode(bytes)).toBe("-_-_");
    expect(b64urlDecode("-_-_")).toEqual(bytes);
    expect(b64urlEncode(Uint8Array.of(0xff))).toBe("_w");
    expect(b64urlDecode("_w")).toEqual(Uint8Array.of(0xff));
    expect(b64urlDecode("")).toEqual(new Uint8Array(0));
    for (const bad of [
      "_w==", // padding
      "_w=",
      "+/+/", // the standard alphabet
      "-_-+",
      "_x", // non-canonical trailing bits (0xff is _w)
      "AB", // A B: trailing bits set
      "AAAAA", // length 1 mod 4
      "A",
      " _w",
      "_w\n",
      "ä",
    ]) {
      expect(b64urlDecode(bad), JSON.stringify(bad)).toBeNull();
    }
    expect(b64urlDecode(1 as unknown as string)).toBeNull();
  });

  it("every base64url encoding round-trips the canonical form for 0 to 70 bytes", () => {
    for (let n = 0; n <= 70; n++) {
      const bytes = Uint8Array.from({ length: n }, (_, i) => (i * 37 + n) & 0xff);
      const text = b64urlEncode(bytes);
      expect(text).toBe(Buffer.from(bytes).toString("base64url"));
      expect(b64urlDecode(text)).toEqual(bytes);
      const std = b64Encode(bytes);
      expect(std).toBe(Buffer.from(bytes).toString("base64"));
      expect(b64Decode(std)).toEqual(bytes);
    }
  });

  it("standard base64 is canonical with padding: it refuses a missing pad, '-', and non-canonical trailing bits", () => {
    expect(b64Decode("+/+/")).toEqual(Uint8Array.of(0xfb, 0xff, 0xbf));
    expect(b64Decode("/w==")).toEqual(Uint8Array.of(0xff));
    for (const bad of ["/w", "/w=", "/x==", "-_-_", "/w===", "=/w=", "AAA", " /w==", "/w==\n"]) {
      expect(b64Decode(bad), JSON.stringify(bad)).toBeNull();
    }
  });
});

/** The duplicate-key corpus of packages/vault/test/config/duplicate-key-agreement.node.test.ts (the approvals copy against the vault's parseJson), as parseStrictJson sees it. */
const DUPLICATE_CORPUS: ReadonlyArray<readonly [string, "dup" | "ok" | "invalid"]> = [
  ["{}", "ok"],
  ['{"a":1}', "ok"],
  ['{"a":1,"b":2}', "ok"],
  ['{"a":1,"a":2}', "dup"],
  ['{"a":1,"\\u0061":2}', "dup"],
  ['{"\\u0061":1,"\\u0061":2}', "dup"],
  ['{"a\\"b":1,"a\\u0022b":2}', "dup"],
  ['{"a\\\\":1,"a\\u005c":2}', "dup"],
  ['{"a\\\\":1,"a":2}', "ok"],
  ['{"\\/":1,"/":2}', "dup"],
  ['{"\\ud83d\\ude00":1,"😀":2}', "dup"],
  ['{"A":1,"a":2}', "ok"],
  ['{"a":{"a":1},"b":{"a":1}}', "ok"],
  ['{"a":{"x":1,"x":2}}', "dup"],
  ['{"a":{"b":{"c":{"d":1,"d":2}}}}', "dup"],
  ['{"a":{"b":1},"a":{"b":1}}', "dup"],
  ['{"a":{"b":1},"c":2,"b":3}', "ok"],
  ['["a","a"]', "ok"],
  ['{"a":["a","a",{"a":1}],"b":1}', "ok"],
  ['[{"a":1},{"a":1}]', "ok"],
  ['[{"a":1,"a":1}]', "dup"],
  ['{"a":[{"b":1}],"a":2}', "dup"],
  ['{"a":[1,[2,{"c":1,"c":2}]]}', "dup"],
  ['{"a":[],"b":[[]],"c":{}}', "ok"],
  ['{"a":"}{","a ":"x"}', "ok"],
  ['{"k":"\\"a\\":1,\\"a\\":2","z":1}', "ok"],
  ['{"k":"{\\"a\\":1,\\"a\\":2}"}', "ok"],
  ['{"k":"[,]","k2":"{,}","k":0}', "dup"],
  ['{"a:b":1,"a":2,"b":3}', "ok"],
  ['{"x":",","x":","}', "dup"],
  [' \n\t{ "a" : 1 ,\r\n "a" : 2 } ', "dup"],
  ['{ "a" : { } , "b" : [ ] }', "ok"],
  ['"a"', "ok"],
  ["1", "ok"],
  ["null", "ok"],
  ["", "invalid"],
  ['{"a":1,"a":2', "invalid"],
  ['{"a":1,}', "invalid"],
  ["{a:1,a:2}", "invalid"],
  ['{"a" 1 "a" 2}', "invalid"],
  ["}}]]", "invalid"],
  ['{"a', "invalid"],
  ['{"a":"b', "invalid"],
  ['["a', "invalid"],
  ['{"a\\', "invalid"],
  ['{"\\x":1}', "invalid"],
];

describe("parseStrictJson (PROTOCOL.md §1, §13.1)", () => {
  it("parseStrictJson refuses a duplicate member at any depth and a lone surrogate", () => {
    expect(parseStrictJson('{"a":{"b":[{"c":1,"c":2}]}}')).toEqual({ ok: false });
    expect(parseStrictJson('{"a":1,"a":1}')).toEqual({ ok: false });
    // a lone surrogate, escaped or raw, in a value or a key, at any depth
    for (const text of ['"\\ud800"', '{"a":"x\\udc00"}', '{"\\ud800":1}', '[["\\udbff"]]', '{"a":["\ud800"]}', '"\\udc00\\ud800"']) {
      expect(parseStrictJson(text), text).toEqual({ ok: false });
    }
    // a surrogate pair is a character, not a lone surrogate
    expect(parseStrictJson('"\\ud83d\\ude00"')).toEqual({ ok: true, value: "😀" });
    expect(parseStrictJson('{"binding":{"argv":["a","b"]},"n":1}')).toEqual({ ok: true, value: { binding: { argv: ["a", "b"] }, n: 1 } });
  });

  it("parseStrictJson agrees with the approvals Worker's duplicate-key corpus", () => {
    let ran = 0;
    for (const [text, expected] of DUPLICATE_CORPUS) {
      const r = parseStrictJson(text);
      if (expected === "ok") expect(r, text).toEqual({ ok: true, value: JSON.parse(text) });
      else expect(r, text).toEqual({ ok: false });
      ran++;
    }
    expect(ran).toBe(46);
  });

  it("parseStrictJson keeps __proto__ as a plain member and refuses non-string input", () => {
    const r = parseStrictJson('{"__proto__":{"x":1}}');
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(Object.keys(r.value as object)).toEqual(["__proto__"]);
      expect(({} as { x?: number }).x).toBeUndefined();
    }
    expect(parseStrictJson('{"__proto__":1,"__proto__":2}')).toEqual({ ok: false });
    expect(parseStrictJson(undefined as unknown as string)).toEqual({ ok: false });
    expect(parseStrictJson("﻿{}")).toEqual({ ok: false });
  });

  it("parseStrictJson does not overflow the stack on deep nesting within a request body", () => {
    const deep = "[".repeat(30_000) + "]".repeat(30_000);
    expect(parseStrictJson(deep)).toEqual({ ok: false });
    const deepObjects = '{"a":'.repeat(10_000) + '"\\ud800"' + "}".repeat(10_000);
    expect(parseStrictJson(deepObjects)).toEqual({ ok: false });
  });
});

describe("parseStrictJson nesting cap (STRICT_JSON_MAX_DEPTH)", () => {
  const arrays = (n: number) => "[".repeat(n) + "]".repeat(n);
  const objects = (n: number) => '{"a":'.repeat(n - 1) + "{}" + "}".repeat(n - 1);
  const mixed = (n: number) => {
    let open = "";
    let close = "";
    for (let i = 0; i < n; i++) {
      open += i % 2 === 0 ? '{"a":' : "[";
      close = (i % 2 === 0 ? "}" : "]") + close;
    }
    return open + "1" + close;
  };

  it("is 32, well above a sign request body's own depth of 5", () => {
    expect(STRICT_JSON_MAX_DEPTH).toBe(32);
    // body { sign: { login: { binds: [ { … } ] } } }: object, object, object, array, object
    const body = '{"approvalId":"a","requestDigest":"d","sign":{"login":{"binds":[{"hostKey":"k","forwarding":false}]}}}';
    expect(parseStrictJson(body).ok).toBe(true);
  });

  it("accepts nesting at the cap and refuses one deeper", () => {
    for (const build of [arrays, objects, mixed]) {
      expect(parseStrictJson(build(STRICT_JSON_MAX_DEPTH)).ok, build.name).toBe(true);
      expect(parseStrictJson(build(STRICT_JSON_MAX_DEPTH + 1)), build.name).toEqual({ ok: false });
    }
    // depth counts open containers, not total containers: many siblings at depth 2 are fine
    expect(parseStrictJson("[" + Array(1000).fill("[]").join(",") + "]").ok).toBe(true);
  });

  it("does not count brackets inside strings or member names", () => {
    const inString = '"' + "[{".repeat(100) + '\\"[' + '"';
    expect(parseStrictJson(inString)).toEqual({ ok: true, value: "[{".repeat(100) + '"[' });
    const atCap = "[".repeat(STRICT_JSON_MAX_DEPTH) + inString + "]".repeat(STRICT_JSON_MAX_DEPTH);
    expect(parseStrictJson(atCap).ok).toBe(true);
    const keyed = '{"' + "{[".repeat(50) + '":' + arrays(STRICT_JSON_MAX_DEPTH - 1) + "}";
    expect(parseStrictJson(keyed).ok).toBe(true);
  });

  it("refuses a 1.75 MiB body of nesting before JSON.parse builds anything", () => {
    const half = 1_835_008 / 2;
    const texts = [arrays(half), "[".repeat(1_835_008), '{"a":'.repeat(Math.floor(1_835_008 / 5))];
    const parse = vi.spyOn(JSON, "parse");
    try {
      for (const text of texts) {
        const t0 = performance.now();
        expect(parseStrictJson(text)).toEqual({ ok: false });
        expect(performance.now() - t0).toBeLessThan(250);
      }
      expect(parse).not.toHaveBeenCalled();
    } finally {
      parse.mockRestore();
    }
  });
});

describe("sessionRef and approvalRef (PROTOCOL.md §12, §14.2)", () => {
  it("every session-ref vector matches", async () => {
    const v = vector("session-ref.json");
    expect(v.domain).toBe("papers-please-pp-session-v1");
    let ran = 0;
    for (const c of v.cases) {
      expect(await sessionRefOf(c.deviceId, c.recipientKey), c.name).toBe(c.sessionRef);
      // the canonical bytes the vector lists hash to the same value
      expect(createHash("sha256").update(fromHex(c.canonicalHex)).digest("hex").slice(0, 16), c.name).toBe(c.sessionRef);
      ran++;
    }
    expect(ran).toBe(v.cases.length);
    expect(ran).toBe(3);
  });

  it("sessionRefOf refuses a malformed deviceId or a recipientKey that is not a canonical point", async () => {
    const v = vector("session-ref.json");
    const c = v.cases[0];
    await expect(sessionRefOf("ppd_x", c.recipientKey)).rejects.toThrow("papers-please: invalid_request");
    await expect(sessionRefOf(c.deviceId, `${c.recipientKey}=`)).rejects.toThrow("papers-please: invalid_request");
    await expect(sessionRefOf(c.deviceId, "B" + "A".repeat(86))).rejects.toThrow("papers-please: invalid_request");
  });

  it("every approval-ref vector matches through the contract's approvalRef", async () => {
    const v = vector("approval-ref.json");
    let ran = 0;
    for (const c of v.cases) {
      expect(await approvalRef(c.approvalId), JSON.stringify(c.approvalId)).toBe(c.approvalRef);
      ran++;
    }
    expect(ran).toBe(v.cases.length);
    expect(ran).toBe(4);
  });
});

describe("releaseSetRefOf (plan D8)", () => {
  /** The D8 formula composed independently of the contract's encoder. */
  function expected(entries: Array<{ name: string; ref: string; version?: string; field: string }>): string {
    const lpb = (s: string) => {
      const b = Buffer.from(s, "utf8");
      const n = Buffer.alloc(4);
      n.writeUInt32BE(b.length);
      return Buffer.concat([n, b]);
    };
    const count = Buffer.alloc(4);
    count.writeUInt32BE(entries.length);
    const parts = [lpb("papers-please-pp-release-set-v1"), count];
    for (const e of entries) {
      parts.push(lpb(e.name), lpb(e.ref), e.version === undefined ? Buffer.of(0) : Buffer.concat([Buffer.of(1), lpb(e.version)]), lpb(e.field));
    }
    return createHash("sha256").update(Buffer.concat(parts)).digest("hex");
  }

  it("is SHA-256 over the D8 encoding, entries in name byte order whatever order they are given in", async () => {
    const a = { name: "CLOUDFLARE_API_TOKEN", ref: "cf-prod", field: "credential" };
    const b = { name: "CLOUDFLARE_ACCOUNT_ID", ref: "cf-prod", field: "account id", version: "3" };
    const want = expected([b, a]);
    expect(await releaseSetRefOf([a, b])).toBe(want);
    expect(await releaseSetRefOf([b, a])).toBe(want);
    expect(want).toMatch(/^[0-9a-f]{64}$/);
    // byte order, not UTF-16 order: U+FF61 (EF BD A1) sorts before U+10000 (F0 90 80 80) in UTF-8 but after it in UTF-16
    const x = { name: "｡", ref: "r", field: "f" };
    const y = { name: "\u{10000}", ref: "r", field: "f" };
    expect(await releaseSetRefOf([y, x])).toBe(expected([x, y]));
  });

  it("version present and absent differ, and an empty version is present", async () => {
    const base = { name: "A", ref: "r", field: "f" };
    const refs = new Set([
      await releaseSetRefOf([base]),
      await releaseSetRefOf([{ ...base, version: "1" }]),
      await releaseSetRefOf([{ ...base, version: "" }]),
    ]);
    expect(refs.size).toBe(3);
  });

  it("reads each entry once, so a flipping name getter cannot produce a ref for another name (review 5)", async () => {
    const real = await releaseSetRefOf([{ name: "A", ref: "r", field: "f" }]);
    const other = await releaseSetRefOf([{ name: "B", ref: "r", field: "f" }]);
    for (let n = 1; n <= 4; n++) {
      const e = { ref: "r", field: "f" } as { name: string; ref: string; field: string };
      let reads = 0;
      Object.defineProperty(e, "name", { enumerable: true, get: () => (reads++ < n ? "A" : "B") });
      let got: string | Error;
      try {
        got = await releaseSetRefOf([e]);
      } catch (err) {
        got = err as Error;
      }
      expect(got === real || got instanceof Error, `after ${n}`).toBe(true);
      expect(got).not.toBe(other);
    }
  });

  it("refuses an empty set, a duplicate name and a non-string member", async () => {
    await expect(releaseSetRefOf([])).rejects.toThrow("papers-please: invalid_request");
    await expect(
      releaseSetRefOf([
        { name: "A", ref: "r", field: "f" },
        { name: "A", ref: "s", field: "g" },
      ]),
    ).rejects.toThrow("papers-please: invalid_request");
    await expect(releaseSetRefOf([{ name: "A", ref: 1 as unknown as string, field: "f" }])).rejects.toThrow("papers-please: invalid_request");
  });
});
