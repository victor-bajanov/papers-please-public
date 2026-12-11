// SPDX-License-Identifier: Apache-2.0
/**
 * The script provider's `digestInput` and fact (clients/pp/PROTOCOL.md §10.3,
 * §16; phase 4b plan D65). The client computes `digestInput`; the server only
 * carries it (§16), so this package exports no script code. The test holds a
 * reference implementation of §10.3 over the contract's own byte primitives
 * and reproduces script-digest.json in full, read in place (D4): every case's
 * set, per-file binding and record bytes, fact and `digestInput`, and every
 * refusal's reason. Counts are asserted, so a skipped or unknown case fails.
 * It also checks that each case's entry is carried as is: it validates as a
 * collected `script` context entry and its fact matches §10.3's grammar.
 */
import { createHash } from "node:crypto";
import { readFileSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { b64urlEncode, concat, hex, lp, requestDigestHex, u32, u64, validateBinding } from "../../src/index";

const contractRoot = fileURLToPath(new URL("../..", import.meta.url));
/** clients/pp/testdata through node_modules' real path (see encodings.test.ts). */
const TESTDATA = resolve(realpathSync(join(contractRoot, "node_modules")), "../../../clients/pp/testdata");
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function vector(name: string): any {
  const v = JSON.parse(readFileSync(join(TESTDATA, name), "utf8"));
  expect(v.spdx, name).toBe("Apache-2.0");
  expect(v.version, name).toBe(1);
  return v;
}

const V = vector("script-digest.json");
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const MAIN: any = vector("request-digest.json").cases.find((c: { name: string }) => c.name === "one provider, collected (main scenario)");
const CASES = 10;
const REFUSALS = 3;

interface VFile {
  pathHex: string;
  path: string;
  realHex: string;
  size: string;
  executable: boolean;
  kind: "file" | "unreadable";
  contentHex?: string;
}

type Binding = "content" | "over" | "unreadable";

const fromHex = (s: string): Uint8Array => new Uint8Array(Buffer.from(s, "hex"));
const sha = (b: Uint8Array): Uint8Array => new Uint8Array(createHash("sha256").update(b).digest());
const LIMIT = BigInt(V.contentLimit as string);

/** §10.3 "Per file": unreadable, else over the limit, else content (the order is the spec's). */
function bindingOf(f: VFile): Binding {
  if (f.kind === "unreadable") return "unreadable";
  if (f.kind !== "file") throw new Error(`unknown kind ${String(f.kind)}`);
  return BigInt(f.size) > LIMIT ? "over" : "content";
}

/** `file = LP(path) ‖ LP(real) ‖ x ‖ U64(size) ‖ b`. */
function recordOf(f: VFile, b: Binding): Uint8Array {
  const x = Uint8Array.of(f.executable ? 0x04 : 0x01);
  let tail: Uint8Array;
  if (b === "content") {
    if (typeof f.contentHex !== "string") throw new Error("content without contentHex");
    const content = fromHex(f.contentHex);
    expect(BigInt(content.length)).toBe(BigInt(f.size));
    tail = concat(Uint8Array.of(0x01), lp(sha(content)));
  } else {
    tail = Uint8Array.of(b === "over" ? 0x00 : 0x02);
  }
  return concat(lp(fromHex(f.pathHex)), lp(fromHex(f.realHex)), x, u64(BigInt(f.size)), tail);
}

const byteOrder = (a: VFile, b: VFile): number => Buffer.compare(Buffer.from(a.pathHex, "hex"), Buffer.from(b.pathHex, "hex"));

/** §10.3 "Which files": the program first, then the argument files unique by path bytes, without the program's path, sorted by path bytes. */
function setOf(program: VFile, args: VFile[]): VFile[] {
  const seen = new Set<string>([program.pathHex]);
  const rest: VFile[] = [];
  for (const a of args) {
    if (seen.has(a.pathHex)) continue;
    seen.add(a.pathHex);
    rest.push(a);
  }
  return [program, ...rest.sort(byteOrder)];
}

/** The provider: `{ refused }` when the program is not bound by content, else the set's records, fact and `digestInput`. */
function provide(program: VFile, args: VFile[]): { refused: string } | { files: { pathHex: string; binding: Binding; recordHex: string }[]; fact: string; digestInput: string } {
  const pb = bindingOf(program);
  if (pb === "unreadable") return { refused: "program cannot be read" };
  if (pb === "over") return { refused: "program over 256 MiB" };
  const set = setOf(program, args);
  const files = set.map((f) => {
    const b = bindingOf(f);
    return { pathHex: f.pathHex, binding: b, recordHex: hex(recordOf(f, b)) };
  });
  const digestInput = hex(sha(concat(lp(V.domain as string), u32(set.length), ...files.map((f) => fromHex(f.recordHex)))));
  const n = set.length;
  const id = hex(sha(fromHex(program.contentHex as string))).slice(0, 12);
  const over = files.filter((f) => f.binding === "over").length;
  const unreadable = files.filter((f) => f.binding === "unreadable").length;
  const why = [over > 0 ? "over 256 MiB" : null, unreadable > 0 ? "unreadable" : null].filter((w) => w !== null).join(", ");
  const fact = `${n === 1 ? "1 file" : `${n} files`}, program ${id}${over + unreadable > 0 ? ` (${over + unreadable} not bound: ${why})` : ""}`;
  return { files, fact, digestInput };
}

/** PROTOCOL.md §10.3's grammar of the `script files` value, exactly as written there. */
const SCRIPT_FILES = /^(1 file|[1-9][0-9]* files), program [0-9a-f]{12}( \([1-9][0-9]* not bound: (over 256 MiB|unreadable|over 256 MiB, unreadable)\))?$/;

describe("script digestInput (PROTOCOL.md §10.3)", () => {
  it("the file's header: domain, content limit, counts", () => {
    expect(V.domain).toBe("papers-please-ctx-script-v1");
    expect(V.contentLimit).toBe("268435456");
    expect(V.cases).toHaveLength(CASES);
    expect(V.refusals).toHaveLength(REFUSALS);
  });

  it("every case gives the same set, bindings, record bytes, fact and digestInput", () => {
    let ran = 0;
    for (const c of V.cases) {
      const r = provide(c.program, c.argumentFiles);
      if ("refused" in r) throw new Error(`${c.name}: refused ${r.refused}`);
      expect(r.files, c.name).toStrictEqual(c.expect.files);
      expect([["script files", r.fact]], c.name).toStrictEqual(c.expect.facts);
      expect(r.digestInput, c.name).toBe(c.expect.digestInput);
      expect(SCRIPT_FILES.test(r.fact), c.name).toBe(true);
      ran++;
    }
    expect(ran).toBe(CASES);
  });

  it("every refusal gives its reason, and no case is both", () => {
    let ran = 0;
    for (const r of V.refusals) {
      expect(Object.keys(r).sort(), r.name).toStrictEqual(["argumentFiles", "name", "program", "reason"]);
      expect(provide(r.program, r.argumentFiles), r.name).toStrictEqual({ refused: r.reason });
      ran++;
    }
    expect(ran).toBe(REFUSALS);
    expect(ran + CASES).toBe(V.cases.length + V.refusals.length);
  });

  it("the server carries each case's entry as is: it validates as a collected script entry and enters requestDigest", async () => {
    let ran = 0;
    for (const c of V.cases) {
      const digestInput = b64urlEncode(fromHex(c.expect.digestInput));
      // request-digest.json's main scenario, with this entry as its whole context
      const raw = { ...structuredClone(MAIN.binding), context: [{ name: "script", status: "collected", digestInput, facts: c.expect.facts }] };
      const v = validateBinding(raw);
      // a binding refused for another reason (the key fields here) would hide the entry: report the code
      if (!v.ok) {
        expect.fail(`${c.name}: ${v.code}`);
        return;
      }
      expect(v.binding.context[0], c.name).toStrictEqual({ name: "script", status: "collected", digestInput, facts: c.expect.facts });
      expect(await requestDigestHex(v.binding), c.name).toMatch(/^[0-9a-f]{64}$/);
      ran++;
    }
    expect(ran).toBe(CASES);
  });
});
