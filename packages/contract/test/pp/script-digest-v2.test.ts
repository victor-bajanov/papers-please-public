// SPDX-License-Identifier: Apache-2.0
/**
 * Version 2 of the script provider's `digestInput` (clients/pp/PROTOCOL.md
 * §10.3, revision 3; script-review plan SR-D6, SR-D31), the content
 * classification and the language rule. script-digest-v2.json is read in
 * place and consumed in full: every case's canonical set (built here from
 * pp's raw input, as pp does), each record's bytes, the three lists and
 * `digestInput`; every `classify` row; every refusal. The `malformed` rows
 * are the review member's and are consumed by review-body.test.ts.
 */
import { createHash } from "node:crypto";
import { readFileSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  SCRIPT_LANGUAGES,
  SCRIPT_V2_CLASSIFY_PREFIX,
  SCRIPT_V2_DOMAIN,
  SCRIPT_V2_LIMITS,
  SCRIPT_V2_REMOTE_KINDS,
  SCRIPT_V2_ROLES,
  SCRIPT_V2_UNRESOLVED_WHY,
  classifyContent,
  concat,
  hex,
  languageOf,
  lp,
  scriptDigestInputV2,
  scriptFileRecordV2,
  u32,
  type ScriptV2File,
  type ScriptV2Records,
} from "../../src/index";

const contractRoot = fileURLToPath(new URL("../..", import.meta.url));
const TESTDATA = resolve(realpathSync(join(contractRoot, "node_modules")), "../../../clients/pp/testdata");
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function vector(name: string): any {
  const v = JSON.parse(readFileSync(join(TESTDATA, name), "utf8"));
  expect(v.spdx, name).toBe("Apache-2.0");
  expect(v.version, name).toBe(1);
  return v;
}

const V = vector("script-digest-v2.json");
const CASES = 22;
const CLASSIFY = 13;
const REFUSALS = 3;
const MALFORMED = 61;
const CONTENT_LIMIT = 256n * 1024n * 1024n;

interface VFile {
  pathHex: string;
  realHex: string;
  size: string;
  executable: boolean;
  read: "file" | "unreadable";
  kind: "text" | "binary";
  contentHex?: string;
}
interface VInput {
  argc: number;
  program: VFile;
  argumentFiles: VFile[];
  importFiles: VFile[];
  inline: number[];
  unresolved: Array<{ pathHex: string; why: string }>;
  remote: Array<{ fileHex: string; line: number; kind: string; target: string }>;
}

const fromHex = (s: string): Uint8Array => new Uint8Array(Buffer.from(s, "hex"));
const sha = (b: Uint8Array): Uint8Array => new Uint8Array(createHash("sha256").update(b).digest());
const cmpBytes = (a: Uint8Array, b: Uint8Array): number => Buffer.compare(Buffer.from(a), Buffer.from(b));
const cmpStr = (a: string, b: string): number => cmpBytes(Buffer.from(a), Buffer.from(b));

/** §10.3 "Per file": unreadable, else over the limit, else content. */
function bindingOf(f: VFile): ScriptV2File["binding"] {
  if (f.read === "unreadable") return "unreadable";
  return BigInt(f.size) > CONTENT_LIMIT ? "over" : "content";
}

function fileOf(f: VFile, role: ScriptV2File["role"]): ScriptV2File {
  const binding = bindingOf(f);
  const out: ScriptV2File = { path: fromHex(f.pathHex), real: fromHex(f.realHex), role, executable: f.executable, size: BigInt(f.size), kind: f.kind, binding };
  if (binding === "content") out.sha256 = sha(fromHex(f.contentHex!));
  return out;
}

function uniqueSorted<T>(list: T[], cmp: (a: T, b: T) => number): T[] {
  const s = [...list].sort(cmp);
  return s.filter((x, i) => i === 0 || cmp(s[i - 1]!, x) !== 0);
}

/** pp's canonicalisation (SR-D6 "Order"), a reference port kept in the test: the server never canonicalises. */
function canonical(x: VInput): ScriptV2Records {
  const seen = new Set([x.program.pathHex]);
  const take = (files: VFile[]) => {
    const out = files.filter((f) => !seen.has(f.pathHex));
    for (const f of out) seen.add(f.pathHex);
    return uniqueSorted(out, (a, b) => cmpBytes(fromHex(a.pathHex), fromHex(b.pathHex)));
  };
  const args = take(x.argumentFiles);
  const imports = take(x.importFiles);
  return {
    argc: x.argc,
    files: [fileOf(x.program, "program"), ...args.map((f) => fileOf(f, "argument")), ...imports.map((f) => fileOf(f, "import"))],
    inline: uniqueSorted(x.inline, (a, b) => a - b),
    unresolved: uniqueSorted(
      x.unresolved.map((u) => ({ path: fromHex(u.pathHex), why: u.why as ScriptV2Records["unresolved"][number]["why"] })),
      (a, b) => cmpBytes(a.path, b.path) || cmpStr(a.why, b.why),
    ),
    remote: uniqueSorted(
      x.remote.map((r) => ({ file: fromHex(r.fileHex), line: r.line, kind: r.kind as ScriptV2Records["remote"][number]["kind"], target: r.target })),
      (a, b) => cmpBytes(a.file, b.file) || a.line - b.line || cmpStr(a.kind, b.kind) || cmpStr(a.target, b.target),
    ),
  };
}

/** v1's fact, counted over the whole set (SR-D6 keeps it byte for byte). */
function factOf(files: ScriptV2File[], program: VFile): string {
  const n = files.length === 1 ? "1 file" : `${files.length} files`;
  let v = `${n}, program ${hex(sha(fromHex(program.contentHex!))).slice(0, 12)}`;
  const k = files.filter((f) => f.binding !== "content").length;
  const over = files.some((f) => f.binding === "over");
  const unreadable = files.some((f) => f.binding === "unreadable");
  if (k > 0) v += ` (${k} not bound: ${[over ? "over 256 MiB" : null, unreadable ? "unreadable" : null].filter(Boolean).join(", ")})`;
  return v;
}

function main(): ScriptV2Records {
  return canonical(V.cases.find((c: { name: string }) => c.name === "the revision 3 wire scenario (wire/approvals-v3.json)"));
}

describe("script provider v2 constants (SR-D6, SR-D7)", () => {
  it("the domain and the vocabularies are the vector's", () => {
    expect(SCRIPT_V2_DOMAIN).toBe("papers-please-ctx-script-v2");
    expect(V.domain).toBe(SCRIPT_V2_DOMAIN);
    expect([...SCRIPT_V2_UNRESOLVED_WHY]).toEqual(V.why);
    expect([...SCRIPT_V2_REMOTE_KINDS]).toEqual(V.remoteKinds);
    expect([...SCRIPT_V2_ROLES]).toEqual(V.roles);
    expect([...SCRIPT_V2_UNRESOLVED_WHY]).toEqual(["dynamic", "outside", "depth", "count", "size", "unreadable"]);
    expect([...SCRIPT_V2_REMOTE_KINDS]).toEqual(["pipe-shell", "download-exec", "pip", "npm", "git-clone", "docker", "go-run", "eval-subst", "base64-shell"]);
    expect(SCRIPT_V2_LIMITS).toEqual({ arguments: 255, imports: 32, files: 288, inline: 16, unresolved: 64, remote: 64, pathBytes: 4096, target: 512, contentBytes: 1048576 });
    expect(SCRIPT_V2_CLASSIFY_PREFIX).toBe(8192);
    for (const c of [SCRIPT_V2_UNRESOLVED_WHY, SCRIPT_V2_REMOTE_KINDS, SCRIPT_V2_ROLES, SCRIPT_V2_LIMITS, SCRIPT_LANGUAGES]) expect(Object.isFrozen(c)).toBe(true);
    expect(Object.keys(V).sort()).toEqual(["cases", "classify", "description", "domain", "malformed", "provisional", "refusals", "remoteKinds", "roles", "spdx", "spec", "version", "why"]);
  });
});

describe("scriptDigestInputV2 (SR-D6)", () => {
  it("every case: the canonical set, each record's bytes, the lists, the fact and digestInput", async () => {
    let ran = 0;
    for (const c of V.cases) {
      const x = canonical(c);
      const e = c.expect;
      expect(x.files.map((f) => ({ pathHex: hex(f.path), role: f.role, kind: f.kind, binding: f.binding })), c.name).toEqual(
        e.files.map((f: { pathHex: string; role: string; kind: string; binding: string }) => ({ pathHex: f.pathHex, role: f.role, kind: f.kind, binding: f.binding })),
      );
      x.files.forEach((f, i) => expect(hex(scriptFileRecordV2(f)), `${c.name} record ${i}`).toBe(e.files[i].recordHex));
      expect(x.inline, c.name).toEqual(e.inline);
      expect(x.unresolved.map((u) => ({ pathHex: hex(u.path), why: u.why })), c.name).toEqual(e.unresolved);
      expect(x.remote.map((r) => ({ fileHex: hex(r.file), line: r.line, kind: r.kind, target: r.target })), c.name).toEqual(e.remote);
      expect(e.facts, c.name).toEqual([["script files", factOf(x.files, c.program)]]);
      expect(hex(await scriptDigestInputV2(x)), c.name).toBe(e.digestInput);
      // the client's kind is the server's classification of every file pp read
      for (const f of [c.program, ...c.argumentFiles, ...c.importFiles] as VFile[]) {
        if (f.contentHex !== undefined) expect(classifyContent(fromHex(f.contentHex)), `${c.name}: ${f.pathHex}`).toBe(f.kind);
      }
      ran++;
    }
    expect(ran).toBe(CASES);
    expect(V.cases.length).toBe(CASES);
  });

  it("the formula, composed by hand for the main scenario", async () => {
    const x = main();
    const parts = [lp(SCRIPT_V2_DOMAIN), u32(x.files.length), ...x.files.map(scriptFileRecordV2), u32(x.inline.length), ...x.inline.map(u32), u32(x.unresolved.length)];
    for (const u of x.unresolved) parts.push(lp(u.path), lp(u.why));
    parts.push(u32(x.remote.length));
    for (const r of x.remote) parts.push(lp(r.file), u32(r.line), lp(r.kind), lp(r.target));
    expect(hex(await scriptDigestInputV2(x))).toBe(hex(sha(concat(...parts))));
  });

  it("every refusal: the program is not bound by content, so pp sends no v2 record set", () => {
    let ran = 0;
    for (const c of V.refusals) {
      expect(bindingOf(c.program), c.name).not.toBe("content");
      expect(c.reason, c.name).toBe(bindingOf(c.program) === "over" ? "program over 256 MiB" : "program cannot be read");
      ran++;
    }
    expect(ran).toBe(REFUSALS);
    expect(V.malformed.length).toBe(MALFORMED);
  });

  it("refuses a non-canonical or out-of-bounds input (invalid_request), never hashing it", async () => {
    const bad: Array<[string, (x: ScriptV2Records) => void]> = [
      ["no files", (x) => (x.files = [])],
      ["program not first", (x) => x.files.reverse()],
      ["two programs", (x) => (x.files[1]!.role = "program")],
      ["a role outside the list", (x) => ((x.files[1] as { role: string }).role = "constructor")],
      ["an import before an argument", (x) => ((x.files[1]!.role = "import"), (x.files[2]!.role = "argument"))],
      ["a repeated path", (x) => (x.files[2]!.path = x.files[1]!.path)],
      ["a kind outside the list", (x) => ((x.files[1] as { kind: string }).kind = "data")],
      ["a binding outside the list", (x) => ((x.files[1] as { binding: string }).binding = "hash")],
      ["content without sha256", (x) => delete x.files[1]!.sha256],
      ["a sha256 of 31 bytes", (x) => (x.files[1]!.sha256 = new Uint8Array(31))],
      ["over with a sha256", (x) => ((x.files[1]!.binding = "over"), (x.files[1]!.size = CONTENT_LIMIT + 1n))],
      ["over for a small file", (x) => ((x.files[1]!.binding = "over"), delete x.files[1]!.sha256)],
      ["content for a file over 256 MiB", (x) => (x.files[1]!.size = CONTENT_LIMIT + 1n)],
      ["a negative size", (x) => (x.files[2]!.size = -1n)],
      ["a size as a number", (x) => ((x.files[2] as { size: unknown }).size = 30)],
      ["an empty path", (x) => (x.files[1]!.path = new Uint8Array(0))],
      ["a path of 4097 bytes", (x) => (x.files[1]!.path = new Uint8Array(4097).fill(0x61))],
      ["argc 0", (x) => (x.argc = 0)],
      ["inline index 0", (x) => (x.inline = [0])],
      ["inline index argc", (x) => (x.inline = [x.argc])],
      ["inline not ascending", (x) => (x.inline = [2, 1])],
      ["inline repeated", (x) => (x.inline = [1, 1])],
      ["an unresolved why outside the list", (x) => ((x.unresolved[0] as { why: string }).why = "missing")],
      ["unresolved repeated", (x) => x.unresolved.push(x.unresolved[0]!)],
      ["a remote kind outside the list", (x) => ((x.remote[0] as { kind: string }).kind = "curl")],
      ["a remote file outside the set", (x) => (x.remote[0]!.file = new TextEncoder().encode("/elsewhere.sh"))],
      ["a remote line 0", (x) => (x.remote[0]!.line = 0)],
      ["a remote target with two spaces", (x) => (x.remote[0]!.target = "a  b")],
      ["a remote target of 513", (x) => (x.remote[0]!.target = "a".repeat(513))],
      ["remote repeated", (x) => x.remote.push(x.remote[0]!)],
      // holes (MINOR-2): refused as invalid_request, never a TypeError
      ["a hole in unresolved", (x) => (x.unresolved = new Array(1))],
      ["a hole in remote", (x) => (x.remote = new Array(1))],
      ["a hole in inline", (x) => (x.inline = new Array(1))],
      ["a hole in files", (x) => (x.files = [x.files[0]!, ...new Array(1)])],
    ];
    expect(hex(await scriptDigestInputV2(main()))).toMatch(/^[0-9a-f]{64}$/);
    for (const [name, mutate] of bad) {
      const x = main();
      mutate(x);
      await expect(scriptDigestInputV2(x), name).rejects.toThrow("papers-please: invalid_request");
    }
    expect(() => scriptFileRecordV2({ ...main().files[1]!, sha256: undefined } as unknown as ScriptV2File)).toThrow("papers-please: invalid_request");
  });
});

describe("classifyContent (SR-D8, SR-D31)", () => {
  it("every classify row", () => {
    let ran = 0;
    for (const c of V.classify) {
      expect(classifyContent(fromHex(c.contentHex)), c.name).toBe(c.kind);
      ran++;
    }
    expect(ran).toBe(CLASSIFY);
  });

  it("the order: an executable header is binary, else #! is text, else a NUL in the first 8 KiB is binary", () => {
    const t = (s: string) => new TextEncoder().encode(s);
    expect(classifyContent(concat(t("#!/bin/sh\n"), Uint8Array.of(0)))).toBe("text");
    expect(classifyContent(concat(Uint8Array.of(0x7f, 0x45, 0x4c, 0x46), t("#!")))).toBe("binary");
    expect(classifyContent(concat(new Uint8Array(8192).fill(0x61), Uint8Array.of(0)))).toBe("text");
    expect(classifyContent(concat(new Uint8Array(8191).fill(0x61), Uint8Array.of(0)))).toBe("binary");
    for (const m of [[0xfe, 0xed, 0xfa, 0xce], [0xfe, 0xed, 0xfa, 0xcf], [0xce, 0xfa, 0xed, 0xfe], [0xcf, 0xfa, 0xed, 0xfe], [0xca, 0xfe, 0xba, 0xbe], [0xca, 0xfe, 0xba, 0xbf]]) {
      expect(classifyContent(Uint8Array.from([...m, 0x61])), hex(Uint8Array.from(m))).toBe("binary");
    }
    expect(classifyContent(Uint8Array.of(0x7f, 0x45, 0x4c))).toBe("text");
    expect(classifyContent(new Uint8Array(0))).toBe("text");
  });
});

describe("languageOf (the R2b rule: shebang, then file name, then extension)", () => {
  const t = (s: string) => new TextEncoder().encode(s);
  const rows: Array<[string, string, string]> = [
    ["/w/run", "#!/bin/sh\n", "shell"],
    ["/w/run", "#!/usr/bin/env bash\n", "shell"],
    ["/w/run", "#!/usr/bin/env -S python3 -u\n", "python"],
    ["/w/run", "#!/usr/bin/env FOO=1 node\n", "javascript"],
    ["/w/run", "#!/usr/bin/BASH5.2\n", "shell"],
    ["/w/run", "#!/usr/bin/python3.13\n", "python"],
    ["/w/run", "#!/usr/bin/pypy3\n", "python"],
    ["/w/run", "#!/usr/bin/pythonw\n", "python"],
    ["/w/run", "#!/usr/bin/node22\n", "javascript"],
    ["/w/run", "#!/usr/bin/nodejs\n", "javascript"],
    ["/w/run", "#!/usr/bin/bun\n", "javascript"],
    ["/w/run", "#!/usr/bin/deno\n", "typescript"],
    ["/w/run", "#!/usr/bin/env tsx\n", "typescript"],
    ["/w/run", "#!/usr/bin/ts-node\n", "typescript"],
    ["/w/run", "#!/bin/busybox sh\n", "shell"],
    ["/w/run.py", "#!/bin/sh\n", "shell"],
    ["/w/run.sh", "#!/usr/bin/perl\n", "shell"],
    ["/w/run", "#!/usr/bin/python3-config\n", "unknown"],
    ["/w/run", "#!/usr/bin/env\n", "unknown"],
    ["/w/Makefile", "", "make"],
    ["/w/makefile", "", "make"],
    ["/w/GNUmakefile", "", "make"],
    ["/w/rules.mk", "", "make"],
    ["/w/justfile", "", "just"],
    ["/w/Justfile", "", "just"],
    ["/w/.justfile", "", "just"],
    ["/w/x.just", "", "just"],
    ["/w/Taskfile.yml", "", "taskfile"],
    ["/w/taskfile.yaml", "", "taskfile"],
    ["/w/package.json", "", "package-json"],
    ["/w/a.sh", "", "shell"],
    ["/w/a.bash", "", "shell"],
    ["/w/a.zsh", "", "shell"],
    ["/w/a.ksh", "", "shell"],
    ["/w/a.py", "", "python"],
    ["/w/a.pyw", "", "python"],
    ["/w/a.js", "", "javascript"],
    ["/w/a.mjs", "", "javascript"],
    ["/w/a.cjs", "", "javascript"],
    ["/w/a.jsx", "", "javascript"],
    ["/w/a.ts", "", "typescript"],
    ["/w/a.mts", "", "typescript"],
    ["/w/a.cts", "", "typescript"],
    ["/w/a.tsx", "", "typescript"],
    ["/w/a.PY", "", "unknown"],
    ["/w/.sh", "", "unknown"],
    ["/w/a", "", "unknown"],
    ["/w/a.rb", "", "unknown"],
    ["/w/dir.sh/", "", "shell"],
    ["/", "", "unknown"],
  ];
  it("each row", () => {
    for (const [path, head, want] of rows) expect(languageOf(t(path), t(head)), `${path} ${JSON.stringify(head)}`).toBe(want);
    expect(languageOf(Uint8Array.of(0x2f, 0xff, 0x2e, 0x70, 0x79), new Uint8Array(0))).toBe("python");
    expect([...SCRIPT_LANGUAGES]).toEqual(["shell", "python", "javascript", "typescript", "make", "just", "taskfile", "package-json", "unknown"]);
  });
});
