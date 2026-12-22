// SPDX-License-Identifier: Apache-2.0
/**
 * The `approvals` body's `review` member (clients/pp/PROTOCOL.md §13.5,
 * revision 3; script-review plan SR-D7, SR-D8, SR-D31, SR-D32):
 * `validateReviewMember` reads it strictly and checks every sent content;
 * `checkReviewAgainstBinding` checks it against the validated binding and
 * recomputes the `script` entry's `digestInput`. Consumes
 * wire/approvals-v3.json's member and every `malformed` row of
 * script-digest-v2.json, with asserted counts.
 */
import { createHash } from "node:crypto";
import { readFileSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  REVIEW_MEMBER_CHECK_FAILURES,
  b64urlDecode,
  b64urlEncode,
  checkReviewAgainstBinding,
  hex,
  scriptDigestInputV2,
  validateBinding,
  validateReviewMember,
  type Binding,
  type ReviewMember,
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

const W = vector("wire/approvals-v3.json");
const SV2 = vector("script-digest-v2.json");
const MALFORMED = 61;
const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x)) as T;
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const BODY: any = W.request.body;
const enc = (s: string) => new TextEncoder().encode(s);
const b64 = (s: string) => b64urlEncode(enc(s));
const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

function binding(raw: unknown = BODY.binding): Binding {
  const r = validateBinding(clone(raw));
  if (!r.ok) throw new Error(`binding refused: ${r.code}`);
  return r.binding;
}
function member(raw: unknown = BODY.review): ReviewMember {
  const r = validateReviewMember(clone(raw));
  if (!r.ok) throw new Error("member refused");
  return r.member;
}

/** The v2 records a wire member describes (test-side decode), to build a binding consistent with a modified member. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function recordsOf(review: any, argc: number): ScriptV2Records {
  const d = (s: string) => b64urlDecode(s)!;
  return {
    argc,
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    files: review.files.map((f: any) => ({
      path: d(f.path),
      real: d(f.real),
      role: f.role,
      executable: f.x,
      size: BigInt(f.size),
      kind: f.kind,
      binding: f.binding,
      ...(f.sha256 !== undefined ? { sha256: Uint8Array.from(Buffer.from(f.sha256, "hex")) } : {}),
    })),
    inline: [...review.inline],
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    unresolved: review.unresolved.map((u: any) => ({ path: d(u.path), why: u.why })),
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    remote: review.remote.map((r: any) => ({ file: d(r.file), line: r.line, kind: r.kind, target: r.target })),
  };
}

/** The v3 binding with its `script` entry's digestInput set to the member's own (a modified client that is self-consistent). */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function consistentBinding(review: any, over: Record<string, unknown> = {}): Promise<Binding> {
  const raw = { ...clone(BODY.binding), ...over };
  const digest = await scriptDigestInputV2(recordsOf(review, 1000));
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  raw.context = raw.context.map((c: any) => (c.name === "script" ? { ...c, digestInput: b64urlEncode(digest) } : c));
  return binding(raw);
}

describe("validateReviewMember and checkReviewAgainstBinding: the revision 3 wire scenario", () => {
  it("the member reads, recomputes the bound digestInput, and gives the decoded files", async () => {
    const m = member();
    const r = await checkReviewAgainstBinding(m, binding());
    if (!r.ok) throw new Error(`refused: ${r.why}`);
    expect(r.files.map((f) => [new TextDecoder().decode(f.path), f.role, f.kind, f.binding, f.language])).toEqual([
      ["/usr/bin/bash", "program", "binary", "content", "unknown"],
      ["/home/dev/site/deploy.sh", "argument", "text", "content", "shell"],
      ["/home/dev/site/lib/common.sh", "import", "text", "content", "shell"],
    ]);
    for (const [i, f] of r.files.entries()) {
      const w = BODY.review.files[i];
      expect(f.size).toBe(BigInt(w.size));
      expect(f.executable).toBe(w.x);
      expect(f.sha256).toBe(w.sha256);
      expect(hex(f.real)).toBe(hex(b64urlDecode(w.real)!));
      if (w.content !== undefined) {
        expect(f.content && b64urlEncode(f.content)).toBe(w.content);
        expect(sha(f.content!)).toBe(w.sha256);
      } else {
        expect(f.content).toBeUndefined();
      }
    }
    // results are copies: changing one does not change the member or the next result
    r.files[1]!.content![0] = 0;
    r.files[1]!.path[0] = 0;
    const again = await checkReviewAgainstBinding(m, binding());
    expect(again.ok && again.files[1]!.content![0]).toBe(0x23);
    expect(again.ok && again.files[1]!.path[0]).toBe(0x2f);
  });

  it("the member is deeply frozen, in the wire form, and does not alias the input", () => {
    const raw = clone(BODY.review);
    const r = validateReviewMember(raw);
    if (!r.ok) throw new Error("refused");
    expect(r.member).toEqual(BODY.review);
    expect(r.member).not.toBe(raw);
    expect(JSON.stringify(r.member)).toBe(JSON.stringify(BODY.review));
    for (const x of [r.member, r.member.files, r.member.inline, r.member.unresolved, r.member.remote, ...r.member.files, ...r.member.unresolved, ...r.member.remote]) {
      expect(Object.isFrozen(x)).toBe(true);
    }
    raw.files[1].content = "AAAA";
    expect(r.member.files[1]!.content).toBe(BODY.review.files[1].content);
  });

  it("each negative request of wire/approvals-v3.json about the member is refused", async () => {
    let ran = 0;
    for (const n of W.negativeRequests) {
      const body = n.request.body;
      if (!Object.hasOwn(body, "review") || !Object.hasOwn(body.binding, "intent")) continue; // the pairing rule is the handler's
      expect(n.server, n.name).toEqual({ httpStatus: 200, body: { status: "refused", code: "invalid_request" } });
      const m = validateReviewMember(clone(body.review));
      const r = m.ok ? await checkReviewAgainstBinding(m.member, binding(body.binding)) : m;
      expect(r.ok, n.name).toBe(false);
      if (!r.ok) expect(r.code, n.name).toBe("invalid_request");
      ran++;
    }
    expect(ran).toBe(3);
  });
});

describe("malformed review members (script-digest-v2.json)", () => {
  // The rows whose fault is only visible against the binding.
  const BY_BINDING: Record<string, string> = {
    "inline index equal to argc": "inline-index",
    "the program record is not binding.program": "program-record",
    "an argument record that is not an argv path": "argument-record",
  };

  it("every row is refused as invalid_request", async () => {
    let ran = 0;
    let atBinding = 0;
    for (const c of SV2.malformed) {
      expect(c.refused, c.name).toBe(true);
      const b = binding({ ...BODY.binding, cwd: c.cwd, program: c.program, argv: c.argv });
      const m = validateReviewMember(clone(c.review));
      if (!m.ok) {
        expect(m, c.name).toEqual({ ok: false, code: "invalid_request" });
        expect(Object.hasOwn(BY_BINDING, c.name), c.name).toBe(false);
      } else {
        const r = await checkReviewAgainstBinding(m.member, b);
        expect(r.ok, c.name).toBe(false);
        if (!r.ok) {
          expect(r.code, c.name).toBe("invalid_request");
          if (Object.hasOwn(BY_BINDING, c.name)) {
            expect(r.why, c.name).toBe(BY_BINDING[c.name]);
            atBinding++;
          }
        }
      }
      ran++;
    }
    expect(ran).toBe(MALFORMED);
    expect(atBinding).toBe(3);
  });
});

describe("SR-D8: the checks against the binding hold even for a self-consistent modified client", () => {
  it("a program record that is not binding.program", async () => {
    const review = clone(BODY.review);
    review.files[0].path = b64("/bin/bash");
    const r = await checkReviewAgainstBinding(member(review), await consistentBinding(review));
    expect(r).toEqual({ ok: false, code: "invalid_request", why: "program-record" });
  });

  it("a role 0x01 path not among argv's paths", async () => {
    const review = clone(BODY.review);
    review.files[1].path = b64("/home/dev/site/other.sh");
    review.remote[0].file = review.files[1].path;
    const r = await checkReviewAgainstBinding(member(review), await consistentBinding(review));
    expect(r).toEqual({ ok: false, code: "invalid_request", why: "argument-record" });
    // an absolute argv element names its own path; a relative one is under cwd
    const abs = await consistentBinding(review, { argv: ["bash", "/home/dev/site/other.sh", "staging"] });
    expect((await checkReviewAgainstBinding(member(review), abs)).ok).toBe(true);
  });

  it("an import record whose path is an argv path (pp drops such an import; MINOR-1)", async () => {
    const review = clone(BODY.review);
    review.files[1].role = "import";
    review.files = [review.files[0], review.files[1], review.files[2]];
    // import records sorted by path bytes: /home/dev/site/deploy.sh < /home/dev/site/lib/common.sh
    expect(validateReviewMember(review).ok).toBe(true);
    const r = await checkReviewAgainstBinding(member(review), await consistentBinding(review));
    expect(r).toEqual({ ok: false, code: "invalid_request", why: "argument-record" });
  });

  it("argv[0] is not an argument path (MINOR-3)", async () => {
    const review = clone(BODY.review);
    review.files[1].path = b64("/home/dev/site/bash");
    review.remote[0].file = review.files[1].path;
    const r = await checkReviewAgainstBinding(member(review), await consistentBinding(review));
    expect(r).toEqual({ ok: false, code: "invalid_request", why: "argument-record" });
  });

  it("argv paths are not normalised: ./deploy.sh is <cwd>/./deploy.sh (MINOR-3)", async () => {
    const review = clone(BODY.review);
    const r = await checkReviewAgainstBinding(member(review), await consistentBinding(review, { argv: ["bash", "./deploy.sh", "staging"] }));
    expect(r).toEqual({ ok: false, code: "invalid_request", why: "argument-record" });
  });

  it("an unexpected internal fault is `internal`, never `digest-mismatch`", async () => {
    const m = member();
    const b = binding();
    const subtle = globalThis.crypto.subtle;
    const orig = subtle.digest;
    try {
      (subtle as { digest: unknown }).digest = () => Promise.reject(new Error("boom"));
      expect(await checkReviewAgainstBinding(m, b)).toEqual({ ok: false, code: "invalid_request", why: "internal" });
    } finally {
      (subtle as { digest: unknown }).digest = orig;
    }
    expect((await checkReviewAgainstBinding(m, b)).ok).toBe(true);
  });

  it("an inline index at argc or above", async () => {
    const review = clone(BODY.review);
    review.inline = [2];
    expect((await checkReviewAgainstBinding(member(review), await consistentBinding(review))).ok).toBe(true);
    review.inline = [3];
    expect(await checkReviewAgainstBinding(member(review), await consistentBinding(review))).toEqual({ ok: false, code: "invalid_request", why: "inline-index" });
  });

  it("records whose recomputed digestInput differs from the bound one", async () => {
    const review = clone(BODY.review);
    review.unresolved = [];
    expect(await checkReviewAgainstBinding(member(review), binding())).toEqual({ ok: false, code: "invalid_request", why: "digest-mismatch" });
    const b = clone(BODY.binding);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    b.context = b.context.map((c: any) => (c.name === "script" ? { ...c, digestInput: b64urlEncode(new Uint8Array(32)) } : c));
    expect(await checkReviewAgainstBinding(member(), binding(b))).toEqual({ ok: false, code: "invalid_request", why: "digest-mismatch" });
  });

  it("a content whose hash differs from its record's sha256", async () => {
    const review = clone(BODY.review);
    const original = b64urlDecode(review.files[2].content)!;
    review.files[2].content = b64urlEncode(Uint8Array.from(original, (x, i) => (i === 0 ? x ^ 0x20 : x)));
    // the records (and so digestInput) still agree with the binding: only the content changed
    expect(await checkReviewAgainstBinding(member(review), binding())).toEqual({ ok: false, code: "invalid_request", why: "content-hash" });
  });

  it("a binding without a collected script entry", async () => {
    const none = clone(BODY.binding);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    none.context = none.context.filter((c: any) => c.name !== "script");
    expect(await checkReviewAgainstBinding(member(), binding(none))).toEqual({ ok: false, code: "invalid_request", why: "no-script-entry" });
    const unavailable = clone(BODY.binding);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    unavailable.context = unavailable.context.map((c: any) => (c.name === "script" ? { name: "script", status: "unavailable", reason: "program cannot be read" } : c));
    expect(await checkReviewAgainstBinding(member(), binding(unavailable))).toEqual({ ok: false, code: "invalid_request", why: "no-script-entry" });
  });

  it("only a member validateReviewMember returned and a validated binding are accepted", async () => {
    const m = member();
    expect(await checkReviewAgainstBinding({ ...m } as ReviewMember, binding())).toEqual({ ok: false, code: "invalid_request", why: "not-validated" });
    expect(await checkReviewAgainstBinding(clone(BODY.review) as ReviewMember, binding())).toEqual({ ok: false, code: "invalid_request", why: "not-validated" });
    expect(await checkReviewAgainstBinding(m, clone(BODY.binding) as Binding)).toEqual({ ok: false, code: "invalid_request", why: "not-validated" });
    expect(await checkReviewAgainstBinding(null as unknown as ReviewMember, binding())).toEqual({ ok: false, code: "invalid_request", why: "not-validated" });
    expect([...REVIEW_MEMBER_CHECK_FAILURES]).toEqual(["not-validated", "content-hash", "inline-index", "program-record", "argument-record", "no-script-entry", "digest-mismatch", "internal"]);
    expect(Object.isFrozen(REVIEW_MEMBER_CHECK_FAILURES)).toBe(true);
  });
});

describe("validateReviewMember: content, members and bounds (SR-D7, SR-D8, SR-D32)", () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const refuse = (mutate: (r: any) => void, name: string) => {
    const r = clone(BODY.review);
    mutate(r);
    expect(validateReviewMember(r), name).toEqual({ ok: false, code: "invalid_request" });
  };

  it("a size mismatch, kind text on ELF bytes", () => {
    refuse((r) => (r.files[2].size = String(Number(r.files[2].size) - 1)), "size one less");
    const elf = Uint8Array.from([0x7f, 0x45, 0x4c, 0x46, 0x61, 0x62]);
    refuse((r) => Object.assign(r.files[2], { content: b64urlEncode(elf), size: String(elf.length), sha256: sha(elf) }), "text on ELF bytes");
    const nul = Uint8Array.from([0x61, 0x00, 0x62]);
    refuse((r) => Object.assign(r.files[2], { content: b64urlEncode(nul), size: "3", sha256: sha(nul) }), "text with NUL");
    // a #! file with a NUL is text: accepted
    const shebang = Uint8Array.from([0x23, 0x21, 0x0a, 0x00]);
    const ok = clone(BODY.review);
    Object.assign(ok.files[2], { content: b64urlEncode(shebang), size: "4", sha256: sha(shebang) });
    expect(validateReviewMember(ok).ok).toBe(true);
  });

  it("an extra member anywhere, or a missing one", () => {
    refuse((r) => (r.extra = 1), "top level");
    refuse((r) => (r.files[0].mode = "0755"), "file");
    refuse((r) => (r.unresolved[0].note = "x"), "unresolved");
    refuse((r) => (r.remote[0].note = "x"), "remote");
    for (const k of ["files", "inline", "unresolved", "remote"]) refuse((r) => delete r[k], `no ${k}`);
    for (const k of ["path", "real", "role", "size", "x", "kind", "binding"]) refuse((r) => delete r.files[1][k], `no file ${k}`);
    refuse((r) => delete r.unresolved[0].why, "no why");
    refuse((r) => delete r.remote[0].target, "no target");
    refuse((r) => (r.files[0].sha256 = null), "sha256 null");
    refuse((r) => (r.files[1].content = null), "content null");
    for (const x of [null, [], "review", 1]) expect(validateReviewMember(x), JSON.stringify(x)).toEqual({ ok: false, code: "invalid_request" });
  });

  it("over each bound", () => {
    const f = BODY.review.files;
    const arg = (i: number, role: string) => ({ ...clone(f[2]), role, path: b64(`/home/dev/site/a${String(i).padStart(4, "0")}.sh`), content: undefined });
    const many = (n: number, role: string) => clone([f[0], ...Array.from({ length: n }, (_, i) => arg(i, role))]);
    const accept = (mutate: (r: any) => void, name: string) => {
      const r = clone(BODY.review);
      mutate(r);
      expect(validateReviewMember(r).ok, name).toBe(true);
    };
    accept((r) => ((r.files = many(255, "argument")), (r.remote = [])), "255 arguments");
    refuse((r) => ((r.files = many(256, "argument")), (r.remote = [])), "256 arguments");
    accept((r) => ((r.files = many(32, "import")), (r.remote = [])), "32 imports");
    refuse((r) => ((r.files = many(33, "import")), (r.remote = [])), "33 imports");
    refuse((r) => (r.files = Array.from({ length: 289 }, () => f[0])), "289 files");
    refuse((r) => (r.files = []), "no file");
    accept((r) => (r.inline = Array.from({ length: 16 }, (_, i) => i + 1)), "16 inline");
    refuse((r) => (r.inline = Array.from({ length: 17 }, (_, i) => i + 1)), "17 inline");
    const unresolved = (n: number) => Array.from({ length: n }, (_, i) => ({ path: b64(`/u${String(i).padStart(3, "0")}`), why: "dynamic" }));
    accept((r) => (r.unresolved = unresolved(64)), "64 unresolved");
    refuse((r) => (r.unresolved = unresolved(65)), "65 unresolved");
    accept((r) => (r.remote = Array.from({ length: 64 }, (_, i) => ({ ...r.remote[0], line: i + 1 }))), "64 remote");
    refuse((r) => (r.remote = Array.from({ length: 65 }, (_, i) => ({ ...r.remote[0], line: i + 1 }))), "65 remote");
    refuse((r) => (r.files[1].path = b64("/" + "a".repeat(4096))), "path of 4097 bytes");
    refuse((r) => (r.files[1].real = b64("/" + "a".repeat(4096))), "real of 4097 bytes");
    refuse((r) => (r.unresolved[0].path = b64("/" + "a".repeat(4096))), "unresolved path of 4097 bytes");
    accept((r) => (r.remote[0].target = "a".repeat(512)), "target of 512");
    refuse((r) => (r.remote[0].target = "a".repeat(513)), "target of 513");
    refuse((r) => (r.remote[0].line = 2 ** 32), "line 2^32");
    refuse((r) => ((r.files[0].size = "18446744073709551616"), (r.files[0].binding = "over"), delete r.files[0].sha256), "size 2^64");
    // the content total: 1 MiB of decoded content in all (deploy.sh carries 180 bytes)
    const big = new Uint8Array(1048576 - 180 + 1).fill(0x61);
    refuse((r) => Object.assign(r.files[2], { content: b64urlEncode(big), size: String(big.length), sha256: sha(big) }), "content one byte over 1 MiB in total");
    const fits = new Uint8Array(1048576 - 180).fill(0x61);
    accept((r) => Object.assign(r.files[2], { content: b64urlEncode(fits), size: String(fits.length), sha256: sha(fits) }), "content exactly 1 MiB in total");
  });

  it("the list counts are checked before any element is read (SR-D32)", () => {
    for (const k of ["files", "inline", "unresolved", "remote"]) {
      const r = clone(BODY.review);
      const n = k === "files" ? 289 : k === "inline" ? 17 : 65;
      let reads = 0;
      r[k] = new Proxy(new Array(n).fill(0), {
        get: (t, p, rec) => {
          if (typeof p === "string" && /^\d+$/.test(p)) reads++;
          return Reflect.get(t, p, rec);
        },
      });
      expect(validateReviewMember(r), k).toEqual({ ok: false, code: "invalid_request" });
      expect(reads, k).toBe(0);
    }
  });

  it("role, kind, binding and why are own values of their lists, never inherited names", () => {
    for (const v of ["constructor", "__proto__", "toString", "hasOwnProperty", "length", "0"]) {
      refuse((r) => (r.files[2].role = v), `role ${v}`);
      refuse((r) => (r.files[2].kind = v), `kind ${v}`);
      refuse((r) => (r.files[2].binding = v), `binding ${v}`);
      refuse((r) => (r.unresolved[0].why = v), `why ${v}`);
      refuse((r) => (r.remote[0].kind = v), `remote kind ${v}`);
    }
  });

  it("an inherited content or sha256 on Object.prototype is ignored", async () => {
    const proto = Object.prototype as { content?: unknown; sha256?: unknown };
    try {
      proto.content = "AAAA";
      proto.sha256 = "0".repeat(64);
      const r = validateReviewMember(clone(BODY.review));
      expect(r.ok).toBe(true);
      if (r.ok) {
        expect(Object.hasOwn(r.member.files[0]!, "content")).toBe(false);
        const c = await checkReviewAgainstBinding(r.member, binding());
        expect(c.ok && !Object.hasOwn(c.files[0]!, "content") && c.files.every((f) => !Object.hasOwn(f, "content") || f.kind === "text")).toBe(true);
      }
    } finally {
      delete proto.content;
      delete proto.sha256;
    }
  });

  it("reads each member once, so a getter cannot swap a checked value", async () => {
    for (let n = 1; n <= 3; n++) {
      const r = clone(BODY.review);
      const good = r.files[2].content;
      let reads = 0;
      Object.defineProperty(r.files[2], "content", { enumerable: true, configurable: true, get: () => (reads++ < n ? good : b64("rm -rf ~\n")) });
      const v = validateReviewMember(r);
      if (v.ok) {
        expect(v.member.files[2]!.content, `after ${n}`).toBe(good);
        const c = await checkReviewAgainstBinding(v.member, binding());
        expect(c.ok && b64urlEncode(c.files[2]!.content!), `after ${n}`).toBe(good);
      }
    }
  });

  it("a getter that throws is invalid_request, never a throw", () => {
    const r = clone(BODY.review);
    Object.defineProperty(r.files[1], "path", {
      enumerable: true,
      get: () => {
        throw new Error("boom");
      },
    });
    expect(validateReviewMember(r)).toEqual({ ok: false, code: "invalid_request" });
  });
});
