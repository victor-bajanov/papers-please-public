// SPDX-License-Identifier: BUSL-1.1
/**
 * S1: the approvals ingest of a revision 3 body (script-review plan SR-D3,
 * SR-D5, SR-D8, SR-D9; C1's `checkReviewAgainstBinding`). Every SR-D8
 * refusal goes through the real device handler (real verifier, fake object
 * ports): it answers `refused` / `invalid_request`, asks no user object and
 * writes exactly one `device.request-refused` line with its fixed
 * `reviewRefusal` word and no path, intent, target or content. The base
 * body is wire/approvals-v3.json's, re-signed with a fresh key.
 */
import { env } from "cloudflare:test";
import {
  APPROVALS_REQUEST_MAX,
  b64Encode,
  b64urlEncode,
  contentDigestOf,
  deviceIdOf,
  P256_ORDER,
  requestDigestHex,
  scriptDigestInputV2,
  signatureBase,
  signatureParams,
  utf8,
  validateBinding,
  type Binding,
} from "@papers-please/contract";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import v3Json from "../../../../clients/pp/testdata/wire/approvals-v3.json";
import { REVIEW_INGEST_REFUSALS } from "../../src/audit/log-line";
import { DEVICE_HANDLER_TENANT_METHODS, DEVICE_HANDLER_USER_METHODS, handleDevice, type DeviceHandlerDeps, type DeviceTenantPort, type DeviceUserPort } from "../../src/device/handler";
import type { Env } from "../../src/env";
import { ingestReview, legacyScriptFileCount, refusalOfWhy, reviewInputOf, screenApprovalsBody } from "../../src/review/ingest";
import { DEFAULT_POLICY } from "../../src/tenant/policy";

const HOST = "approve-acme.example.test";
const NOW = Date.UTC(2026, 10, 24, 9, 0, 0);
const NOW_S = Math.floor(NOW / 1000);
const OWNER = "AAAAAAAAAAAAAAAAAAAAAA";
const APPROVAL_ID = "s4sjL-9Cycp7mqG-tLJbtQ";

// ---------------------------------------------------------------------------
// keys and signing (PROTOCOL 9, low-S)

interface Key {
  deviceId: string;
  publicKey: string;
  privateKey: CryptoKey;
}

async function newKey(): Promise<Key> {
  const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const point = new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
  return { deviceId: await deviceIdOf(point), publicKey: b64urlEncode(point), privateKey: kp.privateKey };
}

async function signedReq(key: Key, path: string, body: string | Uint8Array): Promise<Request> {
  const bytes = typeof body === "string" ? utf8(body) : body;
  const digest = await contentDigestOf(bytes);
  const params = signatureParams(NOW_S, b64urlEncode(crypto.getRandomValues(new Uint8Array(16))), key.deviceId);
  const raw = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key.privateKey, utf8(signatureBase("POST", HOST, path, digest, params))));
  let s = 0n;
  for (const x of raw.subarray(32)) s = (s << 8n) | BigInt(x);
  if (s > (P256_ORDER - 1n) / 2n) s = P256_ORDER - s;
  for (let i = 63; i >= 32; i--) {
    raw[i] = Number(s & 0xffn);
    s >>= 8n;
  }
  const headers = { "content-type": "application/json", "content-digest": digest, "signature-input": `pp=${params}`, signature: `pp=:${b64Encode(raw)}:`, "CF-Connecting-IP": "198.51.100.7" };
  return new Request(`https://${HOST}${path}`, { method: "POST", headers, body: bytes });
}

// ---------------------------------------------------------------------------
// the world: fake objects that record calls

interface World {
  user: { method: string; args: unknown[] }[];
}

function depsOf(w: World, key: Key): Partial<DeviceHandlerDeps> {
  const tenantPort: DeviceTenantPort = Object.fromEntries(
    DEVICE_HANDLER_TENANT_METHODS.map((m) => [
      m,
      async (...a: unknown[]) => {
        if (m === "lookupDevice") return a[0] === key.deviceId ? { status: "active", userId: OWNER, publicKey: key.publicKey, expiresAt: null, expired: false } : null;
        if (m === "currentPolicy") return structuredClone(DEFAULT_POLICY);
        if (m === "getUser") return { userId: OWNER, email: "o@example.test", role: "user", status: "active", createdAt: NOW - 1, lastSeenAt: NOW - 1, identityLastSeen: NOW - 1, enrolled: true, credentialCount: 1 };
        throw new Error(`unexpected ${m}`);
      },
    ]),
  ) as unknown as DeviceTenantPort;
  const userPort: DeviceUserPort = Object.fromEntries(
    DEVICE_HANDLER_USER_METHODS.map((m) => [
      m,
      async (...a: unknown[]) => {
        w.user.push({ method: m, args: a });
        return { status: "pending", approvalId: APPROVAL_ID, action: "Run", expiresAt: "2026-11-24T09:05:00Z", tier: 2, url: `https://${HOST}/a/${APPROVAL_ID}`, notified: 1 };
      },
    ]),
  ) as unknown as DeviceUserPort;
  return { tenantDo: () => tenantPort, userDo: () => userPort };
}

function envOf(): Env {
  return { ...(env as unknown as Env), SITE_RATE_LIMIT: { limit: async () => ({ success: true }) } as unknown as RateLimit };
}

let lines: string[] = [];
beforeEach(() => {
  lines = [];
  vi.spyOn(console, "log").mockImplementation((l: unknown) => void lines.push(String(l)));
});
afterEach(() => vi.restoreAllMocks());

const refusedLines = () =>
  lines
    .filter((l) => l.startsWith("AUDIT "))
    .map((l) => JSON.parse(l.slice(6)) as Record<string, unknown>)
    .filter((e) => e.event === "device.request-refused");

// ---------------------------------------------------------------------------
// bodies

type Raw = Record<string, unknown>;
const VECTOR = v3Json.request.body as unknown as { binding: Raw; requestDigest: string; review: Raw };

/** The vector body for `key`: a deep copy, mutated by `edit`, with the request digest recomputed when the binding validates. */
async function bodyFor(key: Key, edit: (b: { binding: Raw; review?: Raw }) => void = () => undefined): Promise<Raw> {
  const b = structuredClone({ binding: VECTOR.binding, review: VECTOR.review }) as { binding: Raw; review?: Raw };
  b.binding.deviceId = key.deviceId;
  edit(b);
  const v = validateBinding(structuredClone(b.binding));
  const requestDigest = v.ok ? await requestDigestHex(v.binding) : "0".repeat(64);
  return { binding: b.binding, requestDigest, ...(b.review !== undefined ? { review: b.review } : {}) };
}

const files = (b: { review?: Raw }) => (b.review as { files: Raw[] }).files;
const PATH_MARKERS = ["L2hvbWUvZGV2", "/home/dev", "deploy.sh", "install.sh", "get.example.invalid", "deployrc", VECTOR.binding.intent as string];

async function run(key: Key, w: World, body: Raw | string): Promise<{ status: number; body: unknown }> {
  const text = typeof body === "string" ? body : JSON.stringify(body);
  const res = await handleDevice(await signedReq(key, "/device/v1/approvals", text), envOf(), () => NOW, depsOf(w, key));
  return { status: res.status, body: await res.json() };
}

// ---------------------------------------------------------------------------

describe("the vector body", () => {
  it("passes the screen and reaches the owner's object with its review member", async () => {
    const key = await newKey();
    const w: World = { user: [] };
    const body = await bodyFor(key);
    expect(await run(key, w, body)).toMatchObject({ status: 200, body: { status: "pending" } });
    expect(w.user).toHaveLength(1);
    expect((w.user[0]!.args[0] as { body: Raw }).body).toEqual(body);
    expect(refusedLines()).toEqual([]);
  });
});

describe("SR-D3 and SR-D8 refusals through the real handler: 200 refused invalid_request, one line with a fixed word, no path", () => {
  const cases: [string, (typeof REVIEW_INGEST_REFUSALS)[number], (b: { binding: Raw; review?: Raw }) => void][] = [
    ["review without binding.intent", "review-pairing", (b) => delete b.binding.intent],
    ["binding.intent without review", "review-pairing", (b) => delete b.review],
    ["an extra member in review", "review-member", (b) => void (b.review!.extra = 1)],
    ["an extra member in a file record", "review-member", (b) => void (files(b)[1]!.mode = "x")],
    ["a text record whose content is ELF bytes", "review-member", (b) => {
      const f = files(b)[2]!;
      const elf = new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
      f.content = b64urlEncode(elf);
      f.size = String(elf.length);
    }],
    ["a size that is not the content's length", "review-member", (b) => void (files(b)[2]!.size = "31")],
    ["a content that does not hash to its sha256", "review-content-hash", (b) => void (files(b)[1]!.sha256 = "0".repeat(64))],
    ["an inline index past argc", "review-inline-index", (b) => void (b.review!.inline = [7])],
    ["a program record that is not binding.program", "review-program-record", (b) => void (b.binding.program = "/bin/bash")],
    ["an argument record that is not an argv path", "review-argument-record", (b) => void (b.binding.argv = ["bash", "other.sh", "staging"])],
    ["an import record at an argv path", "review-argument-record", (b) => void (b.binding.argv = ["bash", "deploy.sh", "lib/common.sh"])],
    ["no script entry in the binding", "review-no-script-entry", (b) => void (b.binding.context = (b.binding.context as Raw[]).filter((c) => c.name !== "script"))],
    ["a record changed so digestInput does not recompute", "review-digest-mismatch", (b) => void ((b.review!.unresolved as Raw[])[0]!.why = "outside")],
  ];

  for (const [name, word, edit] of cases) {
    it(name, async () => {
      const key = await newKey();
      const w: World = { user: [] };
      const body = await bodyFor(key, edit);
      lines = [];
      const r = await run(key, w, body);
      expect(r, name).toEqual({ status: 200, body: { status: "refused", code: "invalid_request" } });
      expect(w.user, name).toEqual([]);
      const got = refusedLines();
      expect(got, name).toHaveLength(1);
      expect(got[0], name).toMatchObject({ event: "device.request-refused", code: "invalid_request", http: 200, step: 10, reviewRefusal: word });
      const all = lines.join("\n");
      for (const m of PATH_MARKERS) expect(all, `${name}: ${m}`).not.toContain(m);
    });
  }

  it("a role changed to argument whose path is not in argv is the argument-record refusal, before the digest", async () => {
    const key = await newKey();
    const w: World = { user: [] };
    // lib/common.sh as an argument: not an argv path
    const body = await bodyFor(key, (b) => {
      const f = files(b);
      f[2]!.role = "argument";
    });
    await run(key, w, body);
    expect(refusedLines()[0]).toMatchObject({ reviewRefusal: expect.stringMatching(/^review-(argument-record|member)$/) });
  });

  it("a binding that does not validate is passed on to the owner's object unchanged (its answers stay its own)", async () => {
    const key = await newKey();
    const w: World = { user: [] };
    const body = await bodyFor(key, (b) => void (b.binding.intent = "two  spaces"));
    await run(key, w, body);
    expect(w.user).toHaveLength(1);
    expect(refusedLines()).toEqual([]);
  });

  it("a body with neither review nor intent is not screened (revision 1/2)", async () => {
    const key = await newKey();
    const w: World = { user: [] };
    const body = await bodyFor(key, (b) => {
      delete b.binding.intent;
      delete b.review;
    });
    expect(Object.keys(body)).toEqual(["binding", "requestDigest"]);
    await run(key, w, body);
    expect(w.user).toHaveLength(1);
  });
});

describe("SR-D5: the approvals body cap", () => {
  it("an approvals body of APPROVALS_REQUEST_MAX bytes passes the size step; one more byte is 413", async () => {
    const key = await newKey();
    const w: World = { user: [] };
    const base = JSON.stringify(await bodyFor(key));
    const pad = (n: number) => base.slice(0, -1) + " ".repeat(n - base.length) + "}";
    const at = await run(key, w, pad(APPROVALS_REQUEST_MAX));
    expect(at.status).toBe(200);
    expect(w.user).toHaveLength(1);
    const over = await run(key, w, pad(APPROVALS_REQUEST_MAX + 1));
    expect(over).toEqual({ status: 413, body: { error: "too_large" } });
  });
});

// ---------------------------------------------------------------------------
// the pure half

async function validated(key: Key, edit?: (b: { binding: Raw; review?: Raw }) => void): Promise<{ binding: Binding; body: Raw }> {
  const body = await bodyFor(key, edit);
  const v = validateBinding(body.binding);
  if (!v.ok) throw new Error(v.code);
  return { binding: v.binding, body };
}

describe("ingestReview and reviewInputOf", () => {
  it("every C1 why maps to its fixed word; anything else is review-internal", () => {
    expect(refusalOfWhy("content-hash")).toBe("review-content-hash");
    expect(refusalOfWhy("not-validated")).toBe("review-not-validated");
    expect(refusalOfWhy("internal")).toBe("review-internal");
    for (const bad of ["toString", "__proto__", "", 3, null]) expect(refusalOfWhy(bad)).toBe("review-internal");
  });

  it("a binding copied across an RPC boundary (not validated here) is review-not-validated", async () => {
    const key = await newKey();
    const { binding, body } = await validated(key);
    const r = await ingestReview(structuredClone(binding), body);
    expect(r).toEqual({ ok: false, refusal: "review-not-validated" });
  });

  it("the material is the checked records in wire form, with contents by index and the trigger verdict", async () => {
    const key = await newKey();
    const { binding, body } = await validated(key);
    const r = await ingestReview(binding, body);
    if (!r.ok || r.revision !== 3) throw new Error("expected revision 3");
    const input = reviewInputOf(binding, r, "enclave-app-bound");
    if (input.revision !== 3) throw new Error("expected revision 3");
    const wire = VECTOR.review as { files: Raw[]; unresolved: unknown; remote: unknown; inline: unknown };
    expect(input.material.files).toEqual(
      // the program was sent without content: its language is from the path alone (`bash`, no extension)
      wire.files.map((f, i) => {
        const { content: _c, ...rest } = f;
        return { ...rest, language: i === 0 ? "unknown" : "shell" };
      }),
    );
    expect(input.material.contents.map((c) => c.idx)).toEqual([1, 2]);
    expect(b64urlEncode(input.material.contents[0]!.content)).toBe(wire.files[1]!.content);
    expect(input.material.unresolved).toEqual(wire.unresolved);
    expect(input.material.remote).toEqual(wire.remote);
    expect(input.material.inline).toEqual(wire.inline);
    expect(input.verdict).toEqual({ review: true, reasons: ["text-file", "unresolved"], unverified: false, unverifiedFiles: [] });
  });

  for (const a of ["enclave-app-bound", "tpm", "software"]) {
    it(`SR-D9 at ${a}: the binary program and a text file sent without content`, async () => {
      const key = await newKey();
      const { binding, body } = await validated(key, (b) => void delete files(b)[1]!.content);
      const r = await ingestReview(binding, body);
      if (!r.ok) throw new Error(r.refusal);
      const v = reviewInputOf(binding, r, a).verdict;
      if (a === "enclave-app-bound") expect(v).toEqual({ review: true, reasons: ["text-file", "unresolved"], unverified: false, unverifiedFiles: [] });
      else expect(v).toEqual({ review: true, reasons: ["text-file", "unverified-file", "unresolved"], unverified: true, unverifiedFiles: [0, 1] });
    });
  }

  it("review MINOR-2: the program record's real path reaches the trigger (a shell renamed ./tool makes a binary argument unverified at enclave-app-bound)", async () => {
    const key = await newKey();
    const sha = (n: number) => new Uint8Array(32).fill(n);
    const hexOf = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
    const records = [
      { path: utf8("/home/dev/site/tool"), real: utf8("/usr/bin/bash"), role: "program" as const, executable: true, size: 19n, kind: "binary" as const, binding: "content" as const, sha256: sha(1) },
      { path: utf8("/home/dev/site/payload"), real: utf8("/home/dev/site/payload"), role: "argument" as const, executable: false, size: 40n, kind: "binary" as const, binding: "content" as const, sha256: sha(2) },
    ];
    const digestInput = b64urlEncode(await scriptDigestInputV2({ argc: 2, files: records, inline: [], unresolved: [], remote: [] }));
    const wire = records.map((f) => ({ path: b64urlEncode(f.path), real: b64urlEncode(f.real), role: f.role, size: String(f.size), x: f.executable, kind: f.kind, binding: f.binding, sha256: hexOf(f.sha256) }));
    const { binding, body } = await validated(key, (b) => {
      b.binding.program = "/home/dev/site/tool";
      b.binding.argv = ["./tool", "payload"];
      b.binding.context = [{ name: "script", status: "collected", digestInput, facts: [["script files", `2 files, program ${hexOf(sha(1)).slice(0, 12)}`]] }];
      b.review = { files: wire, inline: [], unresolved: [], remote: [] };
    });
    const r = await ingestReview(binding, body);
    if (!r.ok) throw new Error(r.refusal);
    const v = reviewInputOf(binding, r, "enclave-app-bound").verdict;
    expect(v).toEqual({ review: true, reasons: ["unverified-file"], unverified: true, unverifiedFiles: [1] });
  });

  /** A revision 3 body over hand-made records, its v2 digestInput recomputed. */
  async function madeBody(key: Key, program: string, argv: string[], records: Parameters<typeof scriptDigestInputV2>[0]["files"], unresolved: { path: Uint8Array; why: "dynamic" | "unreadable" }[] = []) {
    const hexOf = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
    const digestInput = b64urlEncode(await scriptDigestInputV2({ argc: argv.length, files: records, inline: [], unresolved, remote: [] }));
    const wire = records.map((f) => ({
      path: b64urlEncode(f.path),
      real: b64urlEncode(f.real),
      role: f.role,
      size: String(f.size),
      x: f.executable,
      kind: f.kind,
      binding: f.binding,
      ...(f.sha256 !== undefined ? { sha256: hexOf(f.sha256) } : {}),
    }));
    return validated(key, (b) => {
      b.binding.program = program;
      b.binding.argv = argv;
      b.binding.context = [{ name: "script", status: "collected", digestInput, facts: [["script files", `${records.length} file${records.length === 1 ? "" : "s"}, program ${hexOf(records[0]!.sha256!).slice(0, 12)}`]] }];
      b.review = { files: wire, inline: [], unresolved: unresolved.map((u) => ({ path: b64urlEncode(u.path), why: u.why })), remote: [] };
    });
  }

  it("SR-D44 end to end: an unresolved entry triggers; an argument bound over is unverified at enclave-app-bound", async () => {
    const key = await newKey();
    const sha = new Uint8Array(32).fill(1);
    const py = { path: utf8("/usr/bin/python3"), real: utf8("/usr/bin/python3"), role: "program" as const, executable: true, size: 19n, kind: "binary" as const, binding: "content" as const, sha256: sha };
    {
      const { binding, body } = await madeBody(key, "/usr/bin/python3", ["python3", "-m", "mod"], [py], [{ path: utf8("mod"), why: "dynamic" }]);
      const r = await ingestReview(binding, body);
      if (!r.ok) throw new Error(r.refusal);
      // `-m` names a module pp does not bind, so the option rule makes it unverified too, at every assurance
      expect(reviewInputOf(binding, r, "enclave-app-bound").verdict).toEqual({ review: true, reasons: ["interpreter-option", "unresolved"], unverified: true, unverifiedFiles: [] });
    }
    {
      const gh = { ...py, path: utf8("/usr/bin/gh"), real: utf8("/usr/bin/gh") };
      const big = { path: utf8("/home/dev/site/data.bin"), real: utf8("/home/dev/site/data.bin"), role: "argument" as const, executable: false, size: 300n * 1024n * 1024n, kind: "binary" as const, binding: "over" as const };
      const { binding, body } = await madeBody(key, "/usr/bin/gh", ["gh", "data.bin"], [gh, big]);
      const r = await ingestReview(binding, body);
      if (!r.ok) throw new Error(r.refusal);
      expect(reviewInputOf(binding, r, "enclave-app-bound").verdict).toEqual({ review: true, reasons: ["unverified-file"], unverified: true, unverifiedFiles: [1] });
    }
  });

  it("a revision 1/2 body carries the verdict only, from the script fact's file count", async () => {
    const key = await newKey();
    const { binding, body } = await validated(key, (b) => {
      delete b.binding.intent;
      delete b.review;
    });
    const r = await ingestReview(binding, body);
    expect(r).toEqual({ ok: true, revision: 2 });
    expect(legacyScriptFileCount(binding)).toBe(3);
    const input = reviewInputOf(binding, r as { ok: true; revision: 2 }, "tpm");
    expect(input).toEqual({ kind: "device", revision: 2, verdict: { review: true, reasons: ["script-files", "legacy-assurance"], unverified: false, unverifiedFiles: [] } });
  });

  it("screenApprovalsBody never throws on hostile input", async () => {
    for (const bad of [{}, { binding: null, review: 1 }, { binding: { intent: "x" } }, { binding: "x", review: { files: [] } }]) {
      expect(await screenApprovalsBody(bad as Raw)).toBeNull();
    }
  });
});
