// SPDX-License-Identifier: Apache-2.0
/**
 * The RFC 9421 request verifier (clients/pp/PROTOCOL.md §9; plan D5, D14, B4).
 * signature.json and every signed request in wire/*.json are read in place
 * (D4) and consumed in full: each test counts the cases it ran against the
 * file's own count, so a skipped or unknown case fails.
 */
import { readFileSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  DEVICE_REQUEST_ERRORS,
  DEVICE_TARGETS,
  P256_ORDER,
  SIGNATURE_WINDOW_SECONDS,
  b64Decode,
  b64Encode,
  b64urlDecode,
  b64urlEncode,
  contentDigestOf,
  deviceIdOf,
  isCanonicalAuthority,
  signatureBase,
  signatureParams,
  verifyDeviceRequest,
  type DeviceRequestHeaders,
  type VerifyDeviceRequestArgs,
  type VerifyDeviceRequestResult,
} from "../../src/index";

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

const fromHex = (s: string) => new Uint8Array(Buffer.from(s, "hex"));
const text = (s: string) => new TextEncoder().encode(s);

const SIG = vector("signature.json");
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const KEYS: Map<string, any> = new Map(SIG.keys.map((k: { id: string }) => [k.id, k]));
/** Every test key's point by its deviceId (the wire files sign with these). */
const POINT_BY_ID = new Map<string, Uint8Array>(
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  SIG.keys.map((k: any) => [k.deviceId as string, fromHex(k.publicKey)]),
);

/** A header map that answers exactly the vector's lower-case names (no trimming, no joining). */
function headersOf(h: Record<string, string>): DeviceRequestHeaders {
  return { get: (name: string) => (Object.prototype.hasOwnProperty.call(h, name.toLowerCase()) ? h[name.toLowerCase()]! : null) };
}

/** A lookup over a fixed table of deviceId → point. */
function lookupIn(table: Map<string, Uint8Array>) {
  return async (keyid: string) => table.get(keyid) ?? null;
}

/** Step 9, which belongs to the caller (D16): a recorded pair is a replay until now > created + 60. */
function replayed(seen: Array<[string, string, number]>, now: number, keyid: string, nonce: string): boolean {
  return seen.some(([k, n, created]) => k === keyid && n === nonce && now <= created + SIGNATURE_WINDOW_SECONDS);
}

// ---------------------------------------------------------------------------
// WebCrypto signing for the randomised tests.

function bigOf(b: Uint8Array): bigint {
  let n = 0n;
  for (const x of b) n = (n << 8n) | BigInt(x);
  return n;
}
function bytesOf(n: bigint, len = 32): Uint8Array {
  const out = new Uint8Array(len);
  for (let i = len - 1; i >= 0; i--) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}
const HALF_N = (P256_ORDER - 1n) / 2n;

/** `r ‖ s` with S forced into the given form. */
function withS(sig: Uint8Array, form: "low" | "high"): Uint8Array {
  const r = sig.subarray(0, 32);
  let s = bigOf(sig.subarray(32, 64));
  const isLow = s <= HALF_N;
  if ((form === "low") !== isLow) s = P256_ORDER - s;
  const out = new Uint8Array(64);
  out.set(r, 0);
  out.set(bytesOf(s), 32);
  return out;
}

interface Signed {
  point: Uint8Array;
  keyid: string;
  headers: Record<string, string>;
  rawSig: Uint8Array;
}

async function newDeviceKey(): Promise<{ pair: CryptoKeyPair; point: Uint8Array; keyid: string }> {
  const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const point = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  return { pair, point, keyid: await deviceIdOf(point) };
}

/** Signs a request the way the client does, with WebCrypto (randomised), S left as computed. */
async function signWithWebCrypto(
  key: { pair: CryptoKeyPair; point: Uint8Array; keyid: string },
  authority: string,
  path: string,
  body: Uint8Array,
  created: number,
): Promise<Signed> {
  const nonce = b64urlEncode(crypto.getRandomValues(new Uint8Array(16)));
  const digest = await contentDigestOf(body);
  const params = signatureParams(created, nonce, key.keyid);
  const base = signatureBase("POST", authority, path, digest, params);
  const rawSig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key.pair.privateKey, text(base)));
  return {
    point: key.point,
    keyid: key.keyid,
    rawSig,
    headers: { "content-digest": digest, "signature-input": `pp=${params}`, signature: `pp=:${b64Encode(rawSig)}:` },
  };
}

const BODY = text('{"approvalId":"s4sjL-9Cycp7mqG-tLJbtQ","waitMs":25000}');
const PATH = "/device/v1/approvals/get";
const NOW = 1795510800;

// ---------------------------------------------------------------------------

describe("signature.json (PROTOCOL.md §9)", () => {
  it("every signature.json signing case: content-digest and signature base match byte for byte", async () => {
    let n = 0;
    for (const c of SIG.signing) {
      const key = KEYS.get(c.key);
      expect(key, c.name).toBeDefined();
      const body = text(c.input.bodyText);
      const digest = await contentDigestOf(body);
      expect(digest, c.name).toBe(c.expect.contentDigest);
      const params = signatureParams(c.input.created, c.input.nonce, key.deviceId);
      expect(`pp=${params}`, c.name).toBe(c.expect.signatureInput);
      const base = signatureBase(c.input.method, c.input.authority, c.input.path, digest, params);
      expect(base, c.name).toBe(c.expect.signatureBase);
      // The vector's (deterministic, low-S) signature verifies through the one verifier.
      const r = await verifyDeviceRequest({
        authority: c.input.authority,
        method: c.input.method,
        rawPath: c.input.path,
        query: null,
        headers: headersOf({
          "content-digest": c.expect.contentDigest,
          "signature-input": c.expect.signatureInput,
          signature: c.expect.signature,
        }),
        body,
        now: c.input.created,
        lookupKey: lookupIn(POINT_BY_ID),
      });
      expect(r, c.name).toEqual({ ok: true, keyid: key.deviceId, nonce: c.input.nonce, created: c.input.created });
      n++;
    }
    expect(n).toBe(SIG.signing.length);
    expect(n).toBe(3);
  });

  it("every verification case is accepted or refused with its stated error and step", async () => {
    expect([...DEVICE_REQUEST_ERRORS, "replayed_nonce"]).toEqual(SIG.errorCodesInCheckOrder);
    expect(SIGNATURE_WINDOW_SECONDS).toBe(SIG.windowSeconds);
    let accepted = 0;
    let refused = 0;
    for (const c of SIG.verification) {
      const enrolled = new Map<string, Uint8Array>();
      for (const id of c.enrolledKeys) {
        const k = KEYS.get(id);
        expect(k, `${c.name}: key ${id}`).toBeDefined();
        enrolled.set(k.deviceId, fromHex(k.publicKey));
      }
      const r = await verifyDeviceRequest({
        authority: c.request.authority,
        method: c.request.method,
        rawPath: c.request.path,
        query: c.request.query,
        headers: headersOf(c.request.headers),
        body: text(c.request.bodyText),
        now: c.now,
        lookupKey: lookupIn(enrolled),
      });
      // Step 9 is the caller's: the verifier passes the request, the nonce store refuses it.
      const got: VerifyDeviceRequestResult | { ok: false; error: "replayed_nonce"; step: 9 } =
        r.ok && replayed(c.seenNonces, c.now, r.keyid, r.nonce) ? { ok: false, error: "replayed_nonce", step: 9 } : r;
      if (c.expect.ok === true) {
        expect(got.ok, c.name).toBe(true);
        if (got.ok) expect(got.keyid, c.name).toBe(c.expect.keyid);
        accepted++;
      } else if (c.expect.ok === false) {
        expect(got, c.name).toEqual({ ok: false, error: c.expect.error, step: c.expect.step });
        refused++;
      } else {
        throw new Error(`unknown case ${c.name}`);
      }
    }
    expect(accepted + refused).toBe(SIG.verification.length);
    expect(SIG.verification.length).toBe(41);
  });
});

describe("verifyDeviceRequest beyond the vectors", () => {
  it("a randomised WebCrypto signature, normalised to low-S, verifies; its high-S twin is bad_signature", async () => {
    for (let i = 0; i < 16; i++) {
      const key = await newDeviceKey();
      const s = await signWithWebCrypto(key, "approve-test.invalid", PATH, BODY, NOW);
      const table = new Map([[key.keyid, key.point]]);
      const run = (sig: Uint8Array) =>
        verifyDeviceRequest({
          authority: "approve-test.invalid",
          method: "POST",
          rawPath: PATH,
          query: null,
          headers: headersOf({ ...s.headers, signature: `pp=:${b64Encode(sig)}:` }),
          body: BODY,
          now: NOW,
          lookupKey: lookupIn(table),
        });
      const low = await run(withS(s.rawSig, "low"));
      expect(low.ok).toBe(true);
      expect(await run(withS(s.rawSig, "high"))).toEqual({ ok: false, error: "bad_signature", step: 8 });
    }
  });

  it("a non-canonical configured authority refuses a valid request", async () => {
    const key = await newDeviceKey();
    const table = new Map([[key.keyid, key.point]]);
    const bad = [
      "Approve-test.invalid",
      "approve-test.invalid.",
      " approve-test.invalid",
      "approve-test.invalid ",
      "approve-test.invalid\n",
      "approve-test.invalid:443",
      "approve-test.invalid:80",
      "approve-test.invalid:0",
      "approve-test.invalid:08787",
      "approve-test.invalid:65536",
      "approve-test.invalid:",
      "",
      "-approve.invalid",
      "approve..invalid",
      "a".repeat(64) + ".invalid",
      "approve_test.invalid",
      "[::1]:8787",
      "user@approve-test.invalid",
    ];
    for (const authority of bad) {
      expect(isCanonicalAuthority(authority), JSON.stringify(authority)).toBe(false);
      // Signed for exactly that authority, so only the authority rule can refuse it.
      const signed = await signWithWebCrypto(key, authority, PATH, BODY, NOW);
      const r = await verifyDeviceRequest({
        authority,
        method: "POST",
        rawPath: PATH,
        query: null,
        headers: headersOf({ ...signed.headers, signature: `pp=:${b64Encode(withS(signed.rawSig, "low"))}:` }),
        body: BODY,
        now: NOW,
        lookupKey: lookupIn(table),
      });
      expect(r, JSON.stringify(authority)).toEqual({ ok: false, error: "bad_signature", step: 8 });
    }
    for (const good of ["approve-test.invalid", "127.0.0.1:8787", "localhost:8787", "a.b-c.d"]) {
      expect(isCanonicalAuthority(good), good).toBe(true);
      const signed = await signWithWebCrypto(key, good, PATH, BODY, NOW);
      const r = await verifyDeviceRequest({
        authority: good,
        method: "POST",
        rawPath: PATH,
        query: null,
        headers: headersOf({ ...signed.headers, signature: `pp=:${b64Encode(withS(signed.rawSig, "low"))}:` }),
        body: BODY,
        now: NOW,
        lookupKey: lookupIn(table),
      });
      expect(r.ok, good).toBe(true);
    }
  });

  it("a target outside the seven is refused before any other step", async () => {
    const key = await newDeviceKey();
    const table = new Map([[key.keyid, key.point]]);
    for (const path of ["/device/v1/approvals/get/", "/device/v1/approvals%2Fget", "/device/v1/Release", "/device/v1/approvals/get\n"]) {
      const signed = await signWithWebCrypto(key, "approve-test.invalid", path, BODY, NOW);
      const r = await verifyDeviceRequest({
        authority: "approve-test.invalid",
        method: "GET",
        rawPath: path,
        query: "x",
        headers: headersOf({ ...signed.headers, signature: `pp=:${b64Encode(withS(signed.rawSig, "low"))}:` }),
        body: BODY,
        now: NOW,
        lookupKey: lookupIn(table),
      });
      expect(r, JSON.stringify(path)).toEqual({ ok: false, error: "not_found", step: 0 });
    }
  });

  it("a key that does not hash to keyid, a lookup that throws and a malformed point are unknown_key", async () => {
    const key = await newDeviceKey();
    const other = await newDeviceKey();
    const signed = await signWithWebCrypto(key, "approve-test.invalid", PATH, BODY, NOW);
    const headers = headersOf({ ...signed.headers, signature: `pp=:${b64Encode(withS(signed.rawSig, "low"))}:` });
    const base: Omit<VerifyDeviceRequestArgs, "lookupKey"> = {
      authority: "approve-test.invalid",
      method: "POST",
      rawPath: PATH,
      query: null,
      headers,
      body: BODY,
      now: NOW,
    };
    const lookups: Array<VerifyDeviceRequestArgs["lookupKey"]> = [
      async () => other.point,
      async () => {
        throw new Error("storage down");
      },
      async () => key.point.subarray(0, 64),
      async () => "not bytes" as unknown as Uint8Array,
      () => {
        throw new Error("sync throw");
      },
    ];
    for (const lookupKey of lookups) {
      expect(await verifyDeviceRequest({ ...base, lookupKey })).toEqual({ ok: false, error: "unknown_key", step: 6 });
    }
    expect((await verifyDeviceRequest({ ...base, lookupKey: async () => key.point })).ok).toBe(true);
  });

  it("the clock must be an integer: anything else is stale", async () => {
    const key = await newDeviceKey();
    const signed = await signWithWebCrypto(key, "approve-test.invalid", PATH, BODY, NOW);
    for (const now of [Number.NaN, Number.POSITIVE_INFINITY, NOW + 0.5, "1795510800" as unknown as number]) {
      const r = await verifyDeviceRequest({
        authority: "approve-test.invalid",
        method: "POST",
        rawPath: PATH,
        query: null,
        headers: headersOf({ ...signed.headers, signature: `pp=:${b64Encode(withS(signed.rawSig, "low"))}:` }),
        body: BODY,
        now,
        lookupKey: async () => key.point,
      });
      expect(r, String(now)).toEqual({ ok: false, error: "stale", step: 5 });
    }
  });

  it("a negative clock is stale, even within 60 s of created", async () => {
    const key = await newDeviceKey();
    const signed = await signWithWebCrypto(key, "approve-test.invalid", PATH, BODY, 0);
    const args = {
      authority: "approve-test.invalid",
      method: "POST",
      rawPath: PATH,
      query: null,
      headers: headersOf({ ...signed.headers, signature: `pp=:${b64Encode(withS(signed.rawSig, "low"))}:` }),
      body: BODY,
      lookupKey: async () => key.point,
    };
    expect((await verifyDeviceRequest({ ...args, now: 30 })).ok).toBe(true);
    for (const now of [-30, -1]) {
      expect(await verifyDeviceRequest({ ...args, now }), String(now)).toEqual({ ok: false, error: "stale", step: 5 });
    }
  });

  it("two faults report the earlier step", async () => {
    const valid = SIG.verification.find((c: { name: string }) => c.name === "valid request");
    interface Req {
      authority: string;
      method: string;
      rawPath: string;
      query: string | null;
      headers: Record<string, string>;
      bodyText: string;
      now: number;
      table: Map<string, Uint8Array>;
    }
    // One fault per check, in check order; the authority check sits between steps 3 and 4 (pp-sign's order).
    const faults: Array<{ name: string; apply: (r: Req) => void; expect: { error: string; step: number } }> = [
      { name: "0 target", apply: (r) => void (r.rawPath = "/device/v1/nope"), expect: { error: "not_found", step: 0 } },
      { name: "1 method", apply: (r) => void (r.method = "GET"), expect: { error: "method_not_allowed", step: 1 } },
      { name: "2 query", apply: (r) => void (r.query = ""), expect: { error: "query_not_allowed", step: 2 } },
      { name: "3 header", apply: (r) => void delete r.headers["content-digest"], expect: { error: "missing_header", step: 3 } },
      { name: "authority", apply: (r) => void (r.authority = "approve-test.invalid:443"), expect: { error: "bad_signature", step: 8 } },
      { name: "4 input", apply: (r) => void (r.headers["signature-input"] = r.headers["signature-input"]!.replace("tag=", "tog=")), expect: { error: "bad_signature_input", step: 4 } },
      { name: "5 clock", apply: (r) => void (r.now += 61), expect: { error: "stale", step: 5 } },
      { name: "6 key", apply: (r) => void (r.table = new Map()), expect: { error: "unknown_key", step: 6 } },
      { name: "7 body", apply: (r) => void (r.bodyText += " "), expect: { error: "bad_content_digest", step: 7 } },
      {
        name: "8 signature",
        apply: (r) => {
          const s = r.headers.signature;
          if (s !== undefined) r.headers.signature = s.slice(0, 10) + (s[10] === "A" ? "B" : "A") + s.slice(11);
        },
        expect: { error: "bad_signature", step: 8 },
      },
    ];
    const fresh = (): Req => ({
      authority: valid.request.authority,
      method: valid.request.method,
      rawPath: valid.request.path,
      query: null,
      headers: { ...valid.request.headers },
      bodyText: valid.request.bodyText,
      now: valid.now,
      table: new Map(POINT_BY_ID),
    });
    const run = (r: Req) =>
      verifyDeviceRequest({
        authority: r.authority,
        method: r.method,
        rawPath: r.rawPath,
        query: r.query,
        headers: headersOf(r.headers),
        body: text(r.bodyText),
        now: r.now,
        lookupKey: lookupIn(r.table),
      });
    expect((await run(fresh())).ok).toBe(true);
    let singles = 0;
    for (const f of faults) {
      const r = fresh();
      f.apply(r);
      expect(await run(r), f.name).toEqual({ ok: false, ...f.expect });
      singles++;
    }
    let pairs = 0;
    for (let i = 0; i < faults.length; i++) {
      for (let j = 0; j < faults.length; j++) {
        if (i === j) continue;
        const r = fresh();
        faults[i]!.apply(r);
        faults[j]!.apply(r);
        const earlier = faults[Math.min(i, j)]!;
        expect(await run(r), `${faults[i]!.name} + ${faults[j]!.name}`).toEqual({ ok: false, ...earlier.expect });
        pairs++;
      }
    }
    expect([singles, pairs]).toEqual([10, 90]);
  });

  it("the verifier never throws on any of 1000 random header mutations", async () => {
    const valid = SIG.verification.find((c: { name: string }) => c.name === "valid request");
    const enrolled = lookupIn(POINT_BY_ID);
    // A small deterministic PRNG (mulberry32), so a failure is reproducible.
    let seed = 0x5eed1234;
    const rnd = () => {
      seed = (seed + 0x6d2b79f5) | 0;
      let t = seed;
      t = Math.imul(t ^ (t >>> 15), t | 1);
      t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    const pick = <T>(xs: readonly T[]): T => xs[Math.floor(rnd() * xs.length)]!;
    const ALPHABET = ['"', ";", "=", ":", ",", " ", "\n", "\r", "\0", "\ud800", "é", "A", "0", "/", "+", "-", "_", "(", ")", "pp="];
    const mutate = (s: string): string | null => {
      const op = Math.floor(rnd() * 7);
      const at = Math.floor(rnd() * (s.length + 1));
      switch (op) {
        case 0:
          return s.slice(0, at) + pick(ALPHABET) + s.slice(at);
        case 1:
          return s.slice(0, at) + s.slice(at + 1);
        case 2:
          return s.slice(0, at);
        case 3:
          return s.slice(0, at) + String.fromCharCode(s.charCodeAt(at) ^ (1 << Math.floor(rnd() * 7))) + s.slice(at + 1);
        case 4:
          return s + ", " + s;
        case 5:
          return null;
        default:
          return s.repeat(1 + Math.floor(rnd() * 3));
      }
    };
    const codes = new Set<string>(["not_found", ...DEVICE_REQUEST_ERRORS]);
    let runs = 0;
    let mutated = 0;
    for (let i = 0; i < 1000; i++) {
      const h: Record<string, string | null> = { ...valid.request.headers };
      const rounds = 1 + Math.floor(rnd() * 3);
      for (let j = 0; j < rounds; j++) {
        const name = pick(["content-digest", "signature-input", "signature"] as const);
        h[name] = h[name] === null ? "" : mutate(h[name]!);
      }
      const r = await verifyDeviceRequest({
        authority: valid.request.authority,
        method: valid.request.method,
        rawPath: valid.request.path,
        query: null,
        headers: { get: (n: string) => (n in h ? h[n]! : null) },
        body: text(valid.request.bodyText),
        now: valid.now,
        lookupKey: enrolled,
      });
      expect(typeof r.ok).toBe("boolean");
      if (!r.ok) expect(codes.has(r.error), r.error).toBe(true);
      const changed = (["content-digest", "signature-input", "signature"] as const).some((n) => h[n] !== valid.request.headers[n]);
      if (changed) expect(r.ok, JSON.stringify(h)).toBe(false);
      if (changed) mutated++;
      runs++;
    }
    expect(runs).toBe(1000);
    expect(mutated).toBeGreaterThan(900);
    // Hostile arguments of the wrong type are refusals too, never a throw.
    const hostile: Array<Record<string, unknown>> = [
      { headers: undefined },
      { headers: { get: () => { throw new Error("boom"); } } },
      { headers: { get: () => 42 as unknown as string } },
      { body: undefined },
      { body: "text" as unknown as Uint8Array },
      { rawPath: 7 as unknown as string },
      { method: undefined },
      { authority: undefined },
      { lookupKey: undefined },
    ];
    for (const over of hostile) {
      const r = await verifyDeviceRequest({
        authority: valid.request.authority,
        method: valid.request.method,
        rawPath: valid.request.path,
        query: null,
        headers: headersOf(valid.request.headers),
        body: text(valid.request.bodyText),
        now: valid.now,
        lookupKey: enrolled,
        ...over,
      } as VerifyDeviceRequestArgs);
      expect(r.ok).toBe(false);
    }
  });

  it("an ArrayBuffer body is read like its bytes, and Headers from the platform work", async () => {
    const valid = SIG.verification.find((c: { name: string }) => c.name === "valid request");
    const body = text(valid.request.bodyText);
    const r = await verifyDeviceRequest({
      authority: valid.request.authority,
      method: "POST",
      rawPath: valid.request.path,
      query: null,
      headers: new Headers(valid.request.headers),
      body: body.buffer.slice(body.byteOffset, body.byteOffset + body.byteLength) as ArrayBuffer,
      now: valid.now,
      lookupKey: lookupIn(POINT_BY_ID),
    });
    expect(r.ok).toBe(true);
  });

  it("errors carry no request text: refusals are exactly { ok, error, step }", async () => {
    const valid = SIG.verification.find((c: { name: string }) => c.name === "valid request");
    const r = await verifyDeviceRequest({
      authority: valid.request.authority,
      method: "POST",
      rawPath: valid.request.path,
      query: null,
      headers: headersOf({ ...valid.request.headers, signature: "pp=:SECRET-LOOKING-TEXT:" }),
      body: text(valid.request.bodyText),
      now: valid.now,
      lookupKey: lookupIn(POINT_BY_ID),
    });
    expect(Object.keys(r).sort()).toEqual(["error", "ok", "step"]);
    expect(JSON.stringify(r)).not.toContain("SECRET");
  });
});

describe("wire/*.json requests (PROTOCOL.md §13)", () => {
  const ENDPOINT_FILES = ["approvals-cancel", "approvals-get", "approvals-sign", "approvals", "enrol-status", "enrol", "hello", "release", "sign"];

  /** The lookup a server would use for this target: `enrol` is keyed by the body's own publicKey (§13.3). */
  function lookupFor(path: string, bodyText: string) {
    if (path === "/device/v1/enrol") {
      const pk = b64urlDecode(JSON.parse(bodyText).publicKey);
      return async () => pk;
    }
    return lookupIn(POINT_BY_ID);
  }

  async function verifyWire(req: { method: string; url: string; headers: Record<string, string>; bodyText: string }, now: number) {
    const url = new URL(req.url);
    return verifyDeviceRequest({
      authority: url.host,
      method: req.method,
      rawPath: url.pathname,
      query: req.url.includes("?") ? url.search.slice(1) : null,
      headers: new Headers(req.headers),
      body: text(req.bodyText),
      now,
      lookupKey: lookupFor(url.pathname, req.bodyText),
    });
  }

  it("every wire/*.json request verifies with its test key at its stated time", async () => {
    let signed = 0;
    let unsigned = 0;
    let negatives = 0;
    for (const f of ENDPOINT_FILES) {
      const w = vector(`wire/${f}.json`);
      const r = await verifyWire(w.request, w.now);
      if (w.signedBy === null) {
        // `hello` is the one unsigned target (§13.2): the verifier is never asked, and would refuse it.
        expect(f).toBe("hello");
        expect(r).toEqual({ ok: false, error: "missing_header", step: 3 });
        unsigned++;
      } else {
        const key = KEYS.get(w.signedBy);
        expect(key, f).toBeDefined();
        expect(r.ok, f).toBe(true);
        if (r.ok) expect(r.keyid, f).toBe(key.deviceId);
        signed++;
      }
      for (const n of w.negativeRequests ?? []) {
        const nr = await verifyWire(n.request, w.now);
        if (f === "enrol" && n.name === "keyid is not deviceId(publicKey): signed by another key") {
          // Proof of possession fails at step 6; the handler answers 401 invalid_signature for enrol (§13.3).
          expect(nr, n.name).toEqual({ ok: false, error: "unknown_key", step: 6 });
        } else {
          // Every other negative request is well signed; the server refuses it after verification.
          expect(nr.ok, `${f}: ${n.name}`).toBe(true);
        }
        negatives++;
      }
    }
    expect([signed, unsigned, negatives]).toEqual([8, 1, 11 + 6 + 4]);
    expect(DEVICE_TARGETS.length).toBe(signed + unsigned);
  });

  it("every Content-Digest in wire/*.json is the digest of its bodyText", async () => {
    let n = 0;
    for (const f of ENDPOINT_FILES) {
      const w = vector(`wire/${f}.json`);
      for (const req of [w.request, ...(w.negativeRequests ?? []).map((x: { request: unknown }) => x.request)]) {
        if (req.headers["content-digest"] !== undefined) {
          expect(await contentDigestOf(text(req.bodyText)), f).toBe(req.headers["content-digest"]);
          // And the Signature header is canonical base64 of 64 bytes.
          const sig = /^pp=:(.*):$/.exec(req.headers.signature)![1]!;
          expect(b64Decode(sig)?.length, f).toBe(64);
          n++;
        }
      }
    }
    expect(n).toBe(17 + 7 + 5);
  });
});
