// SPDX-License-Identifier: BUSL-1.1
import type { TenantConfig } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { AccessIdentity, validateAccessConfig } from "../../src/identity/access";
import { identityRefusalOf } from "../../src/identity/refusal";
import { hexOf, utf8 } from "../../src/util/bytes";
import {
  ACCESS_HEADER,
  BETA_AUD,
  BETA_TEAM_DOMAIN,
  TEST_AUD,
  TEST_NOW_SECONDS,
  TEST_TEAM_DOMAIN,
  accessRequest,
  certsResponder,
  mintAccessJwt,
  testKey,
} from "../support/access-jwt";

const ACME: TenantConfig = {
  tenant: "acme",
  host: "approve-acme.example.test",
  identity: { kind: "access", teamDomain: TEST_TEAM_DOMAIN, aud: TEST_AUD },
};

function clock(startMs = TEST_NOW_SECONDS * 1000) {
  let t = startMs;
  return {
    now: () => t,
    advance(ms: number) {
      t += ms;
    },
  };
}

async function setup(opts: { keyList?: Awaited<ReturnType<typeof testKey>>[] } = {}) {
  const certs = await certsResponder(TEST_TEAM_DOMAIN, opts.keyList);
  const c = clock();
  const adapter = new AccessIdentity({ fetchCerts: certs, now: c.now });
  return { certs, clock: c, adapter };
}

async function expectedSessionRef(nonce: string): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", utf8("papers-please-session" + nonce)));
  return hexOf(d).slice(0, 16);
}

describe("validateAccessConfig", () => {
  it("accepts a team domain on the Access host and a 64-hex aud", () => {
    expect(validateAccessConfig({ kind: "access", teamDomain: TEST_TEAM_DOMAIN, aud: TEST_AUD })).toEqual({
      kind: "access",
      teamDomain: TEST_TEAM_DOMAIN,
      aud: TEST_AUD,
    });
  });

  it("placeholder config is invalid", () => {
    expect(validateAccessConfig({ kind: "access", teamDomain: "PASTE_TEAM_DOMAIN", aud: "PASTE_ACCESS_AUD" })).toBeNull();
    expect(validateAccessConfig({ kind: "access", teamDomain: TEST_TEAM_DOMAIN, aud: "PASTE_ACCESS_AUD" })).toBeNull();
    expect(validateAccessConfig({ kind: "access", teamDomain: "PASTE_TEAM_DOMAIN", aud: TEST_AUD })).toBeNull();
  });

  it.each([
    ["http scheme", { teamDomain: "http://acme-test.cloudflareaccess.com" }],
    ["trailing slash", { teamDomain: "https://acme-test.cloudflareaccess.com/" }],
    ["a path", { teamDomain: "https://acme-test.cloudflareaccess.com/x" }],
    ["a port", { teamDomain: "https://acme-test.cloudflareaccess.com:443" }],
    ["another domain", { teamDomain: "https://acme-test.cloudflareaccess.com.evil.test" }],
    ["a look-alike suffix", { teamDomain: "https://acme-testcloudflareaccess.com" }],
    ["a nested label", { teamDomain: "https://a.b.cloudflareaccess.com" }],
    ["upper case", { teamDomain: "https://ACME.cloudflareaccess.com" }],
    ["upper-case aud", { aud: "A".repeat(64) }],
    ["short aud", { aud: "a".repeat(63) }],
    ["long aud", { aud: "a".repeat(65) }],
    ["non-hex aud", { aud: "g".repeat(64) }],
    ["wrong kind", { kind: "oidc" }],
    ["an unknown field", { extra: 1 }],
    ["a non-string aud", { aud: 7 }],
  ])("refuses %s", (_name, change) => {
    expect(validateAccessConfig({ kind: "access", teamDomain: TEST_TEAM_DOMAIN, aud: TEST_AUD, ...change })).toBeNull();
  });

  it("refuses non-objects", () => {
    for (const x of [null, undefined, "access", 1, [], { kind: "access" }]) expect(validateAccessConfig(x)).toBeNull();
  });
});

describe("AccessIdentity.verify", () => {
  it("valid token → VerifiedIdentity with issuer, subject, email, authTime, sessionRef", async () => {
    const { adapter } = await setup();
    const token = await mintAccessJwt();
    const id = await adapter.verify(accessRequest(token), ACME);
    expect(id).toEqual({
      issuer: TEST_TEAM_DOMAIN,
      subject: "11111111-2222-3333-4444-555555555555",
      email: "alice@example.test",
      authTime: TEST_NOW_SECONDS - 60,
      sessionRef: await expectedSessionRef("nonce-alice-1"),
    });
    expect(id!.sessionRef).toMatch(/^[0-9a-f]{16}$/);
    // a literal: the first 16 hex of SHA-256("papers-please-session" ‖ "nonce-alice-1")
    expect(id!.sessionRef).toBe("6ff8feac4a83ac6a");
  });

  it("a token without email yields an identity without an email field", async () => {
    const { adapter } = await setup();
    const id = await adapter.verify(accessRequest(await mintAccessJwt({}, { omit: ["email"] })), ACME);
    expect(id).not.toBeNull();
    expect("email" in id!).toBe(false);
  });

  it("a non-string email is dropped, never passed on", async () => {
    const { adapter } = await setup();
    const id = await adapter.verify(accessRequest(await mintAccessJwt({ email: 5 as unknown as string })), ACME);
    expect(id).not.toBeNull();
    expect("email" in id!).toBe(false);
  });

  it("two sessions of one user get different sessionRefs; one session gets the same one twice", async () => {
    const { adapter } = await setup();
    const a1 = await adapter.verify(accessRequest(await mintAccessJwt({ identity_nonce: "n-1" })), ACME);
    const a2 = await adapter.verify(accessRequest(await mintAccessJwt({ identity_nonce: "n-1", iat: TEST_NOW_SECONDS - 10 })), ACME);
    const b = await adapter.verify(accessRequest(await mintAccessJwt({ identity_nonce: "n-2" })), ACME);
    expect(a1!.sessionRef).toBe(a2!.sessionRef);
    expect(a1!.sessionRef).not.toBe(b!.sessionRef);
  });

  it("missing header → null", async () => {
    const { adapter, certs } = await setup();
    expect(await adapter.verify(accessRequest(null), ACME)).toBeNull();
    expect(await adapter.verify(new Request("https://approve-acme.example.test/", { headers: { [ACCESS_HEADER]: "" } }), ACME)).toBeNull();
    expect(certs.calls).toEqual([]);
  });

  it("the assertion is read only from its header, not from a cookie or query", async () => {
    const { adapter } = await setup();
    const token = await mintAccessJwt();
    const req = new Request(`https://approve-acme.example.test/?jwt=${token}`, {
      headers: { Cookie: `CF_Authorization=${token}`, Authorization: `Bearer ${token}` },
    });
    expect(await adapter.verify(req, ACME)).toBeNull();
  });

  it.each([
    ["wrong aud", { aud: [BETA_AUD] }],
    ["aud as another tenant's string", { aud: BETA_AUD }],
    ["wrong iss", { iss: BETA_TEAM_DOMAIN }],
    ["iss with a trailing slash", { iss: TEST_TEAM_DOMAIN + "/" }],
    ["expired beyond the leeway", { exp: TEST_NOW_SECONDS - 61 }],
    ["nbf in future beyond the leeway", { nbf: TEST_NOW_SECONDS + 61 }],
    ["iat in future beyond the leeway", { iat: TEST_NOW_SECONDS + 61 }],
    ["empty identity_nonce", { identity_nonce: "" }],
    ["non-string identity_nonce", { identity_nonce: 42 }],
    ["empty sub", { sub: "" }],
    ["non-integer iat", { iat: "yesterday" }],
  ])("%s → null", async (_name, claims) => {
    const { adapter } = await setup();
    const token = await mintAccessJwt(claims as Record<string, unknown>);
    expect(await adapter.verify(accessRequest(token), ACME)).toBeNull();
  });

  it("expiry and not-before are checked with 60 s leeway", async () => {
    const { adapter } = await setup();
    const t1 = await mintAccessJwt({ exp: TEST_NOW_SECONDS - 59 });
    const t2 = await mintAccessJwt({ nbf: TEST_NOW_SECONDS + 59 });
    expect(await adapter.verify(accessRequest(t1), ACME)).not.toBeNull();
    expect(await adapter.verify(accessRequest(t2), ACME)).not.toBeNull();
  });

  it.each([["identity_nonce"], ["sub"], ["iat"], ["exp"], ["iss"], ["aud"]])("missing %s → null", async (claim) => {
    const { adapter } = await setup();
    const token = await mintAccessJwt({}, { omit: [claim] });
    expect(await adapter.verify(accessRequest(token), ACME)).toBeNull();
  });

  it("HS256 → null (even with the public key's bytes as the secret)", async () => {
    const { adapter } = await setup();
    const key = await testKey();
    const t1 = await mintAccessJwt({}, { alg: "HS256" });
    const t2 = await mintAccessJwt({}, { alg: "HS256", hmacSecret: utf8(JSON.stringify(key.publicJwk)) });
    expect(await adapter.verify(accessRequest(t1), ACME)).toBeNull();
    expect(await adapter.verify(accessRequest(t2), ACME)).toBeNull();
  });

  it("alg none → null", async () => {
    const { adapter } = await setup();
    expect(await adapter.verify(accessRequest(await mintAccessJwt({}, { alg: "none" })), ACME)).toBeNull();
  });

  it("a token signed by another key under a served kid → null", async () => {
    const { adapter } = await setup();
    const other = await testKey("other-kid");
    const token = await mintAccessJwt({}, { key: other, kid: "test-kid-1" });
    expect(await adapter.verify(accessRequest(token), ACME)).toBeNull();
  });

  it("garbage tokens → null, never throws", async () => {
    const { adapter } = await setup();
    for (const t of ["x", "a.b.c", "....", "eyJhbGciOiJSUzI1NiJ9.e30.", " ", "a".repeat(9000)]) {
      await expect(adapter.verify(accessRequest(t), ACME)).resolves.toBeNull();
    }
  });

  it("an oversized token is refused without fetching certs", async () => {
    const { adapter, certs } = await setup();
    const token = await mintAccessJwt({ pad: "x".repeat(9000) });
    expect(await adapter.verify(accessRequest(token), ACME)).toBeNull();
    expect(certs.calls).toEqual([]);
  });

  it("a tenant whose identity config is invalid refuses without fetching", async () => {
    const { adapter, certs } = await setup();
    const bad: TenantConfig = { ...ACME, identity: { kind: "access", teamDomain: "PASTE_TEAM_DOMAIN", aud: TEST_AUD } };
    expect(await adapter.verify(accessRequest(await mintAccessJwt()), bad)).toBeNull();
    expect(certs.calls).toEqual([]);
  });

  it("a token for acme presented on beta → null", async () => {
    const certs = await certsResponder(BETA_TEAM_DOMAIN);
    const adapter = new AccessIdentity({ fetchCerts: certs, now: clock().now });
    const beta: TenantConfig = {
      tenant: "beta",
      host: "approve-beta.example.test",
      identity: { kind: "access", teamDomain: BETA_TEAM_DOMAIN, aud: BETA_AUD },
    };
    expect(await adapter.verify(accessRequest(await mintAccessJwt(), "approve-beta.example.test"), beta)).toBeNull();
    const betaToken = await mintAccessJwt({ iss: BETA_TEAM_DOMAIN, aud: [BETA_AUD] });
    expect(await adapter.verify(accessRequest(betaToken, "approve-beta.example.test"), beta)).not.toBeNull();
  });

  it.each([["throw"], ["500"], ["garbage"]] as const)("a certs fetch failure (%s) → null, never throws", async (mode) => {
    const { adapter, certs } = await setup();
    certs.setFailure(mode);
    await expect(adapter.verify(accessRequest(await mintAccessJwt()), ACME)).resolves.toBeNull();
  });

  it("a fetchCerts that never settles is cut off by a timeout → null", async () => {
    const adapter = new AccessIdentity({ fetchCerts: (_u, init) => new Promise((_r, reject) => init?.signal?.addEventListener("abort", () => reject(new Error("aborted")))), now: clock().now, fetchTimeoutMs: 20 });
    await expect(adapter.verify(accessRequest(await mintAccessJwt()), ACME)).resolves.toBeNull();
  });

  it("certs are fetched from <teamDomain>/cdn-cgi/access/certs and cached for 10 minutes", async () => {
    const { adapter, certs, clock: c } = await setup();
    const token = await mintAccessJwt({ exp: TEST_NOW_SECONDS + 7200 });
    expect(await adapter.verify(accessRequest(token), ACME)).not.toBeNull();
    c.advance(9 * 60_000);
    expect(await adapter.verify(accessRequest(token), ACME)).not.toBeNull();
    expect(certs.calls).toEqual([`${TEST_TEAM_DOMAIN}/cdn-cgi/access/certs`]);
    c.advance(2 * 60_000);
    expect(await adapter.verify(accessRequest(token), ACME)).not.toBeNull();
    expect(certs.calls).toHaveLength(2);
  });

  it("concurrent first requests each fetch for themselves (no fetch is shared between requests); later requests use the cache", async () => {
    const { adapter, certs } = await setup();
    const token = await mintAccessJwt();
    const out = await Promise.all([1, 2, 3, 4].map(() => adapter.verify(accessRequest(token), ACME)));
    expect(out.every((x) => x !== null)).toBe(true);
    expect(certs.calls).toHaveLength(4);
    expect(await adapter.verify(accessRequest(token), ACME)).not.toBeNull();
    expect(certs.calls).toHaveLength(4);
  });

  it("certs are refetched at most once a minute for unknown kids", async () => {
    const { adapter, certs, clock: c } = await setup();
    const stranger = await testKey("unknown-kid");
    const bad = await mintAccessJwt({ exp: TEST_NOW_SECONDS + 7200 }, { key: stranger });
    expect(await adapter.verify(accessRequest(bad), ACME)).toBeNull();
    expect(certs.calls).toHaveLength(1);
    for (let i = 0; i < 5; i++) expect(await adapter.verify(accessRequest(bad), ACME)).toBeNull();
    expect(certs.calls).toHaveLength(1);
    c.advance(61_000);
    expect(await adapter.verify(accessRequest(bad), ACME)).toBeNull();
    expect(certs.calls).toHaveLength(2);
    expect(await adapter.verify(accessRequest(bad), ACME)).toBeNull();
    expect(certs.calls).toHaveLength(2);
  });

  it("unknown kid after refetch → null; a rotated-in key is picked up by the refetch", async () => {
    const { adapter, certs, clock: c } = await setup();
    const first = await mintAccessJwt({ exp: TEST_NOW_SECONDS + 7200 });
    expect(await adapter.verify(accessRequest(first), ACME)).not.toBeNull();
    const k2 = await testKey("rotated-kid");
    certs.setKeys([await testKey(), k2]);
    c.advance(61_000);
    const rotated = await mintAccessJwt({ exp: TEST_NOW_SECONDS + 7200 }, { key: k2 });
    expect(await adapter.verify(accessRequest(rotated), ACME)).not.toBeNull();
    expect(certs.calls).toHaveLength(2);
  });

  it("a failed refresh does not keep serving keys past the cache lifetime", async () => {
    const { adapter, certs, clock: c } = await setup();
    const token = await mintAccessJwt({ exp: TEST_NOW_SECONDS + 7200 });
    expect(await adapter.verify(accessRequest(token), ACME)).not.toBeNull();
    certs.setFailure("500");
    c.advance(11 * 60_000);
    expect(await adapter.verify(accessRequest(token), ACME)).toBeNull();
  });

  it("served keys that are not RSA signing keys are ignored", async () => {
    const good = await testKey();
    const certs = await certsResponder(TEST_TEAM_DOMAIN);
    const weird = [
      { ...good.publicJwk, use: "enc" },
      { ...good.publicJwk, alg: "RS512" },
    ];
    const fetchCerts = async (u: RequestInfo | URL, i?: RequestInit) => {
      await certs(u, i);
      return Response.json({ keys: weird });
    };
    const adapter = new AccessIdentity({ fetchCerts, now: clock().now });
    expect(await adapter.verify(accessRequest(await mintAccessJwt()), ACME)).toBeNull();
  });
});

describe("AccessIdentity fix round 1", () => {
  it("lone surrogates in sub or the session claim → null", async () => {
    const { adapter } = await setup();
    for (const claims of [{ sub: "u\uD800" }, { identity_nonce: "n\uDFFF" }, { sub: "\uDC00x" }]) {
      expect(await adapter.verify(accessRequest(await mintAccessJwt(claims)), ACME)).toBeNull();
    }
  });

  it("an email with a lone surrogate is dropped", async () => {
    const { adapter } = await setup();
    const id = await adapter.verify(accessRequest(await mintAccessJwt({ email: "a\uD800@example.test" })), ACME);
    expect(id).not.toBeNull();
    expect("email" in id!).toBe(false);
  });

  it("an oversized streamed certs body is cut off, not read in full", async () => {
    let pulled = 0;
    let cancelled = false;
    const fetchCerts = async () =>
      new Response(
        new ReadableStream<Uint8Array>(
          {
            pull(c) {
              if (pulled >= 8 * 1024 * 1024) return c.close();
              pulled += 4096;
              c.enqueue(new Uint8Array(4096).fill(0x20));
            },
            cancel() {
              cancelled = true;
            },
          },
          { highWaterMark: 0 },
        ),
        { status: 200 },
      );
    const adapter = new AccessIdentity({ fetchCerts, now: clock().now });
    expect(await adapter.verify(accessRequest(await mintAccessJwt()), ACME)).toBeNull();
    expect(pulled).toBeLessThanOrEqual(80 * 1024);
    expect(cancelled).toBe(true);
  });

  it("a declared certs Content-Length over the cap is refused before reading", async () => {
    let read = false;
    const fetchCerts = async () =>
      new Response(
        new ReadableStream(
          {
            pull(c) {
              read = true;
              c.close();
            },
          },
          { highWaterMark: 0 },
        ),
        { status: 200, headers: { "Content-Length": String(1024 * 1024) } },
      );
    const adapter = new AccessIdentity({ fetchCerts, now: clock().now });
    expect(await adapter.verify(accessRequest(await mintAccessJwt()), ACME)).toBeNull();
    expect(read).toBe(false);
  });
});

/**
 * Production fault, December 2026: the first browser request after an idle
 * period was cancelled by the client while it owned the signing-key fetch,
 * and every later request in that isolate got the 403 page in about 1 ms
 * until the isolate was replaced. Before the fix, a request waited on the
 * owner's promise (`inflight`) and a started fetch locked every other request
 * out of fetching for a minute (`lastAttempt`). Each test here fails against
 * that code.
 */
describe("AccessIdentity: a request never depends on another request's key fetch", () => {
  /** A promise and its settle functions. */
  function deferred<T>(): { promise: Promise<T>; resolve(v: T): void; reject(e: unknown): void } {
    let resolve!: (v: T) => void;
    let reject!: (e: unknown) => void;
    const promise = new Promise<T>((res, rej) => {
      resolve = res;
      reject = rej;
    });
    return { promise, resolve, reject };
  }

  const HUNG = Symbol("hung");
  /** `p`, or `HUNG` when it has not settled within `ms`. */
  function within<T>(p: Promise<T>, ms = 1000): Promise<T | typeof HUNG> {
    return Promise.race([p, new Promise<typeof HUNG>((r) => setTimeout(() => r(HUNG), ms))]);
  }

  /** A `fetchCerts` whose first `hang` calls wait on `gate`; later calls are served by `certs`. */
  function hangFirst(certs: Awaited<ReturnType<typeof certsResponder>>, gate: Promise<Response>, hang = 1) {
    let n = 0;
    return (u: string, i?: RequestInit): Promise<Response> => (n++ < hang ? gate : certs(u, i));
  }

  it("a key fetch that never settles (its request was cancelled) does not hold up or refuse the next request", async () => {
    const certs = await certsResponder(TEST_TEAM_DOMAIN);
    const gate = deferred<Response>();
    const adapter = new AccessIdentity({ fetchCerts: hangFirst(certs, gate.promise), now: clock().now, fetchTimeoutMs: 60_000 });
    const token = await mintAccessJwt();
    const cancelled = adapter.verify(accessRequest(token), ACME);
    try {
      // the owner is still "in flight"; three more requests arrive, one after another
      for (let i = 0; i < 3; i++) {
        const out = await within(adapter.verify(accessRequest(token), ACME));
        expect(out, `request ${i}`).not.toBe(HUNG);
        expect(out, `request ${i}`).not.toBeNull();
      }
      // the second request fetched for itself; the third and fourth used the keys it cached
      expect(certs.calls).toHaveLength(1);
    } finally {
      gate.reject(new Error("cancelled"));
      await cancelled;
    }
  });

  it("a key fetch that fails because its request was cancelled does not lock the next request out", async () => {
    const { adapter, certs } = await setup();
    const token = await mintAccessJwt();
    certs.setFailure("throw");
    expect(await adapter.verify(accessRequest(token), ACME)).toBeNull();
    certs.setFailure(null);
    // no time has passed: the old code refused this for a minute
    expect(await adapter.verify(accessRequest(token), ACME)).not.toBeNull();
    expect(certs.calls).toHaveLength(2);
  });

  it("a fetch cut off by the timeout does not lock the next request out", async () => {
    const certs = await certsResponder(TEST_TEAM_DOMAIN);
    const never = new Promise<Response>(() => undefined);
    const adapter = new AccessIdentity({ fetchCerts: hangFirst(certs, never), now: clock().now, fetchTimeoutMs: 20 });
    const token = await mintAccessJwt();
    expect(await adapter.verify(accessRequest(token), ACME)).toBeNull();
    expect(await adapter.verify(accessRequest(token), ACME)).not.toBeNull();
  });

  it("a request whose own fetch fails still verifies with keys another request cached meanwhile", async () => {
    const certs = await certsResponder(TEST_TEAM_DOMAIN);
    const gate = deferred<Response>();
    const adapter = new AccessIdentity({ fetchCerts: hangFirst(certs, gate.promise), now: clock().now, fetchTimeoutMs: 60_000 });
    const token = await mintAccessJwt();
    const slow = adapter.verify(accessRequest(token), ACME);
    expect(await adapter.verify(accessRequest(token), ACME)).not.toBeNull();
    gate.reject(new Error("network down"));
    expect(await slow).not.toBeNull();
  });

  it("an older fetch that finishes last does not replace newer keys", async () => {
    const k1 = await testKey();
    const k2 = await testKey("rotated-kid");
    const certs = await certsResponder(TEST_TEAM_DOMAIN, [k1, k2]);
    const gate = deferred<Response>();
    const c = clock();
    const adapter = new AccessIdentity({ fetchCerts: hangFirst(certs, gate.promise), now: c.now, fetchTimeoutMs: 60_000 });
    const slow = adapter.verify(accessRequest(await mintAccessJwt()), ACME);
    c.advance(1000);
    const rotated = await mintAccessJwt({}, { key: k2 });
    expect(await adapter.verify(accessRequest(rotated), ACME)).not.toBeNull();
    // the first request's answer, from before the rotation, arrives now
    gate.resolve(Response.json({ keys: [k1.publicJwk] }));
    expect(await slow).not.toBeNull();
    expect(await adapter.verify(accessRequest(rotated), ACME)).not.toBeNull();
    expect(certs.calls).toHaveLength(1);
  });

  it("an unknown-kid refetch that fails does not lock out a rotated-in key", async () => {
    const { adapter, certs, clock: c } = await setup();
    expect(await adapter.verify(accessRequest(await mintAccessJwt({ exp: TEST_NOW_SECONDS + 7200 })), ACME)).not.toBeNull();
    const k2 = await testKey("rotated-kid");
    const rotated = await mintAccessJwt({ exp: TEST_NOW_SECONDS + 7200 }, { key: k2 });
    c.advance(61_000);
    certs.setFailure("throw");
    expect(await adapter.verify(accessRequest(rotated), ACME)).toBeNull();
    certs.setFailure(null);
    certs.setKeys([await testKey(), k2]);
    expect(await adapter.verify(accessRequest(rotated), ACME)).not.toBeNull();
    expect(certs.calls).toHaveLength(3);
  });

  it.each([["500"], ["garbage"]] as const)("an unusable answer from the keys endpoint (%s) pauses fetching for 5 s, and only then", async (mode) => {
    const { adapter, certs, clock: c } = await setup();
    const token = await mintAccessJwt();
    certs.setFailure(mode);
    const first = accessRequest(token);
    expect(await adapter.verify(first, ACME)).toBeNull();
    expect(identityRefusalOf(first)).toBe("certs_unavailable");
    expect(certs.calls).toHaveLength(1);
    for (let i = 0; i < 5; i++) {
      const req = accessRequest(token);
      expect(await adapter.verify(req, ACME)).toBeNull();
      expect(identityRefusalOf(req)).toBe("certs_unavailable");
    }
    expect(certs.calls).toHaveLength(1);
    c.advance(5001);
    certs.setFailure(null);
    expect(await adapter.verify(accessRequest(token), ACME)).not.toBeNull();
    expect(certs.calls).toHaveLength(2);
  });

  it("the pause after an unusable answer does not refuse a token whose key is still cached", async () => {
    const { adapter, certs, clock: c } = await setup();
    const token = await mintAccessJwt({ exp: TEST_NOW_SECONDS + 7200 });
    expect(await adapter.verify(accessRequest(token), ACME)).not.toBeNull();
    c.advance(61_000);
    certs.setFailure("500");
    const stranger = await mintAccessJwt({ exp: TEST_NOW_SECONDS + 7200 }, { key: await testKey("unknown-kid") });
    expect(await adapter.verify(accessRequest(stranger), ACME)).toBeNull();
    expect(await adapter.verify(accessRequest(token), ACME)).not.toBeNull();
  });
});

describe("AccessIdentity: why a request was refused (fixed codes only)", () => {
  async function reasonFor(token: string | null, opts: { failure?: "throw" | "500" | "garbage"; tenant?: TenantConfig } = {}) {
    const { adapter, certs } = await setup();
    if (opts.failure !== undefined) certs.setFailure(opts.failure);
    const req = accessRequest(token);
    expect(await adapter.verify(req, opts.tenant ?? ACME)).toBeNull();
    return identityRefusalOf(req);
  }

  it("a verified request has no refusal reason", async () => {
    const { adapter } = await setup();
    const req = accessRequest(await mintAccessJwt());
    expect(await adapter.verify(req, ACME)).not.toBeNull();
    expect(identityRefusalOf(req)).toBeUndefined();
  });

  it("no header → no_token", async () => {
    expect(await reasonFor(null)).toBe("no_token");
  });

  it("an invalid tenant identity config → config", async () => {
    const bad: TenantConfig = { ...ACME, identity: { kind: "access", teamDomain: "PASTE_TEAM_DOMAIN", aud: TEST_AUD } };
    expect(await reasonFor(await mintAccessJwt(), { tenant: bad })).toBe("config");
  });

  it("garbage, oversized, HS256 and unsecured tokens, and a token with no kid → malformed", async () => {
    for (const t of ["x", "a.b.c", "a".repeat(9000), await mintAccessJwt({ pad: "x".repeat(9000) })]) expect(await reasonFor(t), t.slice(0, 12)).toBe("malformed");
    expect(await reasonFor(await mintAccessJwt({}, { alg: "HS256" }))).toBe("malformed");
    expect(await reasonFor(await mintAccessJwt({}, { alg: "none" }))).toBe("malformed");
    expect(await reasonFor(await mintAccessJwt({}, { kid: "" }))).toBe("malformed");
  });

  it("a kid the endpoint does not serve → no_key", async () => {
    expect(await reasonFor(await mintAccessJwt({}, { key: await testKey("unknown-kid") }))).toBe("no_key");
  });

  it.each([["throw"], ["500"], ["garbage"]] as const)("no keys because the fetch failed (%s) → certs_unavailable", async (failure) => {
    expect(await reasonFor(await mintAccessJwt(), { failure })).toBe("certs_unavailable");
  });

  it("signed by another key under a served kid → bad_signature", async () => {
    expect(await reasonFor(await mintAccessJwt({}, { key: await testKey("other-kid"), kid: "test-kid-1" }))).toBe("bad_signature");
  });

  it("expired beyond the leeway → expired", async () => {
    expect(await reasonFor(await mintAccessJwt({ exp: TEST_NOW_SECONDS - 61 }))).toBe("expired");
  });

  it.each([
    ["wrong aud", { aud: [BETA_AUD] }, []],
    ["wrong iss", { iss: BETA_TEAM_DOMAIN }, []],
    ["nbf in the future", { nbf: TEST_NOW_SECONDS + 61 }, []],
    ["iat in the future", { iat: TEST_NOW_SECONDS + 61 }, []],
    ["empty session claim", { identity_nonce: "" }, []],
    ["empty sub", { sub: "" }, []],
    ["missing exp", {}, ["exp"]],
    ["missing session claim", {}, ["identity_nonce"]],
  ])("%s → bad_claims", async (_name, claims, omit) => {
    expect(await reasonFor(await mintAccessJwt(claims as Record<string, unknown>, { omit: omit as string[] }))).toBe("bad_claims");
  });

  it("the reason is one of the fixed codes and belongs to its own request", async () => {
    const { adapter } = await setup();
    const a = accessRequest(null);
    const b = accessRequest("a.b.c");
    await Promise.all([adapter.verify(a, ACME), adapter.verify(b, ACME)]);
    expect(identityRefusalOf(a)).toBe("no_token");
    expect(identityRefusalOf(b)).toBe("malformed");
  });
});

describe("AccessIdentity.challenge and routes", () => {
  it("challenge returns a plain 403 page with the security headers", async () => {
    const adapter = new AccessIdentity();
    const res = adapter.challenge(accessRequest(null), ACME);
    expect(res.status).toBe(403);
    expect(res.headers.get("Content-Security-Policy")).toContain("default-src 'none'");
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    expect(res.headers.get("Location")).toBeNull();
    expect(await res.text()).not.toContain("<script");
  });

  it("kind is access and there are no adapter routes", () => {
    const adapter = new AccessIdentity();
    expect(adapter.kind).toBe("access");
    expect("routes" in adapter).toBe(false);
  });
});
