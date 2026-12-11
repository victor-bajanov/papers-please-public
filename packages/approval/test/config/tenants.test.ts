// SPDX-License-Identifier: BUSL-1.1
import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { isTenantHost, parseTenants, tenantByHost, tenantBySlug, tenantRegistry } from "../../src/config/tenants";

const ACCESS = { kind: "access", teamDomain: "https://t.example.test", aud: "a".repeat(64) };

function raw(o: unknown): string {
  return JSON.stringify(o);
}

describe("config/tenants", () => {
  it("valid TENANTS parses by host and slug", () => {
    const reg = parseTenants(
      raw({ acme: { host: "approve-acme.example.test", identity: ACCESS }, "beta-2": { host: "b.example.test", identity: { kind: "oidc", issuer: "x" } } }),
    );
    expect(reg).not.toBeNull();
    const acme = reg!.byHost.get("approve-acme.example.test");
    expect(acme).toEqual({ tenant: "acme", host: "approve-acme.example.test", identity: ACCESS });
    expect(reg!.bySlug.get("acme")).toBe(acme);
    expect(reg!.bySlug.get("beta-2")?.identity).toEqual({ kind: "oidc", issuer: "x" });
    expect(reg!.byHost.size).toBe(2);
    // configs are frozen: a handler cannot change the shared registry
    expect(Object.isFrozen(acme)).toBe(true);
    expect(Object.isFrozen(acme!.identity)).toBe(true);
  });

  it("a non-ASCII host never matches, even one that lower-cases to a configured host", () => {
    const e = { TENANTS: raw({ kacme: { host: "kacme.example.test", identity: ACCESS } }) };
    expect(tenantByHost(e, "KACME.example.test")?.tenant).toBe("kacme");
    expect(tenantByHost(e, "\u212Aacme.example.test")).toBeNull();
    expect(tenantByHost(e, "kacme.example.test\u0130")).toBeNull();
  });

  it("the harness TENANTS resolve by host (case-insensitive) and slug", () => {
    expect(tenantByHost(env, "approve-acme.example.test")?.tenant).toBe("acme");
    expect(tenantByHost(env, "APPROVE-BETA.example.test")?.tenant).toBe("beta");
    expect(tenantByHost(env, "approve-acme.example.test:443")).toBeNull();
    expect(tenantByHost(env, "unknown.example.test")).toBeNull();
    expect(tenantBySlug(env, "beta")?.host).toBe("approve-beta.example.test");
    expect(tenantBySlug(env, "gamma")).toBeNull();
    expect(tenantBySlug(env, "__proto__")).toBeNull();
    expect(tenantByHost(env, "__proto__")).toBeNull();
  });

  it("parsing is memoised per isolate on the raw string", () => {
    const a = tenantRegistry({ TENANTS: env.TENANTS });
    expect(a).not.toBeNull();
    expect(tenantRegistry({ TENANTS: env.TENANTS })).toBe(a);
    const other = raw({ zeta: { host: "z.example.test", identity: ACCESS } });
    expect(tenantRegistry({ TENANTS: other })?.bySlug.has("zeta")).toBe(true);
    expect(tenantRegistry({ TENANTS: env.TENANTS })?.bySlug.has("acme")).toBe(true);
  });

  it("a slug with ':' or '/' or upper case invalidates the config", () => {
    for (const slug of ["a:b", "a/b", "Acme", "", "-acme", "a".repeat(32), "a_b", "__proto__"]) {
      const r = raw({ ok: { host: "ok.example.test", identity: ACCESS }, [slug]: { host: "x.example.test", identity: ACCESS } });
      expect(parseTenants(r), slug).toBeNull();
    }
  });

  it("duplicate host invalidates", () => {
    expect(
      parseTenants(raw({ a: { host: "same.example.test", identity: ACCESS }, b: { host: "same.example.test", identity: ACCESS } })),
    ).toBeNull();
  });

  it("a malformed entry invalidates the whole config", () => {
    const bad: unknown[] = [
      [],
      null,
      "x",
      { a: null },
      { a: { identity: ACCESS } },
      { a: { host: "UPPER.example.test", identity: ACCESS } },
      { a: { host: "has space.example.test", identity: ACCESS } },
      { a: { host: "a.example.test/path", identity: ACCESS } },
      { a: { host: "a.example.test:8443", identity: ACCESS } },
      { a: { host: "a.example.test" } },
      { a: { host: "a.example.test", identity: { teamDomain: "x" } } },
      { a: { host: "a.example.test", identity: { kind: "" } } },
      { a: { host: "a.example.test", identity: "access" } },
    ];
    for (const b of bad) expect(parseTenants(raw(b)), JSON.stringify(b)).toBeNull();
    expect(parseTenants(undefined)).toBeNull();
    expect(parseTenants(42)).toBeNull();
  });

  it("malformed JSON makes every lookup fail", () => {
    const broken = { TENANTS: '{"acme":{"host":"approve-acme.example.test",' };
    expect(parseTenants(broken.TENANTS)).toBeNull();
    expect(tenantRegistry(broken)).toBeNull();
    expect(tenantByHost(broken, "approve-acme.example.test")).toBeNull();
    expect(tenantBySlug(broken, "acme")).toBeNull();
    // one bad entry takes the good ones down with it
    const mixed = { TENANTS: raw({ acme: { host: "approve-acme.example.test", identity: ACCESS }, Bad: { host: "b.example.test", identity: ACCESS } }) };
    expect(tenantByHost(mixed, "approve-acme.example.test")).toBeNull();
  });
});

describe("config/tenants: duplicate keys (simplify A5, as VERIFIERS CR#6)", () => {
  it("a repeated slug or a repeated key inside an entry invalidates the whole config", () => {
    const a = raw({ host: "a.example.test", identity: ACCESS });
    const b = raw({ host: "b.example.test", identity: ACCESS });
    expect(parseTenants(`{"acme":${a},"acme":${b}}`)).toBeNull();
    expect(parseTenants(`{"acme":{"host":"a.example.test","host":"b.example.test","identity":${raw(ACCESS)}}}`)).toBeNull();
    expect(parseTenants(`{"acme":{"host":"a.example.test","identity":{"kind":"access","kind":"oidc"}}}`)).toBeNull();
    expect(parseTenants(`{"acme":${a},"beta":${b}}`)?.bySlug.size).toBe(2);
  });
});

describe("isTenantHost (S1-a)", () => {
  it("accepts a dotted lower-case host and refuses everything else", () => {
    expect(isTenantHost("a.b")).toBe(true);
    expect(isTenantHost(`${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(61)}`)).toBe(true); // 253
    for (const h of ["localhost", "A.b", "a..b", "a.b.", "-a.b", "a-.b", "a.b\n", `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(62)}`, ""]) {
      expect(isTenantHost(h), JSON.stringify(h)).toBe(false);
    }
    for (const x of [undefined, null, 1, ["a.b"], { toString: () => "a.b" }]) expect(isTenantHost(x)).toBe(false);
  });
});
