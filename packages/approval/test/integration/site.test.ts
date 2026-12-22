// SPDX-License-Identifier: BUSL-1.1
/**
 * The site pipeline (Q19) and the deployment-config gate (G2) through the
 * real entry module: route access flags, refusals before any object is
 * addressed (G1), every POST guarded (G12), assets, and config faults.
 */
import { createExecutionContext, env } from "cloudflare:test";
import { RELEASE_FEATURE, RELEASE_SET_FEATURE } from "@papers-please/contract";
import { describe, expect, it, vi } from "vitest";
import type { Env } from "../../src/env";
import { ProviderApi } from "../../src/rpc/provider-api";
import { GrantVerifierApi } from "../../src/rpc/verifier-api";
import { CONTENT_SECURITY_POLICY } from "../../src/site/headers";
import { deploymentConfigOk } from "../../src/config/deployment";
import { handleSite, OTHER_USER_METHODS, ROUTES, SELF_METHODS, siteUser } from "../../src/site/router";
import { ACCESS_HEADER, TEST_TEAM_DOMAIN } from "../support/access-jwt";
import { request } from "../rpc/support";
import { ACME_HOST, acmeTenant, BETA_HOST, enrolThroughSite, site, token, useFakeNet } from "./support";

const ID = "AAAAAAAAAAAAAAAAAAAAAA";
const PATTERN_SAMPLES = [`/r/${ID}`, `/r/${ID}/begin`, `/r/${ID}/approve`, `/r/${ID}/decline`, "/icons/icon-192.png"];

/** A concrete path for a route; throws for a pattern no sample covers, so a new pattern route must be added here. */
function samplePath(r: (typeof ROUTES)[number]): string {
  if (r.path !== undefined) return r.path;
  const hit = PATTERN_SAMPLES.find((p) => r.pattern.test(p));
  if (hit === undefined) throw new Error(`no sample path for ${r.pattern}`);
  return hit;
}

/** `env` with the two namespaces wrapped so every use is recorded. */
function spyEnv(over: Partial<Env> = {}): { env: Env; uses: string[] } {
  const uses: string[] = [];
  const wrap = (name: "USER_DO" | "TENANT_DO") => {
    const ns = (env as unknown as Record<string, DurableObjectNamespace>)[name]!;
    return new Proxy(ns, {
      get(t, p) {
        uses.push(`${name}.${String(p)}`);
        const v = Reflect.get(t, p) as unknown;
        return typeof v === "function" ? (v as (...a: unknown[]) => unknown).bind(t) : v;
      },
    });
  };
  return { env: { ...(env as unknown as Env), USER_DO: wrap("USER_DO"), TENANT_DO: wrap("TENANT_DO"), ...over } as Env, uses };
}

function req(path: string, host = ACME_HOST, init: RequestInit = {}, ip = "203.0.113.9"): Request {
  const headers = new Headers(init.headers);
  headers.set("CF-Connecting-IP", ip);
  return new Request(`https://${host}${path}`, { ...init, headers });
}

/** Collects the parsed AUDIT lines written while it is installed. */
function captureAudit(): (() => Record<string, unknown>[]) & { restore(): void } {
  const out: Record<string, unknown>[] = [];
  const spy = vi.spyOn(console, "log").mockImplementation((line: unknown) => {
    if (typeof line === "string" && line.startsWith("AUDIT ")) out.push(JSON.parse(line.slice(6)) as Record<string, unknown>);
  });
  return Object.assign(() => out, { restore: () => spy.mockRestore() });
}

/** A well-formed verifyForRelease argument set (an unknown grant). */
const VERIFY_ARGS = {
  tenant: "acme",
  deployment: "browser-test",
  principal: "vault-user@example.com",
  sessionRef: "0123456789abcdef",
  grantId: "ZZZZZZZZZZZZZZZZZZZZZZ",
  capability: "stub-consumer:release",
  target: { kind: "host", value: "release-check.example.com" },
  ref: "ppdevitem00000000000000001",
};

const TWO_SAME_AUD = JSON.stringify({
  acme: { host: "approve-acme.example.test", identity: { kind: "access", teamDomain: TEST_TEAM_DOMAIN, aud: "a".repeat(64) } },
  beta: { host: "approve-beta.example.test", identity: { kind: "access", teamDomain: TEST_TEAM_DOMAIN, aud: "a".repeat(64) } },
});

describe("site pipeline", () => {
  it("the home page reads its history through one call: listHomeHistory, not listHistory and listGrantUses (simplify A9e)", () => {
    const methods: readonly string[] = SELF_METHODS;
    expect(methods).toContain("listHomeHistory");
    expect(methods).not.toContain("listHistory");
    expect(methods).not.toContain("listGrantUses");
  });

  it("standing approvals (Card D1): the owner lists, revokes and reads the offer; an admin may only revoke all; nobody creates one for another user (S5)", () => {
    const self: readonly string[] = SELF_METHODS;
    const other: readonly string[] = OTHER_USER_METHODS;
    for (const m of ["listStanding", "revokeStanding", "standingOffer"]) expect(self).toContain(m);
    expect(self).not.toContain("revokeAllStanding");
    expect(other).toContain("revokeAllStanding");
    for (const m of ["listStanding", "revokeStanding", "standingOffer"]) expect(other).not.toContain(m);
    for (const m of [...self, ...other]) expect(m, m).not.toMatch(/^(create|add|make).*Standing/);
  });

  it("standing approvals (Card G1): the owner's own object gains the /grants ceremony and prefill; another user's never does (S5)", () => {
    const self: readonly string[] = SELF_METHODS;
    const other: readonly string[] = OTHER_USER_METHODS;
    for (const m of ["beginStandingCreate", "finishStandingCreate", "standingPrefill"]) {
      expect(self).toContain(m);
      expect(other).not.toContain(m);
    }
    expect(other.filter((m) => /standing/i.test(m))).toEqual(["revokeAllStanding"]);
  });

  useFakeNet();

  it("unknown host 404s before any DO is addressed", async () => {
    const s = spyEnv();
    for (const path of ["/", "/sw.js", "/r/" + ID, "/enrol"]) {
      const res = await handleSite(req(path, "approve-unknown.example.test", { headers: { [ACCESS_HEADER]: await token({ subject: "x" }) } }), s.env);
      expect(res.status).toBe(404);
    }
    const viaPort = await handleSite(req("/", `${ACME_HOST}:8443`), s.env);
    expect(viaPort.status).toBe(404);
    expect(s.uses).toEqual([]);
  });

  it("a JWT for tenant beta on acme's host is refused before any DO is addressed", async () => {
    const s = spyEnv();
    const beta = await token({ subject: "sub-beta", tenant: "beta" });
    const res = await handleSite(req("/", ACME_HOST, { headers: { [ACCESS_HEADER]: beta } }), s.env);
    expect(res.status).toBe(403);
    expect(s.uses).toEqual([]);
    // The same token on its own host gets through to the directory (and is not enrolled there).
    const own = await handleSite(req("/", BETA_HOST, { headers: { [ACCESS_HEADER]: beta } }), s.env);
    expect(own.status).toBe(403);
    expect(s.uses.length).toBeGreaterThan(0);
  });

  it("every authenticated route without a token returns 403; bypass routes return 200 with no identity", async () => {
    const s = spyEnv();
    const publicPaths: string[] = [];
    // one client address per route: the sweep alone is more requests than SITE_RATE_LIMIT allows one address per minute (60)
    for (const [i, r] of ROUTES.entries()) {
      const path = samplePath(r);
      const res = await handleSite(req(path, ACME_HOST, { method: r.method, ...(r.method === "POST" ? { body: "{}", headers: { "Content-Type": "application/json" } } : {}) }, `198.51.100.${(i % 250) + 1}`), s.env);
      if (r.access === "public") {
        publicPaths.push(path);
        expect(res.status, `${r.method} ${path}`).toBe(200);
      } else {
        expect(res.status, `${r.method} ${path}`).toBe(403);
      }
    }
    expect([...new Set(publicPaths)].sort()).toEqual(["/icons/icon-192.png", "/manifest.webmanifest", "/sw.js"]);
    expect(s.uses).toEqual([]);
  });

  it("public routes answer HEAD and carry the site's security headers (review N2, N5)", async () => {
    for (const path of ["/sw.js", "/manifest.webmanifest", "/icons/icon-192.png"]) {
      const get = await site(path);
      expect(get.status, path).toBe(200);
      expect(get.headers.get("Content-Security-Policy"), path).toBe(CONTENT_SECURITY_POLICY);
      expect(get.headers.get("Referrer-Policy"), path).toBe("no-referrer");
      expect(get.headers.get("X-Content-Type-Options"), path).toBe("nosniff");
      expect(get.headers.get("Cache-Control"), path).not.toBe("no-store");
      await get.arrayBuffer();
      const head = await site(path, { method: "HEAD" });
      expect(head.status, `HEAD ${path}`).toBe(200);
      expect(head.headers.get("Content-Security-Policy")).toBe(CONTENT_SECURITY_POLICY);
    }
  });

  it("a handler exception is the fixed 500 page and one fixed-field AUDIT line with no error text (review N3)", async () => {
    const lines = captureAudit();
    try {
      const tok = await token({ subject: "sub-x" });
      const boom = {
        idFromName: () => {
          throw new Error("SECRET-boom-text");
        },
        get: () => {
          throw new Error("SECRET-boom-text");
        },
      } as unknown as DurableObjectNamespace;
      const res = await handleSite(req("/devices", ACME_HOST, { headers: { [ACCESS_HEADER]: tok } }), { ...(env as unknown as Env), TENANT_DO: boom, USER_DO: boom });
      expect(res.status).toBe(500);
      expect(await res.text()).not.toContain("SECRET");
      const site500 = lines().filter((l) => l.event === "site.error");
      expect(site500).toEqual([expect.objectContaining({ event: "site.error", tenant: "acme", route: "/devices", code: "unavailable" })]);
      expect(JSON.stringify(lines())).not.toContain("SECRET");
    } finally {
      lines.restore();
    }
  });

  it("a refused sign-in writes one identity.refused AUDIT line: tenant and a fixed reason code, nothing of the token", async () => {
    const lines = captureAudit();
    try {
      const refused = () => lines().filter((l) => l.event === "identity.refused");
      expect((await handleSite(req("/", ACME_HOST), env as unknown as Env)).status).toBe(403);
      expect(refused()).toEqual([{ deployment: expect.any(String), event: "identity.refused", tenant: "acme", code: "no_token", ts: expect.any(String) }]);

      expect((await handleSite(req("/", ACME_HOST, { headers: { [ACCESS_HEADER]: "SECRETa.SECRETb.SECRETc" } }), env as unknown as Env)).status).toBe(403);
      const beta = await token({ subject: "sub-SECRET", tenant: "beta" });
      expect((await handleSite(req("/", ACME_HOST, { headers: { [ACCESS_HEADER]: beta } }), env as unknown as Env)).status).toBe(403);
      expect(refused().map((l) => l.code)).toEqual(["no_token", "malformed", "bad_claims"]);
      for (const l of refused()) expect(Object.keys(l).sort()).toEqual(["code", "deployment", "event", "tenant", "ts"]);
      expect(JSON.stringify(lines())).not.toContain("SECRET");
      expect(JSON.stringify(lines())).not.toContain(beta.split(".")[2]);

      // a request that signs in writes no such line
      const before = refused().length;
      expect((await handleSite(req("/nope", ACME_HOST, { headers: { [ACCESS_HEADER]: await token({ subject: "sub-x" }) } }), env as unknown as Env)).status).toBe(404);
      expect(refused()).toHaveLength(before);
    } finally {
      lines.restore();
    }
  });

  it("an unknown path is 404 and a wrong method is 405, both after sign-in", async () => {
    const tok = await token({ subject: "sub-x" });
    expect((await site("/nope", { token: tok })).status).toBe(404);
    expect((await site("/nope")).status).toBe(403);
    const wrong = await site("/devices", { method: "PUT", token: tok });
    expect(wrong.status).toBe(405);
    expect(wrong.headers.get("Allow")).toContain("GET");
  });

  it("an unlinked identity reaches /enrol and the assets but gets the not-enrolled page elsewhere", async () => {
    const tok = await token({ subject: "sub-stranger" });
    expect((await site("/enrol", { token: tok })).status).toBe(200);
    // Bootstrap answers 404 while no bootstrap key is set (P1-11), never the not-enrolled page.
    const boot = await site("/admin/bootstrap", { token: tok });
    expect([200, 404]).toContain(boot.status);
    expect(await boot.text()).not.toContain("not enrolled in this tenant");
    for (const path of ["/", "/devices", "/link", "/grants", "/admin", `/r/${ID}`]) {
      const res = await site(path, { token: tok });
      expect(res.status, path).toBe(403);
      expect(await res.text()).toContain("not enrolled in this tenant");
    }
  });

  it("serves /assets/approve.js and the other assets with the site headers, behind sign-in", async () => {
    const tok = await token({ subject: "sub-stranger" });
    for (const [path, type] of [
      ["/assets/approve.js", "text/javascript"],
      ["/assets/devices.js", "text/javascript"],
      ["/assets/admin.js", "text/javascript"],
      ["/assets/app.css", "text/css"],
    ] as const) {
      const res = await site(path, { token: tok });
      expect(res.status, path).toBe(200);
      expect(res.headers.get("Content-Type")).toContain(type);
      expect(res.headers.get("Content-Security-Policy")).toBe(CONTENT_SECURITY_POLICY);
      expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");
      expect((await res.text()).length).toBeGreaterThan(100);
      expect((await site(path)).status).toBe(403);
    }
  });

  it("no POST route is unguarded: without a CSRF token, or from another origin, every POST is refused and nothing changes", async () => {
    const admin = await enrolThroughSite({ subject: "sub-admin", email: "admin@example.test" }, "tenant_admin");
    const t = acmeTenant();
    const before = await t.verifyChain();
    const posts = ROUTES.filter((r) => r.method === "POST");
    expect(posts.length).toBeGreaterThan(10);
    for (const r of posts) {
      const path = samplePath(r);
      const noCsrf = await site(path, { method: "POST", token: admin.tok, json: { ticket: "x", code: "x", body: {} } });
      // /admin/bootstrap is switched off (404) while no bootstrap key is set; every other POST is refused by its guard.
      if (!(path === "/admin/bootstrap" && noCsrf.status === 404)) expect(noCsrf.status, `${path} without csrf`).toBe(403);
      const cross = await site(path, { method: "POST", token: admin.tok, json: {}, headers: { Origin: "https://evil.example.test", "Sec-Fetch-Site": "cross-site" } });
      expect(cross.status, `${path} cross-site`).toBe(403);
      const noHeaders = await site(path, { method: "POST", token: admin.tok, json: {}, sameOrigin: false });
      expect(noHeaders.status, `${path} without Origin`).toBe(403);
    }
    expect(await t.verifyChain()).toEqual(before);
    expect((await t.listUsers()).map((u) => u.status)).toEqual(["active"]);
  }, 30_000); // three requests to every POST route: past the 5 s default when the integration files run in parallel

  it("forUser addresses another user's object only for a userId the tenant directory holds (G1)", async () => {
    const asked: string[] = [];
    const tenantDo = {
      getUser: async (userId: string) => {
        asked.push(userId);
        return null;
      },
    };
    const s = spyEnv();
    const u = siteUser(s.env, "acme", null, tenantDo as never);
    await expect(u.forUser("CCCCCCCCCCCCCCCCCCCCCC").listGrants()).rejects.toThrow("papers-please: invalid_request");
    await expect(u.listPending()).rejects.toThrow("papers-please: invalid_request");
    expect(asked).toEqual(["CCCCCCCCCCCCCCCCCCCCCC"]);
    expect(s.uses).toEqual([]);
  });
});

describe("deployment config (G2)", () => {
  useFakeNet();

  const BAD: Record<string, Partial<Env>> = {
    "TENANTS that fails to parse": { TENANTS: "{not json" },
    "PROVIDERS that fails to parse": { PROVIDERS: "[]" },
    "two tenants sharing one identity scope": { TENANTS: TWO_SAME_AUD },
    "APPROVAL_RETENTION_DAYS missing": { APPROVAL_RETENTION_DAYS: undefined } as unknown as Partial<Env>,
    "APPROVAL_RETENTION_DAYS not a number": { APPROVAL_RETENTION_DAYS: "ninety" } as unknown as Partial<Env>,
    // decision 103 (supersedes 87): a VERIFIERS that does not parse stops the whole Worker, not only GrantVerifierApi
    "VERIFIERS missing": { VERIFIERS: undefined } as unknown as Partial<Env>,
    "VERIFIERS not a string": { VERIFIERS: { "vault-test": { tenants: ["acme"] } } } as unknown as Partial<Env>,
    "VERIFIERS that fails to parse": { VERIFIERS: "{" },
    "VERIFIERS with a duplicate key": { VERIFIERS: '{"vault-test":{"tenants":["acme"]},"vault-test":{"tenants":["beta"]}}' },
    "VERIFIERS naming an unknown tenant": { VERIFIERS: '{"vault-test":{"tenants":["gamma"]}}' },
  };

  for (const [name, over] of Object.entries(BAD)) {
    it(`${name}: every route 404s before any DO is addressed, and every RPC throws`, async () => {
      const s = spyEnv(over);
      const tok = await token({ subject: "sub-x" });
      for (const r of ROUTES) {
        const res = await handleSite(req(samplePath(r), ACME_HOST, { method: r.method, headers: { [ACCESS_HEADER]: tok } }), s.env);
        expect(res.status, samplePath(r)).toBe(404);
      }
      expect(s.uses).toEqual([]);

      const api = new ProviderApi(createExecutionContext() as never, s.env);
      (api as unknown as { ctx: { props: unknown } }).ctx.props = { contract: 1, deployment: "gmail-test", provider: "gmail", tenant: "acme" };
      for (const m of ["hello", "requestApproval", "getApproval", "cancelApproval", "redeemGrant", "checkGrant", "releaseGrants", "reportOutcome"] as const) {
        await expect((api as unknown as Record<string, (a?: unknown) => Promise<unknown>>)[m]!({})).rejects.toThrow("papers-please: unavailable");
      }
      expect(s.uses).toEqual([]);

      // GrantVerifierApi, with a verifier's real props, refuses as well (G2)
      const verifier = new GrantVerifierApi(createExecutionContext() as never, s.env);
      (verifier as unknown as { ctx: { props: unknown } }).ctx.props = { contract: 2, deployment: "vault-test" };
      await expect(verifier.verifyForRelease(VERIFY_ARGS as never)).rejects.toThrow("papers-please: unavailable");
      expect(s.uses).toEqual([]);
    });
  }

  /** ProviderApi for gmail-test (tenant acme) over `e`. */
  const providerOver = (e: Env) => {
    const api = new ProviderApi(createExecutionContext() as never, e);
    (api as unknown as { ctx: { props: unknown } }).ctx.props = { contract: 1, deployment: "gmail-test", provider: "gmail", tenant: "acme" };
    return api;
  };

  /** A valid site release set request (#70): two hosts of one site, one Display item per host. */
  const siteSetRequest = () =>
    request({
      target: { kind: "site", value: "example.com" },
      display: { headline: "Sign in on example.com", facts: {}, items: ["example.com", "login.example.com"] },
      releases: [
        { host: "example.com", ref: "ppdevitem00000000000000001" },
        { host: "login.example.com", ref: "ppdevitem00000000000000002" },
      ],
    } as Parameters<typeof request>[0]);

  const NOT_SERVED: Record<string, string> = {
    'prod-like VERIFIERS = "{}"': "{}",
    "VERIFIERS serving beta only": JSON.stringify({ "vault-beta": { tenants: ["beta"] } }),
  };
  for (const [name, VERIFIERS] of Object.entries(NOT_SERVED)) {
    it(`${name}: the Worker serves, hello announces no release, and a release request is invalid_request before any DO is addressed (decision 103)`, async () => {
      const s = spyEnv({ VERIFIERS });
      expect(deploymentConfigOk(s.env)).toBe(true);
      expect((await handleSite(req("/sw.js"), s.env)).status).toBe(200);
      const api = providerOver(s.env);
      expect(await api.hello()).toEqual({ contract: 1, minContract: 1, features: [] });
      await expect(api.requestApproval(await request({ release: { ref: "ppdevitem00000000000000001" } }))).rejects.toThrow("papers-please: invalid_request");
      expect(s.uses).toEqual([]);
      // vault-test is not a verifier here: GrantVerifierApi refuses its props, it is not a config failure
      const verifier = new GrantVerifierApi(createExecutionContext() as never, s.env);
      (verifier as unknown as { ctx: { props: unknown } }).ctx.props = { contract: 2, deployment: "vault-test" };
      await expect(verifier.verifyForRelease(VERIFY_ARGS as never)).rejects.toThrow("papers-please: registry_mismatch");
      expect(s.uses).toEqual([]);
    });
  }

  it("one config, two callers: release is announced and accepted for the served tenant only (decision 103, review I1)", async () => {
    const s = spyEnv({ VERIFIERS: JSON.stringify({ "vault-beta": { tenants: ["beta"] } }) });
    const beta = new ProviderApi(createExecutionContext() as never, s.env);
    (beta as unknown as { ctx: { props: unknown } }).ctx.props = { contract: 1, deployment: "beta-mail", provider: "gmail", tenant: "beta" };
    const acme = providerOver(s.env);
    expect((await beta.hello()).features).toEqual([RELEASE_FEATURE, RELEASE_SET_FEATURE]);
    expect((await acme.hello()).features).toEqual([]);
    await expect(acme.requestApproval(await request({ release: { ref: "ppdevitem00000000000000001" } }))).rejects.toThrow("papers-please: invalid_request");
    // RS11: a site release set from the unserved tenant is refused the same way, before any object
    await expect(acme.requestApproval(await siteSetRequest())).rejects.toThrow("papers-please: invalid_request");
    expect(s.uses).toEqual([]);
    // the served tenant's release request passes the gate (an unlinked principal: a link code in beta's object)
    const r = await beta.requestApproval(await request({ principal: "release-gate-beta@example.com", release: { ref: "ppdevitem00000000000000001" } }));
    expect(r.status).toBe("link_required");
    expect(s.uses.length).toBeGreaterThan(0);
  });

  it("dev-like VERIFIERS serving the caller's tenant: hello announces release and a release request is accepted (decision 103)", async () => {
    const api = providerOver(env as unknown as Env);
    expect((await api.hello()).features).toEqual([RELEASE_FEATURE, RELEASE_SET_FEATURE]);
    // an unlinked principal: the request passes the release gate and gets a link code
    expect((await api.requestApproval(await request({ principal: "release-gate@example.com", release: { ref: "ppdevitem00000000000000001" } }))).status).toBe(
      "link_required",
    );
    // RS11: the same holds for a site release set
    expect((await api.requestApproval({ ...(await siteSetRequest()), caller: { principal: "release-gate@example.com", sessionRef: "0123456789abcdef" } })).status).toBe("link_required");
  });

  it("a malformed VERIFIERS writes one config.invalid AUDIT line per isolate and value, with no config text (decision 103)", async () => {
    const lines = captureAudit();
    try {
      const bad = { ...(env as unknown as Env), VERIFIERS: '{"x-secret-verifier":1}' };
      for (let i = 0; i < 3; i++) await handleSite(req("/sw.js"), bad);
      await expect(new ProviderApi(createExecutionContext() as never, bad).hello()).rejects.toThrow("papers-please: unavailable");
      const cfg = lines().filter((l) => l.event === "config.invalid");
      expect(cfg).toHaveLength(1);
      expect(cfg[0]).toMatchObject({ code: "registry_mismatch" });
      expect(JSON.stringify(lines())).not.toContain("secret");
    } finally {
      lines.restore();
    }
  });

  it("a throwing identity-scope check is a config failure (decision 32, review N8)", async () => {
    const thrower = () => {
      throw new Error("scopeKey blew up");
    };
    expect(deploymentConfigOk(env as unknown as Env, thrower)).toBe(false);
    expect(deploymentConfigOk(env as unknown as Env, () => false)).toBe(false);
    expect(deploymentConfigOk(env as unknown as Env, () => "yes" as unknown as boolean)).toBe(false);
    expect(deploymentConfigOk(env as unknown as Env)).toBe(true);
  });

  it("a config failure writes one config.invalid AUDIT line per isolate and value, with no config text (review N3)", async () => {
    const lines = captureAudit();
    try {
      const bad = { ...(env as unknown as Env), TENANTS: '{"x-secret-tenant":1}' };
      for (let i = 0; i < 3; i++) await handleSite(req("/sw.js"), bad);
      const api = new ProviderApi(createExecutionContext() as never, bad);
      await expect(api.hello()).rejects.toThrow("papers-please: unavailable");
      const cfg = lines().filter((l) => l.event === "config.invalid");
      expect(cfg).toHaveLength(1);
      expect(Object.keys(cfg[0]!).sort()).toEqual(["code", "deployment", "event", "ts"]);
      expect(JSON.stringify(lines())).not.toContain("secret");
    } finally {
      lines.restore();
    }
  });

  it("the real test config is usable (control)", async () => {
    const res = await handleSite(req("/sw.js"), env as unknown as Env);
    expect(res.status).toBe(200);
  });
});
