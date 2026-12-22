// SPDX-License-Identifier: BUSL-1.1
/**
 * ProviderApi logic over hand-written ports (§2.4, §3.3, §4.2, §4.3, §4.4;
 * G1, G2, G5, G6; I5–I9, C6, E5, O2; Q9–Q12).
 */
import { RELEASE_FEATURE, RELEASE_SET_FEATURE } from "@papers-please/contract";
import { afterEach, describe, expect, it } from "vitest";
import { PROVIDER_API_METHODS, createProviderApi } from "../../src/rpc/provider-logic";
import { targetKey } from "../../src/display/target";
import { ref12 } from "../../src/util/lp";
import {
  GMAIL,
  HOST,
  OTHER_USER_ID,
  PRINCIPAL,
  REQUEST_DIGEST,
  SESSION,
  T0,
  USER_ID,
  XERO,
  captureAudit,
  caller,
  fakeUser,
  link,
  request,
  resolved,
  world,
} from "./support";

const ID = "AAAAAAAAAAAAAAAAAAAAAA";
let audit: ReturnType<typeof captureAudit> | undefined;
afterEach(() => {
  audit?.restore();
  audit = undefined;
});

/** A valid call of each method, for the "every method" tests. */
async function callEach(api: ReturnType<typeof createProviderApi>): Promise<Record<string, unknown>> {
  const req = await request();
  const out: Record<string, unknown> = {};
  const calls: Record<string, () => Promise<unknown>> = {
    hello: () => api.hello(),
    requestApproval: () => api.requestApproval(req),
    getApproval: () => api.getApproval({ caller: caller(), approvalId: ID }),
    cancelApproval: () => api.cancelApproval({ caller: caller(), approvalId: ID }),
    redeemGrant: () =>
      api.redeemGrant({ caller: caller(), capability: req.capability, target: req.target, requestDigest: REQUEST_DIGEST, displayDigest: req.displayDigest }),
    checkGrant: () => api.checkGrant({ caller: caller(), grantId: ID }),
    releaseGrants: () => api.releaseGrants({ caller: caller() }),
    reportOutcome: () => api.reportOutcome({ caller: caller(), grantId: ID, outcome: "executed" }),
  };
  for (const [m, f] of Object.entries(calls)) {
    try {
      out[m] = { ok: await f() };
    } catch (e) {
      out[m] = { error: (e as Error).message };
    }
  }
  return out;
}

describe("createProviderApi: caller identity (G2, G5)", () => {
  it("hello lists release and release-set for a served tenant and nothing otherwise", async () => {
    const w = world();
    expect(await createProviderApi(GMAIL, w.deps).hello()).toEqual({ contract: 1, minContract: 1, features: [RELEASE_FEATURE, RELEASE_SET_FEATURE] });
    expect(RELEASE_FEATURE).toBe("release");
    expect(RELEASE_SET_FEATURE).toBe("release-set");
    for (const VERIFIERS of ["{}", JSON.stringify({ "vault-beta": { tenants: ["beta"] } })]) {
      expect(await createProviderApi(GMAIL, world({ env: { VERIFIERS } }).deps).hello(), VERIFIERS).toEqual({ contract: 1, minContract: 1, features: [] });
    }
  });

  it("the returned object has exactly the eight §4.2 methods (E5)", () => {
    const api = createProviderApi(GMAIL, world().deps);
    const eight = ["hello", "requestApproval", "getApproval", "cancelApproval", "redeemGrant", "checkGrant", "releaseGrants", "reportOutcome"];
    expect(Object.keys(api).sort()).toEqual([...eight].sort());
    expect([...PROVIDER_API_METHODS].sort()).toEqual([...eight].sort());
    for (const m of eight) expect(typeof (api as unknown as Record<string, unknown>)[m]).toBe("function");
  });

  it("props with a wrong tenant, unknown deployment or wrong provider throw registry_mismatch on every method and audit once per call (I7, O2)", async () => {
    const bad = [
      { ...GMAIL, tenant: "beta" },
      { ...GMAIL, deployment: "ghost-test" },
      { ...GMAIL, provider: "xero" },
      { contract: 1, deployment: "gmail-test", provider: "gmail" },
      null,
      "gmail-test",
    ];
    for (const props of bad) {
      const w = world();
      audit = captureAudit();
      const out = await callEach(createProviderApi(props, w.deps));
      for (const m of PROVIDER_API_METHODS) expect(out[m], `${JSON.stringify(props)} ${m}`).toEqual({ error: "papers-please: registry_mismatch" });
      expect(audit.lines).toHaveLength(PROVIDER_API_METHODS.length);
      for (const l of audit.lines) {
        expect(l).toMatchObject({ event: "provider.registry-mismatch", code: "registry_mismatch", deployment: "approvals-test" });
        expect(JSON.stringify(l)).not.toContain(PRINCIPAL);
      }
      // nothing was addressed
      expect(w.tenantsAddressed).toEqual([]);
      expect(w.usersAddressed).toEqual([]);
      audit.restore();
      audit = undefined;
    }
  });

  it("contract 0 throws contract_mismatch (and is audited)", async () => {
    const w = world();
    audit = captureAudit();
    const out = await callEach(createProviderApi({ ...GMAIL, contract: 0 }, w.deps));
    for (const m of PROVIDER_API_METHODS) expect(out[m]).toEqual({ error: "papers-please: contract_mismatch" });
    expect(audit.lines).toHaveLength(PROVIDER_API_METHODS.length);
    expect(audit.lines[0]).toMatchObject({ event: "provider.registry-mismatch", code: "contract_mismatch", caller: "gmail-test", tenant: "acme", provider: "gmail" });
  });

  it("a config that fails to parse makes every method throw (G2)", async () => {
    for (const env of [{ PROVIDERS: "{" }, { TENANTS: "[]" }, { PROVIDERS: "{}" }]) {
      const w = world({ env });
      audit = captureAudit();
      const out = await callEach(createProviderApi(GMAIL, w.deps));
      for (const m of PROVIDER_API_METHODS) expect(out[m]).toEqual({ error: "papers-please: registry_mismatch" });
      audit.restore();
      audit = undefined;
    }
  });

  it("props are re-checked on every call, not once at creation (O2)", async () => {
    const w = world();
    const api = createProviderApi(GMAIL, w.deps);
    await expect(api.hello()).resolves.toBeDefined();
    w.deps.env.PROVIDERS = "{}";
    audit = captureAudit();
    await expect(api.hello()).rejects.toThrow("papers-please: registry_mismatch");
  });

  it("tenant/provider/deployment keys in args are ignored (I6)", async () => {
    const w = world();
    link(w.tenant, "gmail-test", PRINCIPAL);
    const api = createProviderApi(GMAIL, w.deps);
    const req = { ...(await request()), tenant: "beta", provider: "xero", deployment: "beta-mail", caller: { ...caller(), clientLabel: "Claude Desktop", tenant: "beta", deployment: "beta-mail" } };
    await api.requestApproval(req);
    await api.getApproval({ caller: { ...caller(), deployment: "xero-test" }, approvalId: ID, tenant: "beta" } as never);
    expect(new Set(w.tenantsAddressed)).toEqual(new Set(["acme"]));
    expect(w.usersAddressed.every(([t]) => t === "acme")).toBe(true);
    expect(w.tenant.calls.filter((c) => c.method === "resolvePrincipal").map((c) => c.args[0])).toEqual(["gmail-test", "gmail-test"]);
    const u = w.users.get(USER_ID)!;
    const create = u.calls.find((c) => c.method === "createApproval")!.args[0] as Record<string, unknown>;
    expect(create).toMatchObject({ deployment: "gmail-test", provider: "gmail", tenant: { slug: "acme", host: HOST } });
    expect(Object.keys(create.request as object)).not.toContain("tenant");
    expect(Object.keys((create.request as { caller: object }).caller)).not.toContain("deployment");
    const get = u.calls.find((c) => c.method === "getApproval")!.args[0];
    expect(get).toEqual({ deployment: "gmail-test", principal: PRINCIPAL, sessionRef: SESSION, approvalId: ID });
  });
});

describe("requestApproval", () => {
  it("channel 'url' is invalid_request (C6)", async () => {
    const w = world();
    link(w.tenant, "gmail-test", PRINCIPAL);
    await expect(createProviderApi(GMAIL, w.deps).requestApproval(await request({ channel: "url" }))).rejects.toThrow("papers-please: invalid_request");
    expect(w.usersAddressed).toEqual([]);
  });

  it("a well-formed release passes and reaches createApproval", async () => {
    const w = world();
    link(w.tenant, "gmail-test", PRINCIPAL);
    const r = await createProviderApi(GMAIL, w.deps).requestApproval(await request({ release: { ref: "ppdevitem00000000000000001", version: "7" } }));
    expect(r.status).toBe("pending");
    const create = w.users.get(USER_ID)!.calls.find((c) => c.method === "createApproval")!.args[0] as { request: Record<string, unknown> };
    expect(create.request.release).toEqual({ ref: "ppdevitem00000000000000001", version: "7" });
  });

  // decision 103: VERIFIERS = "{}" is the explicit "no vault" setting; a tenant no entry serves has no release
  const NOT_SERVED: Record<string, string> = {
    'prod-like "{}"': "{}",
    "another tenant served, not the caller's": JSON.stringify({ "vault-beta": { tenants: ["beta"] } }),
  };
  for (const [name, VERIFIERS] of Object.entries(NOT_SERVED)) {
    it(`${name}: hello announces no features and a release request is invalid_request before anything is addressed (decision 103)`, async () => {
      const w = world({ env: { VERIFIERS } });
      link(w.tenant, "gmail-test", PRINCIPAL);
      const api = createProviderApi(GMAIL, w.deps);
      expect(await api.hello()).toEqual({ contract: 1, minContract: 1, features: [] });
      audit = captureAudit();
      await expect(api.requestApproval(await request({ release: { ref: "ppdevitem00000000000000001" } }))).rejects.toThrow("papers-please: invalid_request");
      // attributable (Mythos VG I2, closed by P3-16): fixed fields only, no tier (nothing was resolved)
      expect(audit.lines).toEqual([
        {
          deployment: expect.any(String),
          event: "approval.refused",
          code: "invalid_request",
          refusal: "release_not_served",
          tenant: "acme",
          caller: "gmail-test",
          provider: "gmail",
          capability: "gmail:gmail.users.messages.delete",
          sessionRef: expect.stringMatching(/^[0-9a-f]{12}$/),
          ts: expect.any(String),
        },
      ]);
      expect(w.usersAddressed).toEqual([]);
      expect(w.tenant.calls).toEqual([]);
      // an unlinked principal is refused the same way: no link code is minted for a release nobody can serve
      const u = world({ env: { VERIFIERS } });
      await expect(createProviderApi(GMAIL, u.deps).requestApproval(await request({ release: { ref: "ppdevitem00000000000000001" } }))).rejects.toThrow(
        "papers-please: invalid_request",
      );
      expect(u.tenant.calls).toEqual([]);
      // a request without release is served as before
      expect((await api.requestApproval(await request())).status).toBe("pending");
    });
  }

  it("a malformed release is invalid_request and addresses nothing", async () => {
    const w = world();
    link(w.tenant, "gmail-test", PRINCIPAL);
    await expect(createProviderApi(GMAIL, w.deps).requestApproval(await request({ release: { ref: "a/b" } }))).rejects.toThrow("papers-please: invalid_request");
    expect(w.usersAddressed).toEqual([]);
    expect(w.tenant.calls).toEqual([]);
  });

  // P3-16 (Mythos final L1, owner decision): credential release is at least passkey, so a release resolves to tier 2
  describe("release tier floor (P3-16)", () => {
    const RELEASE = { ref: "ppdevitem00000000000000001", version: "7" };

    it("a tier-1 release capability (tier 1, minTier 1) is invalid_request; no user object, no link code, nothing created", async () => {
      const w = world();
      link(w.tenant, "gmail-test", PRINCIPAL);
      audit = captureAudit();
      await expect(createProviderApi(GMAIL, w.deps).requestApproval(await request({ tier: 1, minTier: 1, release: RELEASE }))).rejects.toThrow(
        "papers-please: invalid_request",
      );
      // one attributable fixed-field line (Mythos P316 L1): refs only, no principal, ref or target
      expect(audit.lines).toEqual([
        {
          deployment: expect.any(String),
          event: "approval.refused",
          code: "invalid_request",
          refusal: "release_tier_floor",
          tenant: "acme",
          caller: "gmail-test",
          provider: "gmail",
          capability: "gmail:gmail.users.messages.delete",
          tier: 1,
          policyVersion: w.tenant.policy.version,
          userRef: expect.stringMatching(/^[0-9a-f]{12}$/),
          sessionRef: expect.stringMatching(/^[0-9a-f]{12}$/),
          ts: expect.any(String),
        },
      ]);
      expect(JSON.stringify(audit.lines)).not.toMatch(/ppdevitem|msg-1|alice/);
      expect(w.usersAddressed).toEqual([]);
      expect(w.tenant.calls.map((c) => c.method).sort()).toEqual(["currentPolicy", "resolvePrincipal"]);
      // an unlinked principal is refused the same way: no link code is minted
      const u = world();
      await expect(createProviderApi(GMAIL, u.deps).requestApproval(await request({ tier: 1, minTier: 1, release: RELEASE }))).rejects.toThrow(
        "papers-please: invalid_request",
      );
      expect(u.tenant.calls.some((c) => c.method === "createLinkCode")).toBe(false);
      expect(u.usersAddressed).toEqual([]);
      // unlinked: the same line without a userRef
      expect(audit.lines[1]).toMatchObject({ event: "approval.refused", refusal: "release_tier_floor", tier: 1, caller: "gmail-test" });
      expect(audit.lines[1]).not.toHaveProperty("userRef");
    });

    it("a tenant rule lowering a tier-2 release to minTier 1 is invalid_request", async () => {
      const w = world();
      link(w.tenant, "gmail-test", PRINCIPAL);
      w.tenant.policy.rules = [{ match: { deployment: "gmail-test" }, tier: 1 }];
      audit = captureAudit();
      await expect(createProviderApi(GMAIL, w.deps).requestApproval(await request({ tier: 2, minTier: 1, release: RELEASE }))).rejects.toThrow(
        "papers-please: invalid_request",
      );
      expect(audit.lines).toEqual([expect.objectContaining({ event: "approval.refused", refusal: "release_tier_floor", tier: 1, policyVersion: w.tenant.policy.version })]);
      expect(w.usersAddressed).toEqual([]);
    });

    it("a tier-1 release that a tenant rule raises to 2 is served at tier 2", async () => {
      const w = world();
      link(w.tenant, "gmail-test", PRINCIPAL);
      w.tenant.policy.rules = [{ match: { deployment: "gmail-test" }, tier: 2 }];
      expect((await createProviderApi(GMAIL, w.deps).requestApproval(await request({ tier: 1, minTier: 1, release: RELEASE }))).status).toBe("pending");
      const create = w.users.get(USER_ID)!.calls.find((c) => c.method === "createApproval")!.args[0] as { terms: { tier: number } };
      expect(create.terms.tier).toBe(2);
    });

    it("a tier-2 release reaches createApproval with tier 2", async () => {
      const w = world();
      link(w.tenant, "gmail-test", PRINCIPAL);
      expect((await createProviderApi(GMAIL, w.deps).requestApproval(await request({ tier: 2, minTier: 2, release: RELEASE }))).status).toBe("pending");
      const create = w.users.get(USER_ID)!.calls.find((c) => c.method === "createApproval")!.args[0] as { terms: { tier: number } };
      expect(create.terms.tier).toBe(2);
    });

    it("a tier-1 request without release is unaffected", async () => {
      const w = world();
      link(w.tenant, "gmail-test", PRINCIPAL);
      expect((await createProviderApi(GMAIL, w.deps).requestApproval(await request({ tier: 1, minTier: 1 }))).status).toBe("pending");
      const create = w.users.get(USER_ID)!.calls.find((c) => c.method === "createApproval")!.args[0] as { terms: { tier: number } };
      expect(create.terms.tier).toBe(1);
    });
  });

  it("displayDigest mismatch is invalid_request", async () => {
    const w = world();
    link(w.tenant, "gmail-test", PRINCIPAL);
    await expect(createProviderApi(GMAIL, w.deps).requestApproval(await request({ displayDigest: "e".repeat(64) }))).rejects.toThrow(
      "papers-please: invalid_request",
    );
    expect(w.tenant.calls).toEqual([]);
  });

  it("unlinked principal → link_required with an 8-char code and a /link URL on the tenant host", async () => {
    const w = world();
    const r = await createProviderApi(GMAIL, w.deps).requestApproval(await request());
    expect(r).toEqual({ status: "link_required", linkUrl: `https://${HOST}/link`, userCode: "ABCD2345", expiresAt: new Date(T0 + 600_000).toISOString() });
    expect(r.status === "link_required" && /^[A-Z2-9]{8}$/.test(r.userCode)).toBe(true);
    // the code request carries the server-derived deployment and the client label (Q25, decision 36)
    const req = w.tenant.calls.find((c) => c.method === "createLinkCode")!.args[0];
    expect(req).toEqual({ deployment: "gmail-test", principal: PRINCIPAL, sessionRef: SESSION, clientLabel: "Claude Desktop" });
    expect(w.usersAddressed).toEqual([]);
  });

  it("the tenant's link-code cap maps to rate_limited with its retryAfterSeconds (review S2)", async () => {
    const w = world();
    w.tenant.linkCode = { ok: false, reason: "rate_limited", retryAfterSeconds: 42 };
    expect(await createProviderApi(GMAIL, w.deps).requestApproval(await request())).toEqual({ status: "rate_limited", retryAfterSeconds: 42 });
    for (const bad of [{ ok: false, reason: "rate_limited", retryAfterSeconds: 0 }, { ok: false, reason: "other" }, { ok: true, code: "abc", expiresAt: 1 }, null]) {
      w.tenant.linkCode = bad;
      await expect(createProviderApi(GMAIL, w.deps).requestApproval(await request())).rejects.toThrow("papers-please: unavailable");
    }
  });

  it("a link code request omits an absent client label", async () => {
    const w = world();
    const req = await request();
    delete req.caller.clientLabel;
    await createProviderApi(GMAIL, w.deps).requestApproval(req);
    expect(w.tenant.calls.find((c) => c.method === "createLinkCode")!.args[0]).toEqual({ deployment: "gmail-test", principal: PRINCIPAL, sessionRef: SESSION });
  });

  it("linked principal → pending from the user's object", async () => {
    const w = world();
    link(w.tenant, "gmail-test", PRINCIPAL, resolved({ stale: true }));
    const r = await createProviderApi(GMAIL, w.deps).requestApproval(await request());
    expect(r).toMatchObject({ status: "pending", approvalId: "AAAAAAAAAAAAAAAAAAAAAA", notified: 1 });
    expect(w.usersAddressed).toEqual([["acme", USER_ID]]);
    const input = w.users.get(USER_ID)!.calls[0]!.args[0] as Record<string, unknown>;
    expect(input).toMatchObject({
      deployment: "gmail-test",
      provider: "gmail",
      terms: { tier: 2, approvalTtlSeconds: 120, grant: "once", policyVersion: 1 },
      limits: w.tenant.policy.limits,
      approver: { userId: USER_ID, email: "alice@example.com", role: "user", status: "active" },
      approverStale: true,
      tenant: { slug: "acme", host: HOST },
    });
    expect(Object.keys(input.approver as object).sort()).toEqual(["createdAt", "email", "lastSeenAt", "role", "status", "userId"]);
    expect("tier1MaxSessionAgeSeconds" in input).toBe(false); // T1 rests on the Access session (D25)
  });

  it("the user object's other results pass through", async () => {
    const w = world({ user: fakeUser({ createApproval: { status: "not_enrolled", enrolUrl: `https://${HOST}/enrol` } }) });
    link(w.tenant, "gmail-test", PRINCIPAL);
    expect(await createProviderApi(GMAIL, w.deps).requestApproval(await request())).toEqual({ status: "not_enrolled", enrolUrl: `https://${HOST}/enrol` });
  });

  it("policy raising to T3 → unsupported_tier, recorded on the user's object (Q12, decision 39)", async () => {
    const w = world();
    link(w.tenant, "gmail-test", PRINCIPAL);
    w.tenant.policy.rules = [{ match: { capability: "gmail:*" }, tier: 3 }];
    await expect(createProviderApi(GMAIL, w.deps).requestApproval(await request())).rejects.toThrow("papers-please: unsupported_tier");
    const u = w.users.get(USER_ID)!;
    expect(u.calls.map((c) => c.method)).toEqual(["recordTierRefusal"]);
    expect(u.calls[0]!.args[0]).toEqual({ deployment: "gmail-test", capability: "gmail:gmail.users.messages.delete", sessionRef: SESSION, provider: "gmail" });
  });

  it("a coApprover rule or a requested tier 3 is refused the same way", async () => {
    const w = world();
    link(w.tenant, "gmail-test", PRINCIPAL);
    w.tenant.policy.rules = [{ match: { deployment: "gmail-test" }, coApprover: "any_admin" }];
    const api = createProviderApi(GMAIL, w.deps);
    await expect(api.requestApproval(await request())).rejects.toThrow("papers-please: unsupported_tier");
    w.tenant.policy.rules = [{ match: { deployment: "gmail-test" }, tier: 1 }];
    await expect(api.requestApproval(await request({ tier: 3, minTier: 2 }))).rejects.toThrow("papers-please: unsupported_tier");
    expect(w.users.get(USER_ID)!.calls.map((c) => c.method)).toEqual(["recordTierRefusal", "recordTierRefusal"]);
  });

  it("T3 for an unlinked principal is refused without a link code and audited", async () => {
    const w = world();
    w.tenant.policy.rules = [{ match: {}, tier: 3 }];
    audit = captureAudit();
    await expect(createProviderApi(GMAIL, w.deps).requestApproval(await request())).rejects.toThrow("papers-please: unsupported_tier");
    expect(w.tenant.calls.map((c) => c.method)).not.toContain("createLinkCode");
    expect(audit.lines).toEqual([expect.objectContaining({ event: "approval.refused", code: "unsupported_tier", tier: 3, caller: "gmail-test", tenant: "acme" })]);
  });

  it("a failing tier-refusal record still refuses with unsupported_tier and is audited (review N1)", async () => {
    const u = fakeUser();
    u.fail = new Error("object unreachable");
    const w = world({ user: u });
    link(w.tenant, "gmail-test", PRINCIPAL);
    w.tenant.policy.rules = [{ match: {}, tier: 3 }];
    audit = captureAudit();
    await expect(createProviderApi(GMAIL, w.deps).requestApproval(await request())).rejects.toThrow("papers-please: unsupported_tier");
    expect(audit.lines).toEqual([
      expect.objectContaining({ event: "approval.refused", code: "unsupported_tier", tier: 3, caller: "gmail-test", tenant: "acme", userRef: expect.stringMatching(/^[0-9a-f]{12}$/) }),
    ]);
  });

  it("the tier-3 refusal lines are pinned: the unlinked line, and the fallback line with the user when recordTierRefusal throws (G9)", async () => {
    const req = await request();
    const base = {
      event: "approval.refused",
      code: "unsupported_tier",
      tenant: "acme",
      caller: "gmail-test",
      provider: "gmail",
      capability: req.capability,
      // the log line carries the session as its 12-hex ref, never the raw value
      sessionRef: expect.stringMatching(/^[0-9a-f]{12}$/),
      tier: 3,
    };
    // an unlinked principal: one line, these fields and no others
    {
      const w = world();
      w.tenant.policy.rules = [{ match: {}, tier: 3 }];
      audit = captureAudit();
      await expect(createProviderApi(GMAIL, w.deps).requestApproval(req)).rejects.toThrow("papers-please: unsupported_tier");
      expect(audit.lines).toEqual([{ deployment: expect.any(String), ...base, ts: expect.any(String) }]);
      expect(JSON.stringify(audit.lines)).not.toContain(req.action);
      expect(JSON.stringify(audit.lines)).not.toContain(SESSION);
      audit.restore();
    }
    // a linked user whose object refuses the record: the same line plus the user's ref
    {
      const u = fakeUser();
      u.fail = new Error("object unreachable");
      const w = world({ user: u });
      link(w.tenant, "gmail-test", PRINCIPAL);
      w.tenant.policy.rules = [{ match: {}, tier: 3 }];
      audit = captureAudit();
      await expect(createProviderApi(GMAIL, w.deps).requestApproval(req)).rejects.toThrow("papers-please: unsupported_tier");
      expect(audit.lines).toEqual([{ deployment: expect.any(String), ...base, userRef: expect.stringMatching(/^[0-9a-f]{12}$/), ts: expect.any(String) }]);
      expect(JSON.stringify(audit.lines)).not.toContain(req.action);
      expect(JSON.stringify(audit.lines)).not.toContain(SESSION);
    }
    // a linked user whose record succeeds: no line from this module
    {
      audit.restore();
      const w = world();
      link(w.tenant, "gmail-test", PRINCIPAL);
      w.tenant.policy.rules = [{ match: {}, tier: 3 }];
      audit = captureAudit();
      await expect(createProviderApi(GMAIL, w.deps).requestApproval(req)).rejects.toThrow("papers-please: unsupported_tier");
      expect(audit.lines).toEqual([]);
    }
  });

  it("the user object's result is rebuilt with the contract's fields per status (review N2)", async () => {
    const results: [unknown, unknown][] = [
      [
        { status: "pending", approvalId: ID, action: "Do it", expiresAt: "2099-01-01T12:02:00.000Z", tier: 2, url: `https://${HOST}/r/${ID}`, notified: 0, approvalRef: "x", targetKey: "y" },
        { status: "pending", approvalId: ID, action: "Do it", expiresAt: "2099-01-01T12:02:00.000Z", tier: 2, url: `https://${HOST}/r/${ID}`, notified: 0 },
      ],
      [{ status: "not_enrolled", enrolUrl: `https://${HOST}/enrol`, userId: USER_ID }, { status: "not_enrolled", enrolUrl: `https://${HOST}/enrol` }],
      [{ status: "cooling_down", retryAfterSeconds: 60, detail: "d" }, { status: "cooling_down", retryAfterSeconds: 60 }],
    ];
    for (const [given, expected] of results) {
      const w = world({ user: fakeUser({ createApproval: given }) });
      link(w.tenant, "gmail-test", PRINCIPAL);
      expect(await createProviderApi(GMAIL, w.deps).requestApproval(await request())).toEqual(expected);
    }
    for (const bad of [{ status: "approved" }, { status: "pending", approvalId: ID }, null, { status: "rate_limited", retryAfterSeconds: "1" }]) {
      const w = world({ user: fakeUser({ createApproval: bad }) });
      link(w.tenant, "gmail-test", PRINCIPAL);
      await expect(createProviderApi(GMAIL, w.deps).requestApproval(await request())).rejects.toThrow("papers-please: unavailable");
    }
  });
});

describe("caller-bound methods (G6)", () => {
  it("getApproval for an approval of another deployment, principal or session → not_found (I5, I8)", async () => {
    const w = world({ user: fakeUser({ getApproval: { status: "not_found" } }) });
    link(w.tenant, "gmail-test", PRINCIPAL);
    link(w.tenant, "xero-test", PRINCIPAL);
    // unlinked principal: not_found without addressing any user object
    expect(await createProviderApi(GMAIL, w.deps).getApproval({ caller: caller({ principal: "mallory@example.com" }), approvalId: ID })).toEqual({ status: "not_found" });
    expect(w.usersAddressed).toEqual([]);
    // linked: the user's object is asked with the server-derived binding, and its not_found passes through
    expect(await createProviderApi(XERO, w.deps).getApproval({ caller: caller(), approvalId: ID })).toEqual({ status: "not_found" });
    expect(await createProviderApi(GMAIL, w.deps).getApproval({ caller: caller({ sessionRef: "fedcba9876543210" }), approvalId: ID, waitMs: 1000 })).toEqual({
      status: "not_found",
    });
    const args = w.users.get(USER_ID)!.calls.map((c) => c.args[0]);
    expect(args).toEqual([
      { deployment: "xero-test", principal: PRINCIPAL, sessionRef: SESSION, approvalId: ID },
      { deployment: "gmail-test", principal: PRINCIPAL, sessionRef: "fedcba9876543210", approvalId: ID, waitMs: 1000 },
    ]);
  });

  it("getApproval and cancelApproval return only the contract's fields", async () => {
    const w = world({
      user: fakeUser({
        getApproval: { status: "approved", expiresAt: "2099-01-01T12:02:00.000Z", display: { headline: "leak" } },
        cancelApproval: { status: "cancelled", reason: "leak" },
      }),
    });
    link(w.tenant, "gmail-test", PRINCIPAL);
    const api = createProviderApi(GMAIL, w.deps);
    expect(await api.getApproval({ caller: caller(), approvalId: ID })).toEqual({ status: "approved", expiresAt: "2099-01-01T12:02:00.000Z" });
    expect(await api.cancelApproval({ caller: caller(), approvalId: ID })).toEqual({ status: "cancelled" });
    expect(await createProviderApi(GMAIL, w.deps).cancelApproval({ caller: caller({ principal: "nobody" }), approvalId: ID })).toEqual({ status: "not_found" });
  });

  it("redeemGrant from another session → ok:false (I9)", async () => {
    const w = world({ user: fakeUser({ redeemGrant: { ok: false } }) });
    link(w.tenant, "gmail-test", PRINCIPAL);
    const req = await request();
    const api = createProviderApi(GMAIL, w.deps);
    const args = { caller: caller({ sessionRef: "fedcba9876543210" }), capability: req.capability, target: req.target, requestDigest: REQUEST_DIGEST, displayDigest: req.displayDigest };
    expect(await api.redeemGrant(args)).toEqual({ ok: false });
    expect(w.users.get(USER_ID)!.calls[0]!.args[0]).toEqual({
      deployment: "gmail-test",
      principal: PRINCIPAL,
      sessionRef: "fedcba9876543210",
      capability: req.capability,
      targetKey: await targetKey(req.target),
      requestDigest: REQUEST_DIGEST,
      displayDigest: req.displayDigest,
    });
    // unlinked principal: ok:false, nothing addressed
    const w2 = world();
    expect(await createProviderApi(GMAIL, w2.deps).redeemGrant(args)).toEqual({ ok: false });
    expect(w2.usersAddressed).toEqual([]);
  });

  it("a successful redeem is passed through with the contract's fields and audited by ref", async () => {
    const grant = { ok: true, grantId: ID, mode: "once", expiresAt: "2099-01-01T12:05:00.000Z", leaseSeconds: 15, extra: "x" };
    const w = world({ user: fakeUser({ redeemGrant: grant }) });
    link(w.tenant, "gmail-test", PRINCIPAL);
    const req = await request();
    audit = captureAudit();
    const r = await createProviderApi(GMAIL, w.deps).redeemGrant({ caller: caller(), capability: req.capability, target: req.target, requestDigest: REQUEST_DIGEST, displayDigest: req.displayDigest });
    expect(r).toEqual({ ok: true, grantId: ID, mode: "once", expiresAt: "2099-01-01T12:05:00.000Z", leaseSeconds: 15 });
    await w.settle();
    expect(audit.lines).toEqual([expect.objectContaining({ event: "grant.redeemed", caller: "gmail-test", tenant: "acme", grantRef: expect.stringMatching(/^[0-9a-f]{12}$/) })]);
    expect(JSON.stringify(audit.lines)).not.toContain(ID);
    expect(JSON.stringify(audit.lines)).not.toContain(PRINCIPAL);
  });

  it("checkGrant, releaseGrants and reportOutcome for an unlinked principal are valid:false / no-ops", async () => {
    const w = world();
    const api = createProviderApi(GMAIL, w.deps);
    expect(await api.checkGrant({ caller: caller(), grantId: ID })).toEqual({ valid: false, leaseSeconds: 15 });
    expect(await api.releaseGrants({ caller: caller() })).toBeUndefined();
    expect(await api.reportOutcome({ caller: caller(), grantId: ID, outcome: "failed", upstreamStatus: 500 })).toBeUndefined();
    expect(w.usersAddressed).toEqual([]);
  });

  it("checkGrant, releaseGrants and reportOutcome reach the user's object with the binding", async () => {
    const w = world({ user: fakeUser({ checkGrant: { valid: true, leaseSeconds: 15, x: 1 }, releaseGrants: 2, reportGrantOutcome: true }) });
    link(w.tenant, "gmail-test", PRINCIPAL);
    const api = createProviderApi(GMAIL, w.deps);
    expect(await api.checkGrant({ caller: caller(), grantId: ID })).toEqual({ valid: true, leaseSeconds: 15 });
    expect(await api.releaseGrants({ caller: caller(), grantIds: [ID] })).toBeUndefined();
    expect(await api.reportOutcome({ caller: caller(), grantId: ID, outcome: "executed" })).toBeUndefined();
    const b = { deployment: "gmail-test", principal: PRINCIPAL, sessionRef: SESSION };
    expect(w.users.get(USER_ID)!.calls).toEqual([
      { method: "checkGrant", args: [{ ...b, grantId: ID }] },
      { method: "releaseGrants", args: [{ ...b, grantIds: [ID] }] },
      { method: "reportGrantOutcome", args: [{ ...b, grantId: ID, outcome: "executed" }] },
    ]);
  });

  it("a removed or malformed directory row is never used to address a user object", async () => {
    const w = world();
    link(w.tenant, "gmail-test", PRINCIPAL, resolved({ userId: "bad:id" }));
    await expect(createProviderApi(GMAIL, w.deps).getApproval({ caller: caller(), approvalId: ID })).rejects.toThrow("papers-please: unavailable");
    link(w.tenant, "gmail-test", PRINCIPAL, resolved({ userId: OTHER_USER_ID, status: "removed" }));
    expect(await createProviderApi(GMAIL, w.deps).getApproval({ caller: caller(), approvalId: ID })).toEqual({ status: "not_found" });
    expect(w.usersAddressed).toEqual([]);
  });
});

describe("errors (§6, G9)", () => {
  it("a store exception becomes unavailable with no detail", async () => {
    const w = world();
    w.tenant.fail = new Error("SQLITE_CONSTRAINT: principal_link alice@example.com");
    const api = createProviderApi(GMAIL, w.deps);
    const out = await callEach(api);
    for (const m of PROVIDER_API_METHODS.filter((x) => x !== "hello")) expect(out[m], m).toEqual({ error: "papers-please: unavailable" });
    const u = fakeUser();
    u.fail = new TypeError("boom alice@example.com");
    const w2 = world({ user: u });
    link(w2.tenant, "gmail-test", PRINCIPAL);
    const out2 = await callEach(createProviderApi(GMAIL, w2.deps));
    for (const m of PROVIDER_API_METHODS.filter((x) => x !== "hello")) expect(out2[m], m).toEqual({ error: "papers-please: unavailable" });
  });

  it("a refusal from a store passes through as a fresh refusal with the same code", async () => {
    const u = fakeUser();
    const thrown = Object.assign(new Error("papers-please: wrong_object"), { remote: true, detail: "x" });
    u.fail = thrown;
    const w = world({ user: u });
    link(w.tenant, "gmail-test", PRINCIPAL);
    const p = createProviderApi(GMAIL, w.deps).getApproval({ caller: caller(), approvalId: ID });
    await expect(p).rejects.toThrow("papers-please: wrong_object");
    const e = await p.catch((x: unknown) => x);
    expect(e).not.toBe(thrown);
    expect(Object.keys(e as object)).toEqual([]);
  });

  it("an invalid argument is invalid_request before any object is addressed", async () => {
    const w = world();
    const api = createProviderApi(GMAIL, w.deps);
    await expect(api.getApproval({ caller: caller(), approvalId: "../x" })).rejects.toThrow("papers-please: invalid_request");
    await expect(api.checkGrant(null as never)).rejects.toThrow("papers-please: invalid_request");
    expect(w.tenantsAddressed).toEqual([]);
  });
});

// Standing approvals Card E (SA-R3, S6, SA-R21, SA-R27): requestApproval feeds the user object's one hook.
describe("requestApproval: the standing input (standing approvals Card E)", () => {
  const ON = { enabled: true, maxDays: 30, minNotify: "digest", minAssurance: "tpm", usesPerHour: 12, neverEntries: ["vault-ref-1"] };
  const createOf = (w: ReturnType<typeof world>) => w.users.get(USER_ID)!.calls.find((c) => c.method === "createApproval")!.args[0] as { standing?: unknown };

  it("passes the current standing section, re-validated, and the terms' alwaysAsk", async () => {
    const w = world();
    link(w.tenant, "gmail-test", PRINCIPAL);
    (w.tenant.policy as unknown as { standing: unknown }).standing = ON;
    await createProviderApi(GMAIL, w.deps).requestApproval(await request());
    expect(createOf(w).standing).toEqual({ policy: ON, alwaysAsk: false });
  });

  it("an alwaysAsk rule is passed as alwaysAsk true", async () => {
    const w = world();
    link(w.tenant, "gmail-test", PRINCIPAL);
    (w.tenant.policy as unknown as { standing: unknown }).standing = ON;
    w.tenant.policy.rules = [{ match: { deployment: "gmail-test" }, alwaysAsk: true }];
    await createProviderApi(GMAIL, w.deps).requestApproval(await request());
    expect(createOf(w).standing).toEqual({ policy: ON, alwaysAsk: true });
  });

  it("a document without the section passes the defaults (disabled)", async () => {
    const w = world();
    link(w.tenant, "gmail-test", PRINCIPAL);
    delete (w.tenant.policy as unknown as { standing?: unknown }).standing;
    await createProviderApi(GMAIL, w.deps).requestApproval(await request());
    expect(createOf(w).standing).toMatchObject({ policy: { enabled: false }, alwaysAsk: false });
  });

  it("a section that cannot be read is passed as null and the request still reaches the user object (SA1, SA-R27)", async () => {
    for (const bad of [{ ...ON, enabled: "yes" }, { ...ON, maxDays: 0 }, "on", null]) {
      const w = world();
      link(w.tenant, "gmail-test", PRINCIPAL);
      (w.tenant.policy as unknown as { standing: unknown }).standing = bad;
      const r = await createProviderApi(GMAIL, w.deps).requestApproval(await request());
      expect(r.status, JSON.stringify(bad)).toBe("pending");
      expect(createOf(w).standing, JSON.stringify(bad)).toEqual({ policy: null, alwaysAsk: false });
    }
  });

  it("a tier-3 request never reaches the user object's createApproval (SA-R2)", async () => {
    const w = world();
    link(w.tenant, "gmail-test", PRINCIPAL);
    (w.tenant.policy as unknown as { standing: unknown }).standing = ON;
    w.tenant.policy.rules = [{ match: {}, tier: 3 }];
    await expect(createProviderApi(GMAIL, w.deps).requestApproval(await request())).rejects.toThrow("papers-please: unsupported_tier");
    expect(w.users.get(USER_ID)!.calls.some((c) => c.method === "createApproval")).toBe(false);
  });
});

describe("requestApproval: site release sets (#70 RS8, RS11)", () => {
  const ENTRIES = [
    { host: "example.com", ref: "entry-1", version: "3" },
    { host: "www.example.com", ref: "entry-2" },
  ];

  /** A valid two-host set on example.com for `GMAIL`. */
  async function setRequest(o: Parameters<typeof request>[0] = {}): Promise<Record<string, unknown>> {
    const base = await request({
      target: { kind: "site", value: "example.com" },
      display: { headline: "Sign in to example.com", items: ENTRIES.map((e) => e.host), facts: {} },
      tier: 2,
      minTier: 2,
      ...o,
    });
    return { ...base, releases: ENTRIES };
  }
  const requestSet = (api: ReturnType<typeof createProviderApi>, raw: Record<string, unknown>) =>
    api.requestApproval(raw as unknown as Parameters<typeof api.requestApproval>[0]);

  it("a set from an unserved tenant is refused with one release_not_served line", async () => {
    for (const VERIFIERS of ["{}", JSON.stringify({ "vault-beta": { tenants: ["beta"] } })]) {
      const w = world({ env: { VERIFIERS } });
      link(w.tenant, "gmail-test", PRINCIPAL);
      audit = captureAudit();
      await expect(requestSet(createProviderApi(GMAIL, w.deps), await setRequest())).rejects.toThrow("papers-please: invalid_request");
      expect(audit.lines).toEqual([
        {
          deployment: expect.any(String),
          event: "approval.refused",
          code: "invalid_request",
          refusal: "release_not_served",
          tenant: "acme",
          caller: "gmail-test",
          provider: "gmail",
          capability: "gmail:gmail.users.messages.delete",
          sessionRef: expect.stringMatching(/^[0-9a-f]{12}$/),
          ts: expect.any(String),
        },
      ]);
      // hosts and refs are never logged
      expect(JSON.stringify(audit.lines)).not.toMatch(/example\.com|entry-/);
      expect(w.usersAddressed).toEqual([]);
      expect(w.tenant.calls).toEqual([]);
      // a reusable set from an unserved tenant is refused the same way, with the same one line (review F2)
      audit.lines.length = 0;
      await expect(requestSet(createProviderApi(GMAIL, w.deps), await setRequest({ grant: { maxReuseSeconds: 60 } }))).rejects.toThrow(
        "papers-please: invalid_request",
      );
      expect(audit.lines).toEqual([expect.objectContaining({ event: "approval.refused", code: "invalid_request", refusal: "release_not_served" })]);
      expect(audit.lines).toHaveLength(1);
      expect(w.usersAddressed).toEqual([]);
      expect(w.tenant.calls).toEqual([]);
      audit.restore();
      audit = undefined;
    }
  });

  it("a tier-1 set is refused with release_tier_floor", async () => {
    const w = world();
    link(w.tenant, "gmail-test", PRINCIPAL);
    audit = captureAudit();
    await expect(requestSet(createProviderApi(GMAIL, w.deps), await setRequest({ tier: 1, minTier: 1 }))).rejects.toThrow("papers-please: invalid_request");
    expect(audit.lines).toEqual([
      expect.objectContaining({ event: "approval.refused", code: "invalid_request", refusal: "release_tier_floor", tier: 1, policyVersion: w.tenant.policy.version }),
    ]);
    expect(JSON.stringify(audit.lines)).not.toMatch(/example\.com|entry-/);
    expect(w.usersAddressed).toEqual([]);
    expect(w.tenant.calls.some((c) => c.method === "createLinkCode")).toBe(false);
    // a tenant rule lowering a tier-2 set to 1 is refused the same way
    const lowered = world();
    link(lowered.tenant, "gmail-test", PRINCIPAL);
    lowered.tenant.policy.rules = [{ match: { deployment: "gmail-test" }, tier: 1 }];
    await expect(requestSet(createProviderApi(GMAIL, lowered.deps), await setRequest({ tier: 2, minTier: 1 }))).rejects.toThrow("papers-please: invalid_request");
    expect(lowered.usersAddressed).toEqual([]);
  });

  it("a reusable set is refused", async () => {
    const w = world();
    link(w.tenant, "gmail-test", PRINCIPAL);
    await expect(requestSet(createProviderApi(GMAIL, w.deps), await setRequest({ grant: { maxReuseSeconds: 60 } }))).rejects.toThrow("papers-please: invalid_request");
    expect(w.usersAddressed).toEqual([]);
    expect(w.tenant.calls).toEqual([]);
    // the same request asking for one use is served
    expect((await requestSet(createProviderApi(GMAIL, w.deps), await setRequest({ grant: "once" }))).status).toBe("pending");
  });

  it("a valid set reaches createApproval with its releases", async () => {
    const w = world();
    link(w.tenant, "gmail-test", PRINCIPAL);
    const raw = await setRequest();
    const r = await requestSet(createProviderApi(GMAIL, w.deps), raw);
    expect(r.status).toBe("pending");
    const create = w.users.get(USER_ID)!.calls.find((c) => c.method === "createApproval")!.args[0] as { request: Record<string, unknown>; terms: { tier: number } };
    expect(create.request.releases).toEqual(ENTRIES);
    expect(create.request.releases).not.toBe(raw.releases);
    expect(create.request.target).toEqual({ kind: "site", value: "example.com" });
    expect("release" in create.request).toBe(false);
    expect(create.terms.tier).toBe(2);
  });

  it("a set with more entries than the tenant's live-hosts cap is refused at create with one line, before anything is created (CR-PP 1)", async () => {
    const SIX = ["a.example.com", "b.example.com", "c.example.com", "d.example.com", "example.com", "www.example.com"].map((host, i) => ({ host, ref: `entry-${i + 1}` }));
    const sixHosts = async (): Promise<Record<string, unknown>> => ({
      ...(await setRequest({ display: { headline: "Sign in to example.com", items: SIX.map((e) => e.host), facts: {} } })),
      releases: SIX,
    });
    // linked or not: no approval, no link code, no user object addressed
    for (const linked of [true, false]) {
      const w = world();
      if (linked) link(w.tenant, "gmail-test", PRINCIPAL);
      expect(w.tenant.policy.limits.liveReleasedHostsPerSession).toBe(5);
      audit = captureAudit();
      await expect(requestSet(createProviderApi(GMAIL, w.deps), await sixHosts())).rejects.toThrow("papers-please: invalid_request");
      expect(audit.lines).toEqual([
        {
          deployment: expect.any(String),
          event: "approval.refused",
          code: "invalid_request",
          refusal: "release_set_over_cap",
          tenant: "acme",
          caller: "gmail-test",
          provider: "gmail",
          capability: "gmail:gmail.users.messages.delete",
          sessionRef: expect.stringMatching(/^[0-9a-f]{12}$/),
          ...(linked ? { userRef: await ref12(USER_ID) } : {}),
          ts: expect.any(String),
        },
      ]);
      expect(JSON.stringify(audit.lines)).not.toMatch(/example\.com|entry-/);
      expect(w.usersAddressed).toEqual([]);
      expect(w.tenant.calls.map((c) => c.method).sort()).toEqual(["currentPolicy", "resolvePrincipal"]);
      audit.restore();
      audit = undefined;
    }
    // the cap is the tenant's: at a cap of 1 a set of two is refused, at 2 it is served, at 6 the six-host set is
    const one = world();
    link(one.tenant, "gmail-test", PRINCIPAL);
    one.tenant.policy.limits.liveReleasedHostsPerSession = 1;
    await expect(requestSet(createProviderApi(GMAIL, one.deps), await setRequest())).rejects.toThrow("papers-please: invalid_request");
    expect(one.usersAddressed).toEqual([]);
    one.tenant.policy.limits.liveReleasedHostsPerSession = 2;
    expect((await requestSet(createProviderApi(GMAIL, one.deps), await setRequest())).status).toBe("pending");
    one.tenant.policy.limits.liveReleasedHostsPerSession = 6;
    expect((await requestSet(createProviderApi(GMAIL, one.deps), await sixHosts())).status).toBe("pending");
    // a damaged cap fails closed: unavailable, nothing addressed
    const bad = world();
    link(bad.tenant, "gmail-test", PRINCIPAL);
    (bad.tenant.policy.limits as unknown as Record<string, unknown>).liveReleasedHostsPerSession = "5";
    await expect(requestSet(createProviderApi(GMAIL, bad.deps), await setRequest())).rejects.toThrow("papers-please: unavailable");
    expect(bad.usersAddressed).toEqual([]);
  });

  it("a malformed set is invalid_request and addresses nothing", async () => {
    const w = world();
    link(w.tenant, "gmail-test", PRINCIPAL);
    const api = createProviderApi(GMAIL, w.deps);
    // release and releases together, from either side
    await expect(requestSet(api, { ...(await setRequest()), release: { ref: "entry-1" } })).rejects.toThrow("papers-please: invalid_request");
    const single = await request({ target: { kind: "host", value: "example.com" }, release: { ref: "entry-1" }, tier: 2, minTier: 2 });
    await expect(requestSet(api, { ...single, releases: ENTRIES })).rejects.toThrow("papers-please: invalid_request");
    // hosts on two sites
    await expect(requestSet(api, { ...(await setRequest()), releases: [ENTRIES[0], { host: "example.org", ref: "entry-2" }] })).rejects.toThrow(
      "papers-please: invalid_request",
    );
    expect(w.usersAddressed).toEqual([]);
    expect(w.tenant.calls).toEqual([]);
  });
});

// Script review card S3 (SR-D11, SR-D12, SR-D25): the review section reaches the user object, and the intent requirement.
describe("requestApproval: the review section and review.requireIntent.provider (script review S3)", () => {
  const CAP = "gmail:gmail.users.messages.delete";
  const RV = (o: Record<string, unknown> = {}) => ({
    enabled: true,
    standingGate: true,
    requireIntent: { provider: false },
    providerCapabilities: [CAP],
    budget: { perDevicePerHour: 30, perUserPerHour: 60, inputBytesPerUserPerDay: 33554432 },
    ...o,
  });
  const createOf = (w: ReturnType<typeof world>) => w.users.get(USER_ID)?.calls.find((c) => c.method === "createApproval")?.args[0] as { reviewPolicy?: unknown } | undefined;
  const noReason = async () => {
    const r = await request();
    delete (r as { reason?: string }).reason;
    return r;
  };

  it("passes the current review section, re-validated; the defaults when absent; null when it cannot be read", async () => {
    const w = world();
    link(w.tenant, "gmail-test", PRINCIPAL);
    (w.tenant.policy as unknown as { review: unknown }).review = RV();
    await createProviderApi(GMAIL, w.deps).requestApproval(await request());
    expect(createOf(w)!.reviewPolicy).toEqual(RV());
    const d = world();
    link(d.tenant, "gmail-test", PRINCIPAL);
    delete (d.tenant.policy as unknown as { review?: unknown }).review;
    await createProviderApi(GMAIL, d.deps).requestApproval(await request());
    expect(createOf(d)!.reviewPolicy).toMatchObject({ enabled: false, standingGate: false });
    const b = world();
    link(b.tenant, "gmail-test", PRINCIPAL);
    (b.tenant.policy as unknown as { review: unknown }).review = { ...RV(), enabled: "yes" };
    expect((await createProviderApi(GMAIL, b.deps).requestApproval(await request())).status).toBe("pending");
    expect(createOf(b)!.reviewPolicy).toBeNull();
  });

  it("requireIntent.provider: an in-scope request without a usable reason is invalid_request before the user object is asked; out of scope or with a reason it goes on", async () => {
    // validateRequest cleans and trims the reason first: blank is absent; a private-use character survives cleaning and fails checkIntent (SR-D30)
    for (const bad of [await noReason(), await request({ reason: "   " }), await request({ reason: "MARKPUA \uE000 x" })]) {
      const w = world();
      link(w.tenant, "gmail-test", PRINCIPAL);
      (w.tenant.policy as unknown as { review: unknown }).review = RV({ requireIntent: { provider: true } });
      audit = captureAudit();
      await expect(createProviderApi(GMAIL, w.deps).requestApproval(bad)).rejects.toThrow("papers-please: invalid_request");
      expect(createOf(w)).toBeUndefined();
      expect(audit.lines).toEqual([expect.objectContaining({ event: "approval.refused", code: "invalid_request", capability: CAP })]);
      expect(JSON.stringify(audit.lines)).not.toContain("MARKPUA");
      audit.restore();
      audit = undefined;
    }
    const ok = world();
    link(ok.tenant, "gmail-test", PRINCIPAL);
    (ok.tenant.policy as unknown as { review: unknown }).review = RV({ requireIntent: { provider: true } });
    expect((await createProviderApi(GMAIL, ok.deps).requestApproval(await request())).status).toBe("pending");
    const out = world();
    link(out.tenant, "gmail-test", PRINCIPAL);
    (out.tenant.policy as unknown as { review: unknown }).review = RV({ requireIntent: { provider: true }, providerCapabilities: ["xero:*"] });
    expect((await createProviderApi(GMAIL, out.deps).requestApproval(await noReason())).status).toBe("pending");
    const off = world();
    link(off.tenant, "gmail-test", PRINCIPAL);
    (off.tenant.policy as unknown as { review: unknown }).review = RV();
    expect((await createProviderApi(GMAIL, off.deps).requestApproval(await noReason())).status).toBe("pending");
  });
});
