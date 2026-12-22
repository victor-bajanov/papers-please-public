// SPDX-License-Identifier: BUSL-1.1
import type { TenantConfig } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { createIdentityRegistry, identityConfigsDistinct, identityFor } from "../../src/identity/registry";
import { IDENTITY_REFUSALS, identityRefusalOf, noteIdentityRefusal } from "../../src/identity/refusal";
import { FakeB, MalformedIdentity, ThrowingIdentity, validateFakeB } from "./fake-adapters";
import { BETA_AUD, BETA_TEAM_DOMAIN, TEST_AUD, TEST_TEAM_DOMAIN, accessRequest, mintAccessJwt } from "../support/access-jwt";

const TENANT_A: TenantConfig = {
  tenant: "acme",
  host: "approve-acme.example.test",
  identity: { kind: "access", teamDomain: TEST_TEAM_DOMAIN, aud: TEST_AUD },
};
const TENANT_B: TenantConfig = {
  tenant: "acme",
  host: "approve-acme.example.test",
  identity: { kind: "fake-b", realm: "acme" },
};

function fakeBRequest(value = "acme:alice:one"): Request {
  return new Request("https://approve-acme.example.test/", { headers: { "X-Fake-B": value } });
}

describe("identityFor", () => {
  it("a valid access config gets the access adapter", () => {
    expect(identityFor(TENANT_A)?.kind).toBe("access");
  });

  it("unknown kind → no adapter", () => {
    for (const kind of ["oidc", "fake-b", "", "__proto__", "constructor", "toString", "ACCESS"]) {
      expect(identityFor({ ...TENANT_A, identity: { kind } })).toBeNull();
    }
  });

  it("an invalid config for a known kind → no adapter", () => {
    expect(identityFor({ ...TENANT_A, identity: { kind: "access", teamDomain: "PASTE_TEAM_DOMAIN", aud: "PASTE_ACCESS_AUD" } })).toBeNull();
  });

  it("the lookup is memoised per tenant config", () => {
    expect(identityFor(TENANT_A)).toBe(identityFor(TENANT_A));
  });
});

describe("createIdentityRegistry", () => {
  const registry = createIdentityRegistry({
    "fake-b": { validate: validateFakeB, adapter: new FakeB() },
  });
  const both = createIdentityRegistry({
    access: { validate: (c) => (c.kind === "access" ? c : null), adapter: identityFor(TENANT_A)! },
    "fake-b": { validate: validateFakeB, adapter: new FakeB() },
  });

  it("a tenant on kind A refuses a credential only kind B accepts", async () => {
    // Kind B accepts it on a kind-B tenant…
    expect(await both(TENANT_B)!.verify(fakeBRequest(), TENANT_B)).not.toBeNull();
    // …and the kind-A tenant refuses it: no fallback.
    const a = both(TENANT_A)!;
    expect(a.kind).toBe("access");
    const req = fakeBRequest();
    expect(await a.verify(req, TENANT_A)).toBeNull();
  });

  it("a tenant on kind B refuses a credential only kind A accepts", async () => {
    const token = await mintAccessJwt();
    expect(await both(TENANT_B)!.verify(accessRequest(token), TENANT_B)).toBeNull();
  });

  it("a kind with no entry → null even when another kind would accept", () => {
    expect(registry(TENANT_A)).toBeNull();
  });

  it("a registry entry whose adapter kind differs from its key is never returned", () => {
    const wrong = createIdentityRegistry({ access: { validate: (c) => c, adapter: new FakeB() } });
    expect(wrong(TENANT_A)).toBeNull();
  });

  it("an adapter that throws is turned into a refusal (null)", async () => {
    const r = createIdentityRegistry({ "fake-b": { validate: validateFakeB, adapter: new ThrowingIdentity() } });
    await expect(r(TENANT_B)!.verify(fakeBRequest(), TENANT_B)).resolves.toBeNull();
  });

  it("an adapter returning a malformed identity is turned into a refusal (null)", async () => {
    const bad: unknown[] = [
      {},
      { issuer: "", subject: "s", authTime: 1, sessionRef: "r" },
      { issuer: "i", subject: "", authTime: 1, sessionRef: "r" },
      { issuer: "i", subject: "s", authTime: Number.NaN, sessionRef: "r" },
      { issuer: "i", subject: "s", authTime: 1, sessionRef: "" },
      { issuer: "i", subject: "s", authTime: 1, sessionRef: "r", email: 5 },
      "alice",
    ];
    for (const v of bad) {
      const r = createIdentityRegistry({ "fake-b": { validate: validateFakeB, adapter: new MalformedIdentity(v) } });
      expect(await r(TENANT_B)!.verify(fakeBRequest(), TENANT_B)).toBeNull();
    }
  });

  it("a well-formed identity passes through unchanged (and extra fields are dropped)", async () => {
    const v = { issuer: "i", subject: "s", authTime: 1, sessionRef: "r", email: "a@example.test", role: "admin" };
    const r = createIdentityRegistry({ "fake-b": { validate: validateFakeB, adapter: new MalformedIdentity(v) } });
    expect(await r(TENANT_B)!.verify(fakeBRequest(), TENANT_B)).toEqual({
      issuer: "i",
      subject: "s",
      authTime: 1,
      sessionRef: "r",
      email: "a@example.test",
    });
  });

  it("a verify for a tenant other than the one looked up is refused", async () => {
    const other: TenantConfig = { ...TENANT_B, tenant: "beta", host: "approve-beta.example.test", identity: { kind: "fake-b", realm: "beta" } };
    expect(await both(TENANT_B)!.verify(new Request("https://approve-beta.example.test/", { headers: { "X-Fake-B": "beta:bob:x" } }), other)).toBeNull();
  });
});

describe("identityConfigsDistinct", () => {
  const beta = (identity: TenantConfig["identity"]): TenantConfig => ({ tenant: "beta", host: "approve-beta.example.test", identity });

  it("tenants with distinct access audiences are distinct", () => {
    expect(identityConfigsDistinct([TENANT_A, beta({ kind: "access", teamDomain: BETA_TEAM_DOMAIN, aud: BETA_AUD })])).toBe(true);
    expect(identityConfigsDistinct([TENANT_A, beta({ kind: "access", teamDomain: TEST_TEAM_DOMAIN, aud: BETA_AUD })])).toBe(true);
    expect(identityConfigsDistinct([])).toBe(true);
  });

  it("two tenants sharing one access aud are not distinct", () => {
    expect(identityConfigsDistinct([TENANT_A, beta({ kind: "access", teamDomain: TEST_TEAM_DOMAIN, aud: TEST_AUD })])).toBe(false);
    expect(identityConfigsDistinct([TENANT_A, beta({ kind: "access", teamDomain: BETA_TEAM_DOMAIN, aud: TEST_AUD })])).toBe(false);
  });

  it("tenants of unknown kinds or invalid configs do not count (they refuse anyway)", () => {
    expect(identityConfigsDistinct([TENANT_A, beta({ kind: "fake-b", realm: "acme" }), beta({ kind: "access", teamDomain: "PASTE_TEAM_DOMAIN", aud: TEST_AUD })])).toBe(true);
  });
});

describe("sanitised identity text", () => {
  it("lone surrogates in issuer, subject, sessionRef or email are refused", async () => {
    const base = { issuer: "i", subject: "s", authTime: 1, sessionRef: "r" };
    for (const v of [
      { ...base, issuer: "i\uD800" },
      { ...base, subject: "s\uDFFF" },
      { ...base, sessionRef: "\uD800r" },
      { ...base, email: "a\uDC00@example.test" },
    ]) {
      const r = createIdentityRegistry({ "fake-b": { validate: validateFakeB, adapter: new MalformedIdentity(v) } });
      expect(await r(TENANT_B)!.verify(fakeBRequest(), TENANT_B)).toBeNull();
    }
  });

  it("well-formed astral characters are kept", async () => {
    const v = { issuer: "i", subject: "s\u{1F600}", authTime: 1, sessionRef: "r" };
    const r = createIdentityRegistry({ "fake-b": { validate: validateFakeB, adapter: new MalformedIdentity(v) } });
    expect((await r(TENANT_B)!.verify(fakeBRequest(), TENANT_B))?.subject).toBe("s\u{1F600}");
  });
});

describe("identity refusal reasons through the registry seam", () => {
  it("an adapter's reason for a refusal is readable from the request after the guarded verify", async () => {
    const req = accessRequest(null);
    expect(await identityFor(TENANT_A)!.verify(req, TENANT_A)).toBeNull();
    expect(identityRefusalOf(req)).toBe("no_token");
  });

  it("an adapter that throws, returns a malformed identity or is asked for another tenant → adapter_error", async () => {
    const throwing = createIdentityRegistry({ "fake-b": { validate: validateFakeB, adapter: new ThrowingIdentity() } });
    const malformed = createIdentityRegistry({ "fake-b": { validate: validateFakeB, adapter: new MalformedIdentity({ issuer: "x" }) } });
    const ok = createIdentityRegistry({ "fake-b": { validate: validateFakeB, adapter: new FakeB() } });
    const r1 = fakeBRequest();
    expect(await throwing(TENANT_B)!.verify(r1, TENANT_B)).toBeNull();
    expect(identityRefusalOf(r1)).toBe("adapter_error");
    const r2 = fakeBRequest();
    expect(await malformed(TENANT_B)!.verify(r2, TENANT_B)).toBeNull();
    expect(identityRefusalOf(r2)).toBe("adapter_error");
    const r3 = fakeBRequest();
    expect(await ok(TENANT_B)!.verify(r3, { ...TENANT_B, host: "approve-other.example.test" })).toBeNull();
    expect(identityRefusalOf(r3)).toBe("adapter_error");
  });

  it("an adapter that refuses without a reason leaves none; a verified request has none", async () => {
    const ok = createIdentityRegistry({ "fake-b": { validate: validateFakeB, adapter: new FakeB() } });
    const refused = new Request("https://approve-acme.example.test/");
    expect(await ok(TENANT_B)!.verify(refused, TENANT_B)).toBeNull();
    expect(identityRefusalOf(refused)).toBeUndefined();
    const fine = fakeBRequest();
    expect(await ok(TENANT_B)!.verify(fine, TENANT_B)).not.toBeNull();
    expect(identityRefusalOf(fine)).toBeUndefined();
  });

  it("only a fixed code can be noted; the first one stays", () => {
    const req = new Request("https://approve-acme.example.test/");
    noteIdentityRefusal(req, "token eyJ-secret" as never);
    expect(identityRefusalOf(req)).toBeUndefined();
    noteIdentityRefusal(req, "expired");
    noteIdentityRefusal(req, "no_key");
    expect(identityRefusalOf(req)).toBe("expired");
    expect([...IDENTITY_REFUSALS]).toEqual(["config", "no_token", "malformed", "no_key", "certs_unavailable", "bad_signature", "bad_claims", "expired", "adapter_error"]);
  });
});
