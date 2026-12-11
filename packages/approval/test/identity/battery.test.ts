// SPDX-License-Identifier: BUSL-1.1
import type { TenantConfig } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { AccessIdentity } from "../../src/identity/access";
import { browserIdentityBattery, type BatteryFixtures } from "../../src/identity/battery";
import { FakeB, FixedIdentity, SwappingIdentity } from "./fake-adapters";
import {
  BETA_AUD,
  BETA_TEAM_DOMAIN,
  SESSION_CLAIM,
  TEST_AUD,
  TEST_NOW_SECONDS,
  TEST_TEAM_DOMAIN,
  accessRequest,
  certsResponder,
  mintAccessJwt,
} from "../support/access-jwt";

const ACME: TenantConfig = {
  tenant: "acme",
  host: "approve-acme.example.test",
  identity: { kind: "access", teamDomain: TEST_TEAM_DOMAIN, aud: TEST_AUD },
};
const BETA: TenantConfig = {
  tenant: "beta",
  host: "approve-beta.example.test",
  identity: { kind: "access", teamDomain: BETA_TEAM_DOMAIN, aud: BETA_AUD },
};

function issuerOf(t: TenantConfig) {
  return { iss: t.identity.teamDomain as string, aud: [t.identity.aud as string] };
}

const accessFixtures: BatteryFixtures = {
  tenant: ACME,
  otherTenant: BETA,
  async credential(tenant, subject, session) {
    return accessRequest(await mintAccessJwt({ ...issuerOf(tenant), sub: subject, [SESSION_CLAIM]: session }), tenant.host);
  },
  async invalid(tenant) {
    const base = issuerOf(tenant);
    return [
      ["expired", accessRequest(await mintAccessJwt({ ...base, exp: TEST_NOW_SECONDS - 3600 }), tenant.host)],
      ["not yet valid", accessRequest(await mintAccessJwt({ ...base, nbf: TEST_NOW_SECONDS + 3600 }), tenant.host)],
      ["unsigned", accessRequest(await mintAccessJwt(base, { alg: "none" }), tenant.host)],
      ["symmetric", accessRequest(await mintAccessJwt(base, { alg: "HS256" }), tenant.host)],
      ["no session", accessRequest(await mintAccessJwt(base, { omit: [SESSION_CLAIM] }), tenant.host)],
      ["garbage", accessRequest("x.y.z", tenant.host)],
    ];
  },
};

async function makeAccess() {
  const acme = await certsResponder(TEST_TEAM_DOMAIN);
  const beta = await certsResponder(BETA_TEAM_DOMAIN);
  const fetchCerts = (u: RequestInfo | URL, i?: RequestInit) =>
    String(u).startsWith(BETA_TEAM_DOMAIN) ? beta(u, i) : acme(u, i);
  return () => new AccessIdentity({ fetchCerts, now: () => TEST_NOW_SECONDS * 1000 });
}

const B_ACME: TenantConfig = { tenant: "acme", host: "approve-acme.example.test", identity: { kind: "fake-b", realm: "acme" } };
const B_BETA: TenantConfig = { tenant: "beta", host: "approve-beta.example.test", identity: { kind: "fake-b", realm: "beta" } };
const fakeFixtures: BatteryFixtures = {
  tenant: B_ACME,
  otherTenant: B_BETA,
  expectedSubject: (s) => s.toLowerCase().replace(/[^a-z0-9-]/g, "-"),
  async credential(tenant, subject, session) {
    const realm = tenant.identity.realm as string;
    const safe = (s: string) => s.toLowerCase().replace(/[^a-z0-9-]/g, "-");
    return new Request(`https://${tenant.host}/`, { headers: { "X-Fake-B": `${realm}:${safe(subject)}:${safe(session)}` } });
  },
  async invalid(tenant) {
    return [
      ["wrong realm", new Request(`https://${tenant.host}/`, { headers: { "X-Fake-B": "nowhere:alice:s" } })],
      ["malformed", new Request(`https://${tenant.host}/`, { headers: { "X-Fake-B": "!!" } })],
    ];
  },
};

describe("browserIdentityBattery", () => {
  it("the battery passes for AccessIdentity", async () => {
    const result = await browserIdentityBattery(await makeAccess(), accessFixtures);
    expect(result.failures).toEqual([]);
    expect(result.checks).toBeGreaterThanOrEqual(8);
  });

  it("the battery passes for a correct fake adapter of another kind", async () => {
    const result = await browserIdentityBattery(() => new FakeB(), fakeFixtures);
    expect(result.failures).toEqual([]);
  });

  it("the battery fails for a deliberately wrong adapter", async () => {
    const result = await browserIdentityBattery(() => new FixedIdentity("fake-b"), fakeFixtures);
    expect(result.failures.length).toBeGreaterThan(0);
    expect(result.failures.join("\n")).toMatch(/no credential/);
    expect(result.failures.join("\n")).toMatch(/another subject|other subject/);
  });

  it("the battery fails for an adapter that accepts everything for its subject but crosses tenants", async () => {
    class CrossTenant extends FakeB {
      override async verify(req: Request, tenant: TenantConfig) {
        return super.verify(req, { ...tenant, host: new URL(req.url).host, identity: { kind: "fake-b", realm: (req.headers.get("X-Fake-B") ?? "").split(":")[0] ?? "" } });
      }
    }
    const result = await browserIdentityBattery(() => new CrossTenant(), fakeFixtures);
    expect(result.failures.join("\n")).toMatch(/other tenant/);
  });

  it("the battery fails for an adapter whose challenge allows", async () => {
    class OpenChallenge extends FakeB {
      override challenge() {
        return new Response("welcome", { status: 200 });
      }
    }
    const result = await browserIdentityBattery(() => new OpenChallenge(), fakeFixtures);
    expect(result.failures.join("\n")).toMatch(/challenge/);
  });
  it("the battery fails for an adapter that swaps two users", async () => {
    const result = await browserIdentityBattery(() => new SwappingIdentity("battery-alice", "battery-bob"), fakeFixtures);
    expect(result.failures.join("\n")).toMatch(/yields X/);
  });

  it("the battery passes for AccessIdentity with two tenants on one team domain and different audiences", async () => {
    const sameTeam: TenantConfig = {
      tenant: "beta",
      host: "approve-beta.example.test",
      identity: { kind: "access", teamDomain: TEST_TEAM_DOMAIN, aud: BETA_AUD },
    };
    const result = await browserIdentityBattery(await makeAccess(), { ...accessFixtures, otherTenant: sameTeam });
    expect(result.failures).toEqual([]);
  });
});
