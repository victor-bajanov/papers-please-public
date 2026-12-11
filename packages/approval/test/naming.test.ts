// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import type { Env } from "../src/env";
import { isTenantSlug, tenantStub, userStub } from "../src/naming";
import { newUserId } from "../src/util/ids";

/** A namespace double that records the names it is asked for. */
function spyNamespace(): { ns: DurableObjectNamespace; names: string[] } {
  const names: string[] = [];
  const ns = {
    idFromName(name: string) {
      names.push(name);
      return { name } as unknown as DurableObjectId;
    },
    get(id: DurableObjectId) {
      return { stubFor: (id as unknown as { name: string }).name } as unknown as DurableObjectStub;
    },
  } as unknown as DurableObjectNamespace;
  return { ns, names };
}

function spyEnv() {
  const user = spyNamespace();
  const tenant = spyNamespace();
  const env = { USER_DO: user.ns, TENANT_DO: tenant.ns } as Pick<Env, "USER_DO" | "TENANT_DO">;
  return { env, userNames: user.names, tenantNames: tenant.names };
}

describe("naming", () => {
  it("userStub and tenantStub produce u:/t: names", () => {
    const { env, userNames, tenantNames } = spyEnv();
    const userId = newUserId();
    const u = userStub(env, "acme", userId) as unknown as { stubFor: string };
    const t = tenantStub(env, "acme-2") as unknown as { stubFor: string };
    expect(userNames).toEqual([`u:acme:${userId}`]);
    expect(tenantNames).toEqual(["t:acme-2"]);
    expect(u.stubFor).toBe(`u:acme:${userId}`);
    expect(t.stubFor).toBe("t:acme-2");
  });

  it("tenant 'a:b', 'A', '' and userId with '/' or ':' or wrong length throw before idFromName is called", () => {
    const { env, userNames, tenantNames } = spyEnv();
    const good = newUserId();
    const badTenants: unknown[] = ["a:b", "A", "", "a/b", "-a", "a".repeat(32), " acme", "acme\n", undefined, 7];
    for (const t of badTenants) {
      expect(() => tenantStub(env, t as string), String(t)).toThrow("papers-please: invalid_request");
      expect(() => userStub(env, t as string, good), String(t)).toThrow("papers-please: invalid_request");
    }
    const badUsers: unknown[] = [
      "a".repeat(21) + "/",
      "a".repeat(21) + ":",
      "a".repeat(21),
      "a".repeat(23),
      "",
      "a".repeat(21) + "=",
      undefined,
      null,
    ];
    for (const u of badUsers) {
      expect(() => userStub(env, "acme", u as string), String(u)).toThrow("papers-please: invalid_request");
    }
    expect(userNames).toEqual([]);
    expect(tenantNames).toEqual([]);
  });

  it("isTenantSlug follows section 3.4", () => {
    for (const ok of ["a", "acme", "your-tenant-dev", "0x", "a".repeat(31)]) expect(isTenantSlug(ok), ok).toBe(true);
    for (const bad of ["", "-a", "A", "a_b", "a.b", "a".repeat(32), "a:b"]) expect(isTenantSlug(bad), bad).toBe(false);
  });
});
