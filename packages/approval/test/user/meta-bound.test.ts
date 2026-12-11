// SPDX-License-Identifier: BUSL-1.1
// Reading the recorded binding back (`boundWho`, `boundTenant`; review N4), used by the objects' alarms.
import { describe, expect, it } from "vitest";
import { bindTenant, bindWho, boundTenant, boundWho } from "../../src/user/meta";
import { inTenantDo } from "../tenant/support";
import { inUserDo, newHarnessStub, TEST_WHO } from "./support";

describe("boundWho / boundTenant", () => {
  it("are null for an object never bound (no table yet), and do not create one", async () => {
    const stub = newHarnessStub();
    await inUserDo((s) => {
      expect(boundWho(s.storage)).toBeNull();
      expect(boundTenant(s.storage)).toBeNull();
      expect(s.storage.sql.exec("SELECT name FROM sqlite_master WHERE name = 'object_binding'").toArray()).toEqual([]);
    }, { stub });
  });

  it("read back what bindWho recorded, and nothing for the other kind", async () => {
    const stub = newHarnessStub();
    await inUserDo((s) => {
      bindWho(s);
      expect(boundWho(s.storage)).toEqual({ tenant: TEST_WHO.tenant, userId: TEST_WHO.userId });
      expect(boundTenant(s.storage)).toBeNull();
    }, { stub });
  });

  it("read back what bindTenant recorded", async () => {
    await inTenantDo((s) => {
      bindTenant(s);
      expect(boundTenant(s.storage)).toBe("acme");
      expect(boundWho(s.storage)).toBeNull();
    }, { tenant: "acme" });
  });

  it("are null for a malformed recorded value", async () => {
    const stub = newHarnessStub();
    await inUserDo((s) => {
      bindWho(s);
      s.storage.sql.exec("UPDATE object_binding SET v = 'not json' WHERE k = 'bound.who'");
      expect(boundWho(s.storage)).toBeNull();
      s.storage.sql.exec("UPDATE object_binding SET v = ? WHERE k = 'bound.who'", JSON.stringify(["ACME", "x"]));
      expect(boundWho(s.storage)).toBeNull();
    }, { stub });
  });
});
