// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { bindTenant, bindWho } from "../../src/user/meta";
import { isRefusal } from "../../src/util/errors";
import { newUserId } from "../../src/util/ids";
import { inTenantDo } from "../tenant/support";
import { inUserDo, newHarnessStub, TEST_WHO } from "./support";

function refusalCode(fn: () => unknown): string {
  try {
    fn();
  } catch (e) {
    if (isRefusal(e)) return e.message;
    throw e;
  }
  return "no error";
}

describe("object binding (Q18)", () => {
  it("first call binds who; a call naming another userId throws wrong_object", async () => {
    const stub = newHarnessStub();
    await inUserDo((s) => bindWho(s), { stub });
    await inUserDo((s) => bindWho(s), { stub }); // same who again: fine
    const other = { tenant: TEST_WHO.tenant, userId: newUserId() };
    await inUserDo((s) => expect(refusalCode(() => bindWho(s))).toBe("papers-please: wrong_object"), { stub, who: other });
    // and the original binding still holds
    await inUserDo((s) => bindWho(s), { stub });
  });

  it("a call naming another tenant for the same userId throws wrong_object", async () => {
    const stub = newHarnessStub();
    await inUserDo((s) => bindWho(s), { stub });
    await inUserDo(
      (s) => expect(refusalCode(() => bindWho(s))).toBe("papers-please: wrong_object"),
      { stub, who: { tenant: "beta", userId: TEST_WHO.userId } },
    );
  });

  it("two objects bind independently", async () => {
    const a = newHarnessStub();
    const b = newHarnessStub();
    const other = { tenant: "beta", userId: newUserId() };
    await inUserDo((s) => bindWho(s), { stub: a });
    await inUserDo((s) => bindWho(s), { stub: b, who: other });
    await inUserDo((s) => bindWho(s), { stub: b, who: other });
  });

  it("an invalid who is invalid_request and binds nothing", async () => {
    const stub = newHarnessStub();
    for (const who of [
      { tenant: "a:b", userId: TEST_WHO.userId },
      { tenant: "ACME", userId: TEST_WHO.userId },
      { tenant: "", userId: TEST_WHO.userId },
      { tenant: "acme", userId: "short" },
      { tenant: "acme", userId: "AAAAAAAAAAAAAAAAAAAA:A" },
    ]) {
      await inUserDo((s) => expect(refusalCode(() => bindWho(s))).toBe("papers-please: invalid_request"), { stub, who });
    }
    // still unbound: the first valid who wins
    const first = { tenant: "beta", userId: newUserId() };
    await inUserDo((s) => bindWho(s), { stub, who: first });
    await inUserDo((s) => expect(refusalCode(() => bindWho(s))).toBe("papers-please: wrong_object"), { stub });
  });

  it("first call binds the tenant; a call naming another tenant throws wrong_object", async () => {
    const stub = newHarnessStub();
    await inTenantDo((s) => bindTenant(s), { stub });
    await inTenantDo((s) => bindTenant(s), { stub });
    await inTenantDo((s) => expect(refusalCode(() => bindTenant(s))).toBe("papers-please: wrong_object"), {
      stub,
      tenant: "beta",
    });
    await inTenantDo((s) => expect(refusalCode(() => bindTenant(s))).toBe("papers-please: invalid_request"), {
      stub,
      tenant: "t:acme",
    });
  });

  it("the binding lives in its own object_binding table, unaffected by another module's meta table", async () => {
    const stub = newHarnessStub();
    await inUserDo(
      (s) => {
        s.storage.sql.exec("CREATE TABLE meta (k TEXT PRIMARY KEY, v INTEGER, extra TEXT NOT NULL)");
        bindWho(s);
        const tables = s.storage.sql
          .exec<{ name: string }>("SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('meta', 'object_binding')")
          .toArray()
          .map((r) => r.name)
          .sort();
        expect(tables).toEqual(["meta", "object_binding"]);
        expect(s.storage.sql.exec("SELECT count(*) AS n FROM meta").one().n).toBe(0);
      },
      { stub },
    );
    await inUserDo((s) => expect(refusalCode(() => bindWho(s))).toBe("papers-please: wrong_object"), {
      stub,
      who: { tenant: "beta", userId: TEST_WHO.userId },
    });
  });

  it("an object bound as a user refuses a tenant binding, and the reverse", async () => {
    const u = newHarnessStub();
    await inUserDo((s) => bindWho(s), { stub: u });
    await inTenantDo((s) => expect(refusalCode(() => bindTenant(s))).toBe("papers-please: wrong_object"), { stub: u });
    const t = newHarnessStub();
    await inTenantDo((s) => bindTenant(s), { stub: t });
    await inUserDo((s) => expect(refusalCode(() => bindWho(s))).toBe("papers-please: wrong_object"), { stub: t });
  });
});
