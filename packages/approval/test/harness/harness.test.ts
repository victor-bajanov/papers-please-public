// SPDX-License-Identifier: BUSL-1.1
import { env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";

describe("unit harness", () => {
  it("a HarnessDO gives runInDurableObject a SQLite storage", async () => {
    const stub = env.HARNESS_DO.get(env.HARNESS_DO.newUniqueId());
    const rows = await runInDurableObject(stub, (_instance, ctx) => {
      const sql = ctx.storage.sql;
      sql.exec("CREATE TABLE IF NOT EXISTS t (k TEXT PRIMARY KEY, v INTEGER NOT NULL)");
      ctx.storage.transactionSync(() => {
        sql.exec("INSERT INTO t (k, v) VALUES (?, ?)", "a", 1);
        sql.exec("INSERT INTO t (k, v) VALUES (?, ?)", "b", 2);
      });
      return sql.exec<{ k: string; v: number }>("SELECT k, v FROM t ORDER BY k").toArray();
    });
    expect(rows).toEqual([
      { k: "a", v: 1 },
      { k: "b", v: 2 },
    ]);
  });

  it("the harness carries the test configuration and test-only secrets", () => {
    expect(env.DEPLOYMENT_NAME).toBe("approvals-test");
    const tenants = JSON.parse(env.TENANTS) as Record<string, { host: string; identity: { kind: string; aud: string } }>;
    expect(Object.keys(tenants).sort()).toEqual(["acme", "beta"]);
    expect(tenants.acme?.host).toBe("approve-acme.example.test");
    expect(tenants.beta?.host).toBe("approve-beta.example.test");
    for (const t of Object.values(tenants)) {
      expect(t.identity.kind).toBe("access");
      expect(t.identity.aud).toMatch(/^[0-9a-f]{64}$/);
    }
    expect(Object.keys(JSON.parse(env.PROVIDERS) as object).sort()).toEqual(["beta-mail", "browser-test", "gmail-test", "xero-test"]);
    expect(JSON.parse(env.VERIFIERS)).toEqual({ "vault-test": { tenants: ["acme"] }, "vault-beta": { tenants: ["beta"] } });
    expect(atob(env.APPROVAL_STATE_KEY).length).toBe(32);
    const jwk = JSON.parse(env.VAPID_PRIVATE_KEY) as Record<string, string>;
    expect(Object.keys(jwk).sort()).toEqual(["crv", "d", "kty", "x", "y"]);
    expect(env.VAPID_PUBLIC_KEY).toMatch(/^B[A-Za-z0-9_-]{86}$/);
    expect(typeof env.SITE_RATE_LIMIT.limit).toBe("function");
  });

  it("the test VAPID private JWK matches the test VAPID public key", async () => {
    const jwk = JSON.parse(env.VAPID_PRIVATE_KEY) as JsonWebKey;
    const { d: _private, ...publicJwk } = jwk;
    const key = await crypto.subtle.importKey("jwk", publicJwk, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]);
    const raw = new Uint8Array((await crypto.subtle.exportKey("raw", key)) as ArrayBuffer);
    const b64 = btoa(String.fromCharCode(...raw)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    expect(b64).toBe(env.VAPID_PUBLIC_KEY);
    // and the private half is a usable signing key
    await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  });
});
