// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, expectTypeOf, it } from "vitest";
import { SECRET_NAMES, type Env } from "../src/env";

describe("env", () => {
  it("SECRET_NAMES are exactly the three secrets of section 2.2 (G3)", () => {
    expect([...SECRET_NAMES]).toEqual(["VAPID_PRIVATE_KEY", "APPROVAL_STATE_KEY", "APPROVALS_BOOTSTRAP_KEY"]);
  });

  it("Env carries the section 2.2 bindings, VERIFIERS included (P3-03)", () => {
    expectTypeOf<Env["USER_DO"]>().toMatchTypeOf<DurableObjectNamespace<undefined>>();
    expectTypeOf<Env["TENANT_DO"]>().toMatchTypeOf<DurableObjectNamespace<undefined>>();
    expectTypeOf<Env["SITE_RATE_LIMIT"]>().toEqualTypeOf<RateLimit>();
    expectTypeOf<Env["VAPID_PRIVATE_KEY"]>().toEqualTypeOf<string>();
    expectTypeOf<Env["APPROVAL_STATE_KEY"]>().toEqualTypeOf<string>();
    // the bootstrap key exists only while the operator script runs (Q15)
    expectTypeOf<Env["APPROVALS_BOOTSTRAP_KEY"]>().toEqualTypeOf<string | undefined>();
    expectTypeOf<Env["VAPID_PUBLIC_KEY"]>().toEqualTypeOf<string>();
    expectTypeOf<Env["VAPID_SUBJECT"]>().toEqualTypeOf<string>();
    expectTypeOf<Env["TENANTS"]>().toEqualTypeOf<string>();
    expectTypeOf<Env["PROVIDERS"]>().toEqualTypeOf<string>();
    expectTypeOf<Env["DEPLOYMENT_NAME"]>().toEqualTypeOf<string>();
    expectTypeOf<Env["ALLOW_PII_IN_LOGS"]>().toEqualTypeOf<string | undefined>();
    // retention of decided approvals, in days, as a decimal string (config/retention.ts)
    expectTypeOf<Env["APPROVAL_RETENTION_DAYS"]>().toEqualTypeOf<string>();
    // the vault Workers that may call GrantVerifierApi (Q28): a registry of names, not a secret
    expectTypeOf<Env["VERIFIERS"]>().toEqualTypeOf<string>();
    expect(SECRET_NAMES as readonly string[]).not.toContain("VERIFIERS");
    expectTypeOf<(typeof SECRET_NAMES)[number]>().toMatchTypeOf<keyof Env>();
  });

  it("Env carries DEVICE_SERVER_KEYS as an optional plain var, never a secret (P4B-03, D20, D45)", () => {
    // tenant → { serverKey, serverKeyId }: the release key's public point only (B10); absent reads as "{}" (D45)
    expectTypeOf<Env["DEVICE_SERVER_KEYS"]>().toEqualTypeOf<string | undefined>();
    expect(SECRET_NAMES as readonly string[]).not.toContain("DEVICE_SERVER_KEYS");
    expect([...SECRET_NAMES]).toEqual(["VAPID_PRIVATE_KEY", "APPROVAL_STATE_KEY", "APPROVALS_BOOTSTRAP_KEY"]);
  });
});
