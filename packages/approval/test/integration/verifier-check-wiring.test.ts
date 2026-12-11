// SPDX-License-Identifier: BUSL-1.1
/**
 * Vault-backend VB-23 (review finding 3): the entrypoint's `checkDeviceRequest`
 * builds its logic over ports that hold no user object port. The logic module
 * is wrapped so the test sees the deps the entrypoint hands it; wiring the
 * method with the full `depsOf(env)` fails here.
 */
import { createExecutionContext, env } from "cloudflare:test";
import { describe, expect, it, vi } from "vitest";
import { ACME_HOST } from "./support";

const seen = vi.hoisted(() => ({ deps: [] as object[] }));

vi.mock("../../src/rpc/verifier-logic", async (importOriginal) => {
  const m = await importOriginal<typeof import("../../src/rpc/verifier-logic")>();
  return {
    ...m,
    createDeviceRequestCheck: (props: unknown, deps: Parameters<typeof m.createDeviceRequestCheck>[1]) => {
      seen.deps.push(deps);
      return m.createDeviceRequestCheck(props, deps);
    },
  };
});

const { GrantVerifierApi } = await import("../../src/rpc/verifier-api");

describe("GrantVerifierApi.checkDeviceRequest wiring (VB-23)", () => {
  it("the entrypoint gives the pre-check's logic the device tenant port and no user object port", async () => {
    const api = new GrantVerifierApi(createExecutionContext() as never, env as never);
    (api as unknown as { ctx: { props: unknown } }).ctx.props = { contract: 2, deployment: "vault-test" };
    const unsigned = { host: ACME_HOST, method: "POST", rawPath: "/device/v1/release", query: "", body: "e30", clientAddress: "192.0.2.80" };
    // the call reached the signature step through the wrapped logic
    expect(await api.checkDeviceRequest(unsigned)).toStrictEqual({ ok: false, http: 401, reason: "invalid_signature" });
    expect(seen.deps).toHaveLength(1);
    expect(Object.keys(seen.deps[0]!).sort()).toEqual(["deviceTenantDo", "env", "now"]);
  });
});
