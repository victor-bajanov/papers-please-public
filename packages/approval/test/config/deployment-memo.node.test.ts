// SPDX-License-Identifier: BUSL-1.1
/** Simplify A9d: `deploymentConfigOk` is memoised per isolate on the raw config values, with the default scope check only. */
import { beforeEach, describe, expect, it, vi } from "vitest";

const calls = vi.hoisted(() => ({ n: 0 }));
vi.mock("../../src/identity/registry", async (orig) => {
  const real = await orig<typeof import("../../src/identity/registry")>();
  return {
    ...real,
    identityConfigsDistinct: (...a: Parameters<typeof real.identityConfigsDistinct>) => {
      calls.n++;
      return real.identityConfigsDistinct(...a);
    },
  };
});

const { deploymentConfigOk } = await import("../../src/config/deployment");

const ACCESS = { kind: "access", teamDomain: "https://t.example.test", aud: "a".repeat(64) };
const ENV = {
  TENANTS: JSON.stringify({ acme: { host: "a.example.test", identity: ACCESS } }),
  PROVIDERS: JSON.stringify({ "gmail-test": { tenant: "acme", provider: "gmail" } }),
  VERIFIERS: "{}",
  APPROVAL_RETENTION_DAYS: "90",
  DEVICE_SERVER_KEYS: "{}",
};

/** The release-signature.json test server key (TEST KEY, never enrol). */
const KEY = {
  serverKey: "BLNJ84hBEzCujD1EcxWDuaYFKxNxQwHbFxOS3itx-C9hGqIcM-HDuu5Fg1vzHmHQ2Pa2uXdId9T1_g7gtg_zSLY",
  serverKeyId: "pps_PxDiCqUOOjoNgfsTI7ypO6QhPDWUk5Pt2EiOhWUUOmY",
};

beforeEach(() => {
  calls.n = 0;
});

describe("deploymentConfigOk memo (simplify A9d)", () => {
  it("the same raw values are checked once per isolate; a changed value is checked again", () => {
    expect(deploymentConfigOk({ ...ENV })).toBe(true);
    expect(deploymentConfigOk({ ...ENV })).toBe(true);
    expect(calls.n).toBe(1);
    expect(deploymentConfigOk({ ...ENV, APPROVAL_RETENTION_DAYS: "91" })).toBe(true);
    expect(calls.n).toBe(2);
    expect(deploymentConfigOk({ ...ENV, VERIFIERS: "{" })).toBe(false);
    expect(deploymentConfigOk({ ...ENV, VERIFIERS: "{" })).toBe(false);
    expect(deploymentConfigOk({ ...ENV })).toBe(true);
    expect(calls.n).toBe(3);
  });

  it("a caller-supplied scope check is never memoised", () => {
    const distinct = vi.fn(() => true);
    expect(deploymentConfigOk({ ...ENV }, distinct)).toBe(true);
    expect(deploymentConfigOk({ ...ENV }, distinct)).toBe(true);
    expect(distinct).toHaveBeenCalledTimes(2);
    expect(deploymentConfigOk({ ...ENV }, () => false)).toBe(false);
  });
});

describe("deploymentConfigOk and DEVICE_SERVER_KEYS (P4B-03, D22)", () => {
  it("a malformed DEVICE_SERVER_KEYS stops the gate; '{}' passes", () => {
    expect(deploymentConfigOk({ ...ENV, DEVICE_SERVER_KEYS: "{}" })).toBe(true);
    expect(deploymentConfigOk({ ...ENV, DEVICE_SERVER_KEYS: JSON.stringify({ acme: KEY }) })).toBe(true);
    const bad = [
      "{",
      "",
      "[]",
      "null",
      JSON.stringify({ gamma: KEY }),
      JSON.stringify({ acme: { ...KEY, serverKeyId: "pps_4bHkGbxKVc5jOVV7ScUsDo2j-x_niqQYxLqPNDm4OTg" } }),
      JSON.stringify({ acme: { ...KEY, serverKey: KEY.serverKey.slice(0, -2) + "tg" } }),
      JSON.stringify({ acme: { ...KEY, extra: 1 } }),
      `{"acme":${JSON.stringify(KEY)},"acme":${JSON.stringify(KEY)}}`,
    ];
    for (const DEVICE_SERVER_KEYS of bad) expect(deploymentConfigOk({ ...ENV, DEVICE_SERVER_KEYS }), DEVICE_SERVER_KEYS).toBe(false);
    // present but empty, blank, or not a string: stops the gate
    for (const DEVICE_SERVER_KEYS of ["", " ", "\t", null, 0, {}]) {
      expect(deploymentConfigOk({ ...ENV, DEVICE_SERVER_KEYS: DEVICE_SERVER_KEYS as unknown as string }), JSON.stringify(DEVICE_SERVER_KEYS)).toBe(false);
    }
  });

  it("an absent DEVICE_SERVER_KEYS passes the gate as '{}' (D45)", () => {
    const { DEVICE_SERVER_KEYS: _absent, ...without } = ENV;
    expect(deploymentConfigOk(without)).toBe(true);
    expect(deploymentConfigOk({ ...without, DEVICE_SERVER_KEYS: undefined } as typeof without)).toBe(true);
    // the rest of the config is still checked
    expect(deploymentConfigOk({ ...without, VERIFIERS: "{" })).toBe(false);
    // the memo follows the raw value
    expect(deploymentConfigOk({ ...ENV })).toBe(true);
  });
});
