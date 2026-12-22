// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { exclusionOf, PRE_EXCLUSIONS, rowExclusionOf, type ExclusionFacts } from "../../src/standing/exclusion";
import { DEFAULT_STANDING_POLICY, type StandingPolicy } from "../../src/tenant/policy";

const DAY = 86_400_000;
const T0 = Date.UTC(2026, 11, 8, 10, 0, 0);

function policy(o: Partial<StandingPolicy> = {}): StandingPolicy {
  return { ...DEFAULT_STANDING_POLICY, enabled: true, minAssurance: "tpm", neverEntries: ["prod-root"], ...o };
}

function device(o: Partial<ExclusionFacts> = {}): ExclusionFacts {
  return { callerKind: "device", alwaysAsk: false, assurance: "tpm", entryRefs: ["cf-token"], ...o } as ExclusionFacts;
}

function provider(o: Partial<ExclusionFacts> = {}): ExclusionFacts {
  return { callerKind: "provider", alwaysAsk: false, entryRefs: [], ...o } as ExclusionFacts;
}

describe("exclusionOf (request level, S10)", () => {
  it("each S10 reason is returned for its case and null otherwise", () => {
    expect(exclusionOf(policy(), device())).toBeNull();
    expect(exclusionOf(policy(), provider())).toBeNull();
    expect(exclusionOf(policy(), provider({ entryRefs: ["cf-token"] }))).toBeNull();

    // disabled (S11): the default policy, and anything but exactly true
    expect(exclusionOf(DEFAULT_STANDING_POLICY, device())).toBe("disabled");
    for (const enabled of [false, "true", 1, undefined, null]) {
      expect(exclusionOf(policy({ enabled: enabled as boolean }), device()), String(enabled)).toBe("disabled");
    }

    // alwaysAsk (SA-R21): excluded unless exactly false
    for (const alwaysAsk of [true, undefined, "false", 0, null, "", {}]) {
      expect(exclusionOf(policy(), device({ alwaysAsk })), String(alwaysAsk)).toBe("alwaysAsk");
      expect(exclusionOf(policy(), provider({ alwaysAsk })), String(alwaysAsk)).toBe("alwaysAsk");
    }
    const noField = { callerKind: "device", assurance: "tpm", entryRefs: ["cf-token"] } as unknown as ExclusionFacts;
    expect(exclusionOf(policy(), noField)).toBe("alwaysAsk");

    // neverEntries: any device entry ref, or the provider release ref
    expect(exclusionOf(policy(), device({ entryRefs: ["cf-token", "prod-root"] }))).toBe("neverEntries");
    expect(exclusionOf(policy(), provider({ entryRefs: ["prod-root"] }))).toBe("neverEntries");
    // exact comparison only
    expect(exclusionOf(policy(), device({ entryRefs: ["prod-root2", "Prod-root"] }))).toBeNull();

    // minAssurance (devices): below the policy's minimum
    expect(exclusionOf(policy({ minAssurance: "enclave-app-bound" }), device({ assurance: "tpm" }))).toBe("minAssurance");
    expect(exclusionOf(policy({ minAssurance: "tpm" }), device({ assurance: "software" }))).toBe("minAssurance");
    expect(exclusionOf(policy({ minAssurance: "tpm" }), device({ assurance: "enclave-app-bound" }))).toBeNull();
    // providers have no assurance: not applicable
    expect(exclusionOf(policy({ minAssurance: "enclave-app-bound" }), provider())).toBeNull();

    // the order: disabled, alwaysAsk, neverEntries, minAssurance
    const all = device({ alwaysAsk: true, entryRefs: ["prod-root"], assurance: "software" });
    expect(exclusionOf(policy({ enabled: false }), all)).toBe("disabled");
    expect(exclusionOf(policy(), all)).toBe("alwaysAsk");
    expect(exclusionOf(policy(), { ...all, alwaysAsk: false })).toBe("neverEntries");
    expect(exclusionOf(policy(), { ...all, alwaysAsk: false, entryRefs: [] })).toBe("minAssurance");
  });

  it("an unknown assurance is excluded", () => {
    for (const assurance of ["Software", "hsm", "", undefined, null, 2, ["tpm"]]) {
      expect(exclusionOf(policy({ minAssurance: "software" }), device({ assurance })), String(assurance)).toBe("minAssurance");
    }
    // an unknown minimum in the policy excludes too
    expect(exclusionOf(policy({ minAssurance: "hsm" as "tpm" }), device({ assurance: "enclave-app-bound" }))).toBe("minAssurance");
  });

  it("a malformed policy or request is unavailable, never null (SA1)", () => {
    for (const p of [null, undefined, "policy", 1, []]) {
      expect(exclusionOf(p as unknown as StandingPolicy, device()), String(p)).toBe("unavailable");
    }
    for (const neverEntries of [null, undefined, "prod-root", [1], [null]]) {
      expect(exclusionOf(policy({ neverEntries: neverEntries as unknown as string[] }), device()), String(neverEntries)).toBe("unavailable");
    }
    for (const f of [null, undefined, "x", { ...device(), callerKind: "robot" }, { ...device(), entryRefs: "cf-token" }, { ...device(), entryRefs: [1] }, { ...device(), entryRefs: undefined }]) {
      expect(exclusionOf(policy(), f as unknown as ExclusionFacts), JSON.stringify(f)).toBe("unavailable");
    }
    // a throwing accessor is unavailable, not a throw
    const trap = new Proxy(device(), {
      get() {
        throw new Error("boom");
      },
    });
    expect(exclusionOf(policy(), trap)).toBe("unavailable");
  });

  it("reads each member once (an accessor cannot answer differently on a second read)", () => {
    let reads = 0;
    const f = {
      callerKind: "device",
      get alwaysAsk() {
        reads++;
        return reads === 1 ? true : false;
      },
      assurance: "tpm",
      entryRefs: [],
    } as unknown as ExclusionFacts;
    expect(exclusionOf(policy(), f)).toBe("alwaysAsk");
    expect(reads).toBe(1);
  });
});

describe("exclusionOf: sign requests (SB20)", () => {
  function sign(o: Partial<ExclusionFacts> = {}): ExclusionFacts {
    return { callerKind: "sign", alwaysAsk: false, assurance: "tpm", entryRefs: ["ssh-deploy"], ...o } as ExclusionFacts;
  }

  it("a sign request is excluded as a device request is: disabled, alwaysAsk, neverEntries, then standing.minAssurance", () => {
    expect(exclusionOf(policy(), sign())).toBeNull();
    expect(exclusionOf(DEFAULT_STANDING_POLICY, sign())).toBe("disabled");
    expect(exclusionOf(policy(), sign({ alwaysAsk: true }))).toBe("alwaysAsk");
    expect(exclusionOf(policy({ neverEntries: ["ssh-deploy"] }), sign())).toBe("neverEntries");
    // the device's assurance is read and must meet standing.minAssurance (sign.minAssurance is the caller's, SB20)
    expect(exclusionOf(policy({ minAssurance: "enclave-app-bound" }), sign({ assurance: "tpm" }))).toBe("minAssurance");
    expect(exclusionOf(policy({ minAssurance: "tpm" }), sign({ assurance: "enclave-app-bound" }))).toBeNull();
    for (const assurance of [undefined, null, "hsm"]) expect(exclusionOf(policy({ minAssurance: "software" }), sign({ assurance }))).toBe("minAssurance");
    // the order holds
    const all = sign({ alwaysAsk: true, entryRefs: ["prod-root"], assurance: "software" });
    expect(exclusionOf(policy(), all)).toBe("alwaysAsk");
    expect(exclusionOf(policy(), { ...all, alwaysAsk: false })).toBe("neverEntries");
    expect(exclusionOf(policy(), { ...all, alwaysAsk: false, entryRefs: [] })).toBe("minAssurance");
  });
});

describe("PRE_EXCLUSIONS (request level, computed by E)", () => {
  it("PRE_EXCLUSIONS is approverStale, credentialChange", () => {
    // SR5: a site release set is matched by its releases, no longer pre-excluded
    expect(PRE_EXCLUSIONS).toEqual(["approverStale", "credentialChange"]);
    expect(Object.isFrozen(PRE_EXCLUSIONS)).toBe(true);
  });
});

describe("rowExclusionOf (row level)", () => {
  it("maxDays: a row whose life runs past createdAt + the current maxDays is excluded", () => {
    expect(rowExclusionOf(policy({ maxDays: 7 }), { createdAt: T0, notAfter: T0 + 7 * DAY })).toBeNull();
    expect(rowExclusionOf(policy({ maxDays: 7 }), { createdAt: T0, notAfter: T0 + 7 * DAY + 1 })).toBe("maxDays");
    expect(rowExclusionOf(policy({ maxDays: 1 }), { createdAt: T0, notAfter: T0 + 30 * DAY })).toBe("maxDays");
    expect(rowExclusionOf(policy({ maxDays: 90 }), { createdAt: T0, notAfter: T0 + 30 * DAY })).toBeNull();
  });

  it("is unavailable for a bad ceiling or row (SA1)", () => {
    for (const maxDays of [0, 91, 1.5, Number.NaN, Number.POSITIVE_INFINITY, "7", null]) {
      expect(rowExclusionOf(policy({ maxDays: maxDays as number }), { createdAt: T0, notAfter: T0 + DAY }), String(maxDays)).toBe("unavailable");
    }
    for (const row of [
      null,
      { createdAt: T0 },
      { createdAt: Number.NaN, notAfter: T0 },
      { createdAt: T0, notAfter: Number.POSITIVE_INFINITY },
      { createdAt: "0", notAfter: T0 },
      { createdAt: T0, notAfter: T0 - 1 },
      { createdAt: -1, notAfter: T0 },
    ]) {
      expect(rowExclusionOf(policy(), row as unknown as { createdAt: number; notAfter: number }), JSON.stringify(row)).toBe("unavailable");
    }
    expect(rowExclusionOf(null as unknown as StandingPolicy, { createdAt: T0, notAfter: T0 + DAY })).toBe("unavailable");
  });
});
