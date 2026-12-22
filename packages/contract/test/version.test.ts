// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { APPROVAL_CONTRACT, VAULT_CONTRACT } from "../src/index";

const root = fileURLToPath(new URL("..", import.meta.url));
const pkg = JSON.parse(readFileSync(`${root}package.json`, "utf8")) as {
  version: string;
  license: string;
  dependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
};

/** §4.3 and Q11: 0.x is the pre-release line of contract 1; from 1.0.0 the major is the contract. */
export function majorMatchesContract(version: string, contract: number): boolean {
  const m = /^(\d+)\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.exec(version);
  if (!m) return false;
  const major = Number(m[1]);
  if (major === 0) return contract === 1;
  return major === contract;
}

describe("contract version", () => {
  it("APPROVAL_CONTRACT is 1", () => {
    expect(APPROVAL_CONTRACT).toBe(1);
  });

  it("package major is 0 while APPROVAL_CONTRACT is 1, otherwise equals it", () => {
    expect(majorMatchesContract(pkg.version, APPROVAL_CONTRACT)).toBe(true);
    // The rule itself.
    expect(majorMatchesContract("0.1.0", 1)).toBe(true);
    expect(majorMatchesContract("0.1.0", 2)).toBe(false);
    expect(majorMatchesContract("1.0.0", 1)).toBe(true);
    expect(majorMatchesContract("2.0.0", 1)).toBe(false);
    expect(majorMatchesContract("not-a-version", 1)).toBe(false);
  });

  it("package major is 0 while APPROVAL_CONTRACT is 1; VAULT_CONTRACT is 3 inside the 0.x line", () => {
    // §4.3 and Q26: the package major follows APPROVAL_CONTRACT. The vault release contract has its own
    // constant; it went to 2 before 0.2.0 was ever published, when verify gained the approver pin
    // (plan item 106, Mythos SP L1), so a pre-pin approvals build refuses a pinned vault. It went to 3 in 0.7.0
    // with GrantVerifierSignApi (ssh-agent plan SB21), so a vault that signs refuses an approvals build that cannot.
    expect(APPROVAL_CONTRACT).toBe(1);
    expect(VAULT_CONTRACT).toBe(3);
    expect(majorMatchesContract(pkg.version, APPROVAL_CONTRACT)).toBe(true);
    expect(pkg.version.startsWith("0.")).toBe(true);
  });

  it("the package version is 0.8.1", () => {
    // Phase 4b D6: the pp encodings and GrantVerifierApi.verifyDeviceRelease were an additive 0.x minor over 0.2.0 (0.3.0).
    // Vault-backend VB-23: GrantVerifierApi.checkDeviceRequest is an additive 0.x minor over the published 0.3.0; VAULT_CONTRACT stays 2.
    // Approval redesign card A: the item-group grammar and GrantVerifierApi.noteEntryLabels are an additive 0.x minor over 0.4.0
    // (unpublished); VAULT_CONTRACT stays 2 and APPROVAL_CONTRACT stays 1.
    // 0.5.1: the package README only (the first version published through the public repo's workflow).
    // 0.6.0 (papers-please #70): site release sets (release-set.ts, ConsumerApi.releaseSet, GrantVerifierApi.verifySiteRelease)
    // and the too_many_live_hosts refusal are an additive 0.x minor; VAULT_CONTRACT stays 2 and APPROVAL_CONTRACT stays 1.
    // 0.7.0 (ssh-agent plan SB6, SB21): the SSH codecs and the sign request (src/ssh), the two sign targets, and
    // GrantVerifierSignApi; VAULT_CONTRACT goes to 3 and APPROVAL_CONTRACT stays 1.
    // 0.8.0 (script-review plan SR-D3): DeviceApi revision 3 — the binding's intent and its digest trailer, the approvals
    // body's review member, script provider v2 and APPROVALS_REQUEST_MAX; DEVICE_CONTRACT goes to 3, VAULT_CONTRACT stays 3
    // and APPROVAL_CONTRACT stays 1.
    // 0.8.1: the package README only; every contract version is unchanged.
    expect(pkg.version).toBe("0.8.1");
  });

  it("the package has no runtime dependencies", () => {
    expect(pkg.dependencies ?? {}).toEqual({});
    expect(pkg.peerDependencies ?? {}).toEqual({});
    expect(pkg.optionalDependencies ?? {}).toEqual({});
  });

  it("licence is Apache-2.0 and the LICENSE file is Apache", () => {
    expect(pkg.license).toBe("Apache-2.0");
    const text = readFileSync(`${root}LICENSE`, "utf8");
    expect(text).toMatch(/Apache License\s+Version 2\.0, January 2004/);
    expect(text).not.toMatch(/Business Source License/);
  });
});
