// SPDX-License-Identifier: BUSL-1.1
/** `runAudited` (simplify A7): the entrypoints' shared `rpc.refused` wrapper. */
import { afterEach, describe, expect, it, vi } from "vitest";
import { runAudited } from "../../src/rpc/run-audited";
import { isRefusal, refusal } from "../../src/util/errors";

const ENV = { DEPLOYMENT_NAME: "approvals-test", ALLOW_PII_IN_LOGS: "false" };

function capture(): { lines: () => Record<string, unknown>[] } {
  const spy = vi.spyOn(console, "log").mockImplementation(() => {});
  return { lines: () => spy.mock.calls.map((c) => JSON.parse(String(c[0]).slice(6)) as Record<string, unknown>) };
}

afterEach(() => vi.restoreAllMocks());

describe("runAudited", () => {
  it("returns the result and writes nothing on success", async () => {
    const log = capture();
    expect(await runAudited(ENV, "hello", async () => 42, "original")).toBe(42);
    expect(log.lines()).toEqual([]);
  });

  it("a refusal writes one rpc.refused line with the route and code; 'original' rethrows the same error", async () => {
    const log = capture();
    const e = refusal("invalid_request");
    const got = await runAudited(ENV, "requestApproval", () => Promise.reject(e), "original").catch((x: unknown) => x);
    expect(got).toBe(e);
    expect(log.lines()).toEqual([expect.objectContaining({ event: "rpc.refused", route: "requestApproval", code: "invalid_request" })]);
  });

  it("'fresh' rethrows a new refusal of the same code", async () => {
    capture();
    const e = refusal("wrong_object");
    const got = await runAudited(ENV, "verifyForRelease", () => Promise.reject(e), "fresh").catch((x: unknown) => x);
    expect(got).not.toBe(e);
    expect(isRefusal(got, "wrong_object")).toBe(true);
  });

  it("any other throw is unavailable, audited as such, with no detail", async () => {
    for (const mode of ["original", "fresh"] as const) {
      const log = capture();
      const got = await runAudited(ENV, "getApproval", () => Promise.reject(new Error("secret detail")), mode).catch((x: unknown) => x);
      expect(isRefusal(got, "unavailable")).toBe(true);
      expect(log.lines()).toEqual([expect.objectContaining({ event: "rpc.refused", route: "getApproval", code: "unavailable" })]);
      expect(JSON.stringify(log.lines())).not.toContain("secret");
      vi.restoreAllMocks();
    }
  });

  it("registry and contract mismatches were already audited: no line, still rethrown", async () => {
    const log = capture();
    for (const code of ["registry_mismatch", "contract_mismatch"] as const) {
      const got = await runAudited(ENV, "hello", () => Promise.reject(refusal(code)), "original").catch((x: unknown) => x);
      expect(isRefusal(got, code)).toBe(true);
    }
    expect(log.lines()).toEqual([]);
  });
});
