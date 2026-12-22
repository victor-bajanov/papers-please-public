// SPDX-License-Identifier: BUSL-1.1
/**
 * ProviderApi over real service bindings with `props` (Q6, §9.1). The first
 * test is the Q6 gate: if `props` did not reach the entrypoint, P1-13 stops.
 */
import { describe, expect, it, vi } from "vitest";
import { APPROVAL_CONTRACT, RELEASE_FEATURE, RELEASE_SET_FEATURE } from "@papers-please/contract";
import { call, callOk } from "./support";

describe("ProviderApi over a real service binding", () => {
  it("a stub caller's props reach ProviderApi: hello() answers through STUB_GMAIL", async () => {
    const hello = await callOk("STUB_GMAIL", "hello");
    expect(hello).toEqual({ contract: APPROVAL_CONTRACT, minContract: 1, features: [RELEASE_FEATURE, RELEASE_SET_FEATURE] });
  });

  it("props naming an unregistered deployment are refused as registry_mismatch", async () => {
    expect(await call("STUB_UNREGISTERED", "hello")).toEqual({ ok: false, error: "papers-please: registry_mismatch" });
  });

  it("props whose tenant disagrees with PROVIDERS are refused as registry_mismatch", async () => {
    expect(await call("STUB_MISMATCH", "hello")).toEqual({ ok: false, error: "papers-please: registry_mismatch" });
  });

  it("a refusal after the props check writes one fixed-field rpc.refused AUDIT line (review N3)", async () => {
    const lines: string[] = [];
    const spy = vi.spyOn(console, "log").mockImplementation((l: unknown) => void lines.push(String(l)));
    try {
      expect(await call("STUB_GMAIL", "requestApproval", { smuggled: "SECRET-arg" })).toEqual({ ok: false, error: "papers-please: invalid_request" });
    } finally {
      spy.mockRestore();
    }
    const refused = lines.filter((l) => l.includes('"rpc.refused"')).map((l) => JSON.parse(l.slice(6)) as Record<string, unknown>);
    expect(refused).toEqual([expect.objectContaining({ event: "rpc.refused", route: "requestApproval", code: "invalid_request" })]);
    expect(lines.join("\n")).not.toContain("SECRET");
  });

  it("props with an old contract are refused as contract_mismatch", async () => {
    expect(await call("STUB_OLDCONTRACT", "hello")).toEqual({ ok: false, error: "papers-please: contract_mismatch" });
  });
});
