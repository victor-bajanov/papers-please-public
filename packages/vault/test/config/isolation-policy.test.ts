// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { adapterIsolationAllowed, parseIsolationPolicy } from "../../src/config/isolation-policy";

describe("config/isolation-policy (Q31)", () => {
  it("parses tenant to { allowAdapterEnforcedIsolation }", () => {
    const p = parseIsolationPolicy(JSON.stringify({ acme: { allowAdapterEnforcedIsolation: true }, beta: { allowAdapterEnforcedIsolation: false } }));
    expect(p).not.toBeNull();
    expect(adapterIsolationAllowed(p!, "acme")).toBe(true);
    expect(adapterIsolationAllowed(p!, "beta")).toBe(false);
  });

  it("an absent tenant means false", () => {
    const p = parseIsolationPolicy("{}")!;
    expect(adapterIsolationAllowed(p, "acme")).toBe(false);
    expect(adapterIsolationAllowed(p, "__proto__")).toBe(false);
    expect(adapterIsolationAllowed(p, "constructor")).toBe(false);
  });

  it("a duplicate key at any level invalidates the whole policy (L2)", () => {
    expect(parseIsolationPolicy('{"acme":{"allowAdapterEnforcedIsolation":false},"acme":{"allowAdapterEnforcedIsolation":true}}')).toBeNull();
    expect(parseIsolationPolicy('{"acme":{"allowAdapterEnforcedIsolation":false,"allowAdapterEnforcedIsolation":true}}')).toBeNull();
    expect(parseIsolationPolicy('{"acme":{"allowAdapterEnforcedIsolation":true},"beta":{"allowAdapterEnforcedIsolation":true}}')).not.toBeNull();
  });

  it("a lone surrogate anywhere invalidates the whole policy, as before Q10 (the tenant and key rules already refuse it)", () => {
    const raw = String.fromCharCode(0xd800);
    for (const text of [
      '{"\\ud800":{"allowAdapterEnforcedIsolation":true}}',
      '{"acme' + raw + '":{"allowAdapterEnforcedIsolation":true}}',
      '{"acme":{"\\udc00":true}}',
      '{"acme":{"allowAdapterEnforcedIsolation' + raw + '":true}}',
    ]) {
      expect(parseIsolationPolicy(text), JSON.stringify(text)).toBeNull();
    }
    expect(parseIsolationPolicy('{"acme":{"allowAdapterEnforcedIsolation":true}}')).not.toBeNull();
  });

  it("anything malformed invalidates the whole policy", () => {
    const bad: unknown[] = [
      [],
      null,
      "x",
      { acme: true },
      { acme: {} },
      { acme: { allowAdapterEnforcedIsolation: "true" } },
      { acme: { allowAdapterEnforcedIsolation: 1 } },
      { acme: { allowAdapterEnforcedIsolation: true, other: false } },
      { Acme: { allowAdapterEnforcedIsolation: true } },
      { "": { allowAdapterEnforcedIsolation: true } },
    ];
    for (const b of bad) expect(parseIsolationPolicy(JSON.stringify(b)), JSON.stringify(b)).toBeNull();
    expect(parseIsolationPolicy("{")).toBeNull();
    expect(parseIsolationPolicy(undefined)).toBeNull();
    expect(parseIsolationPolicy('{"__proto__":{"allowAdapterEnforcedIsolation":true}}')).toBeNull();
  });
});
