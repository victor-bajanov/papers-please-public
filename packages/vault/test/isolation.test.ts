// SPDX-License-Identifier: BUSL-1.1
import type { Isolation, VaultProvider } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { parseConsumers } from "../src/config/consumers";
import { parseIsolationPolicy } from "../src/config/isolation-policy";
import { parseScopes } from "../src/config/scopes";
import { parseDeviceRelease, parseDeviceScopes } from "../src/device/config";
import { checkIsolation } from "../src/isolation";

type Caps = VaultProvider["capabilities"];

function caps(list: Isolation, read: Isolation = list): Caps {
  return { isolation: { list, read }, listCost: "single", nativeLocators: true, versions: false, leases: false, accessAudit: "none", maxValueBytes: 16384 };
}

const CAPS: ReadonlyMap<string, Caps> = new Map([
  ["container", caps("per-container")],
  ["peruser", caps("per-user")],
  ["inproc", caps("adapter")],
  ["mixed", caps("per-container", "adapter")],
]);
const KINDS = [...CAPS.keys()];

const consumers = parseConsumers(
  JSON.stringify({
    "app-a": { tenant: "acme", provider: "browser" },
    "app-b": { tenant: "acme", provider: "mail" },
    "app-z": { tenant: "zeta", provider: "browser" },
  }),
);
const NO_POLICY = parseIsolationPolicy("{}")!;
const E = "https://vault.internal";

/** A fixed approverRef per label (P3-14: one label, one approver within a tenant). */
function refOf(user: string): string {
  return [...user].map((c) => c.charCodeAt(0).toString(16)).join("").padEnd(32, "0").slice(0, 32);
}

function entry(slot: string, adapter: string, user: string, namespace?: string, endpoint = E) {
  return { slot, adapter, user, approverRef: refOf(user), container: namespace === undefined ? { endpoint } : { endpoint, namespace } };
}

function check(scopes: unknown, policy = NO_POLICY): string[] {
  const reg = parseScopes(JSON.stringify(scopes), consumers, KINDS);
  expect(reg, "the fixture parses").not.toBeNull();
  return checkIsolation(reg!, CAPS, policy, new Map());
}

describe("isolation check (Q31, S15)", () => {
  it("per-container: one user per namespace and per slot is accepted", () => {
    expect(check({ "app-a": { p1: entry("a", "container", "alice", "nsa"), p2: entry("b", "container", "bob", "nsb") } })).toEqual([]);
  });

  it("per-container: two users on one namespace is refused", () => {
    expect(check({ "app-a": { p1: entry("a", "container", "alice", "ns1"), p2: entry("b", "container", "bob", "ns1") } })).not.toEqual([]);
    // also across two deployments of the same tenant
    expect(check({ "app-a": { p1: entry("a", "container", "alice", "ns1") }, "app-b": { p2: entry("b", "container", "bob", "ns1") } })).not.toEqual([]);
    // M1: every request goes through the one CONNECT transport, so the endpoint
    // selects nothing: the same namespace on another host or port is the same container.
    expect(check({ "app-a": { p1: entry("a", "container", "alice", "v", "https://a.example"), p2: entry("b", "container", "bob", "v", "https://b.example") } })).not.toEqual([]);
    expect(check({ "app-a": { p1: entry("a", "container", "alice", "v", "https://c.example:8443"), p2: entry("b", "container", "bob", "v", "https://c.example") } })).not.toEqual([]);
    // and a trailing-dot endpoint is refused at parse, so it cannot pose as another container
    const trailingDot = { "app-a": { p1: entry("a", "container", "alice", "v", "https://c.example."), p2: entry("b", "container", "bob", "v", "https://c.example") } };
    expect(parseScopes(JSON.stringify(trailingDot), consumers, KINDS)).toBeNull();
  });

  it("per-container: an entry with no namespace is refused (L1)", () => {
    expect(check({ "app-a": { p1: entry("a", "container", "alice") } })).not.toEqual([]);
    expect(check({ "app-a": { p1: entry("a", "container", "alice"), p2: entry("b", "container", "bob", "v") } })).not.toEqual([]);
    const allow = parseIsolationPolicy(JSON.stringify({ acme: { allowAdapterEnforcedIsolation: true } }))!;
    expect(check({ "app-a": { p1: entry("a", "mixed", "alice") } }, allow)).not.toEqual([]);
  });

  it("two users on one slot is refused", () => {
    expect(check({ "app-a": { p1: entry("a", "container", "alice", "nsa"), p2: entry("a", "container", "bob", "nsb") } })).not.toEqual([]);
    expect(check({ "app-a": { p1: entry("a", "peruser", "alice"), p2: entry("a", "peruser", "bob") } })).not.toEqual([]);
  });

  it("one user with two principals on one slot is accepted", () => {
    expect(check({ "app-a": { p1: entry("a", "container", "alice", "nsa"), "p1-alt": entry("a", "container", "alice", "nsa") } })).toEqual([]);
    expect(check({ "app-a": { p1: entry("a", "container", "alice", "nsa") }, "app-b": { p9: entry("a", "container", "alice", "nsa") } })).toEqual([]);
  });

  it("the same user label in two tenants is two users: a shared slot or namespace is refused", () => {
    expect(check({ "app-a": { p1: entry("a", "container", "owner", "nsa") }, "app-z": { p1: entry("a", "container", "owner", "nsz") } })).not.toEqual([]);
    expect(check({ "app-a": { p1: entry("a", "container", "owner", "ns1") }, "app-z": { p1: entry("z", "container", "owner", "ns1") } })).not.toEqual([]);
    expect(check({ "app-a": { p1: entry("a", "inproc", "owner", "nsa") }, "app-z": { p1: entry("a", "inproc", "owner", "nsz") } }, parseIsolationPolicy(JSON.stringify({ acme: { allowAdapterEnforcedIsolation: true }, zeta: { allowAdapterEnforcedIsolation: true } }))!)).not.toEqual([]);
  });

  it("adapter isolation is refused without allowAdapterEnforcedIsolation and accepted with it", () => {
    const scopes = { "app-a": { p1: entry("t", "inproc", "alice", "nsa"), p2: entry("t", "inproc", "bob", "nsb") } };
    expect(check(scopes)).not.toEqual([]);
    expect(check(scopes, parseIsolationPolicy(JSON.stringify({ acme: { allowAdapterEnforcedIsolation: false } }))!)).not.toEqual([]);
    expect(check(scopes, parseIsolationPolicy(JSON.stringify({ zeta: { allowAdapterEnforcedIsolation: true } }))!)).not.toEqual([]);
    // With the allowance, one per-tenant slot may serve several users (the design's fallback, residual R11).
    expect(check(scopes, parseIsolationPolicy(JSON.stringify({ acme: { allowAdapterEnforcedIsolation: true } }))!)).toEqual([]);
  });

  it("an adapter that is per-container on one side and adapter on the other needs the allowance and the per-container rules", () => {
    const allow = parseIsolationPolicy(JSON.stringify({ acme: { allowAdapterEnforcedIsolation: true } }))!;
    expect(check({ "app-a": { p1: entry("a", "mixed", "alice", "nsa") } })).not.toEqual([]);
    expect(check({ "app-a": { p1: entry("a", "mixed", "alice", "nsa") } }, allow)).toEqual([]);
    expect(check({ "app-a": { p1: entry("a", "mixed", "alice", "nsa"), p2: entry("a", "mixed", "bob", "nsb") } }, allow)).not.toEqual([]);
  });

  it("per-user isolation is accepted", () => {
    expect(check({ "app-a": { p1: entry("a", "peruser", "alice"), p2: entry("b", "peruser", "bob") } })).toEqual([]);
    // per-user adapters may share an endpoint with no namespace, also across tenants
    expect(check({ "app-a": { p1: entry("a", "peruser", "alice") }, "app-z": { p1: entry("z", "peruser", "zed") } })).toEqual([]);
  });

  it("an adapter without capabilities, or with an unknown isolation value, is refused", () => {
    const reg = parseScopes(JSON.stringify({ "app-a": { p1: entry("a", "container", "alice", "nsa") } }), consumers, KINDS)!;
    expect(checkIsolation(reg, new Map(), NO_POLICY, new Map())).not.toEqual([]);
    const odd = new Map([["container", { ...caps("per-container"), isolation: { list: "per-container", read: "none" } } as unknown as Caps]]);
    expect(checkIsolation(reg, odd, NO_POLICY, new Map())).not.toEqual([]);
    expect(checkIsolation(reg, new Map([["container", null as unknown as Caps]]), NO_POLICY, new Map())).not.toEqual([]);
  });

  it("an empty registry is accepted", () => {
    expect(check({})).toEqual([]);
  });

  it("deviceScopes is required: a caller that leaves it out is a type error and throws rather than skipping the device scopes (P4B-08 review, P4B-14)", () => {
    const reg = parseScopes(JSON.stringify({ "app-a": { p1: entry("a", "container", "alice", "nsa") } }), consumers, KINDS)!;
    // @ts-expect-error deviceScopes is a required parameter
    expect(() => checkIsolation(reg, CAPS, NO_POLICY)).toThrow();
    expect(() => checkIsolation(reg, CAPS, NO_POLICY, undefined as never)).toThrow();
    // an empty DEVICE_SCOPES registry is the explicit "no device scopes"
    expect(checkIsolation(reg, CAPS, NO_POLICY, new Map())).toEqual([]);
  });
});

describe("isolation check over SCOPES and DEVICE_SCOPES together (P4B-05, D28)", () => {
  const ID = (c: string): string => "pps_" + c.repeat(43);
  const release = parseDeviceRelease(
    JSON.stringify({
      acme: { host: "approve.acme.example", keySecret: "PP_RELEASE_KEY_ACME", serverKeyId: ID("A") },
      zeta: { host: "approve.zeta.example", keySecret: "PP_RELEASE_KEY_ZETA", serverKeyId: ID("Q") },
    }),
  );
  /** A DEVICE_SCOPES entry: keyed by its approverRef, so the entry has none. */
  function dev(slot: string, adapter: string, user: string, namespace?: string) {
    const { approverRef: _ref, ...rest } = entry(slot, adapter, user, namespace);
    return rest;
  }
  function checkBoth(scopes: unknown, device: unknown, policy = NO_POLICY): string[] {
    const reg = parseScopes(JSON.stringify(scopes), consumers, KINDS);
    const dreg = parseDeviceScopes(JSON.stringify(device), release, KINDS);
    expect(reg, "SCOPES parses").not.toBeNull();
    expect(dreg, "DEVICE_SCOPES parses").not.toBeNull();
    return checkIsolation(reg!, CAPS, policy, dreg!);
  }

  it("the same user on the same slot and namespace in both is accepted", () => {
    expect(checkBoth({ "app-a": { p1: entry("a", "container", "alice", "nsa") } }, { acme: { [refOf("alice")]: dev("a", "container", "alice", "nsa") } })).toEqual([]);
    expect(checkBoth({}, { acme: { [refOf("alice")]: dev("a", "container", "alice", "nsa"), [refOf("bob")]: dev("b", "container", "bob", "nsb") } })).toEqual([]);
  });

  it("a label pinned to two approverRefs across SCOPES and DEVICE_SCOPES fails isolation", () => {
    const other = "f".repeat(32);
    expect(checkBoth({ "app-a": { p1: entry("a", "container", "alice", "nsa") } }, { acme: { [other]: dev("a", "container", "alice", "nsa") } })).not.toEqual([]);
    // and the reverse: one approverRef under two labels
    expect(checkBoth({ "app-a": { p1: entry("a", "container", "alice", "nsa") } }, { acme: { [refOf("alice")]: dev("b", "container", "alias", "nsb") } })).not.toEqual([]);
    // the same label in another tenant is another person
    expect(checkBoth({ "app-a": { p1: entry("a", "container", "alice", "nsa") } }, { zeta: { [other]: dev("z", "container", "alice", "nsz") } })).toEqual([]);
  });

  it("two users on one slot or one namespace across SCOPES and DEVICE_SCOPES fails isolation", () => {
    expect(checkBoth({ "app-a": { p1: entry("a", "container", "alice", "nsa") } }, { acme: { [refOf("bob")]: dev("a", "container", "bob", "nsb") } })).not.toEqual([]);
    expect(checkBoth({ "app-a": { p1: entry("a", "container", "alice", "ns1") } }, { acme: { [refOf("bob")]: dev("b", "container", "bob", "ns1") } })).not.toEqual([]);
    // a slot across tenants
    expect(checkBoth({ "app-a": { p1: entry("a", "peruser", "alice") } }, { zeta: { [refOf("zed")]: dev("a", "peruser", "zed") } })).not.toEqual([]);
  });

  it("the capability rules apply to DEVICE_SCOPES entries", () => {
    expect(checkBoth({}, { acme: { [refOf("alice")]: dev("a", "container", "alice") } })).not.toEqual([]);
    expect(checkBoth({}, { acme: { [refOf("alice")]: dev("t", "inproc", "alice", "nsa") } })).not.toEqual([]);
    expect(checkBoth({}, { acme: { [refOf("alice")]: dev("t", "inproc", "alice", "nsa") } }, parseIsolationPolicy(JSON.stringify({ acme: { allowAdapterEnforcedIsolation: true } }))!)).toEqual([]);
    const dreg = parseDeviceScopes(JSON.stringify({ acme: { [refOf("alice")]: dev("a", "container", "alice", "nsa") } }), release, KINDS)!;
    expect(checkIsolation(parseScopes("{}", consumers, KINDS)!, new Map(), NO_POLICY, dreg)).not.toEqual([]);
  });
});
