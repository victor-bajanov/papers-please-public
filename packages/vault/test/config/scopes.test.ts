// SPDX-License-Identifier: BUSL-1.1
import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { parseConsumers } from "../../src/config/consumers";
import { parseScopeEntry, parseScopes, recordsOf, resolvedOf, scopeFor, scopeRecords } from "../../src/config/scopes";
import { TEST_APPROVER_REFS, TEST_NAMESPACES } from "../harness/pool";

const consumers = parseConsumers(env.CONSUMERS);
const KINDS = ["onepassword-connect", "kv-test"] as const;

const ALICE = {
  slot: "a",
  adapter: "onepassword-connect",
  user: "alice",
  approverRef: TEST_APPROVER_REFS.alice,
  container: { endpoint: "https://connect.internal", namespace: TEST_NAMESPACES.alice },
};
const CAROL_REF = "cccccccccccccccccccccccccccccccc";

function scopes(over: Record<string, unknown>): string {
  return JSON.stringify(over);
}

describe("config/scopes (Q31)", () => {
  it("parses the Q31 shape", () => {
    const reg = parseScopes(env.SCOPES, consumers, KINDS);
    expect(reg).not.toBeNull();
    expect(scopeFor(reg!, "browser-test", "alice@example.com")).toEqual({
      kind: "onepassword-connect",
      approverRef: TEST_APPROVER_REFS.alice,
      scope: {
        tenant: "acme",
        userId: "alice",
        credentialSlot: "a",
        container: { endpoint: "https://connect.internal", namespace: TEST_NAMESPACES.alice },
      },
    });
    expect(scopeFor(reg!, "browser-test", "bob@example.com")?.scope.credentialSlot).toBe("b");
    const withPath = parseScopes(
      scopes({ "browser-beta": { p: { slot: "c9", adapter: "kv-test", user: "carol-1", approverRef: CAROL_REF, container: { endpoint: "https://kv.example.com", path: "team/carol" } } } }),
      consumers,
      KINDS,
    );
    expect(scopeFor(withPath!, "browser-beta", "p")).toEqual({
      kind: "kv-test",
      approverRef: CAROL_REF,
      scope: {
        tenant: "beta",
        userId: "carol-1",
        credentialSlot: "c9",
        container: { endpoint: "https://kv.example.com", path: "team/carol" },
      },
    });
    expect(parseScopes("{}", consumers, KINDS)?.size).toBe(0);
  });

  it("a deployment absent from CONSUMERS, a bad slot, an unknown adapter, a non-https or pathful endpoint, or a bad user label invalidates the whole registry", () => {
    const ok = { "browser-test": { "alice@example.com": ALICE } };
    expect(parseScopes(scopes(ok), consumers, KINDS)).not.toBeNull();
    const variants: Array<[string, unknown]> = [
      ["deployment absent from CONSUMERS", { "ghost-consumer": { "alice@example.com": ALICE } }],
      ["__proto__ deployment", JSON.parse('{"__proto__":{"p":{}}}') as unknown],
      ["slot upper-case", { "browser-test": { p: { ...ALICE, slot: "A" } } }],
      ["slot empty", { "browser-test": { p: { ...ALICE, slot: "" } } }],
      ["slot too long", { "browser-test": { p: { ...ALICE, slot: "a".repeat(17) } } }],
      ["slot with underscore", { "browser-test": { p: { ...ALICE, slot: "a_b" } } }],
      ["slot not a string", { "browser-test": { p: { ...ALICE, slot: 1 } } }],
      ["unknown adapter", { "browser-test": { p: { ...ALICE, adapter: "hashicorp-kv2" } } }],
      ["inherited adapter name", { "browser-test": { p: { ...ALICE, adapter: "toString" } } }],
      ["http endpoint", { "browser-test": { p: { ...ALICE, container: { ...ALICE.container, endpoint: "http://connect.internal" } } } }],
      ["endpoint with path", { "browser-test": { p: { ...ALICE, container: { ...ALICE.container, endpoint: "https://connect.internal/v1" } } } }],
      ["endpoint with trailing slash", { "browser-test": { p: { ...ALICE, container: { ...ALICE.container, endpoint: "https://connect.internal/" } } } }],
      ["endpoint with query", { "browser-test": { p: { ...ALICE, container: { ...ALICE.container, endpoint: "https://connect.internal?x=1" } } } }],
      ["endpoint with userinfo", { "browser-test": { p: { ...ALICE, container: { ...ALICE.container, endpoint: "https://u:p@connect.internal" } } } }],
      ["endpoint upper-case (not an exact origin)", { "browser-test": { p: { ...ALICE, container: { ...ALICE.container, endpoint: "https://CONNECT.internal" } } } }],
      ["endpoint not a URL", { "browser-test": { p: { ...ALICE, container: { ...ALICE.container, endpoint: "connect.internal" } } } }],
      ["endpoint missing", { "browser-test": { p: { ...ALICE, container: { namespace: "x" } } } }],
      ["user upper-case", { "browser-test": { p: { ...ALICE, user: "Alice" } } }],
      ["user starts with hyphen", { "browser-test": { p: { ...ALICE, user: "-alice" } } }],
      ["user too long", { "browser-test": { p: { ...ALICE, user: "a".repeat(33) } } }],
      ["user is an email", { "browser-test": { p: { ...ALICE, user: "alice@example.com" } } }],
      ["user missing", { "browser-test": { p: { slot: "a", adapter: "onepassword-connect", approverRef: ALICE.approverRef, container: ALICE.container } } }],
      ["approverRef missing (P3-14)", { "browser-test": { p: { slot: "a", adapter: "onepassword-connect", user: "alice", container: ALICE.container } } }],
      ["approverRef upper-case", { "browser-test": { p: { ...ALICE, approverRef: ALICE.approverRef.toUpperCase() } } }],
      ["approverRef too short", { "browser-test": { p: { ...ALICE, approverRef: ALICE.approverRef.slice(1) } } }],
      ["approverRef too long", { "browser-test": { p: { ...ALICE, approverRef: `${ALICE.approverRef}0` } } }],
      ["approverRef a full SHA-256", { "browser-test": { p: { ...ALICE, approverRef: ALICE.approverRef.repeat(2) } } }],
      ["approverRef not hex", { "browser-test": { p: { ...ALICE, approverRef: "z".repeat(32) } } }],
      ["approverRef the committed placeholder", { "browser-test": { p: { ...ALICE, approverRef: "PASTE_APPROVER_REF" } } }],
      ["approverRef empty", { "browser-test": { p: { ...ALICE, approverRef: "" } } }],
      ["approverRef not a string", { "browser-test": { p: { ...ALICE, approverRef: 1 } } }],
      ["namespace upper-case (L3)", { "browser-test": { p: { ...ALICE, container: { ...ALICE.container, namespace: "ABC" } } } }],
      ["namespace mixed case (L3)", { "browser-test": { p: { ...ALICE, container: { ...ALICE.container, namespace: TEST_NAMESPACES.alice.replace("a", "A") } } } }],
      ["endpoint with trailing dot (M1)", { "browser-test": { p: { ...ALICE, container: { ...ALICE.container, endpoint: "https://connect.internal." } } } }],
      ["namespace empty", { "browser-test": { p: { ...ALICE, container: { ...ALICE.container, namespace: "" } } } }],
      ["namespace with slash", { "browser-test": { p: { ...ALICE, container: { ...ALICE.container, namespace: "a/b" } } } }],
      ["namespace dots", { "browser-test": { p: { ...ALICE, container: { ...ALICE.container, namespace: ".." } } } }],
      ["path with dot-dot segment", { "browser-test": { p: { ...ALICE, container: { ...ALICE.container, path: "a/../b" } } } }],
      ["path with empty segment", { "browser-test": { p: { ...ALICE, container: { ...ALICE.container, path: "a//b" } } } }],
      ["path leading slash", { "browser-test": { p: { ...ALICE, container: { ...ALICE.container, path: "/a" } } } }],
      ["unknown entry key", { "browser-test": { p: { ...ALICE, tenant: "beta" } } }],
      ["unknown container key", { "browser-test": { p: { ...ALICE, container: { ...ALICE.container, token: "x" } } } }],
      ["entry not an object", { "browser-test": { p: "a" } }],
      ["principals not an object", { "browser-test": ["p"] }],
      ["empty principal", { "browser-test": { "": ALICE } }],
      ["principal over 256", { "browser-test": { ["p".repeat(257)]: ALICE } }],
      ["top level array", []],
    ];
    for (const [why, v] of variants) expect(parseScopes(JSON.stringify(v), consumers, KINDS), why).toBeNull();
    expect(parseScopes("{", consumers, KINDS)).toBeNull();
    expect(parseScopes(undefined, consumers, KINDS)).toBeNull();
    expect(parseScopes(scopes(ok), null, KINDS)).toBeNull();
    expect(parseScopes(scopes(ok), consumers, [])).toBeNull();
  });

  it("a duplicate key at any level invalidates the whole registry (L2)", () => {
    const a = JSON.stringify(ALICE);
    const b = JSON.stringify({ ...ALICE, slot: "b", user: "bob", approverRef: TEST_APPROVER_REFS.bob });
    expect(parseScopes(`{"browser-test":{"alice@example.com":${a}}}`, consumers, KINDS)).not.toBeNull();
    expect(parseScopes(`{"browser-test":{"alice@example.com":${a},"alice@example.com":${b}}}`, consumers, KINDS)).toBeNull();
    expect(parseScopes(`{"browser-test":{"p":${a}},"browser-test":{"q":${a}}}`, consumers, KINDS)).toBeNull();
    expect(parseScopes(`{"browser-test":{"p":{"slot":"a","slot":"b","adapter":"onepassword-connect","user":"alice","approverRef":"${ALICE.approverRef}","container":{"endpoint":"https://connect.internal"}}}}`, consumers, KINDS)).toBeNull();
    expect(parseScopes(`{"browser-test":{"p":{"slot":"a","adapter":"onepassword-connect","user":"alice","approverRef":"${ALICE.approverRef}","container":{"endpoint":"https://connect.internal","namespace":"x","namespace":"y"}}}}`, consumers, KINDS)).toBeNull();
    // an escaped spelling of the same key is still a duplicate
    expect(parseScopes(`{"browser-test":{"p":${a},"\u0070":${b}}}`, consumers, KINDS)).toBeNull();
    // the same key in two sibling objects is not a duplicate
    expect(parseScopes(`{"browser-test":{"p":${a},"q":${a}}}`, consumers, KINDS)).not.toBeNull();
  });

  it("a lone surrogate in a principal key invalidates the whole registry, escaped or raw, as prefix, suffix or whole key (Q10)", () => {
    const a = JSON.stringify(ALICE);
    const raw = String.fromCharCode(0xd800);
    for (const lone of ["\\ud800", raw, "\\udc00", "\\udc00\\ud800"]) {
      for (const key of [lone + "p", "p" + lone, lone]) {
        const text = `{"browser-test":{"${key}":${a}}}`;
        // compared as a boolean: a failure diff holding a lone surrogate cannot cross the workerd test transport
        expect(parseScopes(text, consumers, KINDS) === null, JSON.stringify(text)).toBe(true);
      }
    }
  });

  it("a principal holding a real surrogate pair is accepted; the 256/257 length bound still holds (Q10)", () => {
    const a = JSON.stringify(ALICE);
    const escaped = parseScopes(`{"browser-test":{"\\ud83d\\ude00@example.com":${a}}}`, consumers, KINDS);
    expect(scopeFor(escaped!, "browser-test", "😀@example.com")?.scope.userId).toBe("alice");
    const literal = parseScopes(scopes({ "browser-test": { "😀@example.com": ALICE } }), consumers, KINDS);
    expect(scopeFor(literal!, "browser-test", "😀@example.com")?.scope.userId).toBe("alice");
    expect(parseScopes(scopes({ "browser-test": { ["p".repeat(256)]: ALICE } }), consumers, KINDS)).not.toBeNull();
    expect(parseScopes(scopes({ "browser-test": { ["p".repeat(257)]: ALICE } }), consumers, KINDS)).toBeNull();
  });

  it("each entry pins the approver it was provisioned for; scopeFor returns it beside the adapter's scope, never inside it (P3-14)", () => {
    const reg = parseScopes(env.SCOPES, consumers, KINDS)!;
    expect(scopeFor(reg, "browser-test", "alice@example.com")?.approverRef).toBe(TEST_APPROVER_REFS.alice);
    expect(scopeFor(reg, "browser-test", "bob@example.com")?.approverRef).toBe(TEST_APPROVER_REFS.bob);
    expect(Object.keys(scopeFor(reg, "browser-test", "alice@example.com")!).sort()).toEqual(["approverRef", "kind", "scope"]);
    // the adapter's VaultScope carries neither the pin nor the adapter kind
    expect(Object.keys(scopeFor(reg, "browser-test", "alice@example.com")!.scope).sort()).toEqual(["container", "credentialSlot", "tenant", "userId"]);
    expect(scopeRecords(reg).map((r) => [r.principal, r.approverRef])).toEqual([
      ["alice@example.com", TEST_APPROVER_REFS.alice],
      ["bob@example.com", TEST_APPROVER_REFS.bob],
    ]);
  });

  it("within a tenant a user label names exactly one approverRef and an approverRef exactly one label, so isolation by label is isolation by approver (P3-14)", () => {
    const bobEntry = { ...ALICE, slot: "b", user: "bob", approverRef: TEST_APPROVER_REFS.bob, container: { ...ALICE.container, namespace: TEST_NAMESPACES.bob } };
    // two principals of one user (same label, same ref) are fine
    expect(parseScopes(scopes({ "browser-test": { p: ALICE, q: { ...ALICE } } }), consumers, KINDS)).not.toBeNull();
    expect(parseScopes(scopes({ "browser-test": { p: ALICE, q: bobEntry } }), consumers, KINDS)).not.toBeNull();
    // one label, two approvers
    expect(parseScopes(scopes({ "browser-test": { p: ALICE, q: { ...bobEntry, user: "alice" } } }), consumers, KINDS)).toBeNull();
    // one approver, two labels
    expect(parseScopes(scopes({ "browser-test": { p: ALICE, q: { ...bobEntry, approverRef: ALICE.approverRef } } }), consumers, KINDS)).toBeNull();
    // the same label and ref in two tenants are two people (a ref is per tenant), so no conflict across tenants
    expect(parseScopes(scopes({ "browser-test": { p: ALICE }, "browser-beta": { p: { ...bobEntry, user: "alice" } } }), consumers, KINDS)).not.toBeNull();
  });

  it("scopeFor returns null for an unknown principal", () => {
    const reg = parseScopes(env.SCOPES, consumers, KINDS)!;
    expect(scopeFor(reg, "browser-test", "mallory@example.com")).toBeNull();
    expect(scopeFor(reg, "browser-beta", "alice@example.com")).toBeNull();
    expect(scopeFor(reg, "ghost-consumer", "alice@example.com")).toBeNull();
    expect(scopeFor(reg, "browser-test", "__proto__")).toBeNull();
    expect(scopeFor(reg, "browser-test", "toString")).toBeNull();
    expect(scopeFor(reg, "__proto__", "alice@example.com")).toBeNull();
  });

  it("the tenant comes from CONSUMERS, never from SCOPES", () => {
    // SCOPES has no tenant key at all (an entry naming one is refused above).
    const reg = parseScopes(env.SCOPES, consumers, KINDS)!;
    expect(scopeFor(reg, "browser-test", "alice@example.com")?.scope.tenant).toBe("acme");
    const moved = parseConsumers(JSON.stringify({ "browser-test": { tenant: "zeta", provider: "browser" } }));
    expect(scopeFor(parseScopes(env.SCOPES, moved, KINDS)!, "browser-test", "alice@example.com")?.scope.tenant).toBe("zeta");
  });

  it("scopeFor returns a fresh object each time; mutating it changes nothing", () => {
    const reg = parseScopes(env.SCOPES, consumers, KINDS)!;
    const s = scopeFor(reg, "browser-test", "alice@example.com")!;
    s.scope.credentialSlot = "b";
    s.scope.container.namespace = TEST_NAMESPACES.bob;
    expect(scopeFor(reg, "browser-test", "alice@example.com")?.scope.credentialSlot).toBe("a");
    expect(scopeFor(reg, "browser-test", "alice@example.com")?.scope.container.namespace).toBe(TEST_NAMESPACES.alice);
  });

  it("resolvedOf builds the ResolvedScope of a record with a fresh container copy; recordsOf flattens a two-level registry in order", () => {
    const container = Object.freeze({ endpoint: "https://connect.internal", namespace: TEST_NAMESPACES.alice });
    const record = Object.freeze({ tenant: "acme", user: "alice", slot: "a", adapter: "onepassword-connect", container, approverRef: TEST_APPROVER_REFS.alice, extra: "dropped" });
    const r = resolvedOf(record);
    expect(r).toEqual({ kind: "onepassword-connect", scope: { tenant: "acme", userId: "alice", credentialSlot: "a", container: { ...container } }, approverRef: TEST_APPROVER_REFS.alice });
    expect(r.scope.container).not.toBe(container);
    r.scope.container.namespace = "other";
    expect(container.namespace).toBe(TEST_NAMESPACES.alice);
    expect(resolvedOf(record)).not.toBe(r);
    const reg = new Map([["x", new Map([["1", "a"], ["2", "b"]])], ["y", new Map()], ["z", new Map([["3", "c"]])]]);
    expect(recordsOf(reg)).toEqual(["a", "b", "c"]);
    expect(recordsOf(new Map())).toEqual([]);
  });

  it("parseScopeEntry is the SCOPES entry parser without the pin: closed keys slot, adapter, user, container (P4B-05)", () => {
    const { approverRef: _pin, ...entry } = ALICE;
    const parsed = parseScopeEntry(entry, KINDS);
    expect(parsed).toEqual({ slot: "a", adapter: "onepassword-connect", user: "alice", container: ALICE.container });
    expect(Object.isFrozen(parsed)).toBe(true);
    expect(Object.isFrozen(parsed!.container)).toBe(true);
    // the same refusals as a SCOPES entry
    const variants: Array<[string, unknown]> = [
      ["approverRef inside (a device entry is keyed by it)", ALICE],
      ["slot upper-case", { ...entry, slot: "A" }],
      ["unknown adapter", { ...entry, adapter: "hashicorp-kv2" }],
      ["inherited adapter name", { ...entry, adapter: "toString" }],
      ["user upper-case", { ...entry, user: "Alice" }],
      ["http endpoint", { ...entry, container: { ...entry.container, endpoint: "http://connect.internal" } }],
      ["namespace upper-case", { ...entry, container: { ...entry.container, namespace: "ABC" } }],
      ["unknown entry key", { ...entry, tenant: "acme" }],
      ["unknown container key", { ...entry, container: { ...entry.container, token: "x" } }],
      ["container missing", { slot: "a", adapter: "onepassword-connect", user: "alice" }],
      ["array", [entry]],
      ["null", null],
      ["string", "a"],
    ];
    for (const [why, v] of variants) expect(parseScopeEntry(v, KINDS), why).toBeNull();
    expect(parseScopeEntry(entry, [])).toBeNull();
  });
});
