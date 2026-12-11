// SPDX-License-Identifier: BUSL-1.1
/**
 * P4B-03 (plan D20–D22): the `DEVICE_SERVER_KEYS` registry, `tenant → {
 * serverKey, serverKeyId }`. Valid as a whole or not at all; the key is the
 * test server key of clients/pp/testdata/release-signature.json (`TEST KEY —
 * never enrol`), read in place.
 */
import { env } from "cloudflare:test";
import { b64urlDecode, serverKeyIdOf } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import vector from "../../../../clients/pp/testdata/release-signature.json";
import { deviceServerKeys, parseDeviceServerKeys, ppServerKey, serverKeyFor } from "../../src/config/device-keys";
import { parseTenants } from "../../src/config/tenants";

const tenants = parseTenants(env.TENANTS);
const KEY = { serverKey: vector.serverKey.publicKeyBase64url, serverKeyId: vector.serverKey.serverKeyId };
const OTHER = { serverKey: vector.otherServerKey.publicKeyBase64url, serverKeyId: vector.otherServerKey.serverKeyId };

const parse = (value: unknown): ReturnType<typeof parseDeviceServerKeys> => parseDeviceServerKeys(JSON.stringify(value), tenants);

/** `KEY.serverKey` with its point bytes changed by `edit`, re-encoded canonically. */
function editedPoint(edit: (p: Uint8Array) => Uint8Array): string {
  const p = b64urlDecode(KEY.serverKey)!;
  const bytes = edit(new Uint8Array(p));
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** `"pps_" ‖ base64url(SHA-256(bytes))` of any bytes (WebCrypto), point or not. */
async function ownId(serverKey: string): Promise<string> {
  const bytes = Uint8Array.from(atob(serverKey.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  let s = "";
  for (const b of d) s += String.fromCharCode(b);
  return "pps_" + btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

describe("config/device-keys (P4B-03, D20-D22)", () => {
  it("parses a valid registry", async () => {
    const r = parse({ acme: KEY, beta: OTHER });
    expect(r).not.toBeNull();
    expect(r!.get("acme")).toEqual(KEY);
    expect(r!.get("beta")).toEqual(OTHER);
    expect(r!.size).toBe(2);
    expect(Object.isFrozen(r!.get("acme"))).toBe(true);
    // the id the registry checks is the contract's own serverKeyIdOf
    expect(await serverKeyIdOf(b64urlDecode(KEY.serverKey)!)).toBe(KEY.serverKeyId);
    // "{}" is valid: no tenant serves pp (D22)
    expect(parseDeviceServerKeys("{}", tenants)?.size).toBe(0);
  });

  it("a bad point, a mismatched id, an unknown tenant, an extra key or a duplicate key invalidates it", async () => {
    // bad points, each with its own id, so only the point check can refuse them:
    // off the curve, compressed, a coordinate ≥ p, wrong length, the identity-like 0x04 ‖ 0…0, empty
    const badPoints = [
      editedPoint((p) => ((p[64] = p[64]! ^ 1), p)),
      editedPoint((p) => Uint8Array.of(0x02 | (p[64]! & 1), ...p.subarray(1, 33))),
      editedPoint((p) => (p.fill(0xff, 1, 33), p)),
      editedPoint((p) => p.subarray(0, 64)),
      editedPoint((p) => (p.fill(0, 1), p)),
      editedPoint((p) => ((p[0] = 0x06), p)),
      "",
    ];
    for (const serverKey of badPoints) expect(parse({ acme: { serverKey, serverKeyId: await ownId(serverKey) } }), serverKey).toBeNull();
    const bad: unknown[] = [
      // not canonical base64url: padding, standard alphabet, a non-canonical last character
      { acme: { ...KEY, serverKey: `${KEY.serverKey}=` } },
      { acme: { ...KEY, serverKey: KEY.serverKey.replace(/-/g, "+").replace(/_/g, "/") } },
      { acme: { ...KEY, serverKey: KEY.serverKey.slice(0, -1) + "Z" } },
      // mismatched or malformed id
      { acme: { ...KEY, serverKeyId: OTHER.serverKeyId } },
      { acme: { serverKey: OTHER.serverKey, serverKeyId: KEY.serverKeyId } },
      { acme: { ...KEY, serverKeyId: KEY.serverKeyId.replace("pps_", "ppd_") } },
      { acme: { ...KEY, serverKeyId: "" } },
      // unknown or malformed tenant
      { gamma: KEY },
      { acme: KEY, gamma: OTHER },
      { ACME: KEY },
      // extra or missing keys, wrong shapes
      { acme: { ...KEY, label: "x" } },
      { acme: { ...KEY, fingerprint: "3F10-E20A-A50E-3A3A-0D81" } },
      { acme: { serverKey: KEY.serverKey } },
      { acme: { serverKeyId: KEY.serverKeyId } },
      { acme: { ...KEY, serverKey: 1 } },
      { acme: [KEY.serverKey, KEY.serverKeyId] },
      { acme: null },
      { acme: "x" },
      [],
      null,
      "{}",
    ];
    for (const value of bad) expect(parse(value), JSON.stringify(value)).toBeNull();
    // a key repeated at any depth (CR#6), including through an escape
    const k = JSON.stringify(KEY);
    const o = JSON.stringify(OTHER);
    expect(parseDeviceServerKeys(`{"acme":${o},"acme":${k}}`, tenants)).toBeNull();
    expect(parseDeviceServerKeys(`{"acme":${k},"acm\\u0065":${k}}`, tenants)).toBeNull();
    // a prototype key is an unknown tenant, never a prototype
    expect(parseDeviceServerKeys(`{"__proto__":${k}}`, tenants)).toBeNull();
    expect(parseDeviceServerKeys(`{"constructor":${k}}`, tenants)).toBeNull();
    expect(parseDeviceServerKeys(`{"acme":{"serverKey":"${OTHER.serverKey}","serverKey":"${KEY.serverKey}","serverKeyId":"${KEY.serverKeyId}"}}`, tenants)).toBeNull();
    // not JSON, not a string, or TENANTS invalid
    for (const raw of ["", "{", "null", "[]", "1", undefined, 1, {}]) expect(parseDeviceServerKeys(raw, tenants), String(raw)).toBeNull();
    expect(parseDeviceServerKeys(JSON.stringify({ acme: KEY }), null)).toBeNull();
    expect(parseDeviceServerKeys(JSON.stringify({ acme: KEY }), parseTenants("{"))).toBeNull();
  });

  it("deviceServerKeys is memoised on the raw strings and serverKeyFor answers per tenant", () => {
    const e = { TENANTS: env.TENANTS, DEVICE_SERVER_KEYS: JSON.stringify({ acme: KEY }) };
    const first = deviceServerKeys(e);
    expect(first).not.toBeNull();
    expect(deviceServerKeys({ ...e })).toBe(first);
    expect(serverKeyFor(e, "acme")).toEqual(KEY);
    expect(serverKeyFor(e, "beta")).toBeNull();
    expect(serverKeyFor(e, "__proto__")).toBeNull();
    expect(serverKeyFor(e, "constructor")).toBeNull();
    // an invalid registry serves no tenant
    expect(deviceServerKeys({ ...e, DEVICE_SERVER_KEYS: "{" })).toBeNull();
    expect(serverKeyFor({ ...e, DEVICE_SERVER_KEYS: "{" }, "acme")).toBeNull();
    expect(serverKeyFor({ ...e, TENANTS: "{" }, "acme")).toBeNull();
  });

  it("an absent DEVICE_SERVER_KEYS reads as '{}' (no tenant serves pp); an empty or malformed one is invalid (D45)", () => {
    const absent = { TENANTS: env.TENANTS };
    expect(deviceServerKeys(absent)?.size).toBe(0);
    expect(serverKeyFor(absent, "acme")).toBeNull();
    expect(deviceServerKeys({ ...absent, DEVICE_SERVER_KEYS: undefined } as typeof absent)?.size).toBe(0);
    // an absent registry still needs a valid TENANTS
    expect(deviceServerKeys({ TENANTS: "{" })).toBeNull();
    // anything present is parsed strictly: an empty string, whitespace, "null" or a non-string binding is not "{}"
    for (const raw of ["", " ", "\n", "null", "[]", " {}x", null, 0, {}, []]) {
      expect(deviceServerKeys({ ...absent, DEVICE_SERVER_KEYS: raw as unknown as string }), JSON.stringify(raw)).toBeNull();
    }
  });

  it("the unit harness names acme with the release-signature test key and nothing else", () => {
    expect(deviceServerKeys(env)?.size).toBe(1);
    expect(serverKeyFor(env, "acme")).toEqual(KEY);
    expect(serverKeyFor(env, "beta")).toBeNull();
  });
});

describe("config/device-keys: one key per tenant (P4B-03, D20)", () => {
  it("two tenants naming the same serverKeyId invalidate the registry", () => {
    expect(parseDeviceServerKeys(JSON.stringify({ acme: KEY, beta: KEY }), tenants)).toBeNull();
    expect(parseDeviceServerKeys(JSON.stringify({ acme: KEY, beta: OTHER }), tenants)?.size).toBe(2);
    expect(parseDeviceServerKeys(JSON.stringify({ acme: OTHER, beta: OTHER }), tenants)).toBeNull();
  });

  it("ppServerKey is D21's two-part test: a VERIFIERS entry serves the tenant AND DEVICE_SERVER_KEYS names its key (S3-a, alt-5)", () => {
    const serving = JSON.stringify({ "vault-acme": { tenants: ["acme"] } });
    const keyed = JSON.stringify({ acme: KEY });
    const e = (VERIFIERS: string, DEVICE_SERVER_KEYS: string) => ({ TENANTS: env.TENANTS, VERIFIERS, DEVICE_SERVER_KEYS });
    // neither
    expect(ppServerKey(e("{}", "{}"), "acme")).toBeNull();
    // a verifier serves it, but no key
    expect(ppServerKey(e(serving, "{}"), "acme")).toBeNull();
    // a key, but no verifier serves it
    expect(ppServerKey(e("{}", keyed), "acme")).toBeNull();
    // both: the key
    expect(ppServerKey(e(serving, keyed), "acme")).toEqual(KEY);
    // both, but for another tenant
    expect(ppServerKey(e(serving, keyed), "beta")).toBeNull();
  });
});
