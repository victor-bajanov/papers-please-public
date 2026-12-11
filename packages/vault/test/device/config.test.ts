// SPDX-License-Identifier: BUSL-1.1
import { env as testEnv } from "cloudflare:test";
import { b64urlDecode, b64urlEncode, concat, P256_ORDER, serverKeyIdOf } from "@papers-please/contract";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  deviceReleaseByHost,
  deviceScopeFor,
  deviceScopeRecords,
  loadReleaseKey,
  parseDeviceRelease,
  parseDeviceScopes,
} from "../../src/device/config";
import { ADAPTER_KINDS, CAPABILITIES_BY_KIND } from "../../src/adapters/registry";
import { loadConfig } from "../../src/config/load";
import { TEST_APPROVER_REFS, TEST_NAMESPACES } from "../harness/pool";

const KINDS = ["onepassword-connect"] as const;
const ACME_ID = "pps_" + "A".repeat(43);
const BETA_ID = "pps_" + "B".repeat(42) + "E";

const ACME = { host: "approve.acme.example", keySecret: "PP_RELEASE_KEY_ACME", serverKeyId: ACME_ID };
const BETA = { host: "approve.beta.example", keySecret: "PP_RELEASE_KEY_BETA", serverKeyId: BETA_ID };

const ALICE = { slot: "a", adapter: "onepassword-connect", user: "alice", container: { endpoint: "https://connect.internal", namespace: TEST_NAMESPACES.alice } };
const BOB = { slot: "b", adapter: "onepassword-connect", user: "bob", container: { endpoint: "https://connect.internal", namespace: TEST_NAMESPACES.bob } };

const j = (x: unknown): string => JSON.stringify(x);

interface Jwk {
  kty: string;
  crv: string;
  x: string;
  y: string;
  d: string;
  [k: string]: unknown;
}

async function newKeyPair(): Promise<{ jwk: Jwk; point: Uint8Array; serverKeyId: string }> {
  const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const jwk = (await crypto.subtle.exportKey("jwk", pair.privateKey)) as Jwk;
  const point = concat(Uint8Array.of(4), b64urlDecode(jwk.x)!, b64urlDecode(jwk.y)!);
  return { jwk, point, serverKeyId: await serverKeyIdOf(point) };
}

/** The test Worker's consumer registries, with the device vars of `e`. */
const BASE = { CONSUMERS: testEnv.CONSUMERS, SCOPES: testEnv.SCOPES, ISOLATION_POLICY: testEnv.ISOLATION_POLICY };

/** `loadReleaseKey` as P4B-08 calls it: over the whole checked config of `e` (its device vars read as plain values, never through a getter on the secret). */
function loadKey(e: Record<string, unknown> | null, tenant: string): Promise<CryptoKey | null> {
  const vars = { ...BASE, DEVICE_RELEASE: e?.DEVICE_RELEASE as string | undefined, DEVICE_SCOPES: e?.DEVICE_SCOPES as string | undefined };
  return loadReleaseKey(e as object, loadConfig(vars, ADAPTER_KINDS, CAPABILITIES_BY_KIND), tenant);
}

function bigOf(b: Uint8Array): bigint {
  let n = 0n;
  for (const x of b) n = (n << 8n) | BigInt(x);
  return n;
}
function bytes32(n: bigint): Uint8Array {
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--, n >>= 8n) out[i] = Number(n & 0xffn);
  return out;
}
const P256_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;

function releaseEnv(serverKeyId: string, secret: unknown, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return { DEVICE_RELEASE: j({ acme: { ...ACME, serverKeyId } }), PP_RELEASE_KEY_ACME: secret, ...extra };
}

describe("device/config: DEVICE_RELEASE (P4B-05, D20)", () => {
  it("parses valid DEVICE_RELEASE and DEVICE_SCOPES", () => {
    const release = parseDeviceRelease(j({ acme: ACME, beta: BETA }));
    expect(release).not.toBeNull();
    expect(release!.get("acme")).toEqual({ tenant: "acme", ...ACME });
    expect(release!.get("beta")).toEqual({ tenant: "beta", ...BETA });
    expect(Object.isFrozen(release!.get("acme"))).toBe(true);
    expect(deviceReleaseByHost(release!, "approve.acme.example")?.tenant).toBe("acme");
    expect(deviceReleaseByHost(release!, "approve.beta.example")?.tenant).toBe("beta");
    expect(deviceReleaseByHost(release!, "APPROVE.acme.example")).toBeNull();
    expect(deviceReleaseByHost(release!, "approve.zeta.example")).toBeNull();

    const scopes = parseDeviceScopes(j({ acme: { [TEST_APPROVER_REFS.alice]: ALICE, [TEST_APPROVER_REFS.bob]: BOB } }), release, KINDS);
    expect(scopes).not.toBeNull();
    expect(deviceScopeFor(scopes!, "acme", TEST_APPROVER_REFS.alice)).toEqual({
      kind: "onepassword-connect",
      approverRef: TEST_APPROVER_REFS.alice,
      scope: { tenant: "acme", userId: "alice", credentialSlot: "a", container: ALICE.container },
    });
    expect(deviceScopeFor(scopes!, "acme", TEST_APPROVER_REFS.bob)?.scope.credentialSlot).toBe("b");
    expect(deviceScopeFor(scopes!, "beta", TEST_APPROVER_REFS.alice)).toBeNull();
    expect(deviceScopeFor(scopes!, "acme", "c".repeat(32))).toBeNull();
    expect(deviceScopeRecords(scopes!).map((r) => [r.tenant, r.approverRef, r.user])).toEqual([
      ["acme", TEST_APPROVER_REFS.alice, "alice"],
      ["acme", TEST_APPROVER_REFS.bob, "bob"],
    ]);
    // a fresh copy each call: mutating it changes nothing
    const s = deviceScopeFor(scopes!, "acme", TEST_APPROVER_REFS.alice)!;
    s.scope.container.namespace = "other";
    expect(deviceScopeFor(scopes!, "acme", TEST_APPROVER_REFS.alice)?.scope.container.namespace).toBe(TEST_NAMESPACES.alice);
  });

  it('"{}" is valid and means no tenant serves device releases', () => {
    const release = parseDeviceRelease("{}");
    expect(release?.size).toBe(0);
    expect(parseDeviceScopes("{}", release, KINDS)?.size).toBe(0);
  });

  it("a non-canonical host, a bad secret name, an unknown key or a duplicate key invalidates the config", () => {
    expect(parseDeviceRelease(j({ acme: ACME }))).not.toBeNull();
    const variants: Array<[string, unknown]> = [
      ["host upper-case", { acme: { ...ACME, host: "Approve.acme.example" } }],
      ["host with port", { acme: { ...ACME, host: "approve.acme.example:443" } }],
      ["host trailing dot", { acme: { ...ACME, host: "approve.acme.example." } }],
      ["host whitespace", { acme: { ...ACME, host: " approve.acme.example" } }],
      ["host single label", { acme: { ...ACME, host: "localhost" } }],
      ["host a URL", { acme: { ...ACME, host: "https://approve.acme.example" } }],
      ["host with path", { acme: { ...ACME, host: "approve.acme.example/device" } }],
      ["host empty", { acme: { ...ACME, host: "" } }],
      ["host not a string", { acme: { ...ACME, host: 1 } }],
      ["host shared by two tenants", { acme: ACME, beta: { ...BETA, host: ACME.host } }],
      ["keySecret lower-case", { acme: { ...ACME, keySecret: "pp_release_key_acme" } }],
      ["keySecret without the prefix", { acme: { ...ACME, keySecret: "RELEASE_KEY_ACME" } }],
      ["keySecret an upstream credential name", { acme: { ...ACME, keySecret: "OP_" + "TOKEN_A" } }],
      ["keySecret a registry var", { acme: { ...ACME, keySecret: "DEVICE_RELEASE" } }],
      ["keySecret prefix only", { acme: { ...ACME, keySecret: "PP_RELEASE_KEY_" } }],
      ["keySecret suffix over 32", { acme: { ...ACME, keySecret: "PP_RELEASE_KEY_" + "A".repeat(33) } }],
      ["keySecret with a hyphen", { acme: { ...ACME, keySecret: "PP_RELEASE_KEY_A-B" } }],
      ["keySecret shared by two tenants", { acme: ACME, beta: { ...BETA, keySecret: ACME.keySecret } }],
      ["serverKeyId malformed", { acme: { ...ACME, serverKeyId: "pps_short" } }],
      ["serverKeyId a deviceId", { acme: { ...ACME, serverKeyId: "ppd_" + "A".repeat(43) } }],
      ["serverKeyId non-canonical last character", { acme: { ...ACME, serverKeyId: "pps_" + "A".repeat(42) + "B" } }],
      ["serverKeyId shared by two tenants", { acme: ACME, beta: { ...BETA, serverKeyId: ACME_ID } }],
      ["unknown entry key", { acme: { ...ACME, d: "x" } }],
      ["missing host", { acme: { keySecret: ACME.keySecret, serverKeyId: ACME_ID } }],
      ["missing keySecret", { acme: { host: ACME.host, serverKeyId: ACME_ID } }],
      ["missing serverKeyId", { acme: { host: ACME.host, keySecret: ACME.keySecret } }],
      ["bad tenant slug", { Acme: ACME }],
      ["__proto__ tenant", JSON.parse(`{"__proto__":${j(ACME)}}`) as unknown],
      ["entry not an object", { acme: "x" }],
      ["entry an array", { acme: [ACME] }],
      ["top level array", [ACME]],
      ["top level null", null],
    ];
    for (const [why, v] of variants) expect(parseDeviceRelease(j(v)), why).toBeNull();
    expect(parseDeviceRelease("{")).toBeNull();
    expect(parseDeviceRelease(undefined)).toBeNull();
    expect(parseDeviceRelease(1)).toBeNull();
    // duplicate keys at any level
    expect(parseDeviceRelease(`{"acme":${j(ACME)},"acme":${j(ACME)}}`)).toBeNull();
    expect(parseDeviceRelease(`{"acme":{"host":"approve.acme.example","host":"approve.acme.example","keySecret":"PP_RELEASE_KEY_ACME","serverKeyId":"${ACME_ID}"}}`)).toBeNull();
    expect(parseDeviceRelease(`{"acme":${j(ACME)},"\\u0061cme":${j(BETA)}}`)).toBeNull();
    // a lone surrogate anywhere
    expect(parseDeviceRelease(`{"acme":${j(ACME)},"x\\ud800":{}}`)).toBeNull();
  });

  it("DEVICE_SCOPES: an entry parsed by the SCOPES entry parser, keyed by approverRef, for a tenant in DEVICE_RELEASE", () => {
    const release = parseDeviceRelease(j({ acme: ACME }));
    const ok = { acme: { [TEST_APPROVER_REFS.alice]: ALICE } };
    expect(parseDeviceScopes(j(ok), release, KINDS)).not.toBeNull();
    const A = TEST_APPROVER_REFS.alice;
    const variants: Array<[string, unknown]> = [
      ["tenant not in DEVICE_RELEASE", { beta: { [A]: ALICE } }],
      ["approverRef upper-case", { acme: { [A.toUpperCase()]: ALICE } }],
      ["approverRef short", { acme: { [A.slice(1)]: ALICE } }],
      ["approverRef the placeholder", { acme: { PASTE_APPROVER_REF: ALICE } }],
      ["approverRef inside the entry", { acme: { [A]: { ...ALICE, approverRef: A } } }],
      ["slot upper-case", { acme: { [A]: { ...ALICE, slot: "A" } } }],
      ["unknown adapter", { acme: { [A]: { ...ALICE, adapter: "hashicorp-kv2" } } }],
      ["user upper-case", { acme: { [A]: { ...ALICE, user: "Alice" } } }],
      ["http endpoint", { acme: { [A]: { ...ALICE, container: { ...ALICE.container, endpoint: "http://connect.internal" } } } }],
      ["unknown entry key", { acme: { [A]: { ...ALICE, tenant: "beta" } } }],
      ["one label pinned to two approverRefs", { acme: { [A]: ALICE, [TEST_APPROVER_REFS.bob]: { ...BOB, user: "alice" } } }],
      ["entries not an object", { acme: [ALICE] }],
      ["entry not an object", { acme: { [A]: "a" } }],
      ["top level array", [ok]],
    ];
    for (const [why, v] of variants) expect(parseDeviceScopes(j(v), release, KINDS), why).toBeNull();
    expect(parseDeviceScopes(j(ok), null, KINDS)).toBeNull();
    expect(parseDeviceScopes(j(ok), release, [])).toBeNull();
    expect(parseDeviceScopes("{", release, KINDS)).toBeNull();
    expect(parseDeviceScopes(undefined, release, KINDS)).toBeNull();
    expect(parseDeviceScopes(`{"acme":{"${A}":${j(ALICE)},"${A}":${j(ALICE)}}}`, release, KINDS)).toBeNull();
    expect(parseDeviceScopes(`{"acme":{"${A}":${j(ALICE)}},"acme":{}}`, release, KINDS)).toBeNull();
  });
});

describe("device/config: loadReleaseKey (P4B-05, D20)", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("imports the tenant's private JWK as a non-extractable ECDSA P-256 signing key", async () => {
    const { jwk, point, serverKeyId } = await newKeyPair();
    const key = await loadKey(releaseEnv(serverKeyId, j(jwk)), "acme");
    expect(key).not.toBeNull();
    expect(key!.type).toBe("private");
    expect(key!.extractable).toBe(false);
    expect(key!.usages).toEqual(["sign"]);
    expect(key!.algorithm).toMatchObject({ name: "ECDSA", namedCurve: "P-256" });
    await expect(crypto.subtle.exportKey("jwk", key!)).rejects.toThrow();
    // it signs for the configured point
    const msg = new TextEncoder().encode("papers-please test message");
    const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key!, msg);
    const pub = await crypto.subtle.importKey("raw", point, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    expect(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, sig, msg)).toBe(true);
    // the JWK as WebCrypto exports it (key_ops, ext) is accepted; so is the bare one
    const { key_ops: _ops, ext: _ext, ...bare } = jwk;
    expect(await loadKey(releaseEnv(serverKeyId, j(bare)), "acme")).not.toBeNull();
  });

  it("loadReleaseKey refuses a JWK whose point does not match serverKeyId and never exposes d", async () => {
    const spies = (["log", "info", "warn", "error", "debug"] as const).map((m) => vi.spyOn(console, m));
    const a = await newKeyPair();
    const b = await newKeyPair();
    // a's key, b's id
    expect(await loadKey(releaseEnv(b.serverKeyId, j(a.jwk)), "acme")).toBeNull();
    // b's point with a's d: the configured id matches the point, but the private key is not its pair
    expect(await loadKey(releaseEnv(b.serverKeyId, j({ ...b.jwk, d: a.jwk.d })), "acme")).toBeNull();
    for (const spy of spies) expect(spy).not.toHaveBeenCalled();
  });

  it("anything else wrong with the key, the secret or the config is null, never a throw", async () => {
    const { jwk, serverKeyId } = await newKeyPair();
    const flip = (s: string): string => (s[0] === "A" ? "B" : "A") + s.slice(1);
    const bad: Array<[string, unknown]> = [
      ["secret absent", undefined],
      ["secret empty", ""],
      ["secret not a string", { ...jwk }],
      ["not JSON", "{"],
      ["JSON array", j([jwk])],
      ["duplicate member", j(jwk).replace('"kty":"EC"', '"kty":"EC","kty":"EC"')],
      ["kty RSA", j({ ...jwk, kty: "RSA" })],
      ["crv P-384", j({ ...jwk, crv: "P-384" })],
      ["d missing (a public key)", j({ kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y })],
      ["d padded", j({ ...jwk, d: jwk.d + "=" })],
      ["d short", j({ ...jwk, d: jwk.d.slice(0, 42) })],
      ["d zero", j({ ...jwk, d: b64urlEncode(new Uint8Array(32)) })],
      ["d not base64url", j({ ...jwk, d: jwk.d.replace(/^./, "+") })],
      ["x not canonical base64url", j({ ...jwk, x: jwk.x.slice(0, 42) + "_" })],
      ["x of another point (off the curve)", j({ ...jwk, x: flip(jwk.x) })],
      ["y not a string", j({ ...jwk, y: 1 })],
      ["unknown member", j({ ...jwk, kid: "k" })],
      ["ext not a boolean", j({ ...jwk, ext: "true" })],
      ["key_ops not an array of strings", j({ ...jwk, key_ops: "sign" })],
    ];
    for (const [why, secret] of bad) expect(await loadKey(releaseEnv(serverKeyId, secret), "acme"), why).toBeNull();

    const good = j(jwk);
    // unknown tenant, malformed or absent DEVICE_RELEASE, non-object env
    expect(await loadKey(releaseEnv(serverKeyId, good), "beta")).toBeNull();
    expect(await loadKey(releaseEnv(serverKeyId, good), "__proto__")).toBeNull();
    expect(await loadKey({ ...releaseEnv(serverKeyId, good), DEVICE_RELEASE: "{" }, "acme")).toBeNull();
    expect(await loadKey({ PP_RELEASE_KEY_ACME: good }, "acme")).toBeNull();
    expect(await loadKey(null, "acme")).toBeNull();
    // the secret must be an own data property; an accessor is never invoked
    let reads = 0;
    const accessor = releaseEnv(serverKeyId, undefined);
    delete accessor.PP_RELEASE_KEY_ACME;
    Object.defineProperty(accessor, "PP_RELEASE_KEY_ACME", { get: () => (reads++, good), enumerable: true });
    expect(await loadKey(accessor, "acme")).toBeNull();
    expect(reads).toBe(0);
    const inherited = Object.assign(Object.create({ PP_RELEASE_KEY_ACME: good }) as object, { DEVICE_RELEASE: j({ acme: { ...ACME, serverKeyId } }) });
    expect(await loadKey(inherited, "acme")).toBeNull();
  });

  // a different well-formed id: change the first character after "pps_" to one it is not (a plain
  // replace with a fixed character collided 1 time in 64, and a duplicate id voids the whole config)
  const otherKeyId = (id: string): string => `pps_${id[4] === "Z" ? "Y" : "Z"}${id.slice(5)}`;
  it("a release key is read only under its configured name, never under another tenant's", async () => {
    const a = await newKeyPair();
    const e = {
      DEVICE_RELEASE: j({ acme: { ...ACME, serverKeyId: a.serverKeyId }, beta: { ...BETA, serverKeyId: otherKeyId(a.serverKeyId) } }),
      PP_RELEASE_KEY_ACME: j(a.jwk),
    };
    expect(await loadKey(e, "acme")).not.toBeNull();
    expect(await loadKey(e, "beta")).toBeNull();
  });

  it("loadReleaseKey takes the tenant's entry from the whole checked config: with an invalid config no key is ever returned", async () => {
    const { jwk, serverKeyId } = await newKeyPair();
    const e = releaseEnv(serverKeyId, j(jwk));
    expect(await loadKey(e, "acme")).not.toBeNull();
    // DEVICE_RELEASE and the secret are valid, DEVICE_SCOPES is not: the whole config is null
    expect(await loadKey({ ...e, DEVICE_SCOPES: "{" }, "acme")).toBeNull();
    // a SCOPES failure elsewhere in the config also withholds the key
    const config = loadConfig({ ...BASE, SCOPES: "[]", DEVICE_RELEASE: e.DEVICE_RELEASE as string }, ADAPTER_KINDS, CAPABILITIES_BY_KIND);
    expect(config).toBeNull();
    expect(await loadReleaseKey(e, config, "acme")).toBeNull();
    // the env's DEVICE_RELEASE is never re-read: only the config's entry names the secret
    const good = loadConfig({ ...BASE, DEVICE_RELEASE: e.DEVICE_RELEASE as string }, ADAPTER_KINDS, CAPABILITIES_BY_KIND);
    expect(await loadReleaseKey({ ...e, DEVICE_RELEASE: "{" }, good, "acme")).not.toBeNull();
    expect(await loadReleaseKey(e, loadConfig(BASE, ADAPTER_KINDS, CAPABILITIES_BY_KIND), "acme")).toBeNull();
  });

  it("a private scalar of n or n + 1 is null", async () => {
    const { jwk, serverKeyId } = await newKeyPair();
    for (const d of [P256_ORDER, P256_ORDER + 1n]) {
      expect(await loadKey(releaseEnv(serverKeyId, j({ ...jwk, d: b64urlEncode(bytes32(d)) })), "acme"), String(d)).toBeNull();
    }
  });

  it("the y-negated point with d unchanged and the id configured for that point is null (the pair probe, where the id check passes)", async () => {
    const { jwk } = await newKeyPair();
    const x = b64urlDecode(jwk.x)!;
    const negY = bytes32(P256_P - bigOf(b64urlDecode(jwk.y)!));
    const negId = await serverKeyIdOf(concat(Uint8Array.of(4), x, negY));
    expect(await loadKey(releaseEnv(negId, j({ ...jwk, y: b64urlEncode(negY) })), "acme")).toBeNull();
  });

  it("key_ops and ext in the secret cannot widen the key: still sign-only and non-extractable", async () => {
    const { jwk, serverKeyId } = await newKeyPair();
    for (const extra of [{ key_ops: ["verify"] }, { key_ops: ["sign", "verify", "deriveBits"] }, { ext: true }, { ext: false, key_ops: [] }]) {
      const key = await loadKey(releaseEnv(serverKeyId, j({ ...jwk, ...extra })), "acme");
      expect(key, JSON.stringify(extra)).not.toBeNull();
      expect(key!.usages).toEqual(["sign"]);
      expect(key!.extractable).toBe(false);
    }
  });
});
