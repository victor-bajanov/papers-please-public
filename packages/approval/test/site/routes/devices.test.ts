// SPDX-License-Identifier: BUSL-1.1
import { b64urlDecode as contractB64urlDecode, b64urlEncode, deviceIdOf, fingerprintOf, type TenantConfig, type VerifiedIdentity } from "@papers-please/contract";
import { env as poolEnv } from "cloudflare:test";
import { afterEach, describe, expect, it, vi } from "vitest";
import { loadVapid } from "../../../src/push/vapid";
import { configGate } from "../../../src/config/gate";
import { SELF_METHODS } from "../../../src/site/router";
import { statusPage } from "../../../src/site/headers";
import { renderDevicesPage } from "../../../src/site/pages/devices-page";
import { BRAND_HEADER } from "../../../src/site/pages/layout";
import {
  DEVICES_ROUTES,
  addPasskeyBegin,
  addPasskeyFinish,
  devicesPage,
  ppAllowBegin,
  ppAllowFinish,
  ppEnrolBegin,
  ppEnrolFinish,
  ppLookup,
  ppRevoke,
  pushSubscribe,
  pushUnsubscribe,
  removePasskeyBegin,
  removePasskeyFinish,
  userAgentLabel,
} from "../../../src/site/routes/devices";
import { enrolBegin, enrolFinish } from "../../../src/site/routes/enrol";
import { deviceDirectoryRpc, type DeviceDirectoryRpc } from "../../../src/tenant/device-directory";
import { DEVICE_TENANT_METHODS, deviceServiceRpc, type DeviceServiceRpc, type DeviceTenantPort } from "../../../src/user/device-service";
import { insertDevice, type DeviceSummary } from "../../../src/user/devices";
import { listSubscriptions } from "../../../src/user/subscriptions";
import { b64url, b64urlDecode } from "../../../src/util/bytes";
import { inTenantDo } from "../../tenant/support";
import { fakePush, recordingPort } from "../../user/approval-fixtures";
import { inUserDo } from "../../user/support";
import type { SoftAuthenticator } from "../../support/softauth";
import { ACME, authenticator, BETA, createWith, identity, readJson, World } from "./support";

const ALICE = identity("sub-alice", "alice@example.test");
const MALLORY = identity("sub-mallory", "mallory@example.test");

const DIRECTORY_METHODS = ["startEnrolment", "enrolmentStatus", "lookupEnrolment", "claimEnrolment", "activateDevice", "revokeDevice", "lookupDevice", "revokeUserDevices"] as const;

/**
 * The route World plus the pp halves (P4B-06 directory, P4B-09 device
 * service) over the same harness objects. The device service reaches the
 * tenant through `deviceTenant`; each such call runs in the tenant's harness
 * object with a stub made inside the calling object (a stub made by the test
 * cannot be used from inside another object).
 */
class PpWorld extends World {
  private readonly tenantId: DurableObjectId;

  constructor(config?: TenantConfig, opts: { env?: Partial<import("../../../src/env").Env> } = {}) {
    super(config, opts);
    this.tenantId = this.tenantStub.id;
  }

  /** The tenant's device directory, from the test (each call in the tenant's object). */
  get directory(): DeviceDirectoryRpc {
    const out: Record<string, (...a: unknown[]) => Promise<unknown>> = {};
    for (const m of DIRECTORY_METHODS) {
      out[m] = (...a: unknown[]) =>
        inTenantDo((s) => (deviceDirectoryRpc(s) as unknown as Record<string, (...x: unknown[]) => Promise<unknown>>)[m]!(...a), {
          stub: poolEnv.HARNESS_DO.get(this.tenantId),
          clock: this.clock,
          tenant: this.config.tenant,
          env: this.env,
        });
    }
    return out as unknown as DeviceDirectoryRpc;
  }

  /** The device service of `userId`'s object, its tenant port reaching this world's tenant object. */
  devices(userId: string): DeviceServiceRpc {
    const out: Record<string, (...a: unknown[]) => Promise<unknown>> = {};
    const names = Object.keys(deviceServiceRpc({} as never)) as (keyof DeviceServiceRpc)[];
    for (const m of names) {
      out[m] = (...a: unknown[]) =>
        inUserDo(
          (s) => {
            const port = {} as Record<string, (...x: unknown[]) => Promise<unknown>>;
            for (const t of DEVICE_TENANT_METHODS) port[t] = (...x: unknown[]) => (this.directory as unknown as Record<string, (...y: unknown[]) => Promise<unknown>>)[t]!(...x);
            const rpc = deviceServiceRpc(s, { deviceTenant: port as unknown as DeviceTenantPort, fetch: fakePush().fetch, auditPort: recordingPort() });
            return (rpc as unknown as Record<string, (...x: unknown[]) => Promise<unknown>>)[m]!(...a);
          },
          { stub: this.userStub(userId), clock: this.clock, who: { tenant: this.config.tenant, userId }, env: this.env },
        );
    }
    return out as unknown as DeviceServiceRpc;
  }

  override async ctx(id: VerifiedIdentity, path = "/") {
    const base = await super.ctx(id, path);
    if (base.userId !== null) Object.assign(base.user, this.devices(base.userId));
    const tenantDo = base.tenantDo;
    const directory = this.directory;
    const merged = new Proxy({} as typeof tenantDo, {
      get: (_t, name) => ((DIRECTORY_METHODS as readonly (string | symbol)[]).includes(name) ? (directory as unknown as Record<string | symbol, unknown>)[name] : (tenantDo as unknown as Record<string | symbol, unknown>)[name]),
    });
    return { ...base, user: base.user as typeof base.user & DeviceServiceRpc, tenantDo: merged as typeof tenantDo & DeviceDirectoryRpc };
  }
}

async function enrolUser(w: PpWorld, id: typeof ALICE, email: string, opts: { backupEligible?: boolean; label?: string } = {}) {
  const userId = (await w.tenantDo.createUser({ email, role: "user" })).userId;
  const ticket = (await w.tenantDo.issueTicket({ userId, kind: "enrol", issuedBy: "admin" })).secret;
  const b = await readJson(await enrolBegin(await w.post(id, "/enrol/begin", "enrol", { ticket }), await w.ctx(id)));
  const auth = await authenticator(w);
  const o = b.options as { challenge: string; user: { id: string } };
  const response = opts.backupEligible
    ? await auth.register({ challenge: o.challenge, origin: w.origin, userId: b64urlDecode(o.user.id), uv: true, fmt: "none", backupEligible: true, backupState: true })
    : await createWith(auth, w, o);
  const f = await enrolFinish(await w.post(id, "/enrol/finish", "enrol", { ticket, nonce: b.nonce, response, ...(opts.label ? { label: opts.label } : {}) }), await w.ctx(id));
  expect(f.status).toBe(200);
  return { userId, auth };
}

async function addPasskey(w: PpWorld, id: typeof ALICE, signer: SoftAuthenticator, opts: { label?: string } = {}) {
  const begin = await addPasskeyBegin(await w.post(id, "/devices/passkeys/add/begin", "devices", {}), await w.ctx(id));
  if (begin.status !== 200) return { res: begin, next: null };
  const b = await readJson(begin);
  const assertion = await signer.assert({ challenge: (b.assertion as { challenge: string }).challenge, origin: w.origin, uv: true });
  const next = await authenticator(w);
  const registration = await createWith(next, w, b.registration as never);
  const res = await addPasskeyFinish(
    await w.post(id, "/devices/passkeys/add/finish", "devices", {
      assertNonce: b.assertNonce,
      assertion,
      registerNonce: b.registerNonce,
      registration,
      ...(opts.label ? { label: opts.label } : {}),
    }),
    await w.ctx(id),
  );
  return { res, next };
}

async function removePasskey(w: PpWorld, id: typeof ALICE, signer: SoftAuthenticator, credentialId: string) {
  const begin = await removePasskeyBegin(await w.post(id, "/devices/passkeys/remove/begin", "devices", { credentialId }), await w.ctx(id));
  if (begin.status !== 200) return begin;
  const b = await readJson(begin);
  const assertion = await signer.assert({ challenge: (b.options as { challenge: string }).challenge, origin: w.origin, uv: true });
  return removePasskeyFinish(await w.post(id, "/devices/passkeys/remove/finish", "devices", { credentialId, nonce: b.nonce, assertion }), await w.ctx(id));
}

/** Test-only: sets a stored sign counter (a lagging clone). */
async function setCounter(w: PpWorld, userId: string, credentialId: string, n: number): Promise<void> {
  await inUserDo((s) => void s.storage.sql.exec("UPDATE credential SET signCount = ? WHERE credentialId = ?", n, credentialId), {
    stub: w.userStub(userId),
    who: { tenant: "acme", userId },
  });
}

async function events(w: PpWorld): Promise<string[]> {
  return (await w.tenantDo.readAudit({ after: 0, limit: 500, redactForAdmin: false })).rows.map((r) => r.event);
}

async function pushSub(endpoint = "https://fcm.googleapis.com/fcm/send/abc123") {
  const kp = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"])) as CryptoKeyPair;
  const raw = new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
  return { endpoint, expirationTime: null, keys: { p256dh: b64url(raw), auth: b64url(crypto.getRandomValues(new Uint8Array(16))) } };
}

describe("/devices", () => {
  it("routes: GET page and the POSTs, all needing a linked identity", () => {
    expect(DEVICES_ROUTES.map((r) => [r.method, r.path, "allowUnlinked" in r])).toEqual([
      ["GET", "/devices", false],
      ["POST", "/devices/passkeys/add/begin", false],
      ["POST", "/devices/passkeys/add/finish", false],
      ["POST", "/devices/passkeys/remove/begin", false],
      ["POST", "/devices/passkeys/remove/finish", false],
      ["POST", "/devices/push/subscribe", false],
      ["POST", "/devices/push/unsubscribe", false],
      ["POST", "/devices/pp/lookup", false],
      ["POST", "/devices/pp/begin", false],
      ["POST", "/devices/pp/finish", false],
      ["POST", "/devices/pp/revoke", false],
      ["POST", "/devices/pp/allow/begin", false],
      ["POST", "/devices/pp/allow/finish", false],
    ]);
    for (const r of DEVICES_ROUTES) expect(r.access).toBe("authenticated");
  });

  it("adding a passkey needs an assertion from an existing passkey of this user (E1)", async () => {
    const w = new PpWorld();
    const { userId, auth } = await enrolUser(w, ALICE, "alice@example.test");
    // no assertion at all
    const b = await readJson(await addPasskeyBegin(await w.post(ALICE, "/devices/passkeys/add/begin", "devices", {}), await w.ctx(ALICE)));
    const registration = await createWith(await authenticator(w), w, b.registration as never);
    for (const assertion of [undefined, null, {}]) {
      const r = await addPasskeyFinish(
        await w.post(ALICE, "/devices/passkeys/add/finish", "devices", { assertNonce: b.assertNonce, assertion, registerNonce: b.registerNonce, registration }),
        await w.ctx(ALICE),
      );
      expect(r.status).toBe(403);
    }
    expect((await w.tenantDo.getUser(userId))!.credentialCount).toBe(1);
    // with an assertion from her own passkey it works, and the count follows
    const ok = await addPasskey(w, ALICE, auth, { label: "Laptop" });
    expect(ok.res.status).toBe(200);
    expect((await w.tenantDo.getUser(userId))!.credentialCount).toBe(2);
  });

  it("an assertion by another user's credential cannot add a passkey", async () => {
    const w = new PpWorld();
    const alice = await enrolUser(w, ALICE, "alice@example.test");
    const mallory = await enrolUser(w, MALLORY, "mallory@example.test");
    const r = await addPasskey(w, ALICE, mallory.auth);
    expect(r.res.status).toBe(403);
    expect(await readJson(r.res)).toEqual({ error: "passkey_refused", reason: "unknown_credential" });
    expect((await w.tenantDo.getUser(alice.userId))!.credentialCount).toBe(1);
  });

  it("removing a passkey needs an assertion", async () => {
    const w = new PpWorld();
    const { userId, auth } = await enrolUser(w, ALICE, "alice@example.test");
    const { next } = await addPasskey(w, ALICE, auth);
    const b = await readJson(await removePasskeyBegin(await w.post(ALICE, "/devices/passkeys/remove/begin", "devices", { credentialId: next!.id }), await w.ctx(ALICE)));
    const noAssertion = await removePasskeyFinish(
      await w.post(ALICE, "/devices/passkeys/remove/finish", "devices", { credentialId: next!.id, nonce: b.nonce }),
      await w.ctx(ALICE),
    );
    expect(noAssertion.status).toBe(403);
    const r = await removePasskey(w, ALICE, auth, next!.id);
    expect(r.status).toBe(200);
    expect((await w.tenantDo.getUser(userId))!.credentialCount).toBe(1);
  });

  it("the last usable passkey cannot be removed", async () => {
    const w = new PpWorld();
    const { auth } = await enrolUser(w, ALICE, "alice@example.test");
    const r = await removePasskey(w, ALICE, auth, auth.id);
    expect(r.status).toBe(409);
    expect(await readJson(r)).toEqual({ error: "cannot_remove" });
  });

  it("backup flags are shown", async () => {
    const w = new PpWorld();
    const { auth } = await enrolUser(w, ALICE, "alice@example.test", { label: "Hardware key" });
    await addPasskey(w, ALICE, auth, { label: "<b>Synced</b>" });
    const html = await (await devicesPage(w.get("/devices"), await w.ctx(ALICE))).text();
    expect(html).toContain("Hardware key");
    expect(html).toContain("Device-bound (does not sync)");
    expect(html).toContain("&lt;b&gt;Synced&lt;/b&gt;");
    expect(html).not.toContain("<b>Synced</b>");
    expect(html).toContain("Unknown authenticator");
    expect(html).toMatch(/data-csrf="[A-Za-z0-9_-]{43}"/);
  });

  it("a synced passkey is described as synced", async () => {
    const w = new PpWorld();
    await enrolUser(w, ALICE, "alice@example.test", { backupEligible: true });
    const html = await (await devicesPage(w.get("/devices"), await w.ctx(ALICE))).text();
    expect(html).toContain("Synced passkey (backed up)");
    expect(html).toContain("None of your passkeys is device-bound");
  });

  it("subscribe refuses a non-push-service endpoint", async () => {
    const w = new PpWorld();
    const { userId } = await enrolUser(w, ALICE, "alice@example.test");
    for (const endpoint of ["https://evil.example.test/push", "http://fcm.googleapis.com/fcm/send/x", "https://fcm.googleapis.com.evil.test/x"]) {
      const r = await pushSubscribe(await w.post(ALICE, "/devices/push/subscribe", "devices", { subscription: await pushSub(endpoint) }), await w.ctx(ALICE));
      expect(r.status).toBe(400);
      expect(await readJson(r)).toEqual({ error: "invalid_subscription" });
    }
    const subs = await inUserDo((s) => listSubscriptions(s), { stub: w.userStub(userId), who: { tenant: "acme", userId } });
    expect(subs).toEqual([]);
  });

  it("subscribe stores a valid subscription with the VAPID key id; unsubscribe removes it", async () => {
    const w = new PpWorld();
    const { userId } = await enrolUser(w, ALICE, "alice@example.test");
    const r = await pushSubscribe(await w.post(ALICE, "/devices/push/subscribe", "devices", { subscription: await pushSub() }), await w.ctx(ALICE));
    expect(r.status).toBe(200);
    const subs = await inUserDo((s) => listSubscriptions(s), { stub: w.userStub(userId), who: { tenant: "acme", userId } });
    expect(subs.length).toBe(1);
    expect(subs[0]!.vapidKeyId).toBe((await loadVapid(w.env))!.keyId);
    expect(subs[0]!.userAgentLabel).toBe("Chrome on Android");
    const html = await (await devicesPage(w.get("/devices"), await w.ctx(ALICE))).text();
    expect(html).toContain("Chrome on Android");
    expect(html).not.toContain("fcm.googleapis.com");
    const u = await pushUnsubscribe(await w.post(ALICE, "/devices/push/unsubscribe", "devices", { endpointHash: subs[0]!.endpointHash }), await w.ctx(ALICE));
    expect(u.status).toBe(200);
    expect(await inUserDo((s) => listSubscriptions(s).length, { stub: w.userStub(userId), who: { tenant: "acme", userId } })).toBe(0);
  });

  it("subscribe is refused while VAPID is misconfigured, and the page hides the button", async () => {
    const w = new PpWorld(undefined, { env: { VAPID_PUBLIC_KEY: "PASTE_VAPID_PUBLIC_KEY" } });
    await enrolUser(w, ALICE, "alice@example.test");
    const r = await pushSubscribe(await w.post(ALICE, "/devices/push/subscribe", "devices", { subscription: await pushSub() }), await w.ctx(ALICE));
    expect(r.status).toBe(503);
    const html = await (await devicesPage(w.get("/devices"), await w.ctx(ALICE))).text();
    expect(html).not.toContain('id="subscribe"');
    expect(html).not.toContain("data-vapid-key");
  });

  it("subscribe and unsubscribe need the CSRF token and the tenant origin", async () => {
    const w = new PpWorld();
    await enrolUser(w, ALICE, "alice@example.test");
    const r = await pushSubscribe(await w.post(ALICE, "/devices/push/subscribe", "devices", { subscription: await pushSub() }, { csrf: null }), await w.ctx(ALICE));
    expect(r.status).toBe(403);
    const u = await pushUnsubscribe(await w.post(ALICE, "/devices/push/unsubscribe", "enrol", { endpointHash: "0".repeat(64) }), await w.ctx(ALICE));
    expect(u.status).toBe(403);
  });

  it("an unlinked identity is refused", async () => {
    const w = new PpWorld();
    expect((await devicesPage(w.get("/devices"), await w.ctx(ALICE))).status).toBe(403);
    expect((await addPasskeyBegin(await w.post(ALICE, "/devices/passkeys/add/begin", "devices", {}), await w.ctx(ALICE))).status).toBe(403);
  });

  it("a counter fault while adding or removing updates the tenant count and audits the suspension (S1)", async () => {
    const w = new PpWorld();
    const { userId, auth } = await enrolUser(w, ALICE, "alice@example.test");
    const { next } = await addPasskey(w, ALICE, auth);
    expect((await w.tenantDo.getUser(userId))!.credentialCount).toBe(2);
    await setCounter(w, userId, auth.id, 1000);
    const rm = await removePasskey(w, ALICE, auth, next!.id);
    expect(rm.status).toBe(403);
    expect(await readJson(rm)).toEqual({ error: "passkey_refused", reason: "counter" });
    expect((await w.tenantDo.getUser(userId))!.credentialCount).toBe(1);
    await setCounter(w, userId, next!.id, 1000);
    const add = await addPasskey(w, ALICE, next!);
    expect(add.res.status).toBe(403);
    expect((await w.tenantDo.getUser(userId))!.credentialCount).toBe(0);
    expect(await events(w)).toEqual(expect.arrayContaining(["credential.suspended"]));
    expect((await events(w)).filter((e) => e === "credential.suspended").length).toBe(2);
  });

  it("a counter fault notifies the owner and every other active tenant admin (decision 41)", async () => {
    const w = new PpWorld();
    const { userId, auth } = await enrolUser(w, ALICE, "alice@example.test");
    const admin = (await w.tenantDo.createUser({ email: "admin@example.test", role: "tenant_admin" })).userId;
    await w.tenantDo.createUser({ email: "plain@example.test", role: "user" });
    const { next } = await addPasskey(w, ALICE, auth);
    await setCounter(w, userId, auth.id, 1000);
    expect((await removePasskey(w, ALICE, auth, next!.id)).status).toBe(403);
    expect(w.notices).toEqual([
      { userId, audience: "owner" },
      { userId: admin, audience: "admin" },
    ]);
  });

  it("user agent labels are short and generic", () => {
    expect(userAgentLabel("Mozilla/5.0 (iPhone; CPU iPhone OS 18_4 like Mac OS X) AppleWebKit/605.1.15 Version/18.4 Mobile/15E148 Safari/604.1")).toBe(
      "Safari on iPhone",
    );
    expect(userAgentLabel("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Gecko/20100101 Firefox/140.0")).toBe("Firefox on Windows");
    expect(userAgentLabel(null)).toBe("Browser");
  });
});

// ---------------------------------------------------------------------------
// pp devices (P4B-12: D18, D19, D52(h); PROTOCOL §13.3 ship condition)

interface PpKey {
  deviceId: string;
  publicKey: string;
  point: Uint8Array;
}

async function ppKey(): Promise<PpKey> {
  const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const point = new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
  return { deviceId: await deviceIdOf(point), publicKey: b64urlEncode(point), point };
}

const nonce16 = () => b64urlEncode(crypto.getRandomValues(new Uint8Array(16)));

/** `pp enrol` for `key`: the pending enrolment and its code. */
async function startPpEnrol(w: PpWorld, key: PpKey, name = "build-box"): Promise<string> {
  const r = await w.directory.startEnrolment({
    deviceId: key.deviceId,
    publicKey: key.publicKey,
    name,
    assurance: "tpm",
    platform: "linux",
    keyid: key.deviceId,
    nonce: nonce16(),
    created: Math.floor(w.clock.now() / 1000),
    // a distinct client key per enrolment: fixtures never meet the per-source cap (D58)
    source: `test:${crypto.randomUUID()}`,
  });
  if (r.status !== "pending") throw new Error(r.status);
  return r.userCode;
}

/** `/devices/pp/begin` then, with `signer`'s assertion over its challenge, `/devices/pp/finish` with `finish` (default: begin's binding). */
async function ppEnrol(
  w: PpWorld,
  id: VerifiedIdentity,
  signer: SoftAuthenticator,
  code: string,
  o: { allowList?: string; expiry?: string; finish?: (b: Record<string, unknown>) => Record<string, unknown> } = {},
) {
  const begin = await ppEnrolBegin(await w.post(id, "/devices/pp/begin", "devices", { code, allowList: o.allowList ?? "", expiry: o.expiry ?? "none" }), await w.ctx(id));
  if (begin.status !== 200) return { begin, finish: null };
  const b = await readJson(begin);
  const assertion = await signer.assert({ challenge: (b.options as { challenge: string }).challenge, origin: w.origin, uv: true });
  const binding = b.binding as { allowedRefs: string[]; expiryDays: number | null };
  const body = { code, nonce: b.nonce, assertion, allowedRefs: binding.allowedRefs, expiryDays: binding.expiryDays };
  const finish = await ppEnrolFinish(await w.post(id, "/devices/pp/finish", "devices", o.finish ? o.finish(body) : body), await w.ctx(id));
  return { begin, finish, b };
}

async function ownDevices(w: PpWorld, userId: string): Promise<DeviceSummary[]> {
  return w.devices(userId).listOwnDevices();
}

async function missCount(w: PpWorld): Promise<number> {
  return inTenantDo(
    (s) => {
      const t = s.storage.sql.exec("SELECT name FROM sqlite_master WHERE name = 'device_enrolment_miss'").toArray();
      if (t.length === 0) return 0;
      return s.storage.sql.exec<{ n: number }>("SELECT COALESCE(SUM(count), 0) AS n FROM device_enrolment_miss").one().n;
    },
    { stub: w.tenantStub, clock: w.clock, tenant: w.config.tenant, env: w.env },
  );
}

/** The harness's test server key (DEVICE_SERVER_KEYS for acme) and its PROTOCOL §5 fingerprint. */
async function serverKeyFingerprint(w: PpWorld): Promise<string> {
  const keys = JSON.parse(w.env.DEVICE_SERVER_KEYS as string) as Record<string, { serverKey: string }>;
  return fingerprintOf(contractB64urlDecode(keys[w.config.tenant]!.serverKey)!);
}

function summary(o: Partial<DeviceSummary> = {}): DeviceSummary {
  return {
    deviceId: "ppd_" + "A".repeat(43),
    name: "build-box",
    assurance: "tpm",
    platform: "linux",
    fingerprint: "ABCD-EF01-2345-6789-ABCD",
    enrolledAt: Date.UTC(2026, 10, 1),
    expiresAt: null,
    allowedRefs: [],
    revokedAt: null,
    active: true,
    ...o,
  };
}

function pageInput(devices: DeviceSummary[], serverKeyFingerprint: string | null = "1111-2222-3333-4444-5555") {
  return { csrf: "c".repeat(43), credentials: [], subscriptions: [], vapidPublicKey: null, ppDevices: devices, serverKeyFingerprint, now: Date.UTC(2026, 10, 24) };
}

describe("/devices pp section", () => {
  afterEach(() => vi.restoreAllMocks());

  it("SELF_METHODS gains exactly the six /devices device methods, never the device-call methods", () => {
    const m: readonly string[] = SELF_METHODS;
    for (const k of ["enrolDeviceBegin", "enrolDeviceFinish", "allowDeviceBegin", "allowDeviceFinish", "listOwnDevices", "revokeOwnDevice"]) expect(m).toContain(k);
    for (const k of ["createDeviceApproval", "deviceGetApproval", "deviceCancelApproval", "deviceRelease"]) expect(m).not.toContain(k);
    // Card G1: the /grants standing ceremony is the owner's own; still no device-call method
    for (const k of ["beginStandingCreate", "finishStandingCreate", "standingPrefill"]) expect(m).toContain(k);
  });

  it("a malformed DEVICE_SERVER_KEYS writes config.invalid once per distinct value (P4B-03 note)", async () => {
    const lines: string[] = [];
    vi.spyOn(console, "log").mockImplementation((...a: unknown[]) => void lines.push(a.map(String).join(" ")));
    const tag = b64urlEncode(crypto.getRandomValues(new Uint8Array(9)));
    for (const v of [`{"acme":"bad-${tag}-1"}`, `{"acme":"bad-${tag}-1"}`, `{"acme":"bad-${tag}-2"}`]) {
      expect(await configGate({ ...(poolEnv as never as import("../../../src/env").Env), DEVICE_SERVER_KEYS: v }, Date.now())).toBe(false);
    }
    expect(lines.filter((l) => l.includes("config.invalid"))).toHaveLength(2);
    expect(lines.join("\n")).not.toContain(tag);
  });

  it("lookup with a wrong code counts a miss and shows nothing", async () => {
    const w = new PpWorld();
    await enrolUser(w, ALICE, "alice@example.test");
    await startPpEnrol(w, await ppKey());
    const before = await missCount(w);
    const r = await ppLookup(await w.post(ALICE, "/devices/pp/lookup", "devices", { code: "ABCD-EFGH" }), await w.ctx(ALICE));
    expect(r.status).toBe(404);
    expect(await readJson(r)).toStrictEqual({ error: "invalid_code" });
    // one miss, counted against the user and the tenant (D13)
    expect(await missCount(w)).toBe(before + 2);
  });

  it("lookup shows name, platform, self-reported assurance, device fingerprint and the server key fingerprint", async () => {
    const w = new PpWorld();
    await enrolUser(w, ALICE, "alice@example.test");
    const key = await ppKey();
    const code = await startPpEnrol(w, key);
    // the code as pp prints it, with a dash and lower case, is accepted
    const typed = `${code.slice(0, 4)}-${code.slice(4)}`.toLowerCase();
    const r = await ppLookup(await w.post(ALICE, "/devices/pp/lookup", "devices", { code: typed }), await w.ctx(ALICE));
    expect(r.status).toBe(200);
    expect(await readJson(r)).toStrictEqual({
      name: "build-box",
      platform: "linux",
      assurance: "tpm",
      fingerprint: await fingerprintOf(key.point),
      serverKey: await serverKeyFingerprint(w),
    });
    const html = await (await devicesPage(w.get("/devices"), await w.ctx(ALICE))).text();
    expect(html).toContain("self-reported, not attested");
    expect(html).toContain(`Server key <code>${await serverKeyFingerprint(w)}</code>: compare with what <code>pp enrol</code> printed`);
    // nothing of a pending enrolment is on the page before a lookup
    expect(html).not.toContain("build-box");
    expect(html).not.toContain(await fingerprintOf(key.point));
  });

  it("finish without a valid assertion stores nothing", async () => {
    const w = new PpWorld();
    const { userId, auth } = await enrolUser(w, ALICE, "alice@example.test");
    const mallory = await enrolUser(w, MALLORY, "mallory@example.test");
    const key = await ppKey();
    const code = await startPpEnrol(w, key);
    for (const assertion of [undefined, null, "x"]) {
      const r = await ppEnrol(w, ALICE, auth, code, { finish: (b) => ({ ...b, assertion }) });
      expect(r.finish!.status).toBe(403);
      expect(await readJson(r.finish!)).toStrictEqual({ error: "passkey_refused", reason: "malformed" });
    }
    // a signed assertion by someone else's passkey is refused; the claim is spent (fail closed)
    const r = await ppEnrol(w, ALICE, mallory.auth, code);
    expect(r.finish!.status).toBe(403);
    expect(await readJson(r.finish!)).toStrictEqual({ error: "passkey_refused", reason: "unknown_credential" });
    expect(await ownDevices(w, userId)).toStrictEqual([]);
    expect((await w.directory.lookupDevice(key.deviceId))?.status).not.toBe("active");
  });

  it("finish writes the row and the index, and enrol/status then answers enrolled", async () => {
    const w = new PpWorld();
    const { userId, auth } = await enrolUser(w, ALICE, "alice@example.test");
    const key = await ppKey();
    const code = await startPpEnrol(w, key);
    const r = await ppEnrol(w, ALICE, auth, code, { allowList: "cf-prod, cf-acct\nother:ref", expiry: "30" });
    expect(r.begin.status).toBe(200);
    expect(r.b!.binding).toStrictEqual({ allowedRefs: ["cf-prod", "cf-acct", "other:ref"], expiryDays: 30 });
    expect(r.finish!.status).toBe(200);
    expect(await readJson(r.finish!)).toStrictEqual({ ok: true });
    const [d] = await ownDevices(w, userId);
    expect(d).toMatchObject({ deviceId: key.deviceId, name: "build-box", assurance: "tpm", platform: "linux", allowedRefs: ["cf-prod", "cf-acct", "other:ref"], active: true });
    expect(d!.expiresAt).toBe(d!.enrolledAt + 30 * 86_400_000);
    expect(await w.directory.lookupDevice(key.deviceId)).toMatchObject({ status: "active", userId });
    const status = await w.directory.enrolmentStatus({ deviceId: key.deviceId, nonce: nonce16(), created: Math.floor(w.clock.now() / 1000) });
    expect(status).toStrictEqual({ status: "enrolled" });
    // the page lists it, with the fingerprint and the expiry
    const html = await (await devicesPage(w.get("/devices"), await w.ctx(ALICE))).text();
    expect(html).toContain(await fingerprintOf(key.point));
    expect(html).toContain("build-box");
    expect(html).toContain(`data-revoke-device="${key.deviceId}"`);
    expect(html).toContain(`data-allow-device="${key.deviceId}"`);
  });

  it("begin refuses a bad allow-list or expiry before the code is used", async () => {
    const w = new PpWorld();
    await enrolUser(w, ALICE, "alice@example.test");
    const code = await startPpEnrol(w, await ppKey());
    const cases: [Record<string, unknown>, string][] = [
      [{ allowList: "a a", expiry: "none" }, "invalid_allow_list"],
      [{ allowList: "* a", expiry: "none" }, "invalid_allow_list"],
      [{ allowList: "bad~ref", expiry: "none" }, "invalid_allow_list"],
      [{ allowList: Array.from({ length: 65 }, (_, i) => `r${i}`).join(" "), expiry: "none" }, "invalid_allow_list"],
      [{ allowList: ["a"], expiry: "none" }, "invalid_allow_list"],
      [{ allowList: "", expiry: "7" }, "invalid_expiry"],
      [{ allowList: "", expiry: 30 }, "invalid_expiry"],
      [{ allowList: "", expiry: "030" }, "invalid_expiry"],
      [{ allowList: "", expiry: "0365" }, "invalid_expiry"],
    ];
    for (const [body, error] of cases) {
      const r = await ppEnrolBegin(await w.post(ALICE, "/devices/pp/begin", "devices", { code, ...body }), await w.ctx(ALICE));
      expect(r.status).toBe(400);
      expect(await readJson(r)).toStrictEqual({ error });
    }
    // the code still has all five lookups
    for (let i = 0; i < 5; i++) expect((await ppLookup(await w.post(ALICE, "/devices/pp/lookup", "devices", { code }), await w.ctx(ALICE))).status).toBe(200);
    // "*" alone is the wildcard
    const ok = await ppEnrolBegin(await w.post(ALICE, "/devices/pp/begin", "devices", { code: await startPpEnrol(w, await ppKey()), allowList: " * ", expiry: "365" }), await w.ctx(ALICE));
    expect((await readJson(ok)).binding).toStrictEqual({ allowedRefs: ["*"], expiryDays: 365 });
  });

  it("a finish that differs from begin spends the claim and answers replay (D52(h))", async () => {
    const w = new PpWorld();
    const { userId, auth } = await enrolUser(w, ALICE, "alice@example.test");
    const key = await ppKey();
    const code = await startPpEnrol(w, key);
    const r = await ppEnrol(w, ALICE, auth, code, { allowList: "cf-prod", expiry: "90", finish: (b) => ({ ...b, allowedRefs: ["*"] }) });
    expect(r.finish!.status).toBe(403);
    expect(await readJson(r.finish!)).toStrictEqual({ error: "passkey_refused", reason: "replay" });
    expect(await ownDevices(w, userId)).toStrictEqual([]);
    // the claim is spent: the owner has to run pp enrol again
    const again = await ppEnrol(w, ALICE, auth, code, { allowList: "cf-prod", expiry: "90" });
    expect(again.finish!.status).toBe(404);
    expect(await ownDevices(w, userId)).toStrictEqual([]);
  });

  it("a claimed code cannot be finished by another user", async () => {
    const w = new PpWorld();
    const alice = await enrolUser(w, ALICE, "alice@example.test");
    const mallory = await enrolUser(w, MALLORY, "mallory@example.test");
    const key = await ppKey();
    const code = await startPpEnrol(w, key);
    // Mallory starts a ceremony while the code is unclaimed
    const mb = await readJson(await ppEnrolBegin(await w.post(MALLORY, "/devices/pp/begin", "devices", { code, allowList: "*", expiry: "none" }), await w.ctx(MALLORY)));
    // Alice enrols it
    expect((await ppEnrol(w, ALICE, alice.auth, code)).finish!.status).toBe(200);
    // Mallory cannot finish, look it up or begin again
    const massert = await mallory.auth.assert({ challenge: (mb.options as { challenge: string }).challenge, origin: w.origin, uv: true });
    const mf = await ppEnrolFinish(
      await w.post(MALLORY, "/devices/pp/finish", "devices", { code, nonce: mb.nonce, assertion: massert, allowedRefs: ["*"], expiryDays: null }),
      await w.ctx(MALLORY),
    );
    expect(mf.status).toBe(404);
    expect(await readJson(mf)).toStrictEqual({ error: "invalid_code" });
    expect((await ppLookup(await w.post(MALLORY, "/devices/pp/lookup", "devices", { code }), await w.ctx(MALLORY))).status).toBe(404);
    expect(await ownDevices(w, mallory.userId)).toStrictEqual([]);
    expect(await w.directory.lookupDevice(key.deviceId)).toMatchObject({ status: "active", userId: alice.userId });
  });

  it("too many wrong codes: lookup still says invalid_code, finish says too_many_attempts (as /link)", async () => {
    const w = new PpWorld();
    const { auth } = await enrolUser(w, ALICE, "alice@example.test");
    const code = await startPpEnrol(w, await ppKey());
    const b = await readJson(await ppEnrolBegin(await w.post(ALICE, "/devices/pp/begin", "devices", { code, allowList: "", expiry: "none" }), await w.ctx(ALICE)));
    for (let i = 0; i < 10; i++) await ppLookup(await w.post(ALICE, "/devices/pp/lookup", "devices", { code: "ZZZZZZZZ" }), await w.ctx(ALICE));
    const l = await ppLookup(await w.post(ALICE, "/devices/pp/lookup", "devices", { code }), await w.ctx(ALICE));
    expect(l.status).toBe(404);
    expect(await readJson(l)).toStrictEqual({ error: "invalid_code" });
    const assertion = await auth.assert({ challenge: (b.options as { challenge: string }).challenge, origin: w.origin, uv: true });
    const f = await ppEnrolFinish(await w.post(ALICE, "/devices/pp/finish", "devices", { code, nonce: b.nonce, assertion, allowedRefs: [], expiryDays: null }), await w.ctx(ALICE));
    expect(f.status).toBe(429);
    expect(await readJson(f)).toStrictEqual({ error: "too_many_attempts" });
  });

  it("revoke needs CSRF only and takes effect on the next device request", async () => {
    const w = new PpWorld();
    const { userId, auth } = await enrolUser(w, ALICE, "alice@example.test");
    const key = await ppKey();
    expect((await ppEnrol(w, ALICE, auth, await startPpEnrol(w, key))).finish!.status).toBe(200);
    const call = () => ({ keyid: key.deviceId, nonce: nonce16(), created: Math.floor(w.clock.now() / 1000) });
    const approvalId = "B".repeat(22);
    expect(await w.devices(userId).deviceGetApproval({ verified: call(), approvalId, waitMs: 0 })).toStrictEqual({ status: "not_found" });
    // without CSRF, or with another page's token, nothing happens
    expect((await ppRevoke(await w.post(ALICE, "/devices/pp/revoke", "devices", { deviceId: key.deviceId }, { csrf: null }), await w.ctx(ALICE))).status).toBe(403);
    expect((await ppRevoke(await w.post(ALICE, "/devices/pp/revoke", "link", { deviceId: key.deviceId }), await w.ctx(ALICE))).status).toBe(403);
    expect((await ownDevices(w, userId))[0]!.active).toBe(true);
    // with the token and no passkey
    const r = await ppRevoke(await w.post(ALICE, "/devices/pp/revoke", "devices", { deviceId: key.deviceId }), await w.ctx(ALICE));
    expect(r.status).toBe(200);
    expect(await readJson(r)).toStrictEqual({ ok: true, changed: true });
    expect(await w.devices(userId).deviceGetApproval({ verified: call(), approvalId, waitMs: 0 })).toStrictEqual({ http: 403 });
    expect((await w.directory.lookupDevice(key.deviceId))?.status).toBe("revoked");
    // a repeat is not an error; another user's or an unknown device is not found
    expect(await readJson(await ppRevoke(await w.post(ALICE, "/devices/pp/revoke", "devices", { deviceId: key.deviceId }), await w.ctx(ALICE)))).toStrictEqual({ ok: true, changed: false });
    await enrolUser(w, MALLORY, "mallory@example.test");
    for (const deviceId of [key.deviceId, "ppd_x", 7]) {
      const m = await ppRevoke(await w.post(MALLORY, "/devices/pp/revoke", "devices", { deviceId }), await w.ctx(MALLORY));
      expect(m.status).toBe(404);
      expect(await readJson(m)).toStrictEqual({ error: "device_not_found" });
    }
    const html = await (await devicesPage(w.get("/devices"), await w.ctx(ALICE))).text();
    expect(html).toContain("Revoked");
    expect(html).not.toContain(`data-revoke-device="${key.deviceId}"`);
    expect(html).not.toContain(`data-allow-device="${key.deviceId}"`);
  });

  it("allow-list editing needs a passkey assertion", async () => {
    const w = new PpWorld();
    const { userId, auth } = await enrolUser(w, ALICE, "alice@example.test");
    const mallory = await enrolUser(w, MALLORY, "mallory@example.test");
    const key = await ppKey();
    expect((await ppEnrol(w, ALICE, auth, await startPpEnrol(w, key), { allowList: "cf-prod" })).finish!.status).toBe(200);
    const begin = async () => readJson(await ppAllowBegin(await w.post(ALICE, "/devices/pp/allow/begin", "devices", { deviceId: key.deviceId, allowList: "*" }), await w.ctx(ALICE)));
    const finish = async (body: Record<string, unknown>) => ppAllowFinish(await w.post(ALICE, "/devices/pp/allow/finish", "devices", body), await w.ctx(ALICE));
    const b = await begin();
    expect(b.binding).toStrictEqual({ deviceId: key.deviceId, allowedRefs: ["*"] });
    for (const assertion of [undefined, null]) {
      const r = await finish({ deviceId: key.deviceId, nonce: b.nonce, assertion, allowedRefs: ["*"] });
      expect(r.status).toBe(403);
    }
    const other = await mallory.auth.assert({ challenge: (b.options as { challenge: string }).challenge, origin: w.origin, uv: true });
    expect((await finish({ deviceId: key.deviceId, nonce: b.nonce, assertion: other, allowedRefs: ["*"] })).status).toBe(403);
    // an assertion over the list begin bound does not store a different list
    const own = await auth.assert({ challenge: (b.options as { challenge: string }).challenge, origin: w.origin, uv: true });
    const swapped = await finish({ deviceId: key.deviceId, nonce: b.nonce, assertion: own, allowedRefs: ["cf-acct"] });
    expect(swapped.status).toBe(403);
    expect((await ownDevices(w, userId))[0]!.allowedRefs).toStrictEqual(["cf-prod"]);
    // malformed lists never reach the object
    const bad = await finish({ deviceId: key.deviceId, nonce: b.nonce, assertion: own, allowedRefs: ["*", "x"] });
    expect(bad.status).toBe(400);
    expect(await readJson(bad)).toStrictEqual({ error: "invalid_allow_list" });
    // with a fresh ceremony and the bound list it is stored
    const b2 = await begin();
    const ok = await finish({
      deviceId: key.deviceId,
      nonce: b2.nonce,
      assertion: await auth.assert({ challenge: (b2.options as { challenge: string }).challenge, origin: w.origin, uv: true }),
      allowedRefs: ["*"],
    });
    expect(ok.status).toBe(200);
    expect((await ownDevices(w, userId))[0]!.allowedRefs).toStrictEqual(["*"]);
    // allow/begin for a device that is not this user's is not found
    const mb = await ppAllowBegin(await w.post(MALLORY, "/devices/pp/allow/begin", "devices", { deviceId: key.deviceId, allowList: "*" }), await w.ctx(MALLORY));
    expect(mb.status).toBe(404);
    expect(await readJson(mb)).toStrictEqual({ error: "device_not_found" });
  });

  it("a counter fault during an allow-list assertion updates the tenant count and audits the suspension (S1)", async () => {
    const w = new PpWorld();
    const { userId, auth } = await enrolUser(w, ALICE, "alice@example.test");
    const key = await ppKey();
    expect((await ppEnrol(w, ALICE, auth, await startPpEnrol(w, key))).finish!.status).toBe(200);
    await setCounter(w, userId, auth.id, 100_000);
    const b = await readJson(await ppAllowBegin(await w.post(ALICE, "/devices/pp/allow/begin", "devices", { deviceId: key.deviceId, allowList: "*" }), await w.ctx(ALICE)));
    const r = await ppAllowFinish(
      await w.post(ALICE, "/devices/pp/allow/finish", "devices", {
        deviceId: key.deviceId,
        nonce: b.nonce,
        assertion: await auth.assert({ challenge: (b.options as { challenge: string }).challenge, origin: w.origin, uv: true }),
        allowedRefs: ["*"],
      }),
      await w.ctx(ALICE),
    );
    expect(r.status).toBe(403);
    expect(await readJson(r)).toStrictEqual({ error: "passkey_refused", reason: "counter" });
    expect((await w.tenantDo.getUser(userId))!.credentialCount).toBe(0);
    expect(await events(w)).toContain("credential.suspended");
    expect(w.notices).toContainEqual({ userId, audience: "owner" });
  });

  it("a name containing markup is escaped", () => {
    const html = renderDevicesPage(
      pageInput([
        summary({ name: '<img src=x onerror="alert(1)">', allowedRefs: ["<script>", "a&b"] }),
        summary({ deviceId: "ppd_" + "B".repeat(43), name: "abc‮def⁦x", fingerprint: "<b>FP</b>" }),
      ]),
    );
    // the only image is the layout's fixed brand header
    expect(html.replace(BRAND_HEADER, "")).not.toContain("<img");
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("<b>FP</b>");
    expect(html).toContain("&lt;img src=x onerror=&quot;alert(1)&quot;&gt;");
    expect(html).toContain("&lt;script&gt;");
    expect(html).not.toMatch(/[‪-‮⁦-⁩]/u);
    expect(html).toContain("<bdi>abc def x</bdi>");
  });

  it("a device whose record no longer parses is inactive, can be revoked, and has no allow-list editor", () => {
    const id = "ppd_" + "C".repeat(43);
    const html = renderDevicesPage(pageInput([summary({ deviceId: id, assurance: "unknown", platform: "unknown", active: false })]));
    expect(html).toContain(`data-revoke-device="${id}"`);
    expect(html).not.toContain(`data-allow-device="${id}"`);
    expect(html).toContain("Inactive");
  });

  it("an expired device shows as expired with a revoke control and no allow-list editor", () => {
    const id = "ppd_" + "D".repeat(43);
    const html = renderDevicesPage(pageInput([summary({ deviceId: id, expiresAt: Date.UTC(2026, 10, 2), active: false })]));
    expect(html).toContain("Expired");
    expect(html).toContain(`data-revoke-device="${id}"`);
    expect(html).not.toContain(`data-allow-device="${id}"`);
  });

  it("the page shows at most 20 revoked devices", () => {
    const revoked = Array.from({ length: 30 }, (_, i) => summary({ deviceId: "ppd_" + String(i).padStart(2, "0") + "E".repeat(41), revokedAt: Date.UTC(2026, 10, 3) + i, active: false }));
    const html = renderDevicesPage(pageInput(revoked));
    expect(html.match(/<li data-pp-device/g)).toHaveLength(20);
    expect(html).toContain("10 older revoked devices are not shown.");
  });

  it("a tenant with a server key that no verifier serves shows no enrol form and answers pp_unavailable", async () => {
    // acme keeps its DEVICE_SERVER_KEYS entry, but no VERIFIERS entry lists it (D21's two-part test, D53/D57)
    const w = new PpWorld(ACME, { env: { VERIFIERS: '{"vault-beta":{"tenants":["beta"]}}' } });
    const { userId, auth } = await enrolUser(w, ALICE, "alice@example.test");
    // a device enrolled while acme was served stays manageable
    const key = await ppKey();
    await inUserDo(
      (st) => {
        const r = insertDevice(st, { deviceId: key.deviceId, publicKey: key.publicKey, name: "build-box", assurance: "tpm", platform: "linux", assertionRef: auth.id, expiryDays: null, allowedRefs: [] });
        if (!r.ok) throw new Error(r.code);
      },
      { stub: w.userStub(userId), clock: w.clock, who: { tenant: "acme", userId }, env: w.env },
    );
    const code = await startPpEnrol(w, await ppKey());
    const html = await (await devicesPage(w.get("/devices"), await w.ctx(ALICE))).text();
    expect(html).not.toContain("Server key");
    expect(html).not.toContain('id="pp-lookup"');
    expect(html).toContain("This site does not take pp devices right now.");
    const before = await missCount(w);
    for (const [path, handler, body] of [
      ["/devices/pp/lookup", ppLookup, { code }],
      ["/devices/pp/begin", ppEnrolBegin, { code, allowList: "", expiry: "none" }],
      ["/devices/pp/finish", ppEnrolFinish, { code, nonce: "N".repeat(43), assertion: { id: auth.id }, allowedRefs: [], expiryDays: null }],
    ] as const) {
      const r = await handler(await w.post(ALICE, path, "devices", body), await w.ctx(ALICE));
      expect(r.status, path).toBe(404);
      expect(await readJson(r), path).toStrictEqual({ error: "pp_unavailable" });
    }
    expect(await missCount(w)).toBe(before);
    // the page still lists the device with its controls; allow-list editing and revoke still work
    expect(html).toContain(`data-allow-device="${key.deviceId}"`);
    expect(html).toContain(`data-revoke-device="${key.deviceId}"`);
    const ab = await ppAllowBegin(await w.post(ALICE, "/devices/pp/allow/begin", "devices", { deviceId: key.deviceId, allowList: "*" }), await w.ctx(ALICE));
    expect(ab.status).toBe(200);
    const rv = await ppRevoke(await w.post(ALICE, "/devices/pp/revoke", "devices", { deviceId: key.deviceId }), await w.ctx(ALICE));
    expect(rv.status).not.toBe(404);
    expect((await ownDevices(w, userId))[0]!.revokedAt).not.toBeNull();
  });

  it("the server key fingerprint is absent when the tenant serves no pp", async () => {
    const w = new PpWorld(BETA);
    await enrolUser(w, ALICE, "alice@example.test");
    const html = await (await devicesPage(w.get("/devices"), await w.ctx(ALICE))).text();
    expect(html).not.toContain("Server key");
    expect(html).not.toContain('id="pp-lookup"');
    expect(html).toContain("This site does not take pp devices right now.");
    const before = await missCount(w);
    for (const [path, handler, body] of [
      ["/devices/pp/lookup", ppLookup, { code: "ABCDEFGH" }],
      ["/devices/pp/begin", ppEnrolBegin, { code: "ABCDEFGH", allowList: "", expiry: "none" }],
      ["/devices/pp/finish", ppEnrolFinish, { code: "ABCDEFGH", nonce: "N".repeat(43), assertion: { id: "x" }, allowedRefs: [], expiryDays: null }],
    ] as const) {
      const r = await handler(await w.post(ALICE, path, "devices", body), await w.ctx(ALICE));
      expect(r.status).toBe(404);
      expect(await readJson(r)).toStrictEqual({ error: "pp_unavailable" });
    }
    expect(await missCount(w)).toBe(before);
    // and acme's page has it
    const acme = new PpWorld(ACME);
    await enrolUser(acme, ALICE, "alice@example.test");
    const acmeHtml = await (await devicesPage(acme.get("/devices"), await acme.ctx(ALICE))).text();
    expect(acmeHtml).toContain(`Server key <code>${await serverKeyFingerprint(acme)}</code>`);
    expect(acmeHtml).toContain('id="pp-lookup"');
  });

  it("no user code, public key, device name or assertion appears in any log line (B7)", async () => {
    const lines: string[] = [];
    vi.spyOn(console, "log").mockImplementation((...a: unknown[]) => void lines.push(a.map(String).join(" ")));
    vi.spyOn(console, "error").mockImplementation((...a: unknown[]) => void lines.push(a.map(String).join(" ")));
    vi.spyOn(console, "warn").mockImplementation((...a: unknown[]) => void lines.push(a.map(String).join(" ")));
    const w = new PpWorld();
    const { userId, auth } = await enrolUser(w, ALICE, "alice@example.test");
    const key = await ppKey();
    const code = await startPpEnrol(w, key, "secret-name-marker");
    await ppLookup(await w.post(ALICE, "/devices/pp/lookup", "devices", { code: "WRONGCOD" }), await w.ctx(ALICE));
    await ppLookup(await w.post(ALICE, "/devices/pp/lookup", "devices", { code }), await w.ctx(ALICE));
    // a refused finish (arguments that differ from begin's)
    const refusedKey = await ppKey();
    const refusedCode = await startPpEnrol(w, refusedKey, "refused-name-marker");
    const refusedRun = await ppEnrol(w, ALICE, auth, refusedCode, { allowList: "refused-ref-marker", finish: (b) => ({ ...b, allowedRefs: ["*"] }) });
    expect(refusedRun.finish!.status).toBe(403);
    // a successful enrolment and an allow-list edit
    const r = await ppEnrol(w, ALICE, auth, code, { allowList: "ref-marker" });
    expect(r.finish!.status).toBe(200);
    const ab = await readJson(await ppAllowBegin(await w.post(ALICE, "/devices/pp/allow/begin", "devices", { deviceId: key.deviceId, allowList: "edit-ref-marker" }), await w.ctx(ALICE)));
    const edit = await ppAllowFinish(
      await w.post(ALICE, "/devices/pp/allow/finish", "devices", {
        deviceId: key.deviceId,
        nonce: ab.nonce,
        assertion: await auth.assert({ challenge: (ab.options as { challenge: string }).challenge, origin: w.origin, uv: true }),
        allowedRefs: ["edit-ref-marker"],
      }),
      await w.ctx(ALICE),
    );
    expect(edit.status).toBe(200);
    await ppRevoke(await w.post(ALICE, "/devices/pp/revoke", "devices", { deviceId: key.deviceId }), await w.ctx(ALICE));
    // a counter fault during an enrolment (last: it suspends the only passkey)
    const counterKey = await ppKey();
    const counterCode = await startPpEnrol(w, counterKey, "counter-name-marker");
    await setCounter(w, userId, auth.id, 100_000);
    const counterRun = await ppEnrol(w, ALICE, auth, counterCode, { allowList: "counter-ref-marker" });
    expect(await readJson(counterRun.finish!)).toStrictEqual({ error: "passkey_refused", reason: "counter" });
    const dump = lines.join("\n");
    for (const marker of [
      code,
      refusedCode,
      counterCode,
      "WRONGCOD",
      key.publicKey,
      refusedKey.publicKey,
      counterKey.publicKey,
      "secret-name-marker",
      "refused-name-marker",
      "counter-name-marker",
      "ref-marker",
      auth.id,
    ]) {
      expect(dump).not.toContain(marker);
    }
  });

  it("the enrolment finish's counter fault updates the tenant count and audits the suspension (S1)", async () => {
    const w = new PpWorld();
    const { userId, auth } = await enrolUser(w, ALICE, "alice@example.test");
    const key = await ppKey();
    const code = await startPpEnrol(w, key);
    await setCounter(w, userId, auth.id, 100_000);
    const r = await ppEnrol(w, ALICE, auth, code);
    expect(r.finish!.status).toBe(403);
    expect(await readJson(r.finish!)).toStrictEqual({ error: "passkey_refused", reason: "counter" });
    expect((await w.tenantDo.getUser(userId))!.credentialCount).toBe(0);
    expect((await events(w)).filter((e) => e === "credential.suspended")).toHaveLength(1);
    expect(w.notices).toContainEqual({ userId, audience: "owner" });
    expect(await ownDevices(w, userId)).toStrictEqual([]);
  });

  it("every pp route refuses a missing token, another page's token and an unlinked identity, before any lookup", async () => {
    const w = new PpWorld();
    const { userId, auth } = await enrolUser(w, ALICE, "alice@example.test");
    const key = await ppKey();
    expect((await ppEnrol(w, ALICE, auth, await startPpEnrol(w, key), { allowList: "cf-prod" })).finish!.status).toBe(200);
    const code = await startPpEnrol(w, await ppKey());
    const nonce = "N".repeat(43);
    const routes = [
      ["/devices/pp/lookup", ppLookup, { code }],
      ["/devices/pp/begin", ppEnrolBegin, { code, allowList: "", expiry: "none" }],
      ["/devices/pp/finish", ppEnrolFinish, { code, nonce, assertion: { id: auth.id }, allowedRefs: [], expiryDays: null }],
      ["/devices/pp/revoke", ppRevoke, { deviceId: key.deviceId }],
      ["/devices/pp/allow/begin", ppAllowBegin, { deviceId: key.deviceId, allowList: "*" }],
      ["/devices/pp/allow/finish", ppAllowFinish, { deviceId: key.deviceId, nonce, assertion: { id: auth.id }, allowedRefs: ["*"] }],
    ] as const;
    const GUARD_403 = await statusPage(403).text();
    const before = await missCount(w);
    for (const [path, handler, body] of routes) {
      const attempts = [
        { id: ALICE, req: await w.post(ALICE, path, "devices", body, { csrf: null }) },
        { id: ALICE, req: await w.post(ALICE, path, "link", body) },
        // an identity with no directory link (route-level check; the router answers "not enrolled" before this)
        { id: MALLORY, req: await w.post(MALLORY, path, "devices", body) },
      ];
      for (const a of attempts) {
        const r = await handler(a.req, await w.ctx(a.id));
        // the guard's own fixed 403 page, never a handler's JSON refusal (finish routes also answer 403 JSON with a valid token)
        expect(r.status, path).toBe(403);
        expect(r.headers.get("Content-Type"), path).toBe("text/html; charset=utf-8");
        expect(await r.text(), path).toBe(GUARD_403);
      }
    }
    expect(await missCount(w)).toBe(before);
    // nothing changed: the device is active with its list, and the code still has all five lookups
    expect(await ownDevices(w, userId)).toMatchObject([{ deviceId: key.deviceId, active: true, allowedRefs: ["cf-prod"] }]);
    for (let i = 0; i < 5; i++) expect((await ppLookup(await w.post(ALICE, "/devices/pp/lookup", "devices", { code }), await w.ctx(ALICE))).status).toBe(200);
  });

  describe("an assertion for one action cannot be replayed for another (probe A)", () => {
    async function twoDevices() {
      const w = new PpWorld();
      const { userId, auth } = await enrolUser(w, ALICE, "alice@example.test");
      const k1 = await ppKey();
      const k2 = await ppKey();
      expect((await ppEnrol(w, ALICE, auth, await startPpEnrol(w, k1), { allowList: "one" })).finish!.status).toBe(200);
      expect((await ppEnrol(w, ALICE, auth, await startPpEnrol(w, k2), { allowList: "two" })).finish!.status).toBe(200);
      return { w, userId, auth, k1, k2 };
    }

    async function allowCeremony(w: PpWorld, auth: SoftAuthenticator, deviceId: string, allowList: string) {
      const b = await readJson(await ppAllowBegin(await w.post(ALICE, "/devices/pp/allow/begin", "devices", { deviceId, allowList }), await w.ctx(ALICE)));
      return { nonce: b.nonce, assertion: await auth.assert({ challenge: (b.options as { challenge: string }).challenge, origin: w.origin, uv: true }) };
    }

    async function enrolCeremony(w: PpWorld, auth: SoftAuthenticator, code: string, allowList = "", expiry = "none") {
      const b = await readJson(await ppEnrolBegin(await w.post(ALICE, "/devices/pp/begin", "devices", { code, allowList, expiry }), await w.ctx(ALICE)));
      return { nonce: b.nonce, assertion: await auth.assert({ challenge: (b.options as { challenge: string }).challenge, origin: w.origin, uv: true }), binding: b.binding };
    }

    const lists = async (w: PpWorld, userId: string) => (await ownDevices(w, userId)).map((d) => [d.deviceId, d.allowedRefs, d.expiresAt]);

    it("an allow-list assertion for device 1 does not edit device 2", async () => {
      const { w, userId, auth, k1, k2 } = await twoDevices();
      const before = await lists(w, userId);
      const c = await allowCeremony(w, auth, k1.deviceId, "*");
      const r = await ppAllowFinish(await w.post(ALICE, "/devices/pp/allow/finish", "devices", { deviceId: k2.deviceId, ...c, allowedRefs: ["*"] }), await w.ctx(ALICE));
      expect(r.status).toBe(403);
      expect(await lists(w, userId)).toStrictEqual(before);
    });

    it("an allow-list assertion does not finish an enrolment", async () => {
      const { w, userId, auth, k1 } = await twoDevices();
      const before = await lists(w, userId);
      const fresh = await ppKey();
      const code = await startPpEnrol(w, fresh);
      const c = await allowCeremony(w, auth, k1.deviceId, "");
      const r = await ppEnrolFinish(await w.post(ALICE, "/devices/pp/finish", "devices", { code, ...c, allowedRefs: [], expiryDays: null }), await w.ctx(ALICE));
      expect(r.status).toBe(403);
      expect(await lists(w, userId)).toStrictEqual(before);
      expect((await w.directory.lookupDevice(fresh.deviceId))?.status).not.toBe("active");
    });

    it("an enrolment assertion does not edit an allow-list", async () => {
      const { w, userId, auth, k1 } = await twoDevices();
      const before = await lists(w, userId);
      const c = await enrolCeremony(w, auth, await startPpEnrol(w, await ppKey()));
      const r = await ppAllowFinish(
        await w.post(ALICE, "/devices/pp/allow/finish", "devices", { deviceId: k1.deviceId, nonce: c.nonce, assertion: c.assertion, allowedRefs: [] }),
        await w.ctx(ALICE),
      );
      expect(r.status).toBe(403);
      expect(await lists(w, userId)).toStrictEqual(before);
    });

    it("an enrolment assertion for one code does not enrol another code's device", async () => {
      const { w, userId, auth } = await twoDevices();
      const before = await lists(w, userId);
      const a = await ppKey();
      const b = await ppKey();
      const codeA = await startPpEnrol(w, a);
      const codeB = await startPpEnrol(w, b);
      const c = await enrolCeremony(w, auth, codeA);
      const r = await ppEnrolFinish(await w.post(ALICE, "/devices/pp/finish", "devices", { code: codeB, nonce: c.nonce, assertion: c.assertion, allowedRefs: [], expiryDays: null }), await w.ctx(ALICE));
      expect(r.status).toBe(403);
      expect(await lists(w, userId)).toStrictEqual(before);
      for (const k of [a, b]) expect((await w.directory.lookupDevice(k.deviceId))?.status).not.toBe("active");
    });

    it("an expiry swapped at finish is refused", async () => {
      const { w, userId, auth } = await twoDevices();
      const before = await lists(w, userId);
      const k = await ppKey();
      const code = await startPpEnrol(w, k);
      const c = await enrolCeremony(w, auth, code, "", "30");
      expect(c.binding).toStrictEqual({ allowedRefs: [], expiryDays: 30 });
      const r = await ppEnrolFinish(await w.post(ALICE, "/devices/pp/finish", "devices", { code, nonce: c.nonce, assertion: c.assertion, allowedRefs: [], expiryDays: 90 }), await w.ctx(ALICE));
      expect(r.status).toBe(403);
      expect(await lists(w, userId)).toStrictEqual(before);
    });

    it("a successful finish repeated changes nothing", async () => {
      const { w, userId, auth } = await twoDevices();
      const k = await ppKey();
      const code = await startPpEnrol(w, k);
      const c = await enrolCeremony(w, auth, code, "x");
      const body = { code, nonce: c.nonce, assertion: c.assertion, allowedRefs: ["x"], expiryDays: null };
      expect((await ppEnrolFinish(await w.post(ALICE, "/devices/pp/finish", "devices", body), await w.ctx(ALICE))).status).toBe(200);
      const after = await lists(w, userId);
      const again = await ppEnrolFinish(await w.post(ALICE, "/devices/pp/finish", "devices", body), await w.ctx(ALICE));
      expect(again.status).toBe(403);
      expect(await lists(w, userId)).toStrictEqual(after);
      expect(await w.directory.lookupDevice(k.deviceId)).toMatchObject({ status: "active", userId });
    });
  });
});
