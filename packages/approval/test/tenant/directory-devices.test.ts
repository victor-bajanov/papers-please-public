// SPDX-License-Identifier: BUSL-1.1
// P4B-21a: markRemoved revokes the removed user's pp devices in its own
// transaction, so no device call is served between the directory half of a
// deprovision and the user object's half (security pass finding 1).
import { b64urlEncode, deviceIdOf } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { createUser, markRemoved } from "../../src/tenant/directory";
import { deviceDirectoryRpc, type DeviceDirectoryRpc } from "../../src/tenant/device-directory";
import type { TenantState } from "../../src/tenant/state";
import { inTenantDo } from "./support";

interface TestDevice {
  deviceId: string;
  publicKey: string;
}

async function newDevice(): Promise<TestDevice> {
  const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const point = new Uint8Array((await crypto.subtle.exportKey("raw", pair.publicKey)) as ArrayBuffer);
  return { deviceId: await deviceIdOf(point), publicKey: b64urlEncode(point) };
}

let sourceCounter = 0;
async function enrol(dir: DeviceDirectoryRpc, s: TenantState, d: TestDevice): Promise<string> {
  sourceCounter++;
  const r = await dir.startEnrolment({
    deviceId: d.deviceId,
    publicKey: d.publicKey,
    name: "work laptop",
    assurance: "software",
    platform: "linux",
    keyid: d.deviceId,
    nonce: b64urlEncode(crypto.getRandomValues(new Uint8Array(16))),
    created: Math.floor(s.now() / 1000),
    source: `ip4:192.0.2.${sourceCounter % 250}`,
  });
  if (r.status !== "pending") throw new Error(`unexpected ${r.status}`);
  return r.userCode;
}

async function enrolAndActivate(dir: DeviceDirectoryRpc, s: TenantState, d: TestDevice, userId: string): Promise<void> {
  const code = await enrol(dir, s, d);
  expect((await dir.claimEnrolment({ code, userId })).ok).toBe(true);
  expect(await dir.activateDevice({ deviceId: d.deviceId, userId, publicKey: d.publicKey, expiresAt: null })).toEqual({ ok: true });
}

function tableExists(s: TenantState, name: string): boolean {
  return s.storage.sql.exec("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", name).toArray().length > 0;
}

/** Two users (an admin so neither is the last one), alice with two active devices, one revoked, one claimed and one unclaimed pending enrolment; bob with one active device. */
async function seed(s: TenantState) {
  createUser(s, { email: "admin@example.com", role: "tenant_admin" });
  const alice = createUser(s, { email: "alice@example.com", role: "user" }).userId;
  const bob = createUser(s, { email: "bob@example.com", role: "user" }).userId;
  const dir = deviceDirectoryRpc(s);
  const a1 = await newDevice();
  const a2 = await newDevice();
  const aRevoked = await newDevice();
  const aClaimed = await newDevice();
  const unclaimed = await newDevice();
  const b1 = await newDevice();
  await enrolAndActivate(dir, s, a1, alice);
  await enrolAndActivate(dir, s, a2, alice);
  await enrolAndActivate(dir, s, aRevoked, alice);
  await dir.revokeDevice({ deviceId: aRevoked.deviceId, userId: alice });
  const code = await enrol(dir, s, aClaimed);
  expect((await dir.claimEnrolment({ code, userId: alice })).ok).toBe(true);
  await enrol(dir, s, unclaimed);
  await enrolAndActivate(dir, s, b1, bob);
  return { dir, alice, bob, a1, a2, aRevoked, aClaimed, unclaimed, b1 };
}

describe("markRemoved and the removed user's pp devices (P4B-21a)", () => {
  it("markRemoved revokes the user's device index rows in the same transaction", async () => {
    await inTenantDo(async (s) => {
      const w = await seed(s);
      expect(markRemoved(s, w.alice)).toEqual({ ok: true, changed: true });
      for (const d of [w.a1, w.a2, w.aRevoked]) {
        expect(await w.dir.lookupDevice(d.deviceId)).toMatchObject({ status: "revoked", userId: w.alice, publicKey: d.publicKey });
      }
      // the enrolment alice claimed but never activated is dropped (as revokeUserDevices drops it): no revoked row for a key she never owned
      expect(await w.dir.lookupDevice(w.aClaimed.deviceId)).toBeNull();
      expect(s.storage.sql.exec("SELECT 1 FROM device_index WHERE deviceId = ?", w.aClaimed.deviceId).toArray()).toHaveLength(0);
      expect(await w.dir.activateDevice({ deviceId: w.aClaimed.deviceId, userId: w.alice, publicKey: w.aClaimed.publicKey, expiresAt: null })).toEqual({
        ok: false,
        reason: "not_claimed",
      });
    });
  });

  it("markRemoved rolls back as one: a failing device revoke leaves the user active and every device as it was", async () => {
    await inTenantDo(async (s) => {
      const w = await seed(s);
      s.storage.sql.exec("CREATE TRIGGER refuse_revoke BEFORE UPDATE ON device_index BEGIN SELECT RAISE(ABORT, 'refused by test'); END");
      expect(() => markRemoved(s, w.alice)).toThrow();
      s.storage.sql.exec("DROP TRIGGER refuse_revoke");
      expect(s.storage.sql.exec<{ status: string }>("SELECT status FROM user WHERE userId = ?", w.alice).one().status).toBe("active");
      expect(await w.dir.lookupDevice(w.a1.deviceId)).toMatchObject({ status: "active" });
      expect(await w.dir.lookupDevice(w.aClaimed.deviceId)).toMatchObject({ status: "pending-claim", userId: w.alice });
    });
  });

  it("markRemoved leaves another user's devices untouched", async () => {
    await inTenantDo(async (s) => {
      const w = await seed(s);
      const before = s.storage.sql.exec("SELECT * FROM device_index WHERE userId <> ? ORDER BY deviceId", w.alice).toArray();
      const pendingBefore = s.storage.sql.exec("SELECT * FROM device_enrolment WHERE claimedBy IS NULL OR claimedBy <> ? ORDER BY deviceId", w.alice).toArray();
      expect(markRemoved(s, w.alice)).toEqual({ ok: true, changed: true });
      expect(s.storage.sql.exec("SELECT * FROM device_index WHERE userId <> ? ORDER BY deviceId", w.alice).toArray()).toEqual(before);
      expect(s.storage.sql.exec("SELECT * FROM device_enrolment ORDER BY deviceId").toArray()).toEqual(pendingBefore);
      expect(await w.dir.lookupDevice(w.b1.deviceId)).toMatchObject({ status: "active", userId: w.bob });
      expect(await w.dir.lookupDevice(w.unclaimed.deviceId)).toMatchObject({ status: "pending-claim", userId: null });
    });
  });

  it("markRemoved succeeds on an object that never served pp", async () => {
    await inTenantDo((s) => {
      createUser(s, { email: "admin@example.com", role: "tenant_admin" });
      const alice = createUser(s, { email: "alice@example.com", role: "user" }).userId;
      expect(tableExists(s, "device_index")).toBe(false);
      expect(tableExists(s, "device_enrolment")).toBe(false);
      expect(markRemoved(s, alice)).toEqual({ ok: true, changed: true });
      // the device tables are not created by a removal: they stay the migration's to build
      expect(tableExists(s, "device_index")).toBe(false);
      expect(tableExists(s, "device_enrolment")).toBe(false);
      expect(markRemoved(s, alice)).toEqual({ ok: true, changed: false });
    });
  });

  it("markRemoved on a user already removed still revokes their devices", async () => {
    await inTenantDo(async (s) => {
      const w = await seed(s);
      // removed by an earlier build (or a run before the device statements existed): the index is still active
      s.storage.sql.exec("UPDATE user SET status = 'removed' WHERE userId = ?", w.alice);
      expect(await w.dir.lookupDevice(w.a1.deviceId)).toMatchObject({ status: "active" });
      expect(markRemoved(s, w.alice)).toEqual({ ok: true, changed: false });
      for (const d of [w.a1, w.a2]) expect(await w.dir.lookupDevice(d.deviceId)).toMatchObject({ status: "revoked", userId: w.alice });
      expect(await w.dir.lookupDevice(w.aClaimed.deviceId)).toBeNull();
      expect(await w.dir.lookupDevice(w.b1.deviceId)).toMatchObject({ status: "active", userId: w.bob });
    });
  });

  it("markRemoved refused for the last admin leaves their devices as they were", async () => {
    await inTenantDo(async (s) => {
      const admin = createUser(s, { email: "admin@example.com", role: "tenant_admin" }).userId;
      s.storage.sql.exec("UPDATE user SET enrolled = 1, credentialCount = 1 WHERE userId = ?", admin);
      const dir = deviceDirectoryRpc(s);
      const active = await newDevice();
      const claimed = await newDevice();
      await enrolAndActivate(dir, s, active, admin);
      const code = await enrol(dir, s, claimed);
      expect((await dir.claimEnrolment({ code, userId: admin })).ok).toBe(true);
      const index = s.storage.sql.exec("SELECT * FROM device_index ORDER BY deviceId").toArray();
      const pending = s.storage.sql.exec("SELECT * FROM device_enrolment ORDER BY deviceId").toArray();
      expect(markRemoved(s, admin)).toEqual({ ok: false, reason: "last_admin" });
      expect(s.storage.sql.exec("SELECT * FROM device_index ORDER BY deviceId").toArray()).toEqual(index);
      expect(s.storage.sql.exec("SELECT * FROM device_enrolment ORDER BY deviceId").toArray()).toEqual(pending);
      expect(await dir.lookupDevice(active.deviceId)).toMatchObject({ status: "active", userId: admin });
      expect(await dir.lookupDevice(claimed.deviceId)).toMatchObject({ status: "pending-claim", userId: admin });
    });
  });

  it("markRemoved leaves the device tables exactly as revokeUserDevices does (same fixture)", async () => {
    await inTenantDo(async (s) => {
      const w = await seed(s);
      const sql = s.storage.sql;
      const snap = () => ({
        index: sql.exec("SELECT * FROM device_index ORDER BY deviceId").toArray(),
        enrolment: sql.exec("SELECT * FROM device_enrolment ORDER BY deviceId").toArray(),
      });
      const restore = (t: ReturnType<typeof snap>) => {
        sql.exec("DELETE FROM device_index");
        sql.exec("DELETE FROM device_enrolment");
        for (const [table, list] of [["device_index", t.index], ["device_enrolment", t.enrolment]] as const) {
          for (const r of list) {
            const cols = Object.keys(r);
            sql.exec(`INSERT INTO ${table} (${cols.join(", ")}) VALUES (${cols.map(() => "?").join(", ")})`, ...cols.map((c) => r[c]));
          }
        }
      };
      const before = snap();
      // the fixture holds an active, a revoked, a claimed and an unclaimed row
      expect(before.index.map((r) => r.status).sort()).toEqual(["active", "active", "active", "revoked"]);
      expect(before.enrolment.some((r) => r.claimedBy === w.alice)).toBe(true);
      expect(before.enrolment.some((r) => r.claimedBy === null)).toBe(true);
      expect(await w.dir.revokeUserDevices(w.alice)).toEqual({ revoked: 3 });
      const byRevoke = snap();
      restore(before);
      expect(snap()).toEqual(before);
      expect(markRemoved(s, w.alice)).toEqual({ ok: true, changed: true });
      expect(snap()).toEqual(byRevoke);
    });
  });

  it("markRemoved twice, and deprovision after it, still succeed", async () => {
    await inTenantDo(async (s) => {
      const w = await seed(s);
      expect(markRemoved(s, w.alice)).toEqual({ ok: true, changed: true });
      const after = s.storage.sql.exec("SELECT * FROM device_index ORDER BY deviceId").toArray();
      expect(markRemoved(s, w.alice)).toEqual({ ok: true, changed: false });
      expect(s.storage.sql.exec("SELECT * FROM device_index ORDER BY deviceId").toArray()).toEqual(after);
      // the user object's half of deprovision then asks the tenant to revoke the same devices
      expect(await w.dir.revokeDevice({ deviceId: w.a1.deviceId, userId: w.alice })).toEqual({ revoked: false });
      expect(await w.dir.revokeUserDevices(w.alice)).toEqual({ revoked: 0 });
      expect(s.storage.sql.exec("SELECT * FROM device_index ORDER BY deviceId").toArray()).toEqual(after);
    });
  });
});
