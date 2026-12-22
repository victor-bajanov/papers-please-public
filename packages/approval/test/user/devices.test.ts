// SPDX-License-Identifier: BUSL-1.1
/**
 * P4B-07 (plan D12, D18, D19, D23, D35): the UserDO `device` table and its
 * store functions, in workerd over a real Durable Object SQLite storage.
 *
 * Decisions pinned here: at most 20 non-revoked rows per user (a revoked
 * row does not count; an expired one does until it is revoked); a revoked
 * `deviceId` is never inserted again; `allowedRefs` is empty by default, at
 * most 64 exact refs (VAULT_LIMITS grammar, no duplicates) or exactly
 * `["*"]`; `listDevices` returns no public key and no assertion reference.
 */
import { deviceIdOf, fingerprintOf, b64urlEncode } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import {
  ALLOW_ALL,
  DEVICE_EXPIRY_DAYS,
  MAX_ALLOWED_REFS,
  parseAllowedRefs,
  MAX_DEVICES_PER_USER,
  getDevice,
  deleteDevice,
  hasDeviceRow,
  insertDevice,
  isActive,
  markDeviceActivated,
  listDevices,
  refAllowed,
  revokeDevice,
  setAllowedRefs,
  unrevokedDeviceIds,
  type DeviceRow,
  type NewDevice,
} from "../../src/user/devices";
import * as policy from "../../src/tenant/policy";
import { isRefusal } from "../../src/util/errors";
import { inUserDo } from "./support";

const DAY = 86_400_000;

async function newKey(): Promise<{ deviceId: string; publicKey: string; point: Uint8Array }> {
  const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const point = new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
  return { deviceId: await deviceIdOf(point), publicKey: b64urlEncode(point), point };
}

async function newDevice(o: Partial<NewDevice> = {}): Promise<NewDevice> {
  const k = await newKey();
  return {
    deviceId: k.deviceId,
    publicKey: k.publicKey,
    name: "work laptop",
    assurance: "tpm",
    platform: "macos",
    assertionRef: "Y3JlZC0x",
    expiryDays: null,
    allowedRefs: [],
    ...o,
  };
}

function expectRefusal(fn: () => unknown, code: Parameters<typeof isRefusal>[1]): void {
  let thrown: unknown;
  try {
    fn();
  } catch (e) {
    thrown = e;
  }
  expect(isRefusal(thrown, code), String(thrown)).toBe(true);
}

describe("device rows (P4B-07, D12, D18, D19)", () => {
  it("the limits: 20 devices per user, 64 refs per allow-list, expiry of 30, 90 or 365 days", () => {
    expect(MAX_DEVICES_PER_USER).toBe(20);
    expect(MAX_ALLOWED_REFS).toBe(64);
    expect(DEVICE_EXPIRY_DAYS).toStrictEqual([30, 90, 365]);
  });

  it("an inserted device reads back with every column, enrolledAt from the clock and an empty allow-list", async () => {
    const d = await newDevice();
    await inUserDo((s) => {
      const r = insertDevice(s, d);
      expect(r.ok).toBe(true);
      const row = getDevice(s, d.deviceId)!;
      expect(row).toStrictEqual({
        deviceId: d.deviceId,
        publicKey: d.publicKey,
        name: "work laptop",
        assurance: "tpm",
        platform: "macos",
        enrolledAt: s.now(),
        assertionRef: "Y3JlZC0x",
        expiresAt: null,
        allowedRefs: [],
        revokedAt: null,
      } satisfies DeviceRow);
      if (r.ok) expect(r.device).toStrictEqual(row);
    });
  });

  it("an expiry choice sets expiresAt to enrolledAt plus that many days; another number is invalid_request", async () => {
    await inUserDo(async (s) => {
      for (const days of DEVICE_EXPIRY_DAYS) {
        const d = await newDevice({ expiryDays: days });
        insertDevice(s, d);
        expect(getDevice(s, d.deviceId)!.expiresAt).toBe(s.now() + days * DAY);
      }
      for (const days of [0, 1, 31, 364, -30, 30.5, "30", Number.NaN]) {
        const d = await newDevice({ expiryDays: days as 30 });
        expectRefusal(() => insertDevice(s, d), "invalid_request");
      }
    });
  });

  it("the 21st device is refused", async () => {
    const devices = await Promise.all(Array.from({ length: 21 }, () => newDevice()));
    await inUserDo((s) => {
      for (const d of devices.slice(0, 20)) expect(insertDevice(s, d).ok).toBe(true);
      expect(insertDevice(s, devices[20]!)).toStrictEqual({ ok: false, code: "too_many_devices" });
      expect(getDevice(s, devices[20]!.deviceId)).toBeNull();
      // a revoked row stops counting
      expect(revokeDevice(s, devices[0]!.deviceId)).toBe(true);
      expect(insertDevice(s, devices[20]!).ok).toBe(true);
    });
  });

  it("an expired but unrevoked device still counts toward the 20", async () => {
    const devices = await Promise.all(Array.from({ length: 21 }, (_, i) => newDevice(i < 20 ? { expiryDays: 30 } : {})));
    await inUserDo((s, t) => {
      for (const d of devices.slice(0, 20)) insertDevice(s, d);
      t.clock.advance(31 * DAY);
      expect(insertDevice(s, devices[20]!)).toStrictEqual({ ok: false, code: "too_many_devices" });
    });
  });

  it("a deviceId already stored, revoked or not, is device_exists and the stored row is unchanged", async () => {
    const d = await newDevice({ allowedRefs: ["a"] });
    await inUserDo((s) => {
      insertDevice(s, d);
      expect(insertDevice(s, { ...d, name: "other", allowedRefs: ["*"] })).toStrictEqual({ ok: false, code: "device_exists" });
      revokeDevice(s, d.deviceId);
      expect(insertDevice(s, d)).toStrictEqual({ ok: false, code: "device_exists" });
      const row = getDevice(s, d.deviceId)!;
      expect(row.name).toBe("work laptop");
      expect(row.allowedRefs).toStrictEqual(["a"]);
      expect(row.revokedAt).not.toBeNull();
    });
  });

  it("a malformed device is invalid_request and stores nothing", async () => {
    const good = await newDevice();
    const other = await newKey();
    const bad: Partial<Record<keyof NewDevice, unknown>>[] = [
      { deviceId: "ppd_short" },
      { deviceId: other.deviceId }, // not the id of this public key
      { publicKey: other.publicKey },
      { publicKey: "AAAA" },
      { publicKey: good.publicKey + "=" },
      { name: "" },
      { name: "has  two spaces" },
      { name: "laptop with key" }, // the word `with` is refused (PROTOCOL §5)
      { name: "x".repeat(65) },
      { assurance: "secure" },
      { assurance: "TPM" },
      { platform: "windows" },
      { assertionRef: "" },
      { assertionRef: "has space" },
      { assertionRef: 7 },
      { allowedRefs: "*" },
      { allowedRefs: ["*", "a"] },
      { allowedRefs: ["a", "a"] },
      { allowedRefs: ["bad ref"] },
      { allowedRefs: [".."] },
      { allowedRefs: [7] },
      { allowedRefs: Array.from({ length: 65 }, (_, i) => `r${i}`) },
    ];
    await inUserDo((s) => {
      for (const patch of bad) {
        expectRefusal(() => insertDevice(s, { ...good, ...patch } as NewDevice), "invalid_request");
      }
      expectRefusal(() => insertDevice(s, null as unknown as NewDevice), "invalid_request");
      expect(listDevices(s)).toStrictEqual([]);
      expect(insertDevice(s, good).ok).toBe(true);
    });
  });

  it("allow-list * allows every ref; an exact list allows only those", async () => {
    const all = await newDevice({ allowedRefs: ["*"] });
    const some = await newDevice({ allowedRefs: ["cloudflare-token", "op:npm.publish"] });
    const none = await newDevice();
    await inUserDo((s) => {
      for (const d of [all, some, none]) insertDevice(s, d);
      const [a, b, c] = [getDevice(s, all.deviceId)!, getDevice(s, some.deviceId)!, getDevice(s, none.deviceId)!];
      expect(refAllowed(a, "anything")).toBe(true);
      expect(refAllowed(a, "*")).toBe(true);
      expect(refAllowed(b, "cloudflare-token")).toBe(true);
      expect(refAllowed(b, "op:npm.publish")).toBe(true);
      expect(refAllowed(b, "cloudflare")).toBe(false);
      expect(refAllowed(b, "Cloudflare-Token")).toBe(false);
      expect(refAllowed(b, "*")).toBe(false);
      expect(refAllowed(c, "cloudflare-token")).toBe(false);
      expect(refAllowed({ ...b, allowedRefs: "cloudflare-token" as unknown as string[] }, "cloudflare-token")).toBe(false);
    });
  });

  it("parseAllowedRefs and ALLOW_ALL re-exported unchanged (#77 NM15: one parser and one resolver, in tenant/policy.ts)", () => {
    expect(parseAllowedRefs).toBe(policy.parseRefAllowList);
    expect(ALLOW_ALL).toBe(policy.ALLOW_ALL);
    expect(ALLOW_ALL).toBe("*");
    expect(MAX_ALLOWED_REFS).toBe(policy.MAX_ALLOWED_REFS);
    expect(MAX_ALLOWED_REFS).toBe(64);
    // refAllowed is parse-then-refListAllows
    const lists: unknown[] = [["*"], [], ["cloudflare-token"], ["cloudflare-token", "op:npm.publish"], ["*", "a"], "cloudflare-token", null];
    for (const allowedRefs of lists) {
      for (const ref of ["cloudflare-token", "op:npm.publish", "*", "Cloudflare-Token", "a"]) {
        const parsed = policy.parseRefAllowList(allowedRefs);
        const want = parsed !== null && policy.refListAllows(parsed, ref);
        expect(refAllowed({ allowedRefs: allowedRefs as string[] }, ref), `${JSON.stringify(allowedRefs)} ${ref}`).toBe(want);
      }
    }
  });

  it("setAllowedRefs replaces the list of an active device and refuses a malformed one", async () => {
    const d = await newDevice();
    await inUserDo((s) => {
      insertDevice(s, d);
      expect(setAllowedRefs(s, d.deviceId, ["a", "b"])).toBe(true);
      expect(getDevice(s, d.deviceId)!.allowedRefs).toStrictEqual(["a", "b"]);
      expect(setAllowedRefs(s, d.deviceId, ["*"])).toBe(true);
      expect(getDevice(s, d.deviceId)!.allowedRefs).toStrictEqual(["*"]);
      expect(setAllowedRefs(s, d.deviceId, [])).toBe(true);
      expect(getDevice(s, d.deviceId)!.allowedRefs).toStrictEqual([]);
      expectRefusal(() => setAllowedRefs(s, d.deviceId, ["*", "a"]), "invalid_request");
      expectRefusal(() => setAllowedRefs(s, d.deviceId, Array.from({ length: 65 }, (_, i) => `r${i}`)), "invalid_request");
      expect(getDevice(s, d.deviceId)!.allowedRefs).toStrictEqual([]);
    });
  });

  it("setAllowedRefs on an unknown, revoked or expired device changes nothing and answers false", async () => {
    const d = await newDevice({ expiryDays: 30 });
    const r = await newDevice();
    const unknown = await newKey();
    await inUserDo((s, t) => {
      insertDevice(s, d);
      insertDevice(s, r);
      revokeDevice(s, r.deviceId);
      expect(setAllowedRefs(s, unknown.deviceId, ["a"])).toBe(false);
      expect(setAllowedRefs(s, r.deviceId, ["a"])).toBe(false);
      expect(getDevice(s, r.deviceId)!.allowedRefs).toStrictEqual([]);
      t.clock.advance(30 * DAY);
      expect(setAllowedRefs(s, d.deviceId, ["a"])).toBe(false);
      expect(getDevice(s, d.deviceId)!.allowedRefs).toStrictEqual([]);
    });
  });

  it("revokeDevice sets revokedAt once and answers whether this call revoked it", async () => {
    const d = await newDevice();
    const unknown = await newKey();
    await inUserDo((s, t) => {
      insertDevice(s, d);
      const at = s.now();
      expect(revokeDevice(s, d.deviceId)).toBe(true);
      t.clock.advance(1000);
      expect(revokeDevice(s, d.deviceId)).toBe(false);
      expect(getDevice(s, d.deviceId)!.revokedAt).toBe(at);
      expect(revokeDevice(s, unknown.deviceId)).toBe(false);
      expect(revokeDevice(s, "not-an-id")).toBe(false);
    });
  });

  it("an expired device is inactive", async () => {
    const d = await newDevice({ expiryDays: 30 });
    await inUserDo((s, t) => {
      insertDevice(s, d);
      const row = getDevice(s, d.deviceId)!;
      expect(isActive(row, s.now())).toBe(true);
      expect(isActive(row, row.expiresAt! - 1)).toBe(true);
      expect(isActive(row, row.expiresAt!)).toBe(false);
      t.clock.advance(30 * DAY);
      expect(isActive(getDevice(s, d.deviceId)!, s.now())).toBe(false);
    });
  });

  it("a revoked device is inactive, and a malformed row or clock is inactive (fail closed)", async () => {
    const d = await newDevice();
    await inUserDo((s) => {
      insertDevice(s, d);
      const row = getDevice(s, d.deviceId)!;
      expect(isActive(row, s.now())).toBe(true);
      revokeDevice(s, d.deviceId);
      expect(isActive(getDevice(s, d.deviceId)!, s.now())).toBe(false);
      expect(isActive({ ...row, revokedAt: undefined as unknown as null }, s.now())).toBe(false);
      expect(isActive({ ...row, revokedAt: 0 }, s.now())).toBe(false);
      expect(isActive({ ...row, expiresAt: "never" as unknown as null }, s.now())).toBe(false);
      expect(isActive({ ...row, expiresAt: Number.NaN }, s.now())).toBe(false);
      expect(isActive(row, Number.NaN)).toBe(false);
      expect(isActive(null as unknown as DeviceRow, s.now())).toBe(false);
    });
  });

  it("listDevices returns public fields only: no public key, no assertion reference; the fingerprint is the contract's", async () => {
    const a = await newDevice({ name: "a", allowedRefs: ["x"] });
    const b = await newDevice({ name: "b", expiryDays: 90 });
    const fpA = await fingerprintOf(Uint8Array.from(atob(a.publicKey.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0)));
    await inUserDo((s, t) => {
      insertDevice(s, a);
      t.clock.advance(1000);
      insertDevice(s, b);
      revokeDevice(s, b.deviceId);
      const list = listDevices(s);
      expect(list.map((d) => d.deviceId)).toStrictEqual([a.deviceId, b.deviceId]);
      for (const d of list) {
        expect(Object.keys(d).sort()).toStrictEqual(["active", "allowedRefs", "assurance", "deviceId", "enrolledAt", "expiresAt", "fingerprint", "name", "platform", "revokedAt"]);
        expect(JSON.stringify(d)).not.toContain(a.publicKey);
        expect(JSON.stringify(d)).not.toContain(b.publicKey);
        expect(JSON.stringify(d)).not.toContain("Y3JlZC0x");
      }
      expect(list[0]).toMatchObject({ name: "a", fingerprint: fpA, allowedRefs: ["x"], active: true, revokedAt: null });
      expect(list[1]).toMatchObject({ name: "b", active: false });
    });
  });

  it("the table is created by the module (CREATE TABLE IF NOT EXISTS) and a read on a fresh object finds nothing", async () => {
    const unknown = await newKey();
    await inUserDo((s) => {
      expect(getDevice(s, unknown.deviceId)).toBeNull();
      expect(listDevices(s)).toStrictEqual([]);
      const cols = s.storage.sql.exec<{ name: string }>("SELECT name FROM pragma_table_info('device') ORDER BY cid").toArray().map((r) => r.name);
      expect(cols).toStrictEqual(["deviceId", "publicKey", "name", "assurance", "platform", "enrolledAt", "assertionRef", "expiresAt", "allowedRefs", "revokedAt", "activatedAt"]);
    });
  });

  it("a corrupt stored allow-list reads back as empty (fail closed)", async () => {
    const d = await newDevice({ allowedRefs: ["*"] });
    await inUserDo((s) => {
      insertDevice(s, d);
      for (const raw of ["not json", '"*"', '["*","a"]', "[1]", "null"]) {
        s.storage.sql.exec("UPDATE device SET allowedRefs = ? WHERE deviceId = ?", raw, d.deviceId);
        expect(getDevice(s, d.deviceId)!.allowedRefs, raw).toStrictEqual([]);
      }
    });
  });

  it("a stored row with an unknown assurance or platform is never a device, but is listed as inactive so the owner can revoke it", async () => {
    const d = await newDevice();
    const e = await newDevice();
    await inUserDo((s) => {
      insertDevice(s, d);
      insertDevice(s, e);
      s.storage.sql.exec("UPDATE device SET assurance = 'hardware' WHERE deviceId = ?", d.deviceId);
      s.storage.sql.exec("UPDATE device SET platform = 'windows' WHERE deviceId = ?", e.deviceId);
      expect(getDevice(s, d.deviceId)).toBeNull();
      expect(getDevice(s, e.deviceId)).toBeNull();
      const list = listDevices(s);
      expect(list.map((x) => x.deviceId).sort()).toStrictEqual([d.deviceId, e.deviceId].sort());
      const byId = new Map(list.map((x) => [x.deviceId, x]));
      expect(byId.get(d.deviceId)).toMatchObject({ assurance: "unknown", platform: "macos", active: false });
      expect(byId.get(e.deviceId)).toMatchObject({ assurance: "tpm", platform: "unknown", active: false });
      expect(revokeDevice(s, d.deviceId)).toBe(true);
    });
  });

  it("revokeDevice refuses a clock that is not a safe non-negative integer and changes nothing", async () => {
    const d = await newDevice();
    await inUserDo((s, t) => {
      insertDevice(s, d);
      for (const bad of [Number.NaN, -1, 1.5, Number.POSITIVE_INFINITY]) {
        t.clock.set(bad);
        expectRefusal(() => revokeDevice(s, d.deviceId), "invalid_request");
      }
      t.clock.set(Date.UTC(2026, 10, 24));
      expect(getDevice(s, d.deviceId)!.revokedAt).toBeNull();
    });
  });
});

describe("enrolment compensation: activatedAt and deleteDevice (P4B-09 fix round 1, item 5b)", () => {
  const activatedAtOf = (s: { storage: DurableObjectStorage }, id: string) =>
    s.storage.sql.exec<{ activatedAt: number | null }>("SELECT activatedAt FROM device WHERE deviceId = ?", id).one().activatedAt;

  it("a row is inserted not activated; markDeviceActivated stamps it once with the clock", async () => {
    const d = await newDevice();
    await inUserDo((s, t) => {
      insertDevice(s, d);
      expect(activatedAtOf(s, d.deviceId)).toBeNull();
      const at = s.now();
      expect(markDeviceActivated(s, d.deviceId)).toBe(true);
      t.clock.advance(1000);
      expect(markDeviceActivated(s, d.deviceId)).toBe(false);
      expect(activatedAtOf(s, d.deviceId)).toBe(at);
      expect(markDeviceActivated(s, "not-an-id")).toBe(false);
    });
  });

  it("deleteDevice removes a never-activated row (revoked or not), so the same key can be inserted again", async () => {
    const d = await newDevice();
    const e = await newDevice();
    await inUserDo((s) => {
      insertDevice(s, d);
      expect(deleteDevice(s, d.deviceId)).toBe(true);
      expect(getDevice(s, d.deviceId)).toBeNull();
      expect(insertDevice(s, d).ok).toBe(true);
      insertDevice(s, e);
      revokeDevice(s, e.deviceId);
      expect(deleteDevice(s, e.deviceId)).toBe(true);
      expect(insertDevice(s, e).ok).toBe(true);
      expect(deleteDevice(s, (d.deviceId.slice(0, -1) + (d.deviceId.endsWith("A") ? "B" : "A")))).toBe(false);
      expect(deleteDevice(s, "not-an-id")).toBe(false);
    });
  });

  it("deleteDevice refuses an activated row, revoked or not: a revoked device can never be inserted again", async () => {
    const d = await newDevice();
    await inUserDo((s) => {
      insertDevice(s, d);
      markDeviceActivated(s, d.deviceId);
      expect(deleteDevice(s, d.deviceId)).toBe(false);
      revokeDevice(s, d.deviceId);
      expect(deleteDevice(s, d.deviceId)).toBe(false);
      expect(getDevice(s, d.deviceId)!.revokedAt).not.toBeNull();
      expect(insertDevice(s, d)).toStrictEqual({ ok: false, code: "device_exists" });
    });
  });
});

describe("revocation reads (S2-c, D33)", () => {
  it("hasDeviceRow is true for a damaged row and a revoked row, false for an absent one", async () => {
    const d = await newDevice();
    const e = await newDevice();
    const absent = await newDevice();
    await inUserDo((s) => {
      expect(hasDeviceRow(s, absent.deviceId)).toBe(false);
      insertDevice(s, d);
      insertDevice(s, e);
      s.storage.sql.exec("UPDATE device SET assurance = 'hardware' WHERE deviceId = ?", d.deviceId);
      expect(getDevice(s, d.deviceId)).toBeNull();
      expect(hasDeviceRow(s, d.deviceId)).toBe(true);
      expect(revokeDevice(s, e.deviceId)).toBe(true);
      expect(hasDeviceRow(s, e.deviceId)).toBe(true);
      expect(hasDeviceRow(s, absent.deviceId)).toBe(false);
    });
  });

  it("unrevokedDeviceIds leaves out a revoked row, keeps a damaged unrevoked row, and is in enrol order", async () => {
    const devices = [await newDevice(), await newDevice(), await newDevice(), await newDevice()];
    await inUserDo((s, t) => {
      expect(unrevokedDeviceIds(s)).toStrictEqual([]);
      // enrolled newest-id-first in time, so enrol order is not id order
      const byIdDesc = [...devices].sort((x, y) => (x.deviceId < y.deviceId ? 1 : -1));
      for (const d of byIdDesc) {
        insertDevice(s, d);
        t.clock.advance(1000);
      }
      const [a, b, c, dd] = byIdDesc.map((x) => x.deviceId) as [string, string, string, string];
      s.storage.sql.exec("UPDATE device SET platform = 'windows' WHERE deviceId = ?", b);
      expect(revokeDevice(s, c)).toBe(true);
      expect(unrevokedDeviceIds(s)).toStrictEqual([a, b, dd]);
      expect(unrevokedDeviceIds(s)).toStrictEqual(listDevices(s).filter((x) => x.revokedAt === null).map((x) => x.deviceId));
    });
  });
});
