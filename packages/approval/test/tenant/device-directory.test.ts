// SPDX-License-Identifier: BUSL-1.1
// P4B-06: the TenantDO's device directory (phase 4b D12, D13, D16, D40, D47; B5, B6, B7).
import { b64urlDecode, b64urlEncode, deviceIdOf } from "@papers-please/contract";
import { describe, expect, it, vi } from "vitest";
import {
  ENROLLED_FRESH_MS,
  ENROLLED_NONCE_PER_KEY,
  ENROLMENT_MAX_LOOKUPS,
  ENROLMENT_MISSES_PER_TENANT,
  ENROLMENT_MISSES_PER_USER,
  ENROLMENT_MISS_WINDOW_MS,
  ENROLMENT_NONCE_PER_KEY,
  ENROLMENT_RETAIN_MS,
  ENROLMENT_POLL_AFTER_SECONDS,
  ENROLMENT_TTL_MS,
  PENDING_ENROLMENTS_MAX,
  PENDING_ENROLMENTS_PER_SOURCE_MAX,
  deviceDirectoryRpc,
  type DeviceDirectoryRpc,
  type StartEnrolmentArgs,
  type StartEnrolmentResult,
} from "../../src/tenant/device-directory";
import type { TenantState } from "../../src/tenant/state";
import { clientKey } from "../../src/site/rate-limit";
import { TENANT_SCHEMA, TENANT_SCHEMA_META, schemaVersion } from "../../src/storage/migrate";
import { sha256Hex } from "../../src/util/lp";
import { utf8 } from "../../src/util/bytes";
import { inTenantDo } from "./support";

const ALICE = "ALICEALICEALICEALICEAA";
const BOB = "BOBBOBBOBBOBBOBBOBBOBB";
const CODE_RE = /^[ABCDEFGHJKMNPQRSTVWXYZ23456789]{8}$/;

interface TestDevice {
  deviceId: string;
  publicKey: string;
  point: Uint8Array;
}

async function newDevice(): Promise<TestDevice> {
  const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const point = new Uint8Array((await crypto.subtle.exportKey("raw", pair.publicKey)) as ArrayBuffer);
  return { deviceId: await deviceIdOf(point), publicKey: b64urlEncode(point), point };
}

function newNonce(): string {
  return b64urlEncode(crypto.getRandomValues(new Uint8Array(16)));
}

function secondsOf(s: TenantState): number {
  return Math.floor(s.now() / 1000);
}

let sourceCounter = 0;
/** A client key no other call of this file uses (D58): tests that do not name a source never meet the per-source cap. */
function freshSource(): string {
  sourceCounter++;
  return `ip6:2001:db8:${(sourceCounter >> 16).toString(16)}:${(sourceCounter & 0xffff).toString(16)}::/64`;
}

/** The signed fields of one `enrol` request from `d`, received now (from a fresh source unless `over.source` names one). */
function enrolArgs(s: TenantState, d: TestDevice, over: Record<string, unknown> = {}): StartEnrolmentArgs {
  return {
    deviceId: d.deviceId,
    publicKey: d.publicKey,
    name: "work laptop",
    assurance: "software" as const,
    platform: "linux" as const,
    keyid: d.deviceId,
    nonce: newNonce(),
    created: secondsOf(s),
    source: freshSource(),
    ...over,
  } as StartEnrolmentArgs;
}

async function enrol(dir: DeviceDirectoryRpc, s: TenantState, d: TestDevice): Promise<{ userCode: string; expiresAt: number }> {
  const r = await dir.startEnrolment(enrolArgs(s, d));
  if (r.status !== "pending") throw new Error(`unexpected ${r.status}`);
  return r;
}

function nonceRows(s: TenantState): number {
  const t = s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM sqlite_master WHERE name = 'device_nonce'").one().n;
  return t === 0 ? 0 : s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM device_nonce").one().n;
}

/** Enrols, claims and activates `d` for `userId`. */
async function enrolAndActivate(dir: DeviceDirectoryRpc, s: TenantState, d: TestDevice, userId: string, expiresAt: number | null = null): Promise<void> {
  const { userCode } = await enrol(dir, s, d);
  const c = await dir.claimEnrolment({ code: userCode, userId });
  expect(c.ok).toBe(true);
  expect(await dir.activateDevice({ deviceId: d.deviceId, userId, publicKey: d.publicKey, expiresAt })).toEqual({ ok: true });
}

describe("device directory: startEnrolment", () => {
  it("a started enrolment returns a code from the alphabet and stores only its SHA-256", async () => {
    await inTenantDo(async (s) => {
      const dir = deviceDirectoryRpc(s);
      const d = await newDevice();
      const r = await dir.startEnrolment(enrolArgs(s, d));
      expect(r.status).toBe("pending");
      if (r.status !== "pending") return;
      expect(r.userCode).toMatch(CODE_RE);
      expect(r.expiresAt).toBe(s.now() + ENROLMENT_TTL_MS);
      expect(ENROLMENT_TTL_MS).toBe(600_000);
      expect(r.pollAfterSeconds).toBe(ENROLMENT_POLL_AFTER_SECONDS);
      expect(ENROLMENT_POLL_AFTER_SECONDS).toBe(5);
      const rows = s.storage.sql.exec("SELECT * FROM device_enrolment").toArray();
      expect(rows).toHaveLength(1);
      expect(rows[0]!.codeHash).toBe(await sha256Hex(utf8(r.userCode)));
      // nothing in the object's storage holds the code itself
      const everything = s.storage.sql
        .exec<{ name: string }>("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%'")
        .toArray()
        .map((t) => s.storage.sql.exec(`SELECT * FROM "${t.name}"`).toArray());
      expect(JSON.stringify(everything)).not.toContain(r.userCode);
    });
  });

  it("a second enrol for the same pending key invalidates the first code", async () => {
    await inTenantDo(async (s) => {
      const dir = deviceDirectoryRpc(s);
      const d = await newDevice();
      const first = await enrol(dir, s, d);
      const second = await enrol(dir, s, d);
      expect(second.userCode).not.toBe(first.userCode);
      expect(await dir.lookupEnrolment({ code: first.userCode, userId: ALICE })).toBeNull();
      expect(await dir.claimEnrolment({ code: first.userCode, userId: ALICE })).toEqual({ ok: false, reason: "invalid_code" });
      expect(await dir.lookupEnrolment({ code: second.userCode, userId: ALICE })).toMatchObject({ deviceId: d.deviceId });
      expect(s.storage.sql.exec("SELECT * FROM device_enrolment").toArray()).toHaveLength(1);
    });
  });

  it("a second enrol replaces a claimed code, so the claim cannot be activated", async () => {
    await inTenantDo(async (s) => {
      const dir = deviceDirectoryRpc(s);
      const d = await newDevice();
      const first = await enrol(dir, s, d);
      expect((await dir.claimEnrolment({ code: first.userCode, userId: ALICE })).ok).toBe(true);
      await enrol(dir, s, d);
      expect(await dir.activateDevice({ deviceId: d.deviceId, userId: ALICE, publicKey: d.publicKey, expiresAt: null })).toEqual({
        ok: false,
        reason: "not_claimed",
      });
      expect(await dir.lookupDevice(d.deviceId)).toMatchObject({ status: "pending-claim", userId: null });
    });
  });

  it("an enrolled or revoked key is refused policy", async () => {
    await inTenantDo(async (s) => {
      const dir = deviceDirectoryRpc(s);
      const active = await newDevice();
      await enrolAndActivate(dir, s, active, ALICE);
      const before = nonceRows(s);
      expect(await dir.startEnrolment(enrolArgs(s, active))).toEqual({ status: "refused", code: "policy" });
      // refused before the nonce (D40)
      expect(nonceRows(s)).toBe(before);

      const revoked = await newDevice();
      await enrolAndActivate(dir, s, revoked, ALICE);
      expect(await dir.revokeDevice({ deviceId: revoked.deviceId, userId: ALICE })).toEqual({ revoked: true });
      expect(await dir.startEnrolment(enrolArgs(s, revoked))).toEqual({ status: "refused", code: "policy" });

      // an expired device is still enrolled: rotating means a new key
      const expired = await newDevice();
      await enrolAndActivate(dir, s, expired, ALICE, s.now() + 1000);
      expect(await dir.startEnrolment(enrolArgs(s, expired, { created: secondsOf(s) }))).toEqual({ status: "refused", code: "policy" });
    });
  });

  it("the 101st live pending enrolment is rate_limited", async () => {
    const lines: string[] = [];
    const spy = vi.spyOn(console, "log").mockImplementation((l: unknown) => void lines.push(String(l)));
    try {
    await inTenantDo(async (s, t) => {
      expect(PENDING_ENROLMENTS_MAX).toBe(100);
      const dir = deviceDirectoryRpc(s);
      const devices: TestDevice[] = [];
      for (let i = 0; i < PENDING_ENROLMENTS_MAX; i++) {
        const d = await newDevice();
        devices.push(d);
        await enrol(dir, s, d);
        if (i === 0) t.clock.advance(1000);
      }
      const before = nonceRows(s);
      const extra = await newDevice();
      const r = await dir.startEnrolment(enrolArgs(s, extra));
      // the oldest pending expires 1 s before the others: ten minutes less one second
      expect(r).toEqual({ status: "rate_limited", retryAfterSeconds: ENROLMENT_TTL_MS / 1000 - 1 });
      // one device.refused line with the code, refs only
      await t.settle();
      const refused = lines.filter((l) => l.includes('"device.refused"'));
      expect(refused).toHaveLength(1);
      const line = JSON.parse(refused[0]!.replace(/^AUDIT /, "")) as Record<string, unknown>;
      expect(line).toMatchObject({ event: "device.refused", tenant: "acme", code: "rate_limited" });
      expect(line.deviceRef).toMatch(/^[0-9a-f]{12}$/);
      expect(refused[0]).not.toContain(extra.deviceId);
      expect(refused[0]).not.toContain(extra.publicKey);
      // the cap is checked before the nonce (D40)
      expect(nonceRows(s)).toBe(before);
      // a pending key may still re-enrol at the cap
      expect((await dir.startEnrolment(enrolArgs(s, devices[5]!))).status).toBe("pending");
      // once the oldest expires there is room again
      t.clock.advance(ENROLMENT_TTL_MS - 1000);
      expect((await dir.startEnrolment(enrolArgs(s, extra))).status).toBe("pending");
    });
    } finally {
      spy.mockRestore();
    }
  });

  it("an invalid name, assurance, platform or public key is refused invalid_request and records nothing", async () => {
    await inTenantDo(async (s) => {
      const dir = deviceDirectoryRpc(s);
      const d = await newDevice();
      const other = await newDevice();
      const compressed = new Uint8Array(33);
      compressed[0] = 2;
      compressed.set(d.point.slice(1, 33), 1);
      for (const over of [
        { name: "" },
        { name: "a\nb" },
        { name: "my laptop with root" },
        { name: "x".repeat(200) },
        { name: 7 },
        { assurance: "hsm" },
        { assurance: undefined },
        { platform: "windows" },
        { publicKey: other.publicKey },
        { publicKey: b64urlEncode(compressed) },
        { publicKey: `${d.publicKey}=` },
        { publicKey: 7 },
      ]) {
        expect(await dir.startEnrolment(enrolArgs(s, d, over)), JSON.stringify(over)).toEqual({ status: "refused", code: "invalid_request" });
      }
      expect(nonceRows(s)).toBe(0);
      expect(s.storage.sql.exec("SELECT name FROM sqlite_master WHERE name = 'device_enrolment'").toArray().length === 0 ||
        s.storage.sql.exec("SELECT * FROM device_enrolment").toArray().length === 0).toBe(true);
    });
  });

  it("a keyid other than the deviceId, or a malformed deviceId, nonce or created, is a caller error", async () => {
    await inTenantDo(async (s) => {
      const dir = deviceDirectoryRpc(s);
      const d = await newDevice();
      const other = await newDevice();
      for (const over of [{ keyid: other.deviceId }, { deviceId: "ppd_x", keyid: "ppd_x" }, { nonce: "short" }, { created: -1 }, { created: 1.5 }]) {
        await expect(dir.startEnrolment(enrolArgs(s, d, over)), JSON.stringify(over)).rejects.toThrow("papers-please: invalid_request");
      }
      expect(nonceRows(s)).toBe(0);
    });
  });
});

describe("device directory: the per-source pending cap (D58)", () => {
  const SRC_A = "ip4:192.0.2.10";
  const SRC_B = "ip4:192.0.2.20";
  const fromA = (s: TenantState, d: TestDevice, over: Record<string, unknown> = {}) => enrolArgs(s, d, { source: SRC_A, ...over });
  const liveRowsOf = async (s: TenantState, source: string) =>
    s.storage.sql
      .exec<{ n: number }>("SELECT COUNT(*) AS n FROM device_enrolment WHERE sourceHash = ? AND expiresAt > ?", await sha256Hex(utf8(source)), s.now())
      .one().n;

  it("one source cannot hold more than 5 pending enrolments", async () => {
    await inTenantDo(async (s) => {
      expect(PENDING_ENROLMENTS_PER_SOURCE_MAX).toBe(5);
      const dir = deviceDirectoryRpc(s);
      for (let i = 0; i < PENDING_ENROLMENTS_PER_SOURCE_MAX; i++) {
        expect((await dir.startEnrolment(fromA(s, await newDevice()))).status, `enrol ${i + 1}`).toBe("pending");
      }
      expect((await dir.startEnrolment(fromA(s, await newDevice()))).status).toBe("rate_limited");
      expect((await dir.startEnrolment(fromA(s, await newDevice()))).status).toBe("rate_limited");
      expect(await liveRowsOf(s, SRC_A)).toBe(PENDING_ENROLMENTS_PER_SOURCE_MAX);
    });
  });

  it("a sixth enrolment from the same source is rate_limited, records no nonce, and another source still enrols", async () => {
    const lines: string[] = [];
    const spy = vi.spyOn(console, "log").mockImplementation((l: unknown) => void lines.push(String(l)));
    try {
      await inTenantDo(async (s, t) => {
        const dir = deviceDirectoryRpc(s);
        for (let i = 0; i < PENDING_ENROLMENTS_PER_SOURCE_MAX; i++) {
          await dir.startEnrolment(fromA(s, await newDevice()));
          if (i === 0) t.clock.advance(1000);
        }
        await t.settle();
        lines.length = 0;
        const before = nonceRows(s);
        const sixth = await newDevice();
        const r = await dir.startEnrolment(fromA(s, sixth));
        // the tenant cap's answer exactly (no oracle): the source's oldest pending frees a slot in ten minutes less one second
        expect(r).toEqual({ status: "rate_limited", retryAfterSeconds: ENROLMENT_TTL_MS / 1000 - 1 });
        expect(nonceRows(s)).toBe(before);
        expect(await dir.lookupDevice(sixth.deviceId)).toBeNull();
        // the same refusal line as the tenant cap's, with nothing about the source
        await t.settle();
        expect(lines).toHaveLength(1);
        const line = JSON.parse(lines[0]!.replace(/^AUDIT /, "")) as Record<string, unknown>;
        expect(line).toMatchObject({ event: "device.refused", tenant: "acme", code: "rate_limited" });
        expect(lines[0]).not.toContain("192.0.2.10");
        expect(lines[0]).not.toContain(await sha256Hex(utf8(SRC_A)));
        // another source is not affected
        expect((await dir.startEnrolment(enrolArgs(s, await newDevice(), { source: SRC_B }))).status).toBe("pending");
      });
    } finally {
      spy.mockRestore();
    }
  });

  it("a repeated enrol for a pending key does not count twice", async () => {
    await inTenantDo(async (s) => {
      const dir = deviceDirectoryRpc(s);
      const devices: TestDevice[] = [];
      for (let i = 0; i < PENDING_ENROLMENTS_PER_SOURCE_MAX; i++) {
        const d = await newDevice();
        devices.push(d);
        expect((await dir.startEnrolment(fromA(s, d))).status).toBe("pending");
      }
      // at the cap, each pending key may still enrol again, any number of times
      for (const d of devices) expect((await dir.startEnrolment(fromA(s, d))).status).toBe("pending");
      expect(await liveRowsOf(s, SRC_A)).toBe(PENDING_ENROLMENTS_PER_SOURCE_MAX);
      expect((await dir.startEnrolment(fromA(s, await newDevice()))).status).toBe("rate_limited");
      // a repeat from another source keeps the slot where it is: it moves nothing onto B
      expect((await dir.startEnrolment(enrolArgs(s, devices[0]!, { source: SRC_B }))).status).toBe("pending");
      expect(await liveRowsOf(s, SRC_B)).toBe(0);
      expect(await liveRowsOf(s, SRC_A)).toBe(PENDING_ENROLMENTS_PER_SOURCE_MAX);
    });
  });

  it("an expired pending enrolment frees its source's slot", async () => {
    await inTenantDo(async (s, t) => {
      const dir = deviceDirectoryRpc(s);
      for (let i = 0; i < PENDING_ENROLMENTS_PER_SOURCE_MAX; i++) {
        await dir.startEnrolment(fromA(s, await newDevice()));
        if (i === 0) t.clock.advance(1000);
      }
      const late = await newDevice();
      t.clock.advance(ENROLMENT_TTL_MS - 1001);
      expect((await dir.startEnrolment(fromA(s, late))).status).toBe("rate_limited");
      // the first one expires now; its row is retained (expired) but holds no slot
      t.clock.advance(1);
      expect((await dir.startEnrolment(fromA(s, late))).status).toBe("pending");
      expect((await dir.startEnrolment(fromA(s, await newDevice()))).status).toBe("rate_limited");
    });
  });

  it("a claimed pending enrolment still holds its source's slot", async () => {
    await inTenantDo(async (s) => {
      const dir = deviceDirectoryRpc(s);
      const first = await newDevice();
      const r = await dir.startEnrolment(fromA(s, first));
      if (r.status !== "pending") throw new Error(r.status);
      expect((await dir.claimEnrolment({ code: r.userCode, userId: ALICE })).ok).toBe(true);
      for (let i = 1; i < PENDING_ENROLMENTS_PER_SOURCE_MAX; i++) await dir.startEnrolment(fromA(s, await newDevice()));
      expect((await dir.startEnrolment(fromA(s, await newDevice()))).status).toBe("rate_limited");
      // activation deletes the pending row and frees the slot
      expect(await dir.activateDevice({ deviceId: first.deviceId, userId: ALICE, publicKey: first.publicKey, expiresAt: null })).toEqual({ ok: true });
      expect((await dir.startEnrolment(fromA(s, await newDevice()))).status).toBe("pending");
    });
  });

  it("requests without a client address share one source", async () => {
    await inTenantDo(async (s) => {
      const dir = deviceDirectoryRpc(s);
      const noAddress = () => clientKey(new Request("https://approve-acme.example.test/device/v1/enrol", { method: "POST" }));
      const blank = () => clientKey(new Request("https://approve-acme.example.test/device/v1/enrol", { method: "POST", headers: { "CF-Connecting-IP": "not an address" } }));
      for (let i = 0; i < PENDING_ENROLMENTS_PER_SOURCE_MAX; i++) {
        expect((await dir.startEnrolment(enrolArgs(s, await newDevice(), { source: i % 2 === 0 ? noAddress() : blank() }))).status).toBe("pending");
      }
      expect((await dir.startEnrolment(enrolArgs(s, await newDevice(), { source: noAddress() }))).status).toBe("rate_limited");
      expect((await dir.startEnrolment(enrolArgs(s, await newDevice(), { source: blank() }))).status).toBe("rate_limited");
    });
  });

  it("the tenant cap of 100 still holds across sources", async () => {
    await inTenantDo(async (s) => {
      const dir = deviceDirectoryRpc(s);
      const sources = PENDING_ENROLMENTS_MAX / PENDING_ENROLMENTS_PER_SOURCE_MAX;
      for (let k = 0; k < sources; k++) {
        for (let i = 0; i < PENDING_ENROLMENTS_PER_SOURCE_MAX; i++) {
          expect((await dir.startEnrolment(enrolArgs(s, await newDevice(), { source: `ip4:198.51.100.${k + 1}` }))).status).toBe("pending");
        }
      }
      const before = nonceRows(s);
      // a source that holds nothing still meets the tenant cap
      expect(await dir.startEnrolment(enrolArgs(s, await newDevice(), { source: "ip4:203.0.113.1" }))).toEqual({
        status: "rate_limited",
        retryAfterSeconds: ENROLMENT_TTL_MS / 1000,
      });
      expect(nonceRows(s)).toBe(before);
    });
  });

  it("the stored source is a digest, never the address", async () => {
    const lines: string[] = [];
    const spies = (["log", "info", "warn", "error", "debug"] as const).map((m) =>
      vi.spyOn(console, m).mockImplementation((...a: unknown[]) => void lines.push(a.map(String).join(" "))),
    );
    try {
      await inTenantDo(async (s, t) => {
        const dir = deviceDirectoryRpc(s);
        const source = "ip4:192.0.2.77";
        const d = await newDevice();
        const outputs: unknown[] = [await dir.startEnrolment(enrolArgs(s, d, { source }))];
        for (let i = 1; i <= PENDING_ENROLMENTS_PER_SOURCE_MAX; i++) outputs.push(await dir.startEnrolment(enrolArgs(s, await newDevice(), { source })));
        outputs.push(await dir.lookupDevice(d.deviceId));
        await t.settle();
        const rows = s.storage.sql.exec<{ sourceHash: string }>("SELECT sourceHash FROM device_enrolment WHERE deviceId = ?", d.deviceId).toArray();
        expect(rows).toEqual([{ sourceHash: await sha256Hex(utf8(source)) }]);
        const everything = s.storage.sql
          .exec<{ name: string }>("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%'")
          .toArray()
          .map((tb) => s.storage.sql.exec(`SELECT * FROM "${tb.name}"`).toArray());
        for (const text of [JSON.stringify(everything), JSON.stringify(outputs), lines.join("\n")]) {
          expect(text).not.toContain("192.0.2.77");
        }
        expect(JSON.stringify(outputs)).not.toContain(await sha256Hex(utf8(source)));
        expect(lines.join("\n")).not.toContain(await sha256Hex(utf8(source)));
      });
    } finally {
      for (const spy of spies) spy.mockRestore();
    }
  });

  it("a missing or malformed source is a caller error and records nothing", async () => {
    await inTenantDo(async (s) => {
      const dir = deviceDirectoryRpc(s);
      const d = await newDevice();
      for (const over of [{ source: undefined }, { source: "" }, { source: 7 }, { source: null }, { source: "x".repeat(129) }]) {
        await expect(dir.startEnrolment(enrolArgs(s, d, over)), JSON.stringify(over)).rejects.toThrow("papers-please: invalid_request");
      }
      expect(nonceRows(s)).toBe(0);
    });
  });

  it("an object whose device_enrolment predates the source column is migrated with its rows in place (D35, B11)", async () => {
    await inTenantDo(async (s) => {
      const sql = s.storage.sql;
      // the table as the first phase 4b build created it, with one live pending row
      sql.exec(`CREATE TABLE device_enrolment (
        deviceId TEXT PRIMARY KEY, publicKey TEXT NOT NULL, name TEXT NOT NULL, assurance TEXT NOT NULL, platform TEXT NOT NULL,
        codeHash TEXT NOT NULL UNIQUE, createdAt INTEGER NOT NULL, expiresAt INTEGER NOT NULL, lookups INTEGER NOT NULL DEFAULT 0, claimedBy TEXT)`);
      const old = await newDevice();
      const code = "K7MX2PQR";
      sql.exec(
        "INSERT INTO device_enrolment VALUES (?, ?, 'old box', 'software', 'linux', ?, ?, ?, 0, NULL)",
        old.deviceId,
        old.publicKey,
        await sha256Hex(utf8(code)),
        s.now(),
        s.now() + ENROLMENT_TTL_MS,
      );
      const dir = deviceDirectoryRpc(s);
      expect((await dir.startEnrolment(fromA(s, await newDevice()))).status).toBe("pending");
      const cols = sql.exec<{ name: string }>(`PRAGMA table_info("device_enrolment")`).toArray().map((c) => c.name);
      expect(cols).toContain("sourceHash");
      // the old row is kept, holds no source's slot, and still counts for the tenant
      expect(sql.exec<{ sourceHash: string | null }>("SELECT sourceHash FROM device_enrolment WHERE deviceId = ?", old.deviceId).one().sourceHash).toBeNull();
      expect(await dir.lookupEnrolment({ code, userId: ALICE })).toMatchObject({ deviceId: old.deviceId, name: "old box" });
      expect(sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM device_enrolment WHERE expiresAt > ?", s.now()).one().n).toBe(2);
      expect(schemaVersion(sql, TENANT_SCHEMA_META)).toBe(TENANT_SCHEMA.length);
    });
  });
});

describe("device directory: user codes", () => {
  it("lookup returns the pending record's public fields and never the code", async () => {
    await inTenantDo(async (s) => {
      const dir = deviceDirectoryRpc(s);
      const d = await newDevice();
      const { userCode, expiresAt } = await enrol(dir, s, d);
      const info = await dir.lookupEnrolment({ code: userCode, userId: ALICE });
      expect(info).toEqual({ deviceId: d.deviceId, publicKey: d.publicKey, name: "work laptop", assurance: "software", platform: "linux", expiresAt });
      expect(JSON.stringify(info)).not.toContain(userCode);
    });
  });

  it("lookups beyond 5 delete the code", async () => {
    await inTenantDo(async (s) => {
      expect(ENROLMENT_MAX_LOOKUPS).toBe(5);
      const dir = deviceDirectoryRpc(s);
      const d = await newDevice();
      const { userCode } = await enrol(dir, s, d);
      for (let i = 0; i < 5; i++) expect(await dir.lookupEnrolment({ code: userCode, userId: ALICE }), `lookup ${i + 1}`).not.toBeNull();
      expect(await dir.lookupEnrolment({ code: userCode, userId: ALICE })).toBeNull();
      // the code is gone, but the row stays, expired, so a polling pp sees expired rather than unknown
      const rows = s.storage.sql.exec<{ codeHash: string; expiresAt: number }>("SELECT codeHash, expiresAt FROM device_enrolment").toArray();
      expect(rows).toHaveLength(1);
      expect(rows[0]!.codeHash).not.toBe(await sha256Hex(utf8(userCode)));
      expect(rows[0]!.codeHash).toMatch(/^[0-9a-f]{64}$/);
      expect(rows[0]!.expiresAt).toBe(s.now());
      expect(await dir.claimEnrolment({ code: userCode, userId: ALICE })).toEqual({ ok: false, reason: "invalid_code" });
      expect(await dir.enrolmentStatus({ deviceId: d.deviceId, nonce: newNonce(), created: secondsOf(s) })).toEqual({ status: "expired" });
      // the key may enrol again
      expect((await dir.startEnrolment(enrolArgs(s, d))).status).toBe("pending");
    });
  });

  it("an expired code looks up as null and cannot be claimed", async () => {
    await inTenantDo(async (s, t) => {
      const dir = deviceDirectoryRpc(s);
      const d = await newDevice();
      const { userCode } = await enrol(dir, s, d);
      t.clock.advance(ENROLMENT_TTL_MS - 1);
      expect(await dir.lookupEnrolment({ code: userCode, userId: ALICE })).not.toBeNull();
      const expiresAt = s.now() + 1;
      t.clock.advance(1);
      expect(await dir.lookupEnrolment({ code: userCode, userId: ALICE })).toBeNull();
      expect(await dir.claimEnrolment({ code: userCode, userId: ALICE })).toEqual({ ok: false, reason: "invalid_code" });
      // a lookup of the expired code leaves the row expired, not unknown, and its expiry where it was
      expect(await dir.enrolmentStatus({ deviceId: d.deviceId, nonce: newNonce(), created: secondsOf(s) })).toEqual({ status: "expired" });
      expect(s.storage.sql.exec<{ expiresAt: number }>("SELECT expiresAt FROM device_enrolment").one().expiresAt).toBe(expiresAt);
    });
  });

  it("10 misses by one user or 100 in the tenant within 10 minutes refuse even the right code", async () => {
    expect(ENROLMENT_MISSES_PER_USER).toBe(10);
    expect(ENROLMENT_MISSES_PER_TENANT).toBe(100);
    expect(ENROLMENT_MISS_WINDOW_MS).toBe(600_000);
    // per user
    await inTenantDo(async (s, t) => {
      const dir = deviceDirectoryRpc(s);
      const d = await newDevice();
      const { userCode } = await enrol(dir, s, d);
      const wrong = userCode === "AAAAAAAA" ? "BBBBBBBB" : "AAAAAAAA";
      for (let i = 0; i < 9; i++) expect(await dir.lookupEnrolment({ code: i % 2 ? wrong : "nonsense", userId: ALICE })).toBeNull();
      expect(await dir.claimEnrolment({ code: wrong, userId: ALICE })).toEqual({ ok: false, reason: "invalid_code" });
      expect(await dir.lookupEnrolment({ code: userCode, userId: ALICE })).toBeNull();
      expect(await dir.claimEnrolment({ code: userCode, userId: ALICE })).toEqual({ ok: false, reason: "too_many_attempts" });
      // another user is unaffected, and the refused attempts did not burn the code
      expect(await dir.lookupEnrolment({ code: userCode, userId: BOB })).not.toBeNull();
      // the window passes
      t.clock.advance(ENROLMENT_MISS_WINDOW_MS);
      await enrol(dir, s, d).then(async ({ userCode: fresh }) => {
        expect(await dir.lookupEnrolment({ code: fresh, userId: ALICE })).not.toBeNull();
      });
    });
    // per tenant
    await inTenantDo(async (s) => {
      const dir = deviceDirectoryRpc(s);
      const d = await newDevice();
      const { userCode } = await enrol(dir, s, d);
      const wrong = userCode === "AAAAAAAA" ? "BBBBBBBB" : "AAAAAAAA";
      const user = (i: number) => `USER${String(i).padStart(2, "0")}${"U".repeat(16)}`;
      for (let u = 0; u < 11; u++) for (let i = 0; i < 9; i++) await dir.lookupEnrolment({ code: wrong, userId: user(u) });
      expect(await dir.lookupEnrolment({ code: userCode, userId: user(50) })).not.toBeNull();
      await dir.lookupEnrolment({ code: wrong, userId: user(11) });
      expect(await dir.lookupEnrolment({ code: userCode, userId: user(51) })).toBeNull();
      expect(await dir.claimEnrolment({ code: userCode, userId: user(52) })).toEqual({ ok: false, reason: "too_many_attempts" });
    });
  });

  it("claim is single use and two concurrent claims give exactly one", async () => {
    await inTenantDo(async (s) => {
      const dir = deviceDirectoryRpc(s);
      const d = await newDevice();
      const { userCode, expiresAt } = await enrol(dir, s, d);
      const results = await Promise.all([dir.claimEnrolment({ code: userCode, userId: ALICE }), dir.claimEnrolment({ code: userCode, userId: BOB })]);
      const won = results.filter((r) => r.ok);
      expect(won).toHaveLength(1);
      expect(won[0]).toEqual({ ok: true, deviceId: d.deviceId, publicKey: d.publicKey, name: "work laptop", assurance: "software", platform: "linux", expiresAt });
      expect(results.filter((r) => !r.ok)).toEqual([{ ok: false, reason: "invalid_code" }]);
      // the claimer cannot claim again either
      expect(await dir.claimEnrolment({ code: userCode, userId: ALICE })).toEqual({ ok: false, reason: "invalid_code" });
      expect(await dir.claimEnrolment({ code: userCode, userId: BOB })).toEqual({ ok: false, reason: "invalid_code" });
    });
  });

  it("a claimed code looks up only for its claimer", async () => {
    await inTenantDo(async (s) => {
      const dir = deviceDirectoryRpc(s);
      const d = await newDevice();
      const { userCode } = await enrol(dir, s, d);
      expect((await dir.claimEnrolment({ code: userCode, userId: ALICE })).ok).toBe(true);
      expect(await dir.lookupEnrolment({ code: userCode, userId: BOB })).toBeNull();
      expect(await dir.lookupEnrolment({ code: userCode, userId: ALICE })).toMatchObject({ deviceId: d.deviceId });
    });
  });

  it("a malformed userId is a caller error", async () => {
    await inTenantDo(async (s) => {
      const dir = deviceDirectoryRpc(s);
      await expect(dir.lookupEnrolment({ code: "AAAAAAAA", userId: "x" })).rejects.toThrow("papers-please: invalid_request");
      await expect(dir.claimEnrolment({ code: "AAAAAAAA", userId: "x" })).rejects.toThrow("papers-please: invalid_request");
    });
  });
});

describe("device directory: activation and the index", () => {
  it("activateDevice needs the claim of the same user and key, then deletes the pending row", async () => {
    await inTenantDo(async (s) => {
      const dir = deviceDirectoryRpc(s);
      const d = await newDevice();
      const other = await newDevice();
      const { userCode } = await enrol(dir, s, d);
      // not claimed yet
      expect(await dir.activateDevice({ deviceId: d.deviceId, userId: ALICE, publicKey: d.publicKey, expiresAt: null })).toEqual({ ok: false, reason: "not_claimed" });
      expect((await dir.claimEnrolment({ code: userCode, userId: ALICE })).ok).toBe(true);
      expect(await dir.activateDevice({ deviceId: d.deviceId, userId: BOB, publicKey: d.publicKey, expiresAt: null })).toEqual({ ok: false, reason: "not_claimed" });
      expect(await dir.activateDevice({ deviceId: d.deviceId, userId: ALICE, publicKey: other.publicKey, expiresAt: null })).toEqual({ ok: false, reason: "not_claimed" });
      expect(await dir.activateDevice({ deviceId: d.deviceId, userId: ALICE, publicKey: d.publicKey, expiresAt: null })).toEqual({ ok: true });
      expect(s.storage.sql.exec("SELECT * FROM device_enrolment").toArray()).toHaveLength(0);
      // a retry by the same user for the same key is idempotent
      expect(await dir.activateDevice({ deviceId: d.deviceId, userId: ALICE, publicKey: d.publicKey, expiresAt: null })).toEqual({ ok: true });
      expect(await dir.activateDevice({ deviceId: d.deviceId, userId: BOB, publicKey: d.publicKey, expiresAt: null })).toEqual({ ok: false, reason: "not_claimed" });
    });
  });

  it("a claim past the enrolment's expiry cannot be activated", async () => {
    await inTenantDo(async (s, t) => {
      const dir = deviceDirectoryRpc(s);
      const d = await newDevice();
      const { userCode } = await enrol(dir, s, d);
      expect((await dir.claimEnrolment({ code: userCode, userId: ALICE })).ok).toBe(true);
      t.clock.advance(ENROLMENT_TTL_MS);
      expect(await dir.activateDevice({ deviceId: d.deviceId, userId: ALICE, publicKey: d.publicKey, expiresAt: null })).toEqual({ ok: false, reason: "not_claimed" });
      expect(await dir.lookupDevice(d.deviceId)).toMatchObject({ status: "pending-claim", expired: true });
    });
  });

  it("lookupDevice gives the stored key as canonical base64url and reports pending, active and expired devices", async () => {
    await inTenantDo(async (s, t) => {
      const dir = deviceDirectoryRpc(s);
      const d = await newDevice();
      expect(await dir.lookupDevice(d.deviceId)).toBeNull();
      const { expiresAt: pendingUntil } = await enrol(dir, s, d);
      expect(await dir.lookupDevice(d.deviceId)).toEqual({ status: "pending-claim", userId: null, publicKey: d.publicKey, expiresAt: pendingUntil, expired: false });
      const { userCode } = await enrol(dir, s, d);
      await dir.claimEnrolment({ code: userCode, userId: ALICE });
      expect(await dir.lookupDevice(d.deviceId)).toMatchObject({ status: "pending-claim", userId: ALICE });
      const until = s.now() + 3_600_000;
      expect(await dir.activateDevice({ deviceId: d.deviceId, userId: ALICE, publicKey: d.publicKey, expiresAt: until })).toEqual({ ok: true });
      const found = await dir.lookupDevice(d.deviceId);
      expect(found).toEqual({ status: "active", userId: ALICE, publicKey: d.publicKey, expiresAt: until, expired: false });
      expect(b64urlDecode(found!.publicKey)).toEqual(d.point);
      t.clock.set(until);
      expect(await dir.lookupDevice(d.deviceId)).toMatchObject({ status: "active", expired: true });
      // a malformed id is null, not an error
      expect(await dir.lookupDevice("nope")).toBeNull();
    });
  });

  it("revokeDevice and revokeUserDevices make lookupDevice revoked", async () => {
    await inTenantDo(async (s) => {
      const dir = deviceDirectoryRpc(s);
      const a1 = await newDevice();
      const a2 = await newDevice();
      const a3 = await newDevice();
      const b1 = await newDevice();
      await enrolAndActivate(dir, s, a1, ALICE);
      await enrolAndActivate(dir, s, a2, ALICE);
      await enrolAndActivate(dir, s, b1, BOB);
      // a3 is claimed by alice but not yet activated
      const { userCode } = await enrol(dir, s, a3);
      await dir.claimEnrolment({ code: userCode, userId: ALICE });

      // only the owner can revoke
      expect(await dir.revokeDevice({ deviceId: a1.deviceId, userId: BOB })).toEqual({ revoked: false });
      expect(await dir.lookupDevice(a1.deviceId)).toMatchObject({ status: "active" });
      expect(await dir.revokeDevice({ deviceId: a1.deviceId, userId: ALICE })).toEqual({ revoked: true });
      expect(await dir.revokeDevice({ deviceId: a1.deviceId, userId: ALICE })).toEqual({ revoked: false });
      expect(await dir.lookupDevice(a1.deviceId)).toMatchObject({ status: "revoked", userId: ALICE, publicKey: a1.publicKey });

      expect(await dir.revokeUserDevices(ALICE)).toEqual({ revoked: 2 });
      expect(await dir.lookupDevice(a2.deviceId)).toMatchObject({ status: "revoked", userId: ALICE });
      // alice's claim on a3 is dropped, not turned into a revoked row: it cannot be activated, and its owner may enrol again
      expect(await dir.lookupDevice(a3.deviceId)).toBeNull();
      expect(await dir.activateDevice({ deviceId: a3.deviceId, userId: ALICE, publicKey: a3.publicKey, expiresAt: null })).toEqual({ ok: false, reason: "not_claimed" });
      expect((await dir.startEnrolment(enrolArgs(s, a3))).status).toBe("pending");
      expect(await dir.lookupDevice(b1.deviceId)).toMatchObject({ status: "active", userId: BOB });
      await expect(dir.revokeUserDevices("x")).rejects.toThrow("papers-please: invalid_request");
    });
  });
});

describe("device directory: claimed enrolments and revocation", () => {
  it("revokeDevice on a claimed, never-activated enrolment deletes the claim and writes no revoked row", async () => {
    await inTenantDo(async (s) => {
      const dir = deviceDirectoryRpc(s);
      const d = await newDevice();
      const { userCode } = await enrol(dir, s, d);
      expect((await dir.claimEnrolment({ code: userCode, userId: ALICE })).ok).toBe(true);
      // another user's revoke leaves the claim alone
      expect(await dir.revokeDevice({ deviceId: d.deviceId, userId: BOB })).toEqual({ revoked: false });
      expect(await dir.lookupDevice(d.deviceId)).toMatchObject({ status: "pending-claim", userId: ALICE });
      expect(await dir.revokeDevice({ deviceId: d.deviceId, userId: ALICE })).toEqual({ revoked: true });
      expect(await dir.lookupDevice(d.deviceId)).toBeNull();
      expect(s.storage.sql.exec("SELECT * FROM device_index").toArray()).toHaveLength(0);
      expect(await dir.activateDevice({ deviceId: d.deviceId, userId: ALICE, publicKey: d.publicKey, expiresAt: null })).toEqual({ ok: false, reason: "not_claimed" });
      expect((await dir.startEnrolment(enrolArgs(s, d))).status).toBe("pending");
    });
  });

  it("revokeUserDevices of the claimer deletes a claimed, never-activated enrolment and writes no revoked row", async () => {
    await inTenantDo(async (s) => {
      const dir = deviceDirectoryRpc(s);
      const d = await newDevice();
      const { userCode } = await enrol(dir, s, d);
      expect((await dir.claimEnrolment({ code: userCode, userId: ALICE })).ok).toBe(true);
      expect(await dir.revokeUserDevices(BOB)).toEqual({ revoked: 0 });
      expect(await dir.revokeUserDevices(ALICE)).toEqual({ revoked: 1 });
      expect(await dir.lookupDevice(d.deviceId)).toBeNull();
      expect(s.storage.sql.exec("SELECT * FROM device_index").toArray()).toHaveLength(0);
      expect(await dir.activateDevice({ deviceId: d.deviceId, userId: ALICE, publicKey: d.publicKey, expiresAt: null })).toEqual({ ok: false, reason: "not_claimed" });
      expect((await dir.startEnrolment(enrolArgs(s, d))).status).toBe("pending");
    });
  });
});

describe("device directory: purge and retention", () => {
  it("an expired row answers expired until 10 minutes after expiry, then the next startEnrolment deletes it", async () => {
    await inTenantDo(async (s, t) => {
      expect(ENROLMENT_RETAIN_MS).toBe(600_000);
      const dir = deviceDirectoryRpc(s);
      const status = (d: TestDevice) => dir.enrolmentStatus({ deviceId: d.deviceId, nonce: newNonce(), created: secondsOf(s) });
      const d = await newDevice();
      const { expiresAt } = await enrol(dir, s, d);
      // the boundary: expiresAt = now - RETAIN + 1 is kept by a purge
      t.clock.set(expiresAt + ENROLMENT_RETAIN_MS - 1);
      await enrol(dir, s, await newDevice());
      expect(await status(d)).toEqual({ status: "expired" });
      // past the retention it is still answered until a purge runs
      t.clock.advance(1);
      expect(await status(d)).toEqual({ status: "expired" });
      await enrol(dir, s, await newDevice());
      expect(await status(d)).toEqual({ status: "unknown" });
      expect(await dir.lookupDevice(d.deviceId)).toBeNull();
    });
  });

  it("a spent miss window is deleted by the next startEnrolment", async () => {
    await inTenantDo(async (s, t) => {
      const dir = deviceDirectoryRpc(s);
      expect(await dir.lookupEnrolment({ code: "AAAAAAAA", userId: ALICE })).toBeNull();
      const misses = () => s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM device_enrolment_miss").one().n;
      expect(misses()).toBe(2);
      t.clock.advance(ENROLMENT_MISS_WINDOW_MS - 1);
      await enrol(dir, s, await newDevice());
      expect(misses()).toBe(2);
      t.clock.advance(1);
      await enrol(dir, s, await newDevice());
      expect(misses()).toBe(0);
    });
  });
});

describe("device directory: enrolmentStatus and the nonce", () => {
  it("status: pending, enrolled after activate, expired past expiresAt, unknown otherwise", async () => {
    await inTenantDo(async (s, t) => {
      const dir = deviceDirectoryRpc(s);
      const status = (d: TestDevice) => dir.enrolmentStatus({ deviceId: d.deviceId, nonce: newNonce(), created: secondsOf(s) });
      const d = await newDevice();
      expect(await status(d)).toEqual({ status: "unknown" });
      const { userCode } = await enrol(dir, s, d);
      expect(await status(d)).toEqual({ status: "pending" });
      await dir.claimEnrolment({ code: userCode, userId: ALICE });
      expect(await status(d)).toEqual({ status: "pending" });
      await dir.activateDevice({ deviceId: d.deviceId, userId: ALICE, publicKey: d.publicKey, expiresAt: null });
      expect(await status(d)).toEqual({ status: "enrolled" });
      await dir.revokeDevice({ deviceId: d.deviceId, userId: ALICE });
      expect(await status(d)).toEqual({ status: "unknown" });

      const late = await newDevice();
      await enrol(dir, s, late);
      t.clock.advance(ENROLMENT_TTL_MS);
      expect(await status(late)).toEqual({ status: "expired" });
    });
  });

  it("an unknown key's status records no nonce", async () => {
    await inTenantDo(async (s) => {
      const dir = deviceDirectoryRpc(s);
      const d = await newDevice();
      expect(await dir.enrolmentStatus({ deviceId: d.deviceId, nonce: newNonce(), created: secondsOf(s) })).toEqual({ status: "unknown" });
      expect(nonceRows(s)).toBe(0);
      // nor does a revoked key's
      const r = await newDevice();
      await enrolAndActivate(dir, s, r, ALICE);
      await dir.revokeDevice({ deviceId: r.deviceId, userId: ALICE });
      const before = nonceRows(s);
      expect(await dir.enrolmentStatus({ deviceId: r.deviceId, nonce: newNonce(), created: secondsOf(s) })).toEqual({ status: "unknown" });
      expect(nonceRows(s)).toBe(before);
    });
  });

  it("the nonce is recorded once per pair across startEnrolment and enrolmentStatus", async () => {
    await inTenantDo(async (s) => {
      const dir = deviceDirectoryRpc(s);
      const d = await newDevice();
      const nonce = newNonce();
      const first = await dir.startEnrolment(enrolArgs(s, d, { nonce }));
      expect(first.status).toBe("pending");
      // the same request again is a replay and changes nothing
      expect(await dir.startEnrolment(enrolArgs(s, d, { nonce }))).toEqual({ status: "nonce", reason: "replayed" });
      expect(await dir.lookupEnrolment({ code: (first as Extract<StartEnrolmentResult, { status: "pending" }>).userCode, userId: ALICE })).not.toBeNull();
      // and the pair cannot be spent on enrol/status either
      expect(await dir.enrolmentStatus({ deviceId: d.deviceId, nonce, created: secondsOf(s) })).toEqual({ status: "nonce", reason: "replayed" });
      const polled = newNonce();
      expect(await dir.enrolmentStatus({ deviceId: d.deviceId, nonce: polled, created: secondsOf(s) })).toEqual({ status: "pending" });
      expect(await dir.enrolmentStatus({ deviceId: d.deviceId, nonce: polled, created: secondsOf(s) })).toEqual({ status: "nonce", reason: "replayed" });
      expect(await dir.startEnrolment(enrolArgs(s, d, { nonce: polled }))).toEqual({ status: "nonce", reason: "replayed" });
      expect(nonceRows(s)).toBe(2);
    });
  });

  it("a request whose created left the window is stale and records nothing", async () => {
    await inTenantDo(async (s) => {
      const dir = deviceDirectoryRpc(s);
      const d = await newDevice();
      expect(await dir.startEnrolment(enrolArgs(s, d, { created: secondsOf(s) - 61 }))).toEqual({ status: "nonce", reason: "stale" });
      expect(s.storage.sql.exec("SELECT * FROM device_enrolment").toArray()).toHaveLength(0);
      await enrol(dir, s, d);
      expect(await dir.enrolmentStatus({ deviceId: d.deviceId, nonce: newNonce(), created: secondsOf(s) + 61 })).toEqual({ status: "nonce", reason: "stale" });
      expect(nonceRows(s)).toBe(1);
    });
  });

  it("a pending key at its nonce limit is full while another key still enrols", async () => {
    await inTenantDo(async (s) => {
      const dir = deviceDirectoryRpc(s);
      const d = await newDevice();
      await enrol(dir, s, d);
      expect(ENROLMENT_NONCE_PER_KEY).toBe(32);
      for (let i = 1; i < ENROLMENT_NONCE_PER_KEY; i++) {
        expect(await dir.enrolmentStatus({ deviceId: d.deviceId, nonce: newNonce(), created: secondsOf(s) })).toEqual({ status: "pending" });
      }
      expect(await dir.enrolmentStatus({ deviceId: d.deviceId, nonce: newNonce(), created: secondsOf(s) })).toEqual({ status: "nonce", reason: "full" });
      expect(await dir.startEnrolment(enrolArgs(s, d))).toEqual({ status: "nonce", reason: "full" });
      const other = await newDevice();
      expect((await dir.startEnrolment(enrolArgs(s, other))).status).toBe("pending");
    });
  });

  it("an honest client that polled every 5 s while pending gets enrolled on its next polls after activation", async () => {
    await inTenantDo(async (s, t) => {
      const dir = deviceDirectoryRpc(s);
      const poll = (d: TestDevice) => dir.enrolmentStatus({ deviceId: d.deviceId, nonce: newNonce(), created: secondsOf(s) });
      const d = await newDevice();
      const { userCode } = await enrol(dir, s, d);
      for (let i = 0; i < 24; i++) {
        t.clock.advance(5_000);
        expect(await poll(d), `pending poll ${i + 1}`).toEqual({ status: "pending" });
      }
      expect((await dir.claimEnrolment({ code: userCode, userId: ALICE })).ok).toBe(true);
      expect(await dir.activateDevice({ deviceId: d.deviceId, userId: ALICE, publicKey: d.publicKey, expiresAt: null })).toEqual({ ok: true });
      for (let i = 0; i < 14; i++) {
        t.clock.advance(5_000);
        expect(await poll(d), `enrolled poll ${i + 1}`).toEqual({ status: "enrolled" });
      }
    });
  });

  it("122 s after activation an enrolled key's polls hold at most 4 live nonces, and other keys are unaffected", async () => {
    await inTenantDo(async (s, t) => {
      expect(ENROLLED_FRESH_MS).toBe(122_000);
      const dir = deviceDirectoryRpc(s);
      const poll = (d: TestDevice) => dir.enrolmentStatus({ deviceId: d.deviceId, nonce: newNonce(), created: secondsOf(s) });
      const d = await newDevice();
      const other = await newDevice();
      await enrolAndActivate(dir, s, d, ALICE);
      await enrolAndActivate(dir, s, other, BOB);
      // just inside the window the pending limit still applies
      t.clock.advance(ENROLLED_FRESH_MS - 1);
      for (let i = 0; i < 5; i++) expect(await poll(d), `poll ${i + 1}`).toEqual({ status: "enrolled" });
      // at the window's end the 5 live rows exceed the limit of 4
      t.clock.advance(1);
      expect(await poll(d)).toEqual({ status: "nonce", reason: "full" });
      expect(await poll(other)).toEqual({ status: "enrolled" });
    });
  });

  it("an enrolled key's status polls hold at most 4 live nonces", async () => {
    await inTenantDo(async (s, t) => {
      expect(ENROLLED_NONCE_PER_KEY).toBe(4);
      const dir = deviceDirectoryRpc(s);
      const d = await newDevice();
      await enrolAndActivate(dir, s, d, ALICE);
      t.clock.advance(ENROLLED_FRESH_MS);
      // past the fresh window only live rows count: the enrol's nonce has expired by now
      const own = () =>
        s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM device_nonce WHERE keyid = ? AND expiresAt > ?", d.deviceId, s.now()).one().n;
      while (own() < ENROLLED_NONCE_PER_KEY) {
        expect(await dir.enrolmentStatus({ deviceId: d.deviceId, nonce: newNonce(), created: secondsOf(s) })).toEqual({ status: "enrolled" });
      }
      expect(await dir.enrolmentStatus({ deviceId: d.deviceId, nonce: newNonce(), created: secondsOf(s) })).toEqual({ status: "nonce", reason: "full" });
    });
  });

  it("100 expired and 99 live pending keys polled to their limit cannot fill the store: another key still enrols and polls", async () => {
    await inTenantDo(async (s, t) => {
      const dir = deviceDirectoryRpc(s);
      const poll = (d: TestDevice) => dir.enrolmentStatus({ deviceId: d.deviceId, nonce: newNonce(), created: secondsOf(s) });
      const expired: TestDevice[] = [];
      for (let i = 0; i < PENDING_ENROLMENTS_MAX; i++) {
        const d = await newDevice();
        expired.push(d);
        await enrol(dir, s, d);
      }
      // the first batch expires and is retained; its enrol nonces are long dead
      t.clock.advance(ENROLMENT_TTL_MS);
      const live: TestDevice[] = [];
      for (let i = 0; i < PENDING_ENROLMENTS_MAX - 1; i++) {
        const d = await newDevice();
        live.push(d);
        await enrol(dir, s, d);
      }
      for (const d of [...expired, ...live]) {
        for (let i = 0; i < 200; i++) {
          const r = await poll(d);
          if (r.status === "nonce") {
            expect(r.reason).toBe("full");
            break;
          }
        }
      }
      const perKey = s.storage.sql
        .exec<{ n: number }>("SELECT MAX(c) AS n FROM (SELECT COUNT(*) AS c FROM device_nonce WHERE expiresAt > ? GROUP BY keyid)", s.now())
        .one().n;
      expect(perKey).toBe(ENROLMENT_NONCE_PER_KEY);
      const victim = await newDevice();
      expect((await dir.startEnrolment(enrolArgs(s, victim))).status).toBe("pending");
      expect(await poll(victim)).toEqual({ status: "pending" });
    });
  });
});

describe("device directory: secrets stay put (B7)", () => {
  it("enrolment-started writes one device line with refs only", async () => {
    const lines: string[] = [];
    const spy = vi.spyOn(console, "log").mockImplementation((l: unknown) => void lines.push(String(l)));
    try {
      await inTenantDo(async (s, t) => {
        const dir = deviceDirectoryRpc(s);
        const d = await newDevice();
        const { userCode } = await enrol(dir, s, d);
        await t.settle();
        expect(lines).toHaveLength(1);
        const line = JSON.parse(lines[0]!.replace(/^AUDIT /, "")) as Record<string, unknown>;
        expect(line.event).toBe("device.enrolment-started");
        expect(line.tenant).toBe("acme");
        expect(line.deviceRef).toMatch(/^[0-9a-f]{12}$/);
        for (const secret of [userCode, d.publicKey, d.deviceId, "work laptop"]) expect(lines[0]).not.toContain(secret);
      });
    } finally {
      spy.mockRestore();
    }
  });

  it("no method returns or logs the code after creation", async () => {
    const lines: string[] = [];
    const spies = (["log", "info", "warn", "error", "debug"] as const).map((m) =>
      vi.spyOn(console, m).mockImplementation((...a: unknown[]) => void lines.push(a.map(String).join(" "))),
    );
    try {
      await inTenantDo(async (s, t) => {
        const dir = deviceDirectoryRpc(s);
        const d = await newDevice();
        const { userCode } = await enrol(dir, s, d);
        const outputs: unknown[] = [];
        outputs.push(await dir.startEnrolment(enrolArgs(s, (await newDevice()))));
        outputs.push(await dir.enrolmentStatus({ deviceId: d.deviceId, nonce: newNonce(), created: secondsOf(s) }));
        outputs.push(await dir.lookupEnrolment({ code: userCode, userId: ALICE }));
        outputs.push(await dir.lookupEnrolment({ code: userCode.toLowerCase(), userId: BOB }));
        outputs.push(await dir.lookupDevice(d.deviceId));
        outputs.push(await dir.claimEnrolment({ code: userCode, userId: ALICE }));
        outputs.push(await dir.claimEnrolment({ code: userCode, userId: ALICE }));
        outputs.push(await dir.activateDevice({ deviceId: d.deviceId, userId: ALICE, publicKey: d.publicKey, expiresAt: null }));
        outputs.push(await dir.enrolmentStatus({ deviceId: d.deviceId, nonce: newNonce(), created: secondsOf(s) }));
        outputs.push(await dir.lookupDevice(d.deviceId));
        outputs.push(await dir.revokeDevice({ deviceId: d.deviceId, userId: ALICE }));
        outputs.push(await dir.revokeUserDevices(ALICE));
        outputs.push(await dir.startEnrolment(enrolArgs(s, d)));
        await t.settle();
        expect(JSON.stringify(outputs)).not.toContain(userCode);
        expect(lines.join("\n")).not.toContain(userCode);
        expect(lines.join("\n")).not.toContain(d.publicKey);
      });
    } finally {
      for (const spy of spies) spy.mockRestore();
    }
  });
});
