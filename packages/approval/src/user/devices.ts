// SPDX-License-Identifier: BUSL-1.1
/**
 * The user's `pp` devices (phase 4b D12, D18, D19; §5.13 step 3). The row
 * in the user's own UserDO is authoritative: every operation on an enrolled
 * device is answered by this object, which re-checks its own row (the
 * TenantDO's `device_index` only routes a `keyid` to its owner).
 *
 * Schema (this module owns it, created with `CREATE TABLE IF NOT EXISTS`
 * on every call, D35/B11):
 *   device(deviceId TEXT PK, publicKey TEXT, name TEXT, assurance TEXT,
 *     platform TEXT, enrolledAt INTEGER, assertionRef TEXT,
 *     expiresAt INTEGER NULL, allowedRefs TEXT (JSON array),
 *     revokedAt INTEGER NULL, activatedAt INTEGER NULL)
 *
 * Decisions:
 * - At most `MAX_DEVICES_PER_USER` (20) non-revoked rows. A revoked row does
 *   not count; an expired one does until it is revoked (it can still be
 *   routed to this object, D47's per-key nonce bound assumes 20).
 * - A `deviceId` is never inserted twice, so a revoked key can never come
 *   back (rotating means a new key, D13). The one exception is enrolment
 *   compensation (P4B-09 fix round 1, D52): a row whose tenant activation
 *   failed was never activated (`activatedAt` NULL; P4B-09 stamps it with
 *   `markDeviceActivated` once the TenantDO index is active), and only
 *   such a row can be deleted (`deleteDevice`), so the owner can enrol the
 *   same key again. An activated row is never deleted.
 * - `allowedRefs` is empty by default (a new device can ask for nothing),
 *   at most `MAX_ALLOWED_REFS` (64) distinct refs of the `VAULT_LIMITS`
 *   grammar, or exactly `["*"]`. A stored list that no longer parses reads
 *   back as empty (fail closed). That grammar is deliberately not the
 *   binding's (pp allows `~`, the vault allows `:`): a binding ref with `~`
 *   or of dots only can be allowed only under `["*"]`. Do not align them
 *   (review item 14; see `isVaultRef`).
 * - `listDevices` returns public fields only: never the public key or the
 *   assertion reference. A row whose assurance or platform no longer parses
 *   is never a device (`getDevice` answers null) but is still listed, as
 *   inactive with `"unknown"` in place of the bad field, so the owner can
 *   see and revoke it.
 *
 * Store functions touch SQL only, are synchronous and open no transaction,
 * so a caller (P4B-09's enrol finish) writes the row inside the same
 * `transactionSync` that spends its passkey nonce. Malformed input is a
 * caller bug and throws `invalid_request` before anything is written. Time
 * comes from `state.now()`.
 */
import { b64urlDecode, b64urlEncode, isDeviceId, isDeviceName, isP256Point, type Assurance, type Platform, PLATFORMS } from "@papers-please/contract";
import { isCredentialId } from "../passkeys/webauthn";
import { assuranceRank, isVaultRef } from "../tenant/policy";
import { refusal } from "../util/errors";
import { sha256HexSync, sha256Sync } from "../util/lp";
import { isRecord } from "../util/record";
import type { UserState } from "./state";

/** Most non-revoked devices one user may hold (D18). */
export const MAX_DEVICES_PER_USER = 20;
/** Most refs in one device's allow-list (D23). */
export const MAX_ALLOWED_REFS = 64;
/** The allow-list that allows every ref, exactly `["*"]`. */
export const ALLOW_ALL = "*";
/** The expiry choices at enrolment, in days (D19); `null` is "none". */
export const DEVICE_EXPIRY_DAYS = Object.freeze([30, 90, 365] as const);
export type DeviceExpiryDays = (typeof DEVICE_EXPIRY_DAYS)[number];

const DAY_MS = 86_400_000;

/** What enrolment stores (D18): the key, its labels, the asserting passkey, the expiry choice and the allow-list. */
export interface NewDevice {
  /** `ppd_…`, the id of `publicKey` (checked). */
  deviceId: string;
  /** Canonical base64url of the 65-byte uncompressed P-256 point. */
  publicKey: string;
  /** PROTOCOL §5 device-name grammar. */
  name: string;
  /** Self-reported, not attested. */
  assurance: Assurance;
  platform: Platform;
  /** The credentialId of the passkey whose assertion confirmed the enrolment (§5.13 step 3). */
  assertionRef: string;
  /** `null` (none) or one of `DEVICE_EXPIRY_DAYS`, counted from `enrolledAt`. */
  expiryDays: DeviceExpiryDays | null;
  /** `[]`, exact refs, or exactly `["*"]`. */
  allowedRefs: readonly string[];
}

/** A stored row. */
export interface DeviceRow {
  deviceId: string;
  publicKey: string;
  name: string;
  assurance: Assurance;
  platform: Platform;
  enrolledAt: number;
  assertionRef: string;
  expiresAt: number | null;
  allowedRefs: readonly string[];
  revokedAt: number | null;
}

/** What `/devices` may show: no public key, no assertion reference. */
export interface DeviceSummary {
  deviceId: string;
  name: string;
  /** `"unknown"` for a stored row whose level no longer parses (then `active` is false). */
  assurance: Assurance | "unknown";
  /** `"unknown"` for a stored row whose platform no longer parses (then `active` is false). */
  platform: Platform | "unknown";
  /** PROTOCOL §5: the first 10 bytes of SHA-256(point), `XXXX-XXXX-XXXX-XXXX-XXXX`. */
  fingerprint: string;
  enrolledAt: number;
  expiresAt: number | null;
  allowedRefs: readonly string[];
  revokedAt: number | null;
  /** `isActive(row, now)` at the time of the listing. */
  active: boolean;
}

export type InsertDeviceResult = { ok: true; device: DeviceRow } | { ok: false; code: "too_many_devices" | "device_exists" };

interface SqlRow {
  deviceId: string;
  publicKey: string;
  name: string;
  assurance: string;
  platform: string;
  enrolledAt: number;
  assertionRef: string;
  expiresAt: number | null;
  allowedRefs: string;
  revokedAt: number | null;
  [key: string]: SqlStorageValue;
}

function sqlOf(state: UserState): SqlStorage {
  const { sql } = state.storage;
  sql.exec(`CREATE TABLE IF NOT EXISTS device (
    deviceId TEXT PRIMARY KEY,
    publicKey TEXT NOT NULL,
    name TEXT NOT NULL,
    assurance TEXT NOT NULL,
    platform TEXT NOT NULL,
    enrolledAt INTEGER NOT NULL,
    assertionRef TEXT NOT NULL,
    expiresAt INTEGER,
    allowedRefs TEXT NOT NULL,
    revokedAt INTEGER,
    activatedAt INTEGER
  )`);
  return sql;
}

/**
 * `state.now()` for a write, or a throw `invalid_request` when it is not a
 * safe non-negative integer: a NaN clock would bind as NULL and "revoke"
 * nothing while answering true (review item 13).
 */
function clockOf(state: UserState): number {
  const now = state.now();
  if (!Number.isSafeInteger(now) || now < 0) throw refusal("invalid_request");
  return now;
}

/** `"ppd_" ‖ base64url(SHA-256(point))`, synchronously (the contract's `deviceIdOf` is async). */
function deviceIdOfPoint(point: Uint8Array): string {
  return "ppd_" + b64urlEncode(sha256Sync(point));
}

/** The PROTOCOL §5 fingerprint of a stored public key, synchronously; "" for a key that does not decode. */
function fingerprintOfKey(publicKey: string): string {
  const point = b64urlDecode(publicKey);
  if (point === null || !isP256Point(point)) return "";
  const h = sha256HexSync(point).slice(0, 20).toUpperCase();
  return [0, 4, 8, 12, 16].map((i) => h.slice(i, i + 4)).join("-");
}

/**
 * A fresh copy of an allow-list: `[]`, exactly `["*"]`, or 1..64 distinct
 * refs of the `VAULT_LIMITS` grammar. `null` for anything else. Each element
 * is read once.
 */
export function parseAllowedRefs(v: unknown): string[] | null {
  if (!Array.isArray(v)) return null;
  const list = Array.from(v as unknown[]);
  if (list.length === 1 && list[0] === ALLOW_ALL) return [ALLOW_ALL];
  if (list.length > MAX_ALLOWED_REFS) return null;
  const seen = new Set<string>();
  for (const r of list) {
    if (!isVaultRef(r) || seen.has(r)) return null;
    seen.add(r);
  }
  return list as string[];
}

function storedAllowedRefs(raw: unknown): string[] {
  if (typeof raw !== "string") return [];
  try {
    return parseAllowedRefs(JSON.parse(raw)) ?? [];
  } catch {
    return [];
  }
}

function fromSql(r: SqlRow): DeviceRow | null {
  if (assuranceRank(r.assurance) === -1 || !(PLATFORMS as readonly string[]).includes(r.platform)) return null;
  return {
    deviceId: r.deviceId,
    publicKey: r.publicKey,
    name: r.name,
    assurance: r.assurance as Assurance,
    platform: r.platform as Platform,
    enrolledAt: r.enrolledAt,
    assertionRef: r.assertionRef,
    expiresAt: r.expiresAt,
    allowedRefs: storedAllowedRefs(r.allowedRefs),
    revokedAt: r.revokedAt,
  };
}

/** The validated fields of `d`, each read once, or `null`. */
function validNew(d: unknown): (Omit<NewDevice, "allowedRefs"> & { allowedRefs: string[] }) | null {
  if (!isRecord(d)) return null;
  const { deviceId, publicKey, name, assurance, platform, assertionRef, expiryDays, allowedRefs } = d;
  if (typeof deviceId !== "string" || !isDeviceId(deviceId)) return null;
  if (typeof publicKey !== "string") return null;
  const point = b64urlDecode(publicKey);
  if (point === null || !isP256Point(point) || deviceIdOfPoint(point) !== deviceId) return null;
  if (typeof name !== "string" || !isDeviceName(name)) return null;
  if (assuranceRank(assurance) === -1) return null;
  if (typeof platform !== "string" || !(PLATFORMS as readonly string[]).includes(platform)) return null;
  if (!isCredentialId(assertionRef)) return null;
  if (expiryDays !== null && !(DEVICE_EXPIRY_DAYS as readonly unknown[]).includes(expiryDays)) return null;
  const refs = parseAllowedRefs(allowedRefs);
  if (refs === null) return null;
  return {
    deviceId,
    publicKey,
    name,
    assurance: assurance as Assurance,
    platform: platform as Platform,
    assertionRef: assertionRef as string,
    expiryDays: expiryDays as DeviceExpiryDays | null,
    allowedRefs: refs,
  };
}

/**
 * Stores a confirmed device (D18). `enrolledAt` is `state.now()`;
 * `expiresAt` is `enrolledAt + expiryDays` days, or null. Refuses
 * `device_exists` for any stored `deviceId` (a revoked one included) and
 * `too_many_devices` at 20 non-revoked rows; throws `invalid_request` for a
 * malformed device. Writes nothing unless it answers `ok: true`.
 */
export function insertDevice(state: UserState, d: NewDevice): InsertDeviceResult {
  const v = validNew(d);
  if (v === null) throw refusal("invalid_request");
  const now = clockOf(state);
  const sql = sqlOf(state);
  if (sql.exec("SELECT 1 FROM device WHERE deviceId = ?", v.deviceId).toArray().length > 0) return { ok: false, code: "device_exists" };
  const live = sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM device WHERE revokedAt IS NULL").one().n;
  if (live >= MAX_DEVICES_PER_USER) return { ok: false, code: "too_many_devices" };
  const expiresAt = v.expiryDays === null ? null : now + v.expiryDays * DAY_MS;
  sql.exec(
    `INSERT INTO device (deviceId, publicKey, name, assurance, platform, enrolledAt, assertionRef, expiresAt, allowedRefs, revokedAt)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
    v.deviceId,
    v.publicKey,
    v.name,
    v.assurance,
    v.platform,
    now,
    v.assertionRef,
    expiresAt,
    JSON.stringify(v.allowedRefs),
  );
  return {
    ok: true,
    device: {
      deviceId: v.deviceId,
      publicKey: v.publicKey,
      name: v.name,
      assurance: v.assurance,
      platform: v.platform,
      enrolledAt: now,
      assertionRef: v.assertionRef,
      expiresAt,
      allowedRefs: v.allowedRefs,
      revokedAt: null,
    },
  };
}

/** The stored row of `deviceId`, revoked or not, or null (also for a malformed id or a row that no longer parses). */
export function getDevice(state: UserState, deviceId: string): DeviceRow | null {
  if (typeof deviceId !== "string" || !isDeviceId(deviceId)) return null;
  const r = sqlOf(state).exec<SqlRow>("SELECT * FROM device WHERE deviceId = ?", deviceId).toArray()[0];
  return r === undefined ? null : fromSql(r);
}

/** Every device of this user, oldest first, as public fields only. */
export function listDevices(state: UserState): DeviceSummary[] {
  const now = state.now();
  return sqlOf(state)
    .exec<SqlRow>("SELECT * FROM device ORDER BY enrolledAt, deviceId")
    .toArray()
    .map((r): DeviceSummary => {
      // a row that is no longer a device (d null) is listed so the owner can revoke it, never active
      const d = fromSql(r);
      return {
        deviceId: r.deviceId,
        name: r.name,
        assurance: assuranceRank(r.assurance) === -1 ? "unknown" : (r.assurance as Assurance),
        platform: (PLATFORMS as readonly string[]).includes(r.platform) ? (r.platform as Platform) : "unknown",
        fingerprint: fingerprintOfKey(r.publicKey),
        enrolledAt: r.enrolledAt,
        expiresAt: r.expiresAt,
        allowedRefs: storedAllowedRefs(r.allowedRefs),
        revokedAt: r.revokedAt,
        active: d !== null && isActive(d, now),
      };
    });
}

/** Whether a row for `deviceId` is stored, parseable or not, revoked or not. */
export function hasDeviceRow(state: UserState, deviceId: string): boolean {
  return sqlOf(state).exec("SELECT 1 FROM device WHERE deviceId = ?", deviceId).toArray().length > 0;
}

/** The ids of every unrevoked row (parseable or not), oldest first: `listDevices`' order. */
export function unrevokedDeviceIds(state: UserState): string[] {
  return sqlOf(state)
    .exec<{ deviceId: string }>("SELECT deviceId FROM device WHERE revokedAt IS NULL ORDER BY enrolledAt, deviceId")
    .toArray()
    .map((r) => r.deviceId);
}

/**
 * Replaces the allow-list of an active device (D18 "editing the
 * allow-list"; the passkey assertion is the caller's). True when stored;
 * false for an unknown, revoked or expired device. A malformed list throws
 * `invalid_request` and changes nothing.
 */
export function setAllowedRefs(state: UserState, deviceId: string, refs: readonly string[]): boolean {
  const list = parseAllowedRefs(refs);
  if (list === null) throw refusal("invalid_request");
  const row = getDevice(state, deviceId);
  if (row === null || !isActive(row, state.now())) return false;
  return (
    sqlOf(state)
      .exec("UPDATE device SET allowedRefs = ? WHERE deviceId = ? AND revokedAt IS NULL RETURNING deviceId", JSON.stringify(list), row.deviceId)
      .toArray().length > 0
  );
}

/** Marks `deviceId` revoked at `state.now()`; true only when this call revoked it. The row is kept. */
export function revokeDevice(state: UserState, deviceId: string): boolean {
  if (typeof deviceId !== "string" || !isDeviceId(deviceId)) return false;
  const now = clockOf(state);
  return (
    sqlOf(state)
      .exec("UPDATE device SET revokedAt = ? WHERE deviceId = ? AND revokedAt IS NULL RETURNING deviceId", now, deviceId)
      .toArray().length > 0
  );
}

/**
 * Whether `row` may act at `now` (D19): not revoked and not expired
 * (`now < expiresAt`). Fails closed: a missing or malformed field, or a
 * non-finite clock, is inactive. Each member is read once.
 */
export function isActive(row: Pick<DeviceRow, "revokedAt" | "expiresAt">, now: number): boolean {
  if (row === null || typeof row !== "object") return false;
  const { revokedAt, expiresAt } = row;
  return activeAt(revokedAt, expiresAt, now);
}

/** `isActive` over already-read members (for callers that read each member once). */
export function activeAt(revokedAt: unknown, expiresAt: unknown, now: unknown): boolean {
  if (typeof now !== "number" || !Number.isFinite(now)) return false;
  if (revokedAt !== null) return false;
  if (expiresAt === null) return true;
  return typeof expiresAt === "number" && Number.isFinite(expiresAt) && now < expiresAt;
}

/**
 * Whether the allow-list of `row` allows `ref`: `["*"]` allows every ref,
 * otherwise an exact, case-sensitive match. A malformed list allows nothing.
 */
export function refAllowed(row: Pick<DeviceRow, "allowedRefs">, ref: string): boolean {
  if (row === null || typeof row !== "object") return false;
  const list = parseAllowedRefs(row.allowedRefs);
  if (list === null) return false;
  if (list.length === 1 && list[0] === ALLOW_ALL) return true;
  return typeof ref === "string" && list.includes(ref);
}

/**
 * Records that the TenantDO index activated `deviceId` (P4B-09's enrol
 * finish, after `activateDevice` answered ok): `activatedAt` = `state.now()`,
 * once. True only when this call stamped it. From then on `deleteDevice`
 * refuses the row.
 */
export function markDeviceActivated(state: UserState, deviceId: string): boolean {
  if (typeof deviceId !== "string" || !isDeviceId(deviceId)) return false;
  const now = clockOf(state);
  return (
    sqlOf(state)
      .exec("UPDATE device SET activatedAt = ? WHERE deviceId = ? AND activatedAt IS NULL RETURNING deviceId", now, deviceId)
      .toArray().length > 0
  );
}

/**
 * Enrolment compensation only (P4B-09): deletes the row of `deviceId` when
 * it was never activated (`activatedAt` NULL), revoked or not, so the same
 * key can be enrolled again. An activated row (revoked or not) is never
 * deleted: true only when this call deleted a row.
 */
export function deleteDevice(state: UserState, deviceId: string): boolean {
  if (typeof deviceId !== "string" || !isDeviceId(deviceId)) return false;
  return sqlOf(state).exec("DELETE FROM device WHERE deviceId = ? AND activatedAt IS NULL RETURNING deviceId", deviceId).toArray().length > 0;
}
