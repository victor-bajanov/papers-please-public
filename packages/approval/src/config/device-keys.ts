// SPDX-License-Identifier: BUSL-1.1
/**
 * The `DEVICE_SERVER_KEYS` registry (phase 4b D20–D22): for each tenant that
 * serves `pp`, the public point of its release-signing key and that key's id,
 *
 *   tenant → { serverKey, serverKeyId }
 *
 * `serverKey` is canonical unpadded base64url of the 65-byte uncompressed
 * P-256 point (PROTOCOL §13.4); `serverKeyId` is `"pps_" ‖
 * base64url(SHA-256(point))`, the contract's `serverKeyIdOf`. The approvals
 * Worker hands both to a device in `enrol/status` and shows the key's
 * fingerprint on `/devices`; the private key is a vault Worker secret and
 * never comes here (B10).
 *
 * Valid as a whole or not at all, like the other registries: the entry keys
 * are exactly those two (closed set), the tenant must be in `TENANTS`, the
 * point must be on the curve (`isP256Point`), the id must be the point's own,
 * no two tenants may name the same key (one key per tenant, D20), and a key
 * repeated in any object invalidates it (CR#6). `"{}"` is valid
 * and means no tenant serves `pp` (D22); so does an absent binding, which
 * reads as `"{}"` (D45). Any value that is present is parsed strictly: an
 * empty or blank string, `"null"` or a non-string binding is invalid. The
 * deployment gate requires a valid registry, so an invalid value stops the
 * whole Worker (B3).
 *
 * The id check runs synchronously (the gate is synchronous): the digest is
 * the package's FIPS 180-4 `sha256Sync`, and the test checks the result
 * against the contract's WebCrypto `serverKeyIdOf` on the vector key.
 */
import { b64urlDecode, b64urlEncode, isP256Point, isServerKeyId } from "@papers-please/contract";
import type { Env } from "../env";
import { isTenantSlug } from "../naming";
import { sha256Sync } from "../util/lp";
import { isRecord } from "../util/record";
import { parseRegistryJson } from "./shared";
import { tenantRegistry, type TenantRegistry } from "./tenants";
import { servesTenant } from "./verifiers";

export interface DeviceServerKey {
  /** Base64url of the 65-byte uncompressed P-256 point. */
  readonly serverKey: string;
  /** `"pps_" ‖ base64url(SHA-256(point))`. */
  readonly serverKeyId: string;
}

export type DeviceServerKeys = ReadonlyMap<string, DeviceServerKey>;

/** The only keys an entry may carry. */
const ENTRY_KEYS: ReadonlySet<string> = new Set(["serverKey", "serverKeyId"]);

/** `"pps_" ‖ base64url(SHA-256(point))`, synchronously. */
function serverKeyIdSync(point: Uint8Array): string {
  return "pps_" + b64urlEncode(sha256Sync(point));
}

function parseEntry(entry: unknown): DeviceServerKey | null {
  if (!isRecord(entry)) return null;
  const keys = Object.keys(entry);
  if (keys.length !== ENTRY_KEYS.size || keys.some((k) => !ENTRY_KEYS.has(k))) return null;
  const { serverKey, serverKeyId } = entry;
  if (typeof serverKey !== "string" || typeof serverKeyId !== "string" || !isServerKeyId(serverKeyId)) return null;
  const point = b64urlDecode(serverKey);
  if (point === null || !isP256Point(point)) return null;
  if (serverKeyIdSync(point) !== serverKeyId) return null;
  return Object.freeze({ serverKey, serverKeyId });
}

/**
 * Parses a `DEVICE_SERVER_KEYS` value against the parsed `TENANTS`; `null`
 * when any part of it is invalid (or `TENANTS` is).
 */
export function parseDeviceServerKeys(raw: unknown, tenants: TenantRegistry | null): DeviceServerKeys | null {
  if (tenants === null) return null;
  const parsed = parseRegistryJson(raw);
  if (parsed === null) return null;
  const registry = new Map<string, DeviceServerKey>();
  const ids = new Set<string>();
  for (const [tenant, entry] of Object.entries(parsed)) {
    if (!isTenantSlug(tenant) || !tenants.bySlug.has(tenant)) return null;
    const key = parseEntry(entry);
    // one key per tenant (D20): a key two tenants share would sign releases valid for both
    if (key === null || ids.has(key.serverKeyId)) return null;
    ids.add(key.serverKeyId);
    registry.set(tenant, key);
  }
  return registry;
}

let memo: { raw: unknown; tenantsRaw: unknown; value: DeviceServerKeys | null } | undefined;

/** The parsed `DEVICE_SERVER_KEYS` of `env` (absent reads as `"{}"`, D45), memoised per isolate on the raw strings; `null` when invalid. */
export function deviceServerKeys(env: Pick<Env, "DEVICE_SERVER_KEYS" | "TENANTS">): DeviceServerKeys | null {
  const raw: unknown = env.DEVICE_SERVER_KEYS === undefined ? "{}" : env.DEVICE_SERVER_KEYS;
  const tenantsRaw = env.TENANTS;
  if (memo === undefined || memo.raw !== raw || memo.tenantsRaw !== tenantsRaw) {
    memo = { raw, tenantsRaw, value: parseDeviceServerKeys(raw, tenantRegistry(env)) };
  }
  return memo.value;
}

/** The release key `tenant` serves `pp` with, or `null` (no entry, or the registry is invalid). */
export function serverKeyFor(env: Pick<Env, "DEVICE_SERVER_KEYS" | "TENANTS">, tenant: string): DeviceServerKey | null {
  return deviceServerKeys(env)?.get(tenant) ?? null;
}

/**
 * The tenant's release key when it serves pp, else null. "Serves pp" is D21's
 * two-part test (D53, D57): some `VERIFIERS` entry serves the tenant AND
 * `DEVICE_SERVER_KEYS` names its key. The device handler and `/devices` (the
 * page's server key line, its enrol form and the lookup/begin/finish gate)
 * all derive from this one function.
 */
export function ppServerKey(env: Pick<Env, "VERIFIERS" | "TENANTS" | "DEVICE_SERVER_KEYS">, tenant: string): DeviceServerKey | null {
  return servesTenant(env, tenant) ? serverKeyFor(env, tenant) : null;
}
