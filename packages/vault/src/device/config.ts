// SPDX-License-Identifier: BUSL-1.1
/**
 * The vault Worker's device-release config (phase 4b D2, D20, D28).
 *
 * - `DEVICE_RELEASE`: `tenant → { host, keySecret, serverKeyId }`. `host` is
 *   the tenant's canonical host name (lower case, no port, no trailing dot;
 *   the approvals `TENANTS` host rule), on which the vault serves
 *   `POST /device/v1/release`. `keySecret` names the Worker secret that
 *   holds the tenant's release-signing key (`^PP_RELEASE_KEY_[A-Z0-9_]{1,32}$`);
 *   `serverKeyId` is `pps_` ‖ base64url(SHA-256(point)) of its public point.
 *   Hosts, secret names and key ids are each unique across tenants (one key
 *   per tenant). `"{}"` is valid: no tenant serves device releases.
 * - `DEVICE_SCOPES`: `tenant → approverRef → { slot, adapter, user, container }`,
 *   each entry parsed by the `SCOPES` entry parser (`parseScopeEntry`).
 *   Every tenant is in `DEVICE_RELEASE`. The isolation check runs over
 *   `SCOPES` and `DEVICE_SCOPES` together (`isolation.ts`).
 *
 * Every key set is closed, a repeated key at any depth or a lone surrogate
 * refuses the text (contract `parseStrictJson`), and each registry is valid
 * as a whole or not at all. `loadReleaseKey` reads the private key; it is
 * never logged, never in an error, never returned other than as a
 * non-extractable `CryptoKey`. The vault stores nothing (B9).
 */
import { b64urlDecode, concat, isApproverRef, isP256Point, isServerKeyId, parseStrictJson, serverKeyIdOf } from "@papers-please/contract";
import { parseScopeEntry, recordsOf, resolvedOf, type ResolvedScope, type ScopeEntry } from "../config/scopes";
import { isPlainObject, onlyKeys, TENANT_SLUG } from "../config/shared";
import type { VaultConfig } from "../config/load";
import { releaseKeySecret, RELEASE_KEY_SECRET } from "../env";

/** The approvals `TENANTS` host rule: lower-case LDH labels, at least two, at most 253 characters. */
const LABEL = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
const HOSTNAME = new RegExp(`^(?=.{1,253}$)${LABEL}(?:\\.${LABEL})+$`);

const RELEASE_KEYS: ReadonlySet<string> = new Set(["host", "keySecret", "serverKeyId"]);
/** The members of the secret's JWK: the private key, plus what WebCrypto's `exportKey("jwk")` adds. */
const JWK_KEYS: ReadonlySet<string> = new Set(["kty", "crv", "x", "y", "d", "ext", "key_ops"]);
const EC_P256 = { name: "ECDSA", namedCurve: "P-256" } as const;
const ES256 = { name: "ECDSA", hash: "SHA-256" } as const;
/** Signed and verified once per load, to prove the private scalar belongs to the configured point. */
const PROBE = new TextEncoder().encode("papers-please-pp-release-key-probe-v1");

/** One `DEVICE_RELEASE` entry. */
export interface DeviceReleaseEntry {
  readonly tenant: string;
  readonly host: string;
  readonly keySecret: string;
  readonly serverKeyId: string;
}

/** `tenant → entry`. */
export type DeviceReleaseRegistry = ReadonlyMap<string, DeviceReleaseEntry>;

/** One `DEVICE_SCOPES` entry with its tenant and approver. */
export interface DeviceScopeRecord extends ScopeEntry {
  readonly tenant: string;
  readonly approverRef: string;
}

/** `tenant → approverRef → record`. */
export type DeviceScopeRegistry = ReadonlyMap<string, ReadonlyMap<string, DeviceScopeRecord>>;

function parsed(raw: unknown): unknown {
  if (typeof raw !== "string") return undefined;
  const r = parseStrictJson(raw);
  return r.ok ? r.value : undefined;
}

/** Parses a `DEVICE_RELEASE` value; `null` when any part is invalid. */
export function parseDeviceRelease(raw: unknown): DeviceReleaseRegistry | null {
  const value = parsed(raw);
  if (!isPlainObject(value)) return null;
  const registry = new Map<string, DeviceReleaseEntry>();
  const seen = new Set<string>();
  for (const [tenant, entry] of Object.entries(value)) {
    if (!TENANT_SLUG.test(tenant)) return null;
    if (!isPlainObject(entry) || !onlyKeys(entry, RELEASE_KEYS)) return null;
    const { host, keySecret, serverKeyId } = entry;
    if (typeof host !== "string" || !HOSTNAME.test(host)) return null;
    if (typeof keySecret !== "string" || !RELEASE_KEY_SECRET.test(keySecret)) return null;
    if (typeof serverKeyId !== "string" || !isServerKeyId(serverKeyId)) return null;
    // one host, one secret and one key per tenant: none of them shared
    for (const k of [`host:${host}`, `secret:${keySecret}`, `id:${serverKeyId}`]) {
      if (seen.has(k)) return null;
      seen.add(k);
    }
    registry.set(tenant, Object.freeze({ tenant, host, keySecret, serverKeyId }));
  }
  return registry;
}

/** The entry whose `host` is exactly `host`, or `null`. */
export function deviceReleaseByHost(reg: DeviceReleaseRegistry, host: string): DeviceReleaseEntry | null {
  for (const e of reg.values()) if (e.host === host) return e;
  return null;
}

/**
 * Parses a `DEVICE_SCOPES` value against a parsed `DEVICE_RELEASE` and the
 * adapter kinds the Worker has; `null` when any part is invalid or
 * `release` is `null`. Within a tenant one `user` label names one approver
 * (checked again across `SCOPES` by `checkIsolation`).
 */
export function parseDeviceScopes(raw: unknown, release: DeviceReleaseRegistry | null, adapterKinds: readonly string[]): DeviceScopeRegistry | null {
  if (release === null) return null;
  const kinds: ReadonlySet<string> = new Set(adapterKinds);
  const value = parsed(raw);
  if (!isPlainObject(value)) return null;
  const registry = new Map<string, Map<string, DeviceScopeRecord>>();
  for (const [tenant, byRef] of Object.entries(value)) {
    if (!release.has(tenant) || !isPlainObject(byRef)) return null;
    const records = new Map<string, DeviceScopeRecord>();
    const refOfLabel = new Map<string, string>();
    for (const [approverRef, raw] of Object.entries(byRef)) {
      if (!isApproverRef(approverRef)) return null;
      const entry = parseScopeEntry(raw, kinds);
      if (entry === null) return null;
      if ((refOfLabel.get(entry.user) ?? approverRef) !== approverRef) return null;
      refOfLabel.set(entry.user, approverRef);
      records.set(approverRef, Object.freeze({ ...entry, tenant, approverRef }));
    }
    registry.set(tenant, records);
  }
  return registry;
}

/** Every record of the registry. */
export function deviceScopeRecords(reg: DeviceScopeRegistry): DeviceScopeRecord[] {
  return recordsOf(reg);
}

/** The scope a device release for `approverRef` in `tenant` uses (D28), a fresh object; `null` when there is none. */
export function deviceScopeFor(reg: DeviceScopeRegistry, tenant: string, approverRef: string): ResolvedScope | null {
  const r = reg.get(tenant)?.get(approverRef);
  return r === undefined ? null : resolvedOf(r);
}

/** A canonical base64url string of exactly 32 bytes. */
function coord(x: unknown): Uint8Array | null {
  if (typeof x !== "string") return null;
  const b = b64urlDecode(x);
  return b !== null && b.length === 32 ? b : null;
}

/** The validated members of the secret's JWK, or `null`. */
function parseJwk(secret: string): { x: string; y: string; d: string; point: Uint8Array } | null {
  const r = parseStrictJson(secret);
  if (!r.ok || !isPlainObject(r.value) || !onlyKeys(r.value, JWK_KEYS)) return null;
  const { kty, crv, x, y, d, ext, key_ops } = r.value;
  if (kty !== "EC" || crv !== "P-256") return null;
  if (ext !== undefined && typeof ext !== "boolean") return null;
  if (key_ops !== undefined && !(Array.isArray(key_ops) && key_ops.every((o) => typeof o === "string"))) return null;
  const xb = coord(x);
  const yb = coord(y);
  if (xb === null || yb === null || coord(d) === null) return null;
  const point = concat(Uint8Array.of(4), xb, yb);
  if (!isP256Point(point)) return null;
  return { x: x as string, y: y as string, d: d as string, point };
}

/**
 * The release-signing key of `tenant` (D20): the JWK in the secret its
 * `DEVICE_RELEASE` entry in `config` names, imported as a non-extractable ECDSA P-256
 * key usable only to sign, after checking that `pps_` ‖ base64url(SHA-256(point))
 * equals the configured `serverKeyId` and that the private scalar signs for
 * that point. `null` for anything else (a `null` config, unknown tenant,
 * absent secret, malformed JWK, mismatched id or pair); never throws, and
 * nothing about the key reaches a log, an error or the result.
 *
 * For P4B-08: pass the whole checked config, `loadConfig(...)`, exactly as
 * returned. The entry is taken from it and `DEVICE_RELEASE` is never
 * re-read from `env`, so while any part of the vault config is invalid
 * (`config === null`) no key is ever loaded. `env` is read only for the
 * secret, through `releaseKeySecret`.
 */
export async function loadReleaseKey(env: object, config: VaultConfig | null, tenant: string): Promise<CryptoKey | null> {
  try {
    if (config === null || typeof config !== "object" || typeof tenant !== "string") return null;
    const entry = config.deviceRelease.get(tenant);
    if (entry === undefined) return null;
    const secret = releaseKeySecret(env, entry.keySecret);
    if (secret === undefined) return null;
    const jwk = parseJwk(secret);
    if (jwk === null) return null;
    if ((await serverKeyIdOf(jwk.point)) !== entry.serverKeyId) return null;
    const key = await crypto.subtle.importKey("jwk", { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, d: jwk.d }, EC_P256, false, ["sign"]);
    const pub = await crypto.subtle.importKey("raw", jwk.point, EC_P256, false, ["verify"]);
    const sig = await crypto.subtle.sign(ES256, key, PROBE);
    if (!(await crypto.subtle.verify(ES256, pub, sig, PROBE))) return null;
    if (key.type !== "private" || key.extractable) return null;
    return key;
  } catch {
    return null;
  }
}
