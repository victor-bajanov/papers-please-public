// SPDX-License-Identifier: BUSL-1.1
/**
 * Arrival checks of `ConsumerApi` arguments (plan Q32 step 2, V7).
 *
 * Each validator builds a fresh object from the contract's known fields
 * only. A field is read as an own data property by name; an unknown key
 * (`tenant`, `deployment`, `provider`, a second `principal`, ...) is never
 * listed, read or copied, so identity can come only from the binding's
 * props. An accessor is refused without being invoked. Any failure throws
 * `invalid_request` and nothing else (the message never carries the input).
 *
 * Hosts: `listEntries.host` is normalised with the contract's
 * `normaliseHost`; a release `target.value` must already be in normal form
 * (it is the value the grant was approved for, passed to the verifier as is
 * and matched against the entry's locators, so the two must be one string).
 */
import { isReleaseRef, isReleaseVersion, LIMITS, normaliseHost, VAULT_LIMITS, type Caller } from "@papers-please/contract";
import { vaultRefusal } from "../util/errors";
import { ownData } from "../util/own";
import { isCleanText } from "../util/text";

export interface ValidListArgs {
  caller: Caller;
  /** Normalised (`normaliseHost`). */
  host: string;
  cursor?: string;
}

export interface ValidReleaseArgs {
  caller: Caller;
  grantId: string;
  capability: string;
  /** `value` is a normalised host. */
  target: { kind: "host"; value: string };
  ref: string;
  version?: string;
}

/** 16 random bytes as 22 base64url characters (the approvals Worker's id form). */
const GRANT_ID = /^[A-Za-z0-9_-]{22}$/;
const SESSION_REF = new RegExp(`^[0-9a-f]{${LIMITS.sessionRefHex}}$`);

function bad(): never {
  throw vaultRefusal("invalid_request");
}

/** A non-null, non-array object (RPC arguments are structured-cloned, so plain). */
function record(x: unknown): object {
  if (typeof x !== "object" || x === null || Array.isArray(x)) bad();
  return x;
}

/** Own data property `key` of `o`, `undefined` when absent; an accessor is refused, never called. */
function field(o: object, key: string): unknown {
  return ownData(o, key, bad);
}

/** Non-empty text of at most `max` code units that dialog cleaning would not change (the approvals Worker's rule). */
function text(x: unknown, max: number): string {
  if (!isCleanText(x, max)) bad();
  return x;
}

/** `Caller` (§4.2): principal ≤ 256, sessionRef 16 hex, optional clientLabel ≤ 64; all clean. */
function validateCaller(raw: unknown): Caller {
  const o = record(raw);
  const principal = text(field(o, "principal"), LIMITS.principal);
  const sessionRef = field(o, "sessionRef");
  if (typeof sessionRef !== "string" || !SESSION_REF.test(sessionRef)) bad();
  const label = field(o, "clientLabel");
  if (label === undefined) return { principal, sessionRef };
  return { principal, sessionRef, clientLabel: text(label, LIMITS.clientLabel) };
}

export function validateListArgs(raw: unknown): ValidListArgs {
  const o = record(raw);
  const caller = validateCaller(field(o, "caller"));
  const rawHost = field(o, "host");
  if (typeof rawHost !== "string") bad();
  const host = normaliseHost(rawHost);
  if (host === null) bad();
  const cursor = field(o, "cursor");
  if (cursor === undefined) return { caller, host };
  if (typeof cursor !== "string" || cursor === "" || cursor.length > VAULT_LIMITS.cursor) bad();
  return { caller, host, cursor };
}

export function validateReleaseArgs(raw: unknown): ValidReleaseArgs {
  const o = record(raw);
  const caller = validateCaller(field(o, "caller"));
  const grantId = field(o, "grantId");
  if (typeof grantId !== "string" || !GRANT_ID.test(grantId)) bad();
  const capability = text(field(o, "capability"), LIMITS.capability);
  const t = record(field(o, "target"));
  const kind = field(t, "kind");
  const value = field(t, "value");
  if (kind !== "host" || typeof value !== "string" || normaliseHost(value) !== value) bad();
  const ref = field(o, "ref");
  if (typeof ref !== "string" || !isReleaseRef(ref)) bad();
  const version = field(o, "version");
  const out: ValidReleaseArgs = { caller, grantId, capability, target: { kind: "host", value }, ref };
  if (version === undefined) return out;
  if (typeof version !== "string" || !isReleaseVersion(version)) bad();
  out.version = version;
  return out;
}
