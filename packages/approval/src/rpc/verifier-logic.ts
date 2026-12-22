// SPDX-License-Identifier: BUSL-1.1
/**
 * The GrantVerifierApi logic (§5.10 "What verifyForRelease checks", Q28,
 * Q29; G5, G6, G9; V6, V7). The entrypoint class (`verifier-api.ts`) calls
 * `createGrantVerifierApi(this.ctx.props, deps)` after the config gate (G2).
 *
 * Verifier identity (G5, V7): the vault deployment comes only from
 * `ctx.props`, checked against `VERIFIERS` on every call
 * (`checkVerifierProps`). A props or registry failure writes one
 * `verifier.registry-mismatch` line and throws `registry_mismatch` or
 * `contract_mismatch`. Then, in this order (Q28):
 *
 *  2. the argument `tenant` must be one the verifier serves (S21);
 *  3. the arguments are validated into a fresh object; unknown keys are
 *     never read, an accessor is never called;
 *  4. `PROVIDERS[deployment]` must exist with that same tenant: the consumer
 *     is a registered caller of this tenant, since it created the approval
 *     through `ProviderApi`;
 *  5. the principal must resolve, in that tenant's object, to an active user
 *     (the same lookup `ProviderApi` applies), and that user's `approverRef`
 *     must be the one the vault's scope entry pins (P3-14, plan item 106;
 *     a relinked principal is refused here, before any user object is
 *     addressed, so nothing is marked);
 *  6. the tenant's current policy, read after step 5 on every verify, so a
 *     policy change takes effect on the next one (RS20): its
 *     `limits.liveReleasedHostsPerSession` is the live-hosts cap. A read that
 *     fails, or a cap that is not an integer in 1..`LIVE_HOSTS_MAX`, is a fault
 *     (`unavailable`) and no user object is addressed;
 *  7. the user object's `verifyForRelease`, with the verifier deployment
 *     from props, the target as its key, `(ref, version)` as `releaseRef`, the
 *     pin, which the user object checks again against its own user, and the
 *     cap (`liveHostsCap`, RS18).
 *
 * `verifySiteRelease` (papers-please #70, RS17) runs the same steps for a
 * site release set. Step 3 differs: the target must be `{ kind: "site",
 * value: <site> }` and `entries` a list of `{ host, ref, version? }` read as
 * own data properties (no other key), which `siteReleaseSetRefOf` accepts:
 * 2..16 hosts under the site by the suffix rule, in strict byte order, so a
 * reordered or out-of-site set is refused here, before any object is
 * addressed. The site's target key (`targetKey`) and the set ref then go to
 * the same user object method as `targetKey` and `releaseRef`, with the set's
 * hosts as `siteHosts`: the user object counts the grant as those hosts
 * under the cap and throws `unavailable` (a fault) when the grant's stored
 * host list cannot be read or is not those hosts (SEC-PP finding 2); a set ref has
 * its own domain label, so a single release can never match a set grant nor a
 * set a single grant. Site membership by the public-suffix list was checked
 * at create (RS5) and is bound into the set ref.
 *
 * Every refusal in steps 2–7 is exactly `{ ok: false }` (G6) and writes one
 * `verifier.refused` line whose `code` says which step refused it; the line
 * carries names and digests only (no principal, ref, version, host or target
 * value, G9). The one exception is the live-hosts cap (RS26, RS28): the user
 * object's `{ ok: false, code: "too_many_live_hosts", retryAfterSeconds }`
 * (a whole number of seconds, at least 1; the vault clamps it to 3600) is
 * answered as exactly those three members, and its line's code is
 * `live_hosts`. A fault in an object (a throw) is `unavailable`, never a
 * partial answer (V4). The device path never reads the cap (invariant 7).
 *
 * The caller's `requestDigest` covering `ref` and `version` is the caller's
 * obligation (§4.5); this Worker checks equality of `releaseRef` only. What
 * the user is shown about the vault entry is the caller's `display` (P3-02
 * review I3; see the P3-03 report).
 *
 * `verifyDeviceRelease` (phase 4b D3, P4B-11): the vault forwards a device's
 * raw `POST /device/v1/release` and this Worker runs the whole verification.
 * After the same props check, in this order, each refusing before the next:
 *
 *  1. the tenant whose configured `TENANTS` host is exactly `host`, which
 *     this verifier's `VERIFIERS` entry must list (else `no_grant`, nothing
 *     addressed); a tenant without a `DEVICE_SERVER_KEYS` entry does not
 *     serve `pp` and a configured host that is not a canonical, port-less
 *     authority serves no device (both 404; the latter writes one
 *     `config.invalid` line per isolate and host, D14);
 *  2. the exact target `/device/v1/release` (404), `POST` (405), an empty
 *     query (400), the body's canonical base64url of at most 65 536 bytes
 *     (400, 413), each signature header at most 4 096 characters and
 *     without a comma, so a repeated header the vault joined is refused
 *     (400, D48), and a client address of 1 to 64 printable ASCII
 *     characters (400);
 *  3. the rate limit on `"device:" + clientKeyOf(address)`, the key shape of
 *     the device handler, `unknown` one shared bucket (429, D17);
 *  4. `verifyDeviceRequest` with the tenant's configured host as authority
 *     (B4, D14), its key from the tenant's `lookupDevice`: an unknown or
 *     pending key is 401 `unknown_device`, a revoked or expired one that
 *     verifies is 403, and a lookup that throws or answers a damaged row is
 *     `unavailable` whatever the verifier said (D46);
 *  5. the owner's `deviceRelease` with the verified call, the body exactly
 *     as received, the tenant's current policy and the props deployment;
 *     its answer is rebuilt into exactly one of the contract's three closed
 *     shapes (D48), an `ok: true` gaining the tenant of `host` and checked
 *     against the owner's `approverRef` (D28). Anything else is
 *     `unavailable`.
 *
 * Arguments are read as own data properties only, into fresh values;
 * unknown members are never read. Every refusal writes one
 * `device.request-refused` line (tenant, refs and the answer's code only,
 * B7), except `policy`, for which the owner's object wrote `device.refused`.
 *
 * `checkDeviceRequest` (vault-backend VB-23, plan §15 "C6 order", R18): the
 * read-only pre-check the vault asks before it waits for its container,
 * for either forwarded target (pp ssh-agent SB22): `/device/v1/release` with
 * its 65 536-byte cap, or `/device/v1/sign` with `SIGN_REQUEST_MAX` (SB8);
 * the signature covers the path, so a request passes only on its own. It
 * runs steps 1–4 above and the two reads that open step 5 (the tenant's
 * policy and the owner's `approverRef`) through the same code
 * (`checkDevice`), after the same props check, and stops where step 5 would
 * address the owner: it answers `{ ok: true }` and nothing else, or exactly
 * the refusal `verifyDeviceRelease` gives at that step, with the same line.
 * Its logic takes no user object port (`DeviceCheckDeps`), so it never
 * reaches the owner, records no nonce and marks no grant; a request it
 * passed then passes `verifyDeviceRelease` as if it were new. It draws the
 * rate limit as step 3 does, so one release draws it twice. What it cannot
 * see, because only the owner's object holds it: the nonce (a used request
 * still passes it for up to 120 s around its `created`, 60 s either side,
 * PROTOCOL §9.3), the owner's device row (its revocation when the tenant
 * index was not updated, its assurance level and allow-list), the approval
 * and its grant.
 *
 * `verifyDeviceSign` (pp ssh-agent SB21, SB22; card D13, D14) is built
 * apart, by `createDeviceSignVerifier` (see there): the same steps 1–4 with
 * the target `/device/v1/sign` only, then the owner's `deviceSign`.
 *
 * `noteEntryLabels` (approval redesign card C, §2.1 #2): after a successful
 * device release the vault reports each released entry's vault entry title.
 * Display-only (C8): the labels are stored for the approval page and nothing
 * that decides or verifies reads them. After the same props check (a
 * mismatch throws, as above), in this order, each refusing before the next:
 * the arguments are a plain object of exactly `tenant`, `deviceId`,
 * `approvalId` and `labels` (own data properties; an accessor is never
 * called); the tenant is one this verifier serves; the ids and labels are
 * well formed (`checkEntryLabels`: 1 to 16 distinct refs, each label
 * not visibly blank, clean and at most 200 units), all before any object is
 * addressed; the tenant's device index names an active, unexpired device
 * and its owner; the owner's `noteEntryLabels`, given this verifier's
 * deployment, which accepts all or nothing only for its own approved
 * approval of that device whose grant this same deployment verified for
 * release, and that approval's own refs. The answer is `{ ok: true }` only when the owner answered exactly
 * that, otherwise `{ ok: false }`, a fault included, with no detail and no
 * line, so no label ever reaches a log.
 */
import {
  b64urlDecode,
  deviceIdOf,
  isApprovalId,
  isApproverRef,
  isCanonicalAuthority,
  isDeviceId,
  isP256Point,
  isSshSignAlgorithm,
  LIMITS,
  readSignRequest,
  REQUEST_MAX,
  SIGN_REQUEST_MAX,
  signRequestDigestHex,
  verifyDeviceRequest,
  type CheckDeviceRequestResult,
  type DeviceReleaseEntry,
  type DeviceRequestError,
  type TenantConfig,
  type GrantVerifierApi,
  type GrantVerifierSignApi,
  type NoteEntryLabelsArgs,
  type NoteEntryLabelsResult,
  type NoteSignKeyLabelArgs,
  type NoteSignKeyLabelResult,
  type VerifyDeviceReleaseArgs,
  type VerifyDeviceReleaseResult,
  type VerifyForReleaseArgs,
  type VerifyForReleaseResult,
  type VerifySiteReleaseArgs,
  type SignRequest,
  type VerifyDeviceSignResult,
  SITE_TARGET_KIND,
  siteReleaseSetRefOf,
  type SiteReleaseEntry,
  RELEASE_SET_LIMITS,
} from "@papers-please/contract";
import { auditLine, type AuditEntry, type DeviceAuditEntry, type VerifierRefusalCode } from "../audit/log-line";
import { serverKeyFor } from "../config/device-keys";
import { RATE_LIMITED_RETRY_SECONDS, SIGNATURE_HEADER_MAX } from "../device/http";
import { providerRegistry } from "../config/providers";
import { tenantByHost } from "../config/tenants";
import { checkVerifierProps, type CheckedVerifier } from "../config/verifiers";
import { clientKeyOf, limitKey } from "../site/rate-limit";
import type { DeviceDirectoryRpc } from "../tenant/device-directory";
import { liveHostsCapOf, type PolicyRpc, type TenantPolicy } from "../tenant/policy";
import type { DeviceServiceRpc } from "../user/device-service";
import type { SignServiceRpc } from "../user/sign-service";
import { strictJsonObject } from "../device/strict-body";
import { targetKey, validateTarget } from "../display/target";
import type { Env } from "../env";
import { isDeploymentName, isTenantSlug } from "../naming";
import { activeUser, type DirectoryRpc } from "../tenant/directory";
import { approverRefOf } from "../user/approver-ref";
import { checkEntryLabels, isUsableLabel } from "../user/entry-labels";
import { releaseRefOf, type ReleaseRpc, type VerifyReleaseInput } from "../user/release";
import { isRefusal, refusal, type ErrorCode } from "../util/errors";
import { isPlainRecord } from "../util/record";
import { isId } from "../util/ids";
import { field, isRecord, RELEASE_ENTRY_KEYS, SESSION_REF, text, validateRelease } from "./validate-request";

/** The methods (E5 for the verifier): exactly the two contract interfaces' (SB21), served by one entrypoint. */
export const GRANT_VERIFIER_API_METHODS = [
  "verifyForRelease",
  "verifyDeviceRelease",
  "checkDeviceRequest",
  "noteEntryLabels",
  "verifySiteRelease",
  "verifyDeviceSign",
  "noteSignKeyLabel",
] as const satisfies readonly (keyof (GrantVerifierApi & GrantVerifierSignApi))[];

/** The tenant object methods a verify may reach: the principal lookup and the current policy (the live-hosts cap, RS20). */
export type VerifierTenantPort = Pick<DirectoryRpc, "resolvePrincipal"> & Pick<PolicyRpc, "currentPolicy">;

/** The user object methods a verify may reach: `verifyForRelease` only. */
export type VerifierUserPort = Pick<ReleaseRpc, "verifyForRelease">;

/** The tenant object methods a device release may reach: the key lookup and the current policy. */
export type VerifierDeviceTenantPort = Pick<DeviceDirectoryRpc, "lookupDevice"> & Pick<PolicyRpc, "currentPolicy">;

/** The user object methods a device release may reach: `deviceRelease`, and `noteEntryLabels` after one (card C). */
export type VerifierDeviceUserPort = Pick<DeviceServiceRpc, "deviceRelease" | "noteEntryLabels">;

export interface VerifierDeps {
  env: Env;
  /** The tenant's object; `tenant` is a verified, `VERIFIERS`-listed slug only. */
  tenantDo(tenant: string): VerifierTenantPort;
  /** The user's object; `userId` is from a directory lookup only. */
  userDo(tenant: string, userId: string): VerifierUserPort;
  /** The tenant's object for a device release; `tenant` is the `VERIFIERS`-listed tenant of `host` only. */
  deviceTenantDo(tenant: string): VerifierDeviceTenantPort;
  /** The device owner's object; `userId` is from the tenant's device index only. */
  deviceUserDo(tenant: string, userId: string): VerifierDeviceUserPort;
  /** Test seam: the tenant served on a host; `tenantByHost` over `env.TENANTS` when absent. */
  tenantOfHost?(host: string): TenantConfig | null;
  now(): number;
}

/** What `checkDeviceRequest` may use (VB-23): the tenant's object for the key lookup and the policy, and no user object port. */
export type DeviceCheckDeps = Pick<VerifierDeps, "env" | "deviceTenantDo" | "tenantOfHost" | "now">;

/** The user object methods a device sign may reach: `deviceSign` (SB22), and `noteSignKeyLabel` after one (ssh key title). */
export type VerifierDeviceSignUserPort = Pick<SignServiceRpc, "deviceSign" | "noteSignKeyLabel">;

/** What `verifyDeviceSign` may use: the pre-check's ports and the owner's `deviceSign`, and no release or verify port (D14). */
export interface DeviceSignDeps extends DeviceCheckDeps {
  /** The device owner's object; `userId` is from the tenant's device index only. */
  signUserDo(tenant: string, userId: string): VerifierDeviceSignUserPort;
}

/** `deps` without its user object ports, so a pre-check cannot reach the owner even at run time. */
function checkDepsOf(deps: DeviceCheckDeps): DeviceCheckDeps {
  const d: DeviceCheckDeps = { env: deps.env, deviceTenantDo: deps.deviceTenantDo, now: deps.now };
  if (deps.tenantOfHost !== undefined) d.tenantOfHost = deps.tenantOfHost;
  return d;
}


/** A refusal at one of steps 2–7, with the step's code for the log line; `answer` is the coded cap refusal (RS26). */
class Refused {
  constructor(
    readonly code: VerifierRefusalCode,
    readonly consumer?: string,
    readonly grantId?: string,
    readonly answer?: CapRefusal,
  ) {}
}

type CapRefusal = Extract<VerifyForReleaseResult, { code: "too_many_live_hosts" }>;

/**
 * Runs the arrival checks of `fn` (`validate-request.ts`), turning their
 * `invalid_request` into `Refused(code)`: the one place a step's argument
 * failure gets its refusal code. Anything else is rethrown.
 */
function checkedAs<T>(code: VerifierRefusalCode, fn: () => T): T {
  try {
    return fn();
  } catch (e) {
    if (e instanceof Refused || !isRefusal(e, "invalid_request")) throw e;
    throw new Refused(code);
  }
}

interface Checked {
  tenant: string;
  deployment: string;
  principal: string;
  sessionRef: string;
  grantId: string;
  capability: string;
  targetKey: string;
  releaseRef: string;
  approverRef: string;
  /** A site verify only: the set's hosts, in entry order, which the set ref binds (SEC-PP finding 2). */
  siteHosts?: string[];
}

/** The binding fields both verifies share (step 3); throws `invalid_request` or `Refused("invalid")`. */
function bindingOf(o: object): Omit<Checked, "tenant" | "targetKey" | "releaseRef"> {
  const deployment = field(o, "deployment");
  if (!isDeploymentName(deployment)) throw new Refused("invalid");
  const principal = text(field(o, "principal"), LIMITS.principal);
  const sessionRef = field(o, "sessionRef");
  if (typeof sessionRef !== "string" || !SESSION_REF.test(sessionRef)) throw new Refused("invalid");
  const grantId = field(o, "grantId");
  if (!isId(grantId)) throw new Refused("invalid");
  const capability = text(field(o, "capability"), LIMITS.capability);
  const approverRef = field(o, "approverRef");
  if (typeof approverRef !== "string" || !isApproverRef(approverRef)) throw new Refused("invalid");
  return { deployment, principal, sessionRef, grantId, capability, approverRef };
}

/** Step 3 of `verifyForRelease`: a fresh copy of the known fields, or `Refused("invalid")`. */
async function validateArgs(o: object, tenant: string): Promise<Checked> {
  const a = checkedAs("invalid", () => {
    const binding = bindingOf(o);
    const ref = field(o, "ref");
    const version = field(o, "version");
    const release = validateRelease(version === undefined ? { ref } : { ref, version });
    const target = validateTarget(field(o, "target"));
    return { binding, release, target };
  });
  const [tk, releaseRef] = await Promise.all([targetKey(a.target), releaseRefOf(a.release.ref, a.release.version)]);
  return { tenant, ...a.binding, targetKey: tk, releaseRef };
}

const SITE_TARGET_KEYS: ReadonlySet<string> = new Set(["kind", "value"]);

/** One set entry as a fresh plain object: exactly `host`, `ref` and an optional `version`, own data properties only. */
function siteEntryOf(raw: unknown): SiteReleaseEntry {
  if (!isPlainRecord(raw) || !closed(raw, RELEASE_ENTRY_KEYS)) throw new Refused("invalid");
  const host = field(raw, "host");
  const ref = field(raw, "ref");
  if (typeof host !== "string" || typeof ref !== "string") throw new Refused("invalid");
  // an own `version: undefined` is refused, never read as absent (contract RS4)
  if (!Object.hasOwn(raw, "version")) return { host, ref };
  const version = field(raw, "version");
  if (typeof version !== "string") throw new Refused("invalid");
  return { host, ref, version };
}

/**
 * Step 3 of `verifySiteRelease` (RS17): the shared binding fields, the site target and the entries, copied, then the
 * site's target key and the set ref. `siteReleaseSetRefOf` refuses a set outside RS4 (count, hosts normalised and
 * under the site, strict order, ref and version grammar), all before any object is addressed.
 */
async function validateSiteArgs(o: object, tenant: string): Promise<Checked> {
  const a = checkedAs("invalid", () => {
    const binding = bindingOf(o);
    const rawTarget = field(o, "target");
    if (!isPlainRecord(rawTarget) || !closed(rawTarget, SITE_TARGET_KEYS)) throw new Refused("invalid");
    const target = validateTarget({ kind: field(rawTarget, "kind"), value: field(rawTarget, "value") });
    if (target.kind !== SITE_TARGET_KIND) throw new Refused("invalid");
    const rawEntries = field(o, "entries");
    if (!Array.isArray(rawEntries)) throw new Refused("invalid");
    // the length before the copy, so a huge sparse array is never walked
    const length = (rawEntries as unknown[]).length;
    if (length < RELEASE_SET_LIMITS.minEntries || length > RELEASE_SET_LIMITS.maxEntries) throw new Refused("invalid");
    const entries: SiteReleaseEntry[] = [];
    for (let i = 0; i < length; i++) entries.push(siteEntryOf(field(rawEntries, String(i))));
    return { binding, target, entries };
  });
  let releaseRef: string;
  try {
    releaseRef = await siteReleaseSetRefOf(a.target.value, a.entries);
  } catch {
    throw new Refused("invalid");
  }
  return { tenant, ...a.binding, targetKey: await targetKey(a.target), releaseRef, siteHosts: a.entries.map((e) => e.host) };
}

/**
 * The user object's answer rebuilt with the contract's fields only: a success, or the cap refusal with a whole
 * retry-after of at least 1 s (RS26); anything else is null.
 */
function okResult(r: unknown): Extract<VerifyForReleaseResult, { ok: true }> | CapRefusal | null {
  if (!isRecord(r)) return null;
  const o = r as Record<string, unknown>;
  if (o.ok === false && o.code === "too_many_live_hosts") {
    const { retryAfterSeconds } = o;
    if (typeof retryAfterSeconds !== "number" || !Number.isSafeInteger(retryAfterSeconds) || retryAfterSeconds < 1) return null;
    return { ok: false, code: "too_many_live_hosts", retryAfterSeconds };
  }
  if (o.ok !== true) return null;
  const { leaseSeconds, expiresAt } = o;
  if (typeof leaseSeconds !== "number" || !Number.isSafeInteger(leaseSeconds) || leaseSeconds < 0) return null;
  if (typeof expiresAt !== "string" || Number.isNaN(Date.parse(expiresAt))) return null;
  return { ok: true, leaseSeconds, expiresAt };
}

/** The well-formed deployment name of untrusted props, for the mismatch line (never throws, never calls a getter). */
function claimedDeployment(props: unknown): Pick<AuditEntry, "verifier"> {
  try {
    if (typeof props !== "object" || props === null) return {};
    const d = Object.getOwnPropertyDescriptor(props, "deployment");
    const v: unknown = d !== undefined && "value" in d ? d.value : undefined;
    return isDeploymentName(v) ? { verifier: v } : {};
  } catch {
    return {};
  }
}

// ---------------------------------------------------------------------------
// verifyDeviceRelease

/** The targets the vault forwards (PROTOCOL §13.1, §13.8; plan SB7). */
const RELEASE_PATH = "/device/v1/release";
const SIGN_PATH = "/device/v1/sign";

/** A forwarded target: its exact path, its body cap in bytes and the longest base64url text of that cap (SB8, SB22). */
interface DeviceTarget {
  readonly path: string;
  readonly max: number;
  readonly textMax: number;
}

const targetOf = (path: string, max: number): DeviceTarget => Object.freeze({ path, max, textMax: Math.ceil((max * 4) / 3) });
const RELEASE_TARGET = targetOf(RELEASE_PATH, REQUEST_MAX);
const SIGN_TARGET = targetOf(SIGN_PATH, SIGN_REQUEST_MAX);
/**
 * A client address as the vault forwards one (`CF-Connecting-IP`, or `unknown`): 1 to 64 printable
 * ASCII characters, so it is a valid header value and no runtime warning can quote it.
 */
const CLIENT_ADDRESS = /^[\x21-\x7e]{1,64}$/;

/** Configured tenant hosts already reported as non-canonical in this isolate (D14: one `config.invalid` line). */
const reportedHosts = new Set<string>();
const DIGEST_HEX = /^[0-9a-f]{64}$/;

type DeviceAnswer = VerifyDeviceReleaseResult;
/** A refusal of either device method: `checkDeviceRequest` answers exactly these, as `verifyDeviceRelease` does. */
type DeviceRefusal = Extract<DeviceAnswer, { ok: false }>;
type HttpAnswer = Extract<DeviceAnswer, { http: number }>;

const unavailable = (): DeviceRefusal => ({ ok: false, code: "unavailable" });
const http = (status: 400 | 403 | 404 | 405 | 413): DeviceRefusal => ({ ok: false, http: status });
const unauthorized = (reason: "unknown_device" | "stale" | "invalid_signature"): DeviceRefusal => ({ ok: false, http: 401, reason });

/** The code a refusal line carries for an HTTP answer (PROTOCOL §13.9's `error`, or a 401's `reason`). */
const HTTP_CODE = { 400: "invalid_request", 403: "revoked", 404: "not_found", 405: "method_not_allowed", 413: "too_large", 429: "rate_limited" } as const;

/** Thrown inside a step for an argument read through an accessor; never escapes this module. */
const ACCESSOR: unique symbol = Symbol("accessor");

/** Own data property `key` of `o` (absent: undefined); `ACCESSOR` for an accessor, which is never called. */
function arg(o: object, key: string): unknown {
  try {
    return field(o, key);
  } catch {
    return ACCESSOR;
  }
}

/**
 * Whether every string-named own member of `o` is in `allowed`. Symbol keys
 * are ignored and never read (Workers RPC adds `Symbol.dispose`).
 */
function closed(o: object, allowed: ReadonlySet<string>): boolean {
  return Object.getOwnPropertyNames(o).every((k) => allowed.has(k));
}

/** A forwarded signature header: absent (null), a bounded value, or `false` when it cannot be one (D48). */
function signatureHeader(x: unknown): string | null | false {
  if (x === undefined) return null;
  if (typeof x !== "string" || x.length > SIGNATURE_HEADER_MAX || x.includes(",")) return false;
  return x;
}

/** The HTTP answer of a §9.3 failure (PROTOCOL §13.9). */
function answerOfError(error: DeviceRequestError): DeviceRefusal {
  switch (error) {
    case "not_found":
      return http(404);
    case "method_not_allowed":
      return http(405);
    case "query_not_allowed":
      return http(400);
    case "stale":
      return unauthorized("stale");
    case "unknown_key":
      return unauthorized("unknown_device");
    default:
      return unauthorized("invalid_signature");
  }
}

const OWNER_OK_MEMBERS: ReadonlySet<string> = new Set(["ok", "deviceId", "approvalId", "requestDigest", "recipientKey", "approverRef", "entries"]);
const CODE_MEMBERS: ReadonlySet<string> = new Set(["ok", "code"]);
const HTTP_MEMBERS: ReadonlySet<string> = new Set(["ok", "http", "reason"]);
const ENTRY_MEMBERS: ReadonlySet<string> = new Set(["name", "ref", "version", "field"]);
const OWNER_CODES: ReadonlySet<unknown> = new Set(["no_grant", "not_found", "policy", "unavailable"]);

/** One stored entry rebuilt from the owner's answer, or null. */
function entryOf(raw: unknown): DeviceReleaseEntry | null {
  if (!isPlainRecord(raw) || !closed(raw, ENTRY_MEMBERS)) return null;
  const name = arg(raw, "name");
  const ref = arg(raw, "ref");
  const version = arg(raw, "version");
  const fieldName = arg(raw, "field");
  if (typeof name !== "string" || name === "" || typeof ref !== "string" || ref === "" || typeof fieldName !== "string" || fieldName === "") return null;
  if (version === undefined) return { name, ref, field: fieldName };
  if (typeof version !== "string" || version === "") return null;
  return { name, ref, version, field: fieldName };
}

/**
 * The owner's `deviceRelease` answer as exactly one of the contract's three
 * shapes, a fresh plain object (D48); null for anything else. An `ok: true`
 * must name the verified device and the owner's `approverRef`, and gains
 * `tenant`; every other member is the stored value the owner sent.
 */
function ownerAnswer(r: unknown, keyid: string, approverRef: string, tenant: string): DeviceAnswer | null {
  if (!isPlainRecord(r)) return null;
  const ok = arg(r, "ok");
  if (ok === true) {
    if (!closed(r, OWNER_OK_MEMBERS)) return null;
    const deviceId = arg(r, "deviceId");
    const approvalId = arg(r, "approvalId");
    const requestDigest = arg(r, "requestDigest");
    const recipientKey = arg(r, "recipientKey");
    const ref = arg(r, "approverRef");
    const rawEntries = arg(r, "entries");
    if (deviceId !== keyid || ref !== approverRef) return null;
    if (typeof approvalId !== "string" || !isApprovalId(approvalId)) return null;
    if (typeof requestDigest !== "string" || !DIGEST_HEX.test(requestDigest)) return null;
    if (typeof recipientKey !== "string") return null;
    const point = b64urlDecode(recipientKey);
    if (point === null || !isP256Point(point)) return null;
    if (!Array.isArray(rawEntries) || rawEntries.length === 0) return null;
    const entries: DeviceReleaseEntry[] = [];
    for (const raw of Array.from(rawEntries as unknown[])) {
      const e = entryOf(raw);
      if (e === null) return null;
      entries.push(e);
    }
    return { ok: true, tenant, deviceId: keyid, approvalId, requestDigest, recipientKey, approverRef, entries };
  }
  if (ok !== false) return null;
  const hasCode = Object.hasOwn(r, "code");
  if (hasCode === Object.hasOwn(r, "http")) return null;
  if (hasCode) {
    const code = arg(r, "code");
    if (!closed(r, CODE_MEMBERS) || !OWNER_CODES.has(code)) return null;
    return { ok: false, code: code as "no_grant" | "not_found" | "policy" | "unavailable" };
  }
  if (!closed(r, HTTP_MEMBERS)) return null;
  const status = arg(r, "http");
  const reason = arg(r, "reason");
  if (status === 401) return reason === "invalid_signature" || reason === "stale" ? unauthorized(reason) : null;
  if (Object.hasOwn(r, "reason")) return null;
  return status === 400 || status === 403 ? http(status) : null;
}

/** What a refusal line may say about the request: the tenant and, once the key verified, the device and its owner. */
interface DeviceLineRefs {
  tenant?: string;
  deviceId?: string;
  userId?: string;
}

/** The device row a key lookup found, for the steps after the signature. */
interface FoundDevice {
  userId: string;
  usable: boolean;
}

/** What steps 1–4 and the reads opening step 5 established: everything the owner's call needs. */
interface DeviceChecked {
  readonly passed: true;
  tenant: string;
  userId: string;
  verified: { keyid: string; nonce: string; created: number };
  bodyText: string;
  /** The decoded body bytes (the vault's exact bytes). */
  body: Uint8Array;
  policy: TenantPolicy;
  approverRef: string;
}

/** The props check (G5, V7): a failure writes one `verifier.registry-mismatch` line and throws. */
async function identifyVerifier(props: unknown, deps: Pick<VerifierDeps, "env" | "now">): Promise<CheckedVerifier> {
  const { env } = deps;
  let code: ErrorCode = "registry_mismatch";
  try {
    return checkVerifierProps(env, props);
  } catch (e) {
    if (isRefusal(e, "contract_mismatch")) code = "contract_mismatch";
  }
  // a failing log sink never replaces the real refusal (CR#5)
  await auditLine(env, { event: "verifier.registry-mismatch", code, ...claimedDeployment(props) }, deps.now()).catch(() => undefined);
  throw refusal(code);
}

/**
 * Steps 1–4 of `verifyDeviceRelease` and the two reads that open step 5
 * (module comment), shared with `checkDeviceRequest` so the two cannot
 * drift. It takes no user object port. Faults throw; the caller answers them
 * `unavailable`.
 */
async function checkDevice(deps: DeviceCheckDeps, verifier: CheckedVerifier, raw: unknown, refs: DeviceLineRefs, targets: readonly DeviceTarget[]): Promise<DeviceRefusal | DeviceChecked> {
  const { env } = deps;
  // 1. the tenant of host, served by this verifier and serving pp, on a canonical host (D14)
  if (!isRecord(raw)) return { ok: false, code: "no_grant" };
  const host = arg(raw, "host");
  const tenant = typeof host === "string" ? (deps.tenantOfHost ? deps.tenantOfHost(host) : tenantByHost(env, host)) : null;
  if (tenant === null || tenant.host !== host || !verifier.tenants.includes(tenant.tenant)) return { ok: false, code: "no_grant" };
  refs.tenant = tenant.tenant;
  if (serverKeyFor(env, tenant.tenant) === null) return http(404);
  if (!isCanonicalAuthority(tenant.host) || tenant.host.includes(":")) {
    const key = `${tenant.tenant}\u0000${tenant.host}`;
    if (!reportedHosts.has(key)) {
      reportedHosts.add(key);
      await auditLine(env, { event: "config.invalid", code: "registry_mismatch", tenant: tenant.tenant }, deps.now()).catch(() => undefined);
    }
    return http(404);
  }

  // 2. the exact target (one of `targets`), method, query, body under that target's cap, and headers (PROTOCOL §13.1, §13.9; D48; SB8, SB22)
  const rawPath = arg(raw, "rawPath");
  const target = targets.find((t) => t.path === rawPath);
  if (target === undefined) return http(404);
  if (arg(raw, "method") !== "POST") return http(405);
  if (arg(raw, "query") !== "") return http(400);
  const bodyText = arg(raw, "body");
  if (typeof bodyText !== "string") return http(400);
  if (bodyText.length > target.textMax) return http(413);
  const body = b64urlDecode(bodyText);
  if (body === null) return http(400);
  if (body.length > target.max) return http(413);
  const headers = new Map<string, string>();
  for (const [name, key] of [
    ["content-digest", "contentDigest"],
    ["signature-input", "signatureInput"],
    ["signature", "signature"],
  ] as const) {
    const value = signatureHeader(arg(raw, key));
    if (value === false) return http(400);
    if (value !== null) headers.set(name, value);
  }
  const address = arg(raw, "clientAddress");
  if (typeof address !== "string" || !CLIENT_ADDRESS.test(address)) return http(400);

  // 3. the rate limit, before the key lookup (D17): the device handler's key for this address
  const limitedBy = `device:${clientKeyOf(address)}`;
  if ((await limitKey(env, limitedBy)) !== null) return { ok: false, http: 429, retryAfterSeconds: RATE_LIMITED_RETRY_SECONDS };

  // 4. the one verifier, with the tenant's configured host (B4, D14); a failing lookup is unavailable (D46)
  const port = deps.deviceTenantDo(tenant.tenant);
  let fault = false;
  const seen: { device?: FoundDevice } = {};
  const lookupKey = async (keyid: string): Promise<Uint8Array | null> => {
    let row: unknown;
    try {
      row = await port.lookupDevice(keyid);
    } catch {
      fault = true;
      return null;
    }
    if (row === null) return null;
    if (!isPlainRecord(row)) {
      fault = true;
      return null;
    }
    const status = arg(row, "status");
    if (status !== "active" && status !== "revoked") return null;
    const userId = arg(row, "userId");
    const publicKey = arg(row, "publicKey");
    const expired = arg(row, "expired");
    const point = typeof publicKey === "string" ? b64urlDecode(publicKey) : null;
    if (!isId(userId) || typeof expired !== "boolean" || point === null || !isP256Point(point) || (await deviceIdOf(point)) !== keyid) {
      fault = true;
      return null;
    }
    seen.device = { userId, usable: status === "active" && !expired };
    return point;
  };
  const verified = await verifyDeviceRequest({
    authority: tenant.host,
    method: "POST",
    rawPath: target.path,
    query: null,
    headers: { get: (name) => headers.get(name.toLowerCase()) ?? null },
    body,
    now: Math.floor(deps.now() / 1000),
    lookupKey,
  });
  if (fault) return unavailable();
  if (!verified.ok) return answerOfError(verified.error);
  const device = seen.device;
  if (device === undefined) return unavailable();
  refs.deviceId = verified.keyid;
  refs.userId = device.userId;
  if (!device.usable) return http(403);

  // 5, first half: the tenant's current policy and the owner's approverRef, read before the owner is addressed
  const policy: TenantPolicy = await port.currentPolicy();
  // everything that can fail runs before the owner marks the grant; only the rebuild follows it
  const approverRef = await approverRefOf(tenant.tenant, device.userId);
  if (!isApproverRef(approverRef)) return unavailable();
  return {
    passed: true,
    tenant: tenant.tenant,
    userId: device.userId,
    verified: { keyid: verified.keyid, nonce: verified.nonce, created: verified.created },
    bodyText,
    body,
    policy,
    approverRef,
  };
}

/**
 * The owner's codes for which its object wrote `device.refused` itself, so this Worker writes no second line.
 * `bad_data` is not one: the owner cannot reach it for an approved approval, so its line is unpinned, and a
 * possible second line is better than a missing one.
 */
const OWNER_LOGGED: ReadonlySet<string> = new Set(["policy", "algorithm_not_allowed"]);

/** One `device.request-refused` line for a refusal (refs and the answer's code only, B7); none for a pass or an owner-logged code. */
async function deviceRefusedLine(deps: DeviceCheckDeps, refs: DeviceLineRefs, r: DeviceAnswer | VerifyDeviceSignResult | CheckDeviceRequestResult): Promise<void> {
  if (r.ok) return;
  const entry: DeviceAuditEntry = { event: "device.request-refused", ...refs };
  if ("code" in r) {
    if (OWNER_LOGGED.has(r.code)) return;
    entry.code = r.code;
  } else {
    const h: HttpAnswer = r;
    entry.http = h.http;
    entry.code = h.http === 401 ? (h.reason ?? "invalid_signature") : HTTP_CODE[h.http];
  }
  await auditLine(deps.env, entry, deps.now()).catch(() => undefined);
}

/** Runs one device method's steps: a fault is `unavailable` (no partial answer, no detail; B3, B7), and a refusal writes its line. */
async function answered<R extends DeviceAnswer | VerifyDeviceSignResult | CheckDeviceRequestResult>(deps: DeviceCheckDeps, steps: (refs: DeviceLineRefs) => Promise<R>): Promise<R | DeviceRefusal> {
  const refs: DeviceLineRefs = {};
  let r: R | DeviceRefusal;
  try {
    r = await steps(refs);
  } catch {
    // a fault in an object, the limiter's port or a registry: no partial answer, no detail (B3, B7)
    r = unavailable();
  }
  await deviceRefusedLine(deps, refs, r);
  return r;
}

/**
 * `checkDeviceRequest` alone, over ports that reach no user object (VB-23):
 * the entrypoint builds it this way, so "never reaches the owner" holds by
 * construction. Every call re-checks the props.
 */
export function createDeviceRequestCheck(props: unknown, deps: DeviceCheckDeps): Pick<GrantVerifierApi, "checkDeviceRequest"> {
  const d = checkDepsOf(deps);
  return {
    checkDeviceRequest: async (raw: VerifyDeviceReleaseArgs): Promise<CheckDeviceRequestResult> => {
      const verifier = await identifyVerifier(props, d);
      return answered(d, async (refs): Promise<CheckDeviceRequestResult> => {
        // both forwarded targets, each with its own cap (SB22)
        const c = await checkDevice(d, verifier, raw, refs, [RELEASE_TARGET, SIGN_TARGET]);
        return "passed" in c ? { ok: true } : c;
      });
    },
  };
}

// ---------------------------------------------------------------------------
// verifyDeviceSign (pp ssh-agent build SB21, SB22, SB23; card D13, D14)

const SIGN_BODY_MEMBERS = ["approvalId", "requestDigest", "sign"] as const;
const SIGN_OK_MEMBERS: ReadonlySet<string> = new Set(["ok", "deviceId", "approvalId", "requestDigest", "approverRef", "entryRef", "entryVersion", "publicKey", "algorithm", "purpose"]);
const SIGN_OWNER_CODES: ReadonlySet<unknown> = new Set(["no_grant", "not_found", "policy", "unavailable", "algorithm_not_allowed", "bad_data"]);

/** The verified `sign` body as this Worker reads it (the vault's reading: strict JSON, exactly three members, the contract's reader); null when it does not read. */
interface SignCall {
  approvalId: string;
  requestDigest: string;
  sign: SignRequest;
}

function signCallOf(body: Uint8Array): SignCall | null {
  const o = strictJsonObject(body, SIGN_BODY_MEMBERS);
  if (o === null) return null;
  const { approvalId, requestDigest } = o;
  if (typeof approvalId !== "string" || !isApprovalId(approvalId) || typeof requestDigest !== "string" || !DIGEST_HEX.test(requestDigest)) return null;
  const read = readSignRequest(o.sign);
  return read.ok ? { approvalId, requestDigest, sign: read.sign } : null;
}

/**
 * The owner's `deviceSign` answer as exactly one of the contract's three
 * shapes, a fresh plain object; null for anything else. An `ok: true` must
 * name the verified device and the owner's `approverRef`, and every other
 * member must equal this Worker's own reading of the body (`call`): the
 * approval id, the digest and the request's entry, key, algorithm and
 * purpose (D13). It gains `tenant`.
 */
function signOwnerAnswer(r: unknown, keyid: string, approverRef: string, tenant: string, call: SignCall | null): VerifyDeviceSignResult | null {
  if (!isPlainRecord(r)) return null;
  const ok = arg(r, "ok");
  if (ok === true) {
    // a body this Worker cannot read must be refused by the owner: an ok for it is damage
    if (call === null) return null;
    if (!closed(r, SIGN_OK_MEMBERS)) return null;
    const s = call.sign;
    if (arg(r, "deviceId") !== keyid || arg(r, "approverRef") !== approverRef) return null;
    if (arg(r, "approvalId") !== call.approvalId || arg(r, "requestDigest") !== call.requestDigest) return null;
    if (arg(r, "entryRef") !== s.entryRef || arg(r, "publicKey") !== s.publicKey) return null;
    if (arg(r, "algorithm") !== s.algorithm || arg(r, "purpose") !== s.purpose) return null;
    const algorithm = s.algorithm;
    if (!isSshSignAlgorithm(algorithm)) return null;
    if (Object.hasOwn(r, "entryVersion") !== (s.entryVersion !== undefined) || (s.entryVersion !== undefined && arg(r, "entryVersion") !== s.entryVersion)) return null;
    const out: Extract<VerifyDeviceSignResult, { ok: true }> = {
      ok: true,
      tenant,
      deviceId: keyid,
      approvalId: call.approvalId,
      requestDigest: call.requestDigest,
      approverRef,
      entryRef: s.entryRef,
      publicKey: s.publicKey,
      algorithm,
      purpose: s.purpose,
    };
    if (s.entryVersion !== undefined) out.entryVersion = s.entryVersion;
    return out;
  }
  if (ok !== false) return null;
  if (Object.hasOwn(r, "code")) {
    const code = arg(r, "code");
    if (Object.hasOwn(r, "http") || !closed(r, CODE_MEMBERS) || !SIGN_OWNER_CODES.has(code)) return null;
    return { ok: false, code: code as Extract<VerifyDeviceSignResult, { code: string }>["code"] };
  }
  // the HTTP answers are the release owner's (400, 401 with a reason, 403)
  const h = ownerAnswer(r, keyid, approverRef, tenant);
  return h !== null && !h.ok && "http" in h ? h : null;
}

/**
 * `verifyDeviceSign` alone, over ports that reach only the tenant's device
 * index and policy and the owner's `deviceSign` (D14): a sign request can
 * never reach `deviceRelease`, and a release request never reaches here
 * (the target is `/device/v1/sign` only). Every call re-checks the props.
 *
 * After the props check: steps 1–4 and the reads opening step 5, shared with
 * `verifyDeviceRelease` (`checkDevice`) with the sign target and its cap
 * (SB8); then, before the owner is addressed, the body as this Worker reads
 * it, and its `requestDigest` recomputed from its own bytes with the verified
 * device id (SB10, D13): a body that reads but whose digest is not its own is
 * `no_grant`, and the owner (which would consume the grant) is never asked;
 * a body that does not read goes to the owner, which records the nonce and
 * answers 400. Then the owner's `deviceSign` (P6), which re-checks the
 * digest against the approval's, the policy and the facts in one transaction
 * with the UPDATE that consumes the `once` grant; its answer is rebuilt
 * (`signOwnerAnswer`), and anything else is `unavailable`. Refusal lines as
 * `verifyDeviceRelease`'s; none for the codes the owner logged itself.
 *
 * `noteSignKeyLabel` (plan 2026-12-18 ssh key title) is served by the same
 * object over the same ports: the vault's display-only report of the signing
 * item's title after a 200 sign (`noteSignLabel`). Every refusal and fault
 * after the props check is a bare `{ ok: false }` with no line.
 */
export function createDeviceSignVerifier(props: unknown, deps: DeviceSignDeps): GrantVerifierSignApi {
  const d: DeviceSignDeps = { env: deps.env, deviceTenantDo: deps.deviceTenantDo, signUserDo: deps.signUserDo, now: deps.now };
  if (deps.tenantOfHost !== undefined) d.tenantOfHost = deps.tenantOfHost;
  return {
    verifyDeviceSign: async (raw: VerifyDeviceReleaseArgs): Promise<VerifyDeviceSignResult> => {
      const verifier = await identifyVerifier(props, d);
      return answered(d, async (refs): Promise<VerifyDeviceSignResult> => {
        const c = await checkDevice(d, verifier, raw, refs, [SIGN_TARGET]);
        if (!("passed" in c)) return c;
        const call = signCallOf(c.body);
        // Refused here, before the owner (P7 review I1), so the owner never records this request's nonce: a replay of
        // it answers no_grant again rather than 401. Nothing is spent either way; asking the owner would put a body
        // whose digest is not its own next to the grant it could consume, which is what this check exists to avoid.
        if (call !== null && (await signRequestDigestHex(c.verified.keyid, call.sign)) !== call.requestDigest) return { ok: false, code: "no_grant" };
        const answer: unknown = await d.signUserDo(c.tenant, c.userId).deviceSign({
          verified: c.verified,
          body: c.bodyText,
          policy: c.policy,
          verifier: verifier.deployment,
        });
        return signOwnerAnswer(answer, c.verified.keyid, c.approverRef, c.tenant, call) ?? unavailable();
      });
    },
    noteSignKeyLabel: async (raw: NoteSignKeyLabelArgs): Promise<NoteSignKeyLabelResult> => {
      const verifier = await identifyVerifier(props, d);
      try {
        return await noteSignLabel(d, verifier, raw);
      } catch {
        // display-only: a fault is a bare refusal, no detail and no line (the vault ignores the answer)
        return { ok: false };
      }
    },
  };
}

const NOTE_SIGN_MEMBERS: ReadonlySet<string> = new Set(["tenant", "deviceId", "approvalId", "label"]);

/**
 * `noteSignKeyLabel` after the props check (plan 2026-12-18 ssh key title,
 * §2.1): exactly `{ tenant, deviceId, approvalId, label }`, the tenant one
 * this verifier serves, the ids' grammar and a usable label
 * (`isUsableLabel`); then the owner through the tenant's device index (an
 * active device, as `noteLabels`), whose `noteSignKeyLabel` checks the
 * approval and its grant's consumer and reads ref and fingerprint from the
 * approval. Only an owner answer of exactly `{ ok: true }` is ok. No ref or
 * fingerprint is accepted from the vault. No line: the label never reaches
 * one. Faults throw; the caller answers them `{ ok: false }`.
 */
async function noteSignLabel(deps: DeviceSignDeps, verifier: CheckedVerifier, raw: unknown): Promise<NoteSignKeyLabelResult> {
  const no: NoteSignKeyLabelResult = { ok: false };
  if (!isPlainRecord(raw) || !closed(raw, NOTE_SIGN_MEMBERS)) return no;
  const tenant = arg(raw, "tenant");
  if (typeof tenant !== "string" || !isTenantSlug(tenant) || !verifier.tenants.includes(tenant)) return no;
  const deviceId = arg(raw, "deviceId");
  const approvalId = arg(raw, "approvalId");
  if (typeof deviceId !== "string" || !isDeviceId(deviceId) || typeof approvalId !== "string" || !isApprovalId(approvalId)) return no;
  const label = arg(raw, "label");
  if (label === ACCESSOR || !isUsableLabel(label)) return no;
  // the owner through the tenant's device index, as the sign and the release do (G1)
  const row: unknown = await deps.deviceTenantDo(tenant).lookupDevice(deviceId);
  if (!isPlainRecord(row) || arg(row, "status") !== "active" || arg(row, "expired") !== false) return no;
  const userId = arg(row, "userId");
  if (!isId(userId)) return no;
  const answer: unknown = await deps.signUserDo(tenant, userId).noteSignKeyLabel({ approvalId, deviceId, verifier: verifier.deployment, label });
  return isPlainRecord(answer) && closed(answer, NOTE_OK_MEMBERS) && arg(answer, "ok") === true ? { ok: true } : no;
}

const NOTE_MEMBERS: ReadonlySet<string> = new Set(["tenant", "deviceId", "approvalId", "labels"]);
const NOTE_OK_MEMBERS: ReadonlySet<string> = new Set(["ok"]);

/** `noteEntryLabels` after the props check (module comment). Faults throw; the caller answers them `{ ok: false }`. */
async function noteLabels(deps: VerifierDeps, verifier: CheckedVerifier, raw: unknown): Promise<NoteEntryLabelsResult> {
  const no: NoteEntryLabelsResult = { ok: false };
  if (!isPlainRecord(raw) || !closed(raw, NOTE_MEMBERS)) return no;
  const tenant = arg(raw, "tenant");
  if (typeof tenant !== "string" || !isTenantSlug(tenant) || !verifier.tenants.includes(tenant)) return no;
  const deviceId = arg(raw, "deviceId");
  const approvalId = arg(raw, "approvalId");
  if (typeof deviceId !== "string" || !isDeviceId(deviceId) || typeof approvalId !== "string" || !isApprovalId(approvalId)) return no;
  const rawLabels = arg(raw, "labels");
  const labels = rawLabels === ACCESSOR ? null : checkEntryLabels(rawLabels);
  if (labels === null) return no;
  // the owner through the tenant's device index, as the release does (G1)
  const row: unknown = await deps.deviceTenantDo(tenant).lookupDevice(deviceId);
  if (!isPlainRecord(row) || arg(row, "status") !== "active" || arg(row, "expired") !== false) return no;
  const userId = arg(row, "userId");
  if (!isId(userId)) return no;
  const answer: unknown = await deps.deviceUserDo(tenant, userId).noteEntryLabels({ approvalId, deviceId, verifier: verifier.deployment, labels });
  return isPlainRecord(answer) && closed(answer, NOTE_OK_MEMBERS) && arg(answer, "ok") === true ? { ok: true } : no;
}

/** Builds the API for one binding's props; every call re-checks them. */
export function createGrantVerifierApi(props: unknown, deps: VerifierDeps): GrantVerifierApi {
  const { env } = deps;

  const identify = (): Promise<CheckedVerifier> => identifyVerifier(props, deps);

  async function verify(verifier: CheckedVerifier, raw: unknown, validate: (o: object, tenant: string) => Promise<Checked>): Promise<VerifyForReleaseResult> {
    // step 2: the tenant must be one this verifier serves (S21)
    if (!isRecord(raw)) throw new Refused("tenant");
    const tenant = checkedAs("tenant", () => field(raw, "tenant"));
    if (!isTenantSlug(tenant) || !verifier.tenants.includes(tenant)) throw new Refused("tenant");
    // step 3
    const a = await validate(raw, tenant);
    // step 4: the consumer is this tenant's registered caller
    const providers = providerRegistry(env);
    if (providers === null) throw refusal("unavailable");
    const consumer = providers.get(a.deployment);
    if (consumer === undefined || consumer.tenant !== a.tenant) throw new Refused("consumer", a.deployment, a.grantId);
    // step 5
    const tenantPort = deps.tenantDo(a.tenant);
    const user = activeUser(await tenantPort.resolvePrincipal(a.deployment, a.principal));
    if (user === null) throw new Refused("principal", a.deployment, a.grantId);
    // step 5, P3-14: the linked user must be the one the vault scope was provisioned for
    if ((await approverRefOf(a.tenant, user.userId)) !== a.approverRef) throw new Refused("approver", a.deployment, a.grantId);
    // step 6: the tenant's cap as it is now (RS20); a damaged value is a fault, never a default
    const liveHostsCap = liveHostsCapOf(await tenantPort.currentPolicy());
    // step 7
    const input: VerifyReleaseInput = {
      verifier: verifier.deployment,
      deployment: a.deployment,
      principal: a.principal,
      sessionRef: a.sessionRef,
      grantId: a.grantId,
      capability: a.capability,
      targetKey: a.targetKey,
      releaseRef: a.releaseRef,
      approverRef: a.approverRef,
      liveHostsCap,
      // a site verify: the user object counts the grant as these hosts, and refuses one whose stored list differs
      ...(a.siteHosts !== undefined ? { siteHosts: a.siteHosts } : {}),
    };
    const ok = okResult(await deps.userDo(a.tenant, user.userId).verifyForRelease(input));
    if (ok === null) throw new Refused("grant", a.deployment, a.grantId);
    if (!ok.ok) throw new Refused("live_hosts", a.deployment, a.grantId, ok);
    return ok;
  }

  /** Runs one verify: a refusal writes its one `verifier.refused` line and answers `{ ok: false }` (or the cap refusal). */
  async function refusedOrAnswer(verifier: CheckedVerifier, steps: () => Promise<VerifyForReleaseResult>): Promise<VerifyForReleaseResult> {
    try {
      return await steps();
    } catch (e) {
      if (e instanceof Refused) {
        const line: AuditEntry = { event: "verifier.refused", verifier: verifier.deployment, code: e.code };
        if (e.consumer !== undefined) line.consumer = e.consumer;
        if (e.grantId !== undefined) line.grantId = e.grantId;
        await auditLine(env, line, deps.now()).catch(() => undefined);
        // the cap refusal is okResult's fresh three-member copy
        return e.answer ?? { ok: false };
      }
      // a fault in an object or a registry: no partial answer, no detail (V4, G9)
      throw refusal("unavailable");
    }
  }

  /** Steps 1–5 of `verifyDeviceRelease` (module comment): the shared checks, then the owner. Faults throw; the caller answers them `unavailable`. */
  async function verifyDevice(verifier: CheckedVerifier, raw: unknown, refs: DeviceLineRefs): Promise<DeviceAnswer> {
    const c = await checkDevice(deps, verifier, raw, refs, [RELEASE_TARGET]);
    if (!("passed" in c)) return c;
    // 5. the owner's release (D26) with the tenant's current policy; the answer rebuilt (D28, D48)
    const answer: unknown = await deps.deviceUserDo(c.tenant, c.userId).deviceRelease({
      verified: c.verified,
      body: c.bodyText,
      policy: c.policy,
      verifier: verifier.deployment,
    });
    return ownerAnswer(answer, c.verified.keyid, c.approverRef, c.tenant) ?? unavailable();
  }

  const check = createDeviceRequestCheck(props, deps);

  return {
    verifyDeviceRelease: async (raw: VerifyDeviceReleaseArgs): Promise<VerifyDeviceReleaseResult> => {
      const verifier = await identify();
      return answered(deps, (refs) => verifyDevice(verifier, raw, refs));
    },
    checkDeviceRequest: check.checkDeviceRequest,
    noteEntryLabels: async (raw: NoteEntryLabelsArgs): Promise<NoteEntryLabelsResult> => {
      const verifier = await identify();
      try {
        return await noteLabels(deps, verifier, raw);
      } catch {
        // display-only: a fault is a bare refusal, no detail and no line (the vault ignores the answer)
        return { ok: false };
      }
    },
    verifyForRelease: async (raw: VerifyForReleaseArgs): Promise<VerifyForReleaseResult> => {
      const verifier = await identify();
      return refusedOrAnswer(verifier, () => verify(verifier, raw, validateArgs));
    },
    verifySiteRelease: async (raw: VerifySiteReleaseArgs): Promise<VerifyForReleaseResult> => {
      const verifier = await identify();
      return refusedOrAnswer(verifier, () => verify(verifier, raw, validateSiteArgs));
    },
  };
}
