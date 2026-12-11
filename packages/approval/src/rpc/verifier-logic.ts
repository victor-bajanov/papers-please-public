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
 *  6. the user object's `verifyForRelease`, with the verifier deployment
 *     from props, the target as its key, `(ref, version)` as `releaseRef` and
 *     the pin, which the user object checks again against its own user.
 *
 * Every refusal in steps 2–6 is exactly `{ ok: false }` (G6) and writes one
 * `verifier.refused` line whose `code` says which step refused it; the line
 * carries names and digests only (no principal, ref, version or target
 * value, G9). A fault in an object (a throw) is `unavailable`, never a
 * partial answer (V4).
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
 * read-only pre-check the vault asks before it waits for its container. It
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
  LIMITS,
  REQUEST_MAX,
  verifyDeviceRequest,
  type CheckDeviceRequestResult,
  type DeviceReleaseEntry,
  type DeviceRequestError,
  type TenantConfig,
  type GrantVerifierApi,
  type NoteEntryLabelsArgs,
  type NoteEntryLabelsResult,
  type VerifyDeviceReleaseArgs,
  type VerifyDeviceReleaseResult,
  type VerifyForReleaseArgs,
  type VerifyForReleaseResult,
} from "@papers-please/contract";
import { auditLine, type AuditEntry, type DeviceAuditEntry, type VerifierRefusalCode } from "../audit/log-line";
import { serverKeyFor } from "../config/device-keys";
import { RATE_LIMITED_RETRY_SECONDS, SIGNATURE_HEADER_MAX } from "../device/http";
import { providerRegistry } from "../config/providers";
import { tenantByHost } from "../config/tenants";
import { checkVerifierProps, type CheckedVerifier } from "../config/verifiers";
import { clientKeyOf, limitKey } from "../site/rate-limit";
import type { DeviceDirectoryRpc } from "../tenant/device-directory";
import type { PolicyRpc, TenantPolicy } from "../tenant/policy";
import type { DeviceServiceRpc } from "../user/device-service";
import { targetKey, validateTarget } from "../display/target";
import type { Env } from "../env";
import { isDeploymentName, isTenantSlug } from "../naming";
import { activeUser, type DirectoryRpc } from "../tenant/directory";
import { approverRefOf } from "../user/approver-ref";
import { checkEntryLabels } from "../user/entry-labels";
import { releaseRefOf, type ReleaseRpc, type VerifyReleaseInput } from "../user/release";
import { isRefusal, refusal, type ErrorCode } from "../util/errors";
import { isPlainRecord } from "../util/record";
import { isId } from "../util/ids";
import { field, isRecord, SESSION_REF, text, validateRelease } from "./validate-request";

/** The methods (E5 for the verifier): exactly the contract interface's. */
export const GRANT_VERIFIER_API_METHODS = ["verifyForRelease", "verifyDeviceRelease", "checkDeviceRequest", "noteEntryLabels"] as const satisfies readonly (keyof GrantVerifierApi)[];

/** The tenant object methods a verify may reach: the principal lookup only. */
export type VerifierTenantPort = Pick<DirectoryRpc, "resolvePrincipal">;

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

/** `deps` without its user object ports, so a pre-check cannot reach the owner even at run time. */
function checkDepsOf(deps: DeviceCheckDeps): DeviceCheckDeps {
  const d: DeviceCheckDeps = { env: deps.env, deviceTenantDo: deps.deviceTenantDo, now: deps.now };
  if (deps.tenantOfHost !== undefined) d.tenantOfHost = deps.tenantOfHost;
  return d;
}


/** A refusal at one of steps 2–6, with the step's code for the log line. */
class Refused {
  constructor(
    readonly code: VerifierRefusalCode,
    readonly consumer?: string,
    readonly grantId?: string,
  ) {}
}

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
}

/** Step 3: a fresh copy of the known fields, or `Refused("invalid")`. */
async function validateArgs(o: object, tenant: string): Promise<Checked> {
  const a = checkedAs("invalid", () => {
    const deployment = field(o, "deployment");
    if (!isDeploymentName(deployment)) throw new Refused("invalid");
    const principal = text(field(o, "principal"), LIMITS.principal);
    const sessionRef = field(o, "sessionRef");
    if (typeof sessionRef !== "string" || !SESSION_REF.test(sessionRef)) throw new Refused("invalid");
    const grantId = field(o, "grantId");
    if (!isId(grantId)) throw new Refused("invalid");
    const capability = text(field(o, "capability"), LIMITS.capability);
    const ref = field(o, "ref");
    const version = field(o, "version");
    const approverRef = field(o, "approverRef");
    if (typeof approverRef !== "string" || !isApproverRef(approverRef)) throw new Refused("invalid");
    const release = validateRelease(version === undefined ? { ref } : { ref, version });
    const target = validateTarget(field(o, "target"));
    return { deployment, principal, sessionRef, grantId, capability, approverRef, release, target };
  });
  const [tk, releaseRef] = await Promise.all([targetKey(a.target), releaseRefOf(a.release.ref, a.release.version)]);
  return {
    tenant,
    deployment: a.deployment,
    principal: a.principal,
    sessionRef: a.sessionRef,
    grantId: a.grantId,
    capability: a.capability,
    targetKey: tk,
    releaseRef,
    approverRef: a.approverRef,
  };
}

/** The user object's answer rebuilt with the contract's fields only; anything else is null. */
function okResult(r: unknown): VerifyForReleaseResult | null {
  if (!isRecord(r)) return null;
  const o = r as Record<string, unknown>;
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

/** The one target the vault forwards (PROTOCOL §13.1, §13.8). */
const RELEASE_PATH = "/device/v1/release";
/**
 * A client address as the vault forwards one (`CF-Connecting-IP`, or `unknown`): 1 to 64 printable
 * ASCII characters, so it is a valid header value and no runtime warning can quote it.
 */
const CLIENT_ADDRESS = /^[\x21-\x7e]{1,64}$/;

/** Configured tenant hosts already reported as non-canonical in this isolate (D14: one `config.invalid` line). */
const reportedHosts = new Set<string>();
/** The longest base64url text of `REQUEST_MAX` bytes; anything longer is too large without decoding it. */
const BODY_TEXT_MAX = Math.ceil((REQUEST_MAX * 4) / 3);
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
async function checkDevice(deps: DeviceCheckDeps, verifier: CheckedVerifier, raw: unknown, refs: DeviceLineRefs): Promise<DeviceRefusal | DeviceChecked> {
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

  // 2. the exact target, method, query, body and headers (PROTOCOL §13.1, §13.9; D48)
  if (arg(raw, "rawPath") !== RELEASE_PATH) return http(404);
  if (arg(raw, "method") !== "POST") return http(405);
  if (arg(raw, "query") !== "") return http(400);
  const bodyText = arg(raw, "body");
  if (typeof bodyText !== "string") return http(400);
  if (bodyText.length > BODY_TEXT_MAX) return http(413);
  const body = b64urlDecode(bodyText);
  if (body === null) return http(400);
  if (body.length > REQUEST_MAX) return http(413);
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
    rawPath: RELEASE_PATH,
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
    policy,
    approverRef,
  };
}

/** One `device.request-refused` line for a refusal (refs and the answer's code only, B7); none for `policy` or a pass. */
async function deviceRefusedLine(deps: DeviceCheckDeps, refs: DeviceLineRefs, r: DeviceAnswer | CheckDeviceRequestResult): Promise<void> {
  if (r.ok) return;
  const entry: DeviceAuditEntry = { event: "device.request-refused", ...refs };
  if ("code" in r) {
    if (r.code === "policy") return;
    entry.code = r.code;
  } else {
    const h: HttpAnswer = r;
    entry.http = h.http;
    entry.code = h.http === 401 ? (h.reason ?? "invalid_signature") : HTTP_CODE[h.http];
  }
  await auditLine(deps.env, entry, deps.now()).catch(() => undefined);
}

/** Runs one device method's steps: a fault is `unavailable` (no partial answer, no detail; B3, B7), and a refusal writes its line. */
async function answered<R extends DeviceAnswer | CheckDeviceRequestResult>(deps: DeviceCheckDeps, steps: (refs: DeviceLineRefs) => Promise<R>): Promise<R | DeviceRefusal> {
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
        const c = await checkDevice(d, verifier, raw, refs);
        return "passed" in c ? { ok: true } : c;
      });
    },
  };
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

  async function verify(verifier: CheckedVerifier, raw: unknown): Promise<VerifyForReleaseResult> {
    // step 2: the tenant must be one this verifier serves (S21)
    if (!isRecord(raw)) throw new Refused("tenant");
    const tenant = checkedAs("tenant", () => field(raw, "tenant"));
    if (!isTenantSlug(tenant) || !verifier.tenants.includes(tenant)) throw new Refused("tenant");
    // step 3
    const a = await validateArgs(raw, tenant);
    // step 4: the consumer is this tenant's registered caller
    const providers = providerRegistry(env);
    if (providers === null) throw refusal("unavailable");
    const consumer = providers.get(a.deployment);
    if (consumer === undefined || consumer.tenant !== a.tenant) throw new Refused("consumer", a.deployment, a.grantId);
    // step 5
    const user = activeUser(await deps.tenantDo(a.tenant).resolvePrincipal(a.deployment, a.principal));
    if (user === null) throw new Refused("principal", a.deployment, a.grantId);
    // step 5, P3-14: the linked user must be the one the vault scope was provisioned for
    if ((await approverRefOf(a.tenant, user.userId)) !== a.approverRef) throw new Refused("approver", a.deployment, a.grantId);
    // step 6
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
    };
    const ok = okResult(await deps.userDo(a.tenant, user.userId).verifyForRelease(input));
    if (ok === null) throw new Refused("grant", a.deployment, a.grantId);
    return ok;
  }

  /** Steps 1–5 of `verifyDeviceRelease` (module comment): the shared checks, then the owner. Faults throw; the caller answers them `unavailable`. */
  async function verifyDevice(verifier: CheckedVerifier, raw: unknown, refs: DeviceLineRefs): Promise<DeviceAnswer> {
    const c = await checkDevice(deps, verifier, raw, refs);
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
      try {
        return await verify(verifier, raw);
      } catch (e) {
        if (e instanceof Refused) {
          const line: AuditEntry = { event: "verifier.refused", verifier: verifier.deployment, code: e.code };
          if (e.consumer !== undefined) line.consumer = e.consumer;
          if (e.grantId !== undefined) line.grantId = e.grantId;
          await auditLine(env, line, deps.now()).catch(() => undefined);
          return { ok: false };
        }
        // a fault in an object or a registry: no partial answer, no detail (V4, G9)
        throw refusal("unavailable");
      }
    },
  };
}
