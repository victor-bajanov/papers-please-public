// SPDX-License-Identifier: BUSL-1.1
/**
 * The approvals Worker's DeviceApi (clients/pp/PROTOCOL.md §9, §13; phase 4b
 * plan D1, D13-D17, D21, D44, D46-D48): the seven targets `hello`, `enrol`,
 * `enrol/status`, `approvals`, `approvals/sign` (pp ssh-agent build SB7),
 * `approvals/get` and `approvals/cancel`. `release` and `sign` are the vault
 * Worker's (D2, SB22) and are 404 here. `site/worker.ts`
 * sends every raw path under `/device/v1/` here, ahead of the site pipeline
 * and its Access check; nothing here reaches an identity adapter or a site
 * route.
 *
 * The D15 pipeline, in order; each step refuses before the next runs:
 *  0. the deployment config gate and the tenant by host, else 404; the
 *     tenant's configured `TENANTS` host is the signature authority (D14,
 *     never `Host`), and a configured host that is not canonical or carries a
 *     port refuses every device request on it (404, one `config.invalid` line);
 *  1. the raw target of `request.url` as delivered, byte for byte, one of the
 *     seven, else 404 `not_found`;
 *  2. `POST`, else 405;
 *  3. no `?` anywhere after the origin, else 400;
 *  4. the body, reading at most one byte past the target's cap (65 536, or
 *     `SIGN_REQUEST_MAX` for `approvals/sign`, SB8, or `APPROVALS_REQUEST_MAX`
 *     for `approvals`, script-review SR-D5), else 413;
 *  5. `SITE_RATE_LIMIT` on `device:<client address>`, else 429;
 *  6. `hello` answers (unsigned; signature headers ignored);
 *     then each of the three signature headers at most 4 096 characters (400);
 *  7. for `enrol` only, the strict JSON body (it carries the key), else 400;
 *  8. `verifyDeviceRequest` (PROTOCOL §9.3 steps 1-8) with the configured
 *     authority; the key comes from the body (`enrol`, whose `keyid` must be
 *     the key's device id) or the tenant's device directory;
 *  9. the nonce, recorded by the object that owns the key, in the
 *     transaction of the operation it authorises (D16);
 * 10. the strict JSON body for the other targets: exact members (plus the
 *     revision 3 optional `review` of `approvals`, SR-D3), no duplicates,
 *     grammars and integer ranges checked here (D44), else 400; for an
 *     `approvals` body that carries `review` or `binding.intent`, the review
 *     screen (`review/ingest.ts`: the two together, and SR-D8's recomputation
 *     over a binding validated here), else 200 `refused` / `invalid_request`
 *     with one `device.request-refused` line naming the check
 *     (`reviewRefusal`, a fixed word; no path or content);
 * 11. dispatch to the TenantDO (`enrol`, `enrol/status`) or the owner's
 *     UserDO (`approvals`, `approvals/sign`, `approvals/get`,
 *     `approvals/cancel`).
 *
 * Steps 9 and 11 are one call: each object method records the nonce first
 * (P4B-06, P4B-09), so the handler refuses a malformed body (step 10) before
 * that call; such a refusal records nothing and authorises nothing.
 *
 * Fail closed (B3): any throw, unexpected answer or unreadable state is 503
 * `unavailable` with no text; a key lookup that fails is 503 whatever the
 * verifier said (D46), and so is a damaged index row (a key that does not
 * hash to its `keyid`, an active or revoked row without a valid user id;
 * F4), as `verifyDeviceRelease` answers it. Every refusal (any answer but 200) writes one
 * `device.request-refused` line: the tenant, the HTTP status, a fixed code
 * and, once the signature verified, `deviceRef` (refs only, B7). Bodies are
 * built only by `http.ts`.
 */
import {
  APPROVALS_REQUEST_MAX,
  b64urlDecode,
  DEVICE_APPROVAL_STATES,
  DEVICE_CONTRACT,
  DEVICE_OPTIONAL_MEMBERS,
  DEVICE_REQUEST_MEMBERS,
  deviceIdOf,
  isApprovalId,
  isCanonicalAuthority,
  isP256Point,
  isUserCode,
  MIN_DEVICE_CONTRACT,
  PP_FEATURE,
  REQUEST_MAX,
  SIGN_APPROVALS_REFUSAL_CODES,
  SIGN_REQUEST_MAX,
  verifyDeviceRequest,
  WAIT_MS_MAX,
  type DirectoryUser,
  type TenantConfig,
  type UnauthorizedReason,
} from "@papers-please/contract";
import { auditLine, type DeviceAuditCode, type DeviceAuditEntry, type ReviewIngestRefusal } from "../audit/log-line";
import { screenApprovalsBody } from "../review/ingest";
import { ppServerKey, serverKeyFor } from "../config/device-keys";
import { tenantByHost } from "../config/tenants";
import type { Env } from "../env";
import { clientKey, limitKey } from "../site/rate-limit";
import { configGate } from "../config/gate";
import { isStale, toDirectoryUser } from "../tenant/directory";
import { tenantObject, type TenantApi } from "../tenant/tenant-do";
import { userObject, type UserApi } from "../user/user-do";
import { isId } from "../util/ids";
import { isPlainRecord } from "../util/record";
import { strictJsonObject } from "./strict-body";
import { deviceJson, hintSeconds, httpError, waitSeconds, rateLimited, rfc3339, SIGNATURE_HEADER_MAX, unauthorized, unavailable, type PlainDeviceError } from "./http";

// ---------------------------------------------------------------------------
// What the handler may reach

/** The TenantDO methods the device API calls: the directory's device side, the policy and one directory row. */
export const DEVICE_HANDLER_TENANT_METHODS = ["lookupDevice", "startEnrolment", "enrolmentStatus", "currentPolicy", "getUser"] as const satisfies readonly (keyof TenantApi)[];
export type DeviceTenantPort = Pick<TenantApi, (typeof DEVICE_HANDLER_TENANT_METHODS)[number]>;

/** The owner's UserDO methods the device API calls (P4B-09); never a site or passkey method. */
export const DEVICE_HANDLER_USER_METHODS = ["createDeviceApproval", "createSignApproval", "deviceGetApproval", "deviceCancelApproval"] as const satisfies readonly (keyof UserApi)[];
export type DeviceUserPort = Pick<UserApi, (typeof DEVICE_HANDLER_USER_METHODS)[number]>;

/** Object handles (tests replace them; production builds them from the bindings). */
export interface DeviceHandlerDeps {
  tenantDo(tenant: string): DeviceTenantPort;
  userDo(tenant: string, userId: string): DeviceUserPort;
  /** TESTS ONLY: the tenant served on `host` (production: `tenantByHost` over `TENANTS`). */
  tenantByHost?(host: string): TenantConfig | null;
}

function defaultDeps(env: Env): DeviceHandlerDeps {
  return {
    tenantDo: (tenant) => tenantObject(env, tenant, DEVICE_HANDLER_TENANT_METHODS),
    userDo: (tenant, userId) => userObject(env, { tenant, userId }, DEVICE_HANDLER_USER_METHODS),
  };
}

// ---------------------------------------------------------------------------
// The raw request target

const PREFIX = "/device/v1/";

/** The seven targets this Worker serves (PROTOCOL §13.1 minus the vault's `release` and `sign`, D2, SB22). */
const TARGETS = [
  "/device/v1/hello",
  "/device/v1/enrol",
  "/device/v1/enrol/status",
  "/device/v1/approvals",
  "/device/v1/approvals/sign",
  "/device/v1/approvals/get",
  "/device/v1/approvals/cancel",
] as const;
type Target = (typeof TARGETS)[number];

function isTarget(path: string): path is Target {
  return (TARGETS as readonly string[]).includes(path);
}

/**
 * The raw path of an absolute URL as delivered (no normalisation, no
 * decoding), and whether a `?` appears anywhere after the origin (a fragment
 * included). Null for anything that is not an absolute URL.
 */
function rawTarget(url: string): { path: string; hasQuery: boolean } | null {
  const m = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/[^/?#]*/.exec(url);
  if (m === null) return null;
  const rest = url.slice(m[0].length);
  const end = rest.search(/[?#]/);
  return { path: end === -1 ? rest : rest.slice(0, end), hasQuery: rest.includes("?") };
}

/** Whether `url`'s raw path is under `/device/v1/` (D1): such a request goes to `handleDevice`, never to the site. */
export function isDevicePath(url: string): boolean {
  const t = rawTarget(url);
  return t !== null && t.path.startsWith(PREFIX);
}

// ---------------------------------------------------------------------------
// Steps 4 and 6

const TOO_LARGE = Symbol("too large");

/** The body cap of `path`: `SIGN_REQUEST_MAX` for `approvals/sign` (SB8), `APPROVALS_REQUEST_MAX` for `approvals` (SR-D5), `REQUEST_MAX` for every other target. */
function bodyMaxOf(path: Target): number {
  if (path === "/device/v1/approvals/sign") return SIGN_REQUEST_MAX;
  if (path === "/device/v1/approvals") return APPROVALS_REQUEST_MAX;
  return REQUEST_MAX;
}

/** The body's bytes, reading at most `max + 1`; `TOO_LARGE` past it; null when the stream fails. */
async function readBody(request: Request, max: number): Promise<Uint8Array | typeof TOO_LARGE | null> {
  const stream = request.body;
  if (stream === null) return new Uint8Array(0);
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!(value instanceof Uint8Array)) return null;
      total += value.length;
      if (total > max) {
        reader.cancel().catch(() => undefined);
        return TOO_LARGE;
      }
      chunks.push(value);
    }
  } catch {
    return null;
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.length;
  }
  return out;
}

const SIGNATURE_HEADERS = ["content-digest", "signature-input", "signature"] as const;

// ---------------------------------------------------------------------------
// Strict bodies (steps 7 and 10)

/**
 * Bodies nest at most this deep (the top-level object is depth 1; a real
 * binding is 6 at most). A deeper value parses but cannot cross Durable
 * Object RPC, so it is refused here as a schema violation (400), never 503.
 */
const BODY_DEPTH_MAX = 16;

/** Whether `v` nests objects and arrays at most `max` deep (iterative: no recursion on request data). */
function withinDepth(v: unknown, max: number): boolean {
  const stack: [unknown, number][] = [[v, 1]];
  while (stack.length > 0) {
    const [x, depth] = stack.pop()!;
    if (typeof x !== "object" || x === null) continue;
    if (depth > max) return false;
    for (const child of Object.values(x)) if (typeof child === "object" && child !== null) stack.push([child, depth + 1]);
  }
  return true;
}

/** The body as a JSON object with exactly `members`, plus any of `optional` (UTF-8, no BOM, no duplicate member), or null. */
function strictObject(body: Uint8Array, members: readonly string[], optional: readonly string[] = []): Record<string, unknown> | null {
  const o = strictJsonObject(body, members, optional);
  return o !== null && withinDepth(o, BODY_DEPTH_MAX) ? o : null;
}

const ENROL_MEMBERS = ["publicKey", "name", "assurance", "platform"] as const;

interface EnrolBody {
  raw: Record<string, unknown>;
  publicKey: string;
  point: Uint8Array;
  deviceId: string;
}

/** Step 7: the `enrol` body and the key it carries, or null (400). */
async function enrolBodyOf(body: Uint8Array): Promise<EnrolBody | null> {
  const o = strictObject(body, ENROL_MEMBERS);
  if (o === null || typeof o.publicKey !== "string") return null;
  // the directory checks their grammar; here only that each is a string
  if (typeof o.name !== "string" || typeof o.assurance !== "string" || typeof o.platform !== "string") return null;
  const point = b64urlDecode(o.publicKey);
  if (point === null || !isP256Point(point)) return null;
  return { raw: o, publicKey: o.publicKey, point, deviceId: await deviceIdOf(point) };
}

// ---------------------------------------------------------------------------
// Key lookup (step 8, D46)

/** A directory answer of `lookupDevice`, checked; anything else is a fault. */
interface Lookup {
  status: "pending-claim" | "active" | "revoked";
  userId: string | null;
  point: Uint8Array;
  expired: boolean;
}

const FAULT = Symbol("fault");

/**
 * The directory's row for `keyid`, checked as `verifyDeviceRelease`'s
 * `lookupKey` checks it (F4): a row whose key is not a valid point, or does
 * not hash to `keyid`, or an active or revoked row whose `userId` is not an
 * id, is a damaged row and a FAULT (503, B3), never an unknown device. A
 * pending row's `userId` is its claimer or null.
 */
async function lookupOf(x: unknown, keyid: string): Promise<Lookup | null | typeof FAULT> {
  if (x === null) return null;
  if (!isPlainRecord(x)) return FAULT;
  const { status, userId, publicKey, expired } = x;
  if (status !== "pending-claim" && status !== "active" && status !== "revoked") return FAULT;
  if (typeof expired !== "boolean" || typeof publicKey !== "string") return FAULT;
  const point = b64urlDecode(publicKey);
  if (point === null || !isP256Point(point)) return FAULT;
  if (status !== "pending-claim" && !isId(userId)) return FAULT;
  if (userId !== null && typeof userId !== "string") return FAULT;
  if ((await deviceIdOf(point)) !== keyid) return FAULT;
  return { status, userId: userId as string | null, point, expired };
}

// ---------------------------------------------------------------------------
// Answers and the refusal line

/**
 * An answer; `step` overrides the pipeline step for an object's nonce refusal (9); `reviewRefusal`
 * marks a 200 `refused` answer of the review screen (SR-D8), which writes its line too.
 */
type Answer = { response: Response; status: number; code?: DeviceAuditCode; step?: number; reviewRefusal?: ReviewIngestRefusal };

function ok(payload: unknown): Answer {
  return { response: deviceJson(payload), status: 200 };
}

function fail(error: PlainDeviceError): Answer {
  const response = httpError(error);
  return { response, status: response.status, code: error };
}

function unauth(reason: UnauthorizedReason): Answer {
  return { response: unauthorized(reason), status: 401, code: reason };
}

function down(): Answer {
  return { response: unavailable(), status: 503, code: "unavailable" };
}

/** The verifier's error as an answer (PROTOCOL §13.9). */
function verifyFailure(error: string): Answer {
  if (error === "not_found") return fail("not_found");
  if (error === "method_not_allowed") return fail("method_not_allowed");
  if (error === "query_not_allowed") return fail("invalid_request");
  if (error === "stale") return unauth("stale");
  if (error === "unknown_key") return unauth("unknown_device");
  return unauth("invalid_signature");
}

/** An object's HTTP answer (`{ http: 401, reason }`, `{ http: 403 }`), or null when `x` is not one. */
function objectHttp(x: Record<string, unknown>): Answer | null {
  if (!("http" in x)) return null;
  if (x.http === 403) return fail("revoked");
  // the object's 401 is its nonce step (D15 step 9)
  if (x.http === 401 && (x.reason === "invalid_signature" || x.reason === "stale")) return { ...unauth(x.reason), step: NONCE_STEP };
  return down();
}

/** A nonce refusal of the TenantDO (`replayed`, `full`: 401 invalid_signature; `stale`: 401 stale, D47). */
function nonceAnswer(reason: unknown): Answer {
  if (reason === "stale") return { ...unauth("stale"), step: NONCE_STEP };
  if (reason === "replayed" || reason === "full") return { ...unauth("invalid_signature"), step: NONCE_STEP };
  return down();
}

/** D15 step 9: the nonce, recorded by the owning object. */
const NONCE_STEP = 9;

/** Configured hosts already reported as invalid in this isolate (one `config.invalid` line each). */
const reportedHosts = new Set<string>();

/** D14: the configured host is the authority only when canonical and without a port. */
function authorityOf(tenant: TenantConfig): string | null {
  const host = tenant.host;
  return isCanonicalAuthority(host) && !host.includes(":") ? host : null;
}

// ---------------------------------------------------------------------------
// The handler

/** Serves one request under `/device/v1/` (D1, D15). Never throws. */
export async function handleDevice(req: Request, env: Env, now: () => number = () => Date.now(), deps: Partial<DeviceHandlerDeps> = {}): Promise<Response> {
  const d: DeviceHandlerDeps = { ...defaultDeps(env), ...deps };
  // `step` follows the pipeline (D15 0..11); a refusal's line carries the step that refused
  const line: DeviceAuditEntry = { event: "device.request-refused", step: 0 };
  let answer: Answer;
  try {
    answer = await pipeline(req, env, now, d, line);
  } catch {
    answer = down();
  }
  if (answer.status !== 200 || answer.reviewRefusal !== undefined) {
    const entry: DeviceAuditEntry = {
      ...line,
      http: answer.status,
      ...(answer.code !== undefined ? { code: answer.code } : {}),
      ...(answer.step !== undefined ? { step: answer.step } : {}),
      ...(answer.reviewRefusal !== undefined ? { reviewRefusal: answer.reviewRefusal } : {}),
    };
    await auditLine(env, entry, now()).catch(() => undefined);
  }
  return answer.response;
}

async function pipeline(req: Request, env: Env, now: () => number, d: DeviceHandlerDeps, line: DeviceAuditEntry): Promise<Answer> {
  // 0. config gate, tenant by host, configured authority
  if (!(await configGate(env, now()))) return fail("not_found");
  let host: string;
  try {
    host = new URL(req.url).host;
  } catch {
    return fail("not_found");
  }
  const tenant = d.tenantByHost !== undefined ? d.tenantByHost(host) : tenantByHost(env, host);
  if (tenant === null) return fail("not_found");
  line.tenant = tenant.tenant;
  const authority = authorityOf(tenant);
  if (authority === null) {
    const key = `${tenant.tenant}\u0000${String(tenant.host)}`;
    if (!reportedHosts.has(key)) {
      reportedHosts.add(key);
      await auditLine(env, { event: "config.invalid", code: "registry_mismatch", tenant: tenant.tenant }, now()).catch(() => undefined);
    }
    return fail("not_found");
  }

  // whether the tenant serves pp (D21's two-part test); one that does not serves only hello (D53)
  const serves = ppServerKey(env, tenant.tenant) !== null;

  // 1. exact target (and, for a tenant that serves no pp, hello only), 2. method, 3. query
  line.step = 1;
  const target = rawTarget(req.url);
  if (target === null || !isTarget(target.path)) return fail("not_found");
  const path = target.path;
  if (!serves && path !== "/device/v1/hello") return fail("not_found");
  line.step = 2;
  if (req.method !== "POST") return fail("method_not_allowed");
  line.step = 3;
  if (target.hasQuery) return fail("invalid_request");

  // 4. body
  line.step = 4;
  const body = await readBody(req, bodyMaxOf(path));
  if (body === TOO_LARGE) return fail("too_large");
  if (body === null) return fail("invalid_request");

  // 5. rate limit by client address, before any key lookup (D17); the same key caps enrol's pending rows per source (D58)
  line.step = 5;
  const source = clientKey(req);
  if ((await limitKey(env, `device:${source}`)) !== null) {
    return { response: rateLimited(), status: 429, code: "rate_limited" };
  }

  // 6. hello
  line.step = 6;
  if (path === "/device/v1/hello") {
    // NM12, SR-D3: revision 3 (`intent`, `review`) still serves revision-1 and revision-2 clients
    return ok({ contract: DEVICE_CONTRACT, minContract: MIN_DEVICE_CONTRACT, features: serves ? [PP_FEATURE] : [] });
  }
  for (const name of SIGNATURE_HEADERS) {
    const v = req.headers.get(name);
    if (v !== null && v.length > SIGNATURE_HEADER_MAX) return fail("invalid_request");
  }

  // 7. enrol's body (its key)
  line.step = 7;
  let enrol: EnrolBody | null = null;
  if (path === "/device/v1/enrol") {
    enrol = await enrolBodyOf(body);
    if (enrol === null) return fail("invalid_request");
  }

  // 8. the signature, with the configured authority and the key from the body or the directory
  line.step = 8;
  const tenantDo = d.tenantDo(tenant.tenant);
  let lookupFault = false;
  let found: Lookup | null = null;
  const lookupKey = async (keyid: string): Promise<Uint8Array | null> => {
    if (enrol !== null) return keyid === enrol.deviceId ? enrol.point : null;
    let r: Lookup | null | typeof FAULT;
    try {
      r = await lookupOf(await tenantDo.lookupDevice(keyid), keyid);
    } catch {
      r = FAULT;
    }
    if (r === FAULT) {
      lookupFault = true;
      return null;
    }
    found = r;
    if (r === null) return null;
    // a key that is only pending reaches enrol/status alone
    if (r.status === "pending-claim" && path !== "/device/v1/enrol/status") return null;
    return r.point;
  };
  const verified = await verifyDeviceRequest({
    authority,
    method: req.method,
    rawPath: path,
    query: null,
    headers: req.headers,
    body,
    now: Math.floor(now() / 1000),
    lookupKey,
  });
  if (lookupFault) return down();
  if (!verified.ok) {
    // a 9.3 failure carries the verifier's own step
    line.step = verified.step;
    // enrol's key is its own body's: a keyid that is not that key's device id fails proof of possession (§13.3)
    if (enrol !== null && verified.error === "unknown_key") return unauth("invalid_signature");
    return verifyFailure(verified.error);
  }
  line.deviceId = verified.keyid;
  const call = { keyid: verified.keyid, nonce: verified.nonce, created: verified.created };

  if (enrol !== null) {
    line.step = 11;
    return enrolDispatch(tenantDo, enrol, call, source);
  }

  const device = found as Lookup | null;
  if (device === null) return unauth("unknown_device");
  // revoked or expired: the key verified, the device is not usable (D19, §13.9)
  if (device.status === "revoked" || (device.status === "active" && device.expired)) return fail("revoked");

  if (path === "/device/v1/enrol/status") {
    line.step = 10;
    if (strictObject(body, []) === null) return fail("invalid_request");
    line.step = 11;
    return enrolStatusDispatch(env, tenant.tenant, tenantDo, call);
  }
  if (device.status !== "active" || device.userId === null) return unauth("unknown_device");
  const owner = device.userId;
  line.userId = owner;

  // 10. the other bodies; 9 and 11 in the owner's object
  line.step = 10;
  if (path === "/device/v1/approvals") {
    const o = strictObject(body, DEVICE_REQUEST_MEMBERS["/device/v1/approvals"], DEVICE_OPTIONAL_MEMBERS["/device/v1/approvals"]);
    if (o === null || !isPlainRecord(o.binding) || typeof o.requestDigest !== "string") return fail("invalid_request");
    // SR-D3, SR-D8: the review screen, before the owner's object (the UserDO checks again over its own binding)
    const screened = await screenApprovalsBody(o);
    if (screened !== null) return { response: deviceJson({ status: "refused", code: "invalid_request" }), status: 200, code: "invalid_request", reviewRefusal: screened };
    line.step = 11;
    return approvalsDispatch(tenant, tenantDo, d.userDo(tenant.tenant, owner), owner, o, call, now(), "createDeviceApproval");
  }
  if (path === "/device/v1/approvals/sign") {
    // the sign request's own grammar is the UserDO's (`readSignRequest`, SB7); here only the outer shape
    const o = strictObject(body, ["sign", "requestDigest"]);
    if (o === null || !isPlainRecord(o.sign) || typeof o.requestDigest !== "string") return fail("invalid_request");
    line.step = 11;
    return approvalsDispatch(tenant, tenantDo, d.userDo(tenant.tenant, owner), owner, o, call, now(), "createSignApproval");
  }
  if (path === "/device/v1/approvals/get") {
    const o = strictObject(body, ["approvalId", "waitMs"]);
    if (o === null || !isApprovalId(o.approvalId as string)) return fail("invalid_request");
    const waitMs = o.waitMs;
    if (typeof waitMs !== "number" || !Number.isSafeInteger(waitMs) || waitMs < 0 || waitMs > WAIT_MS_MAX) return fail("invalid_request");
    line.step = 11;
    const r = await d.userDo(tenant.tenant, owner).deviceGetApproval({ verified: call, approvalId: o.approvalId as string, waitMs });
    return stateAnswer(r, true);
  }
  // approvals/cancel
  const o = strictObject(body, ["approvalId"]);
  if (o === null || !isApprovalId(o.approvalId as string)) return fail("invalid_request");
  line.step = 11;
  const r = await d.userDo(tenant.tenant, owner).deviceCancelApproval({ verified: call, approvalId: o.approvalId as string });
  return stateAnswer(r, false);
}

// ---------------------------------------------------------------------------
// Dispatch and answer mapping

interface Call {
  keyid: string;
  nonce: string;
  created: number;
}

/** `source` is the request's client key (D58): the directory caps pending enrolments per source and stores only its digest. */
async function enrolDispatch(tenantDo: DeviceTenantPort, enrol: EnrolBody, call: Call, source: string): Promise<Answer> {
  const { name, assurance, platform } = enrol.raw;
  const r: unknown = await tenantDo.startEnrolment({
    deviceId: enrol.deviceId,
    publicKey: enrol.publicKey,
    name: name as string,
    assurance: assurance as never,
    platform: platform as never,
    keyid: call.keyid,
    nonce: call.nonce,
    created: call.created,
    source,
  });
  if (!isPlainRecord(r)) return down();
  switch (r.status) {
    case "pending": {
      const expiresAt = rfc3339(r.expiresAt);
      const poll = hintSeconds(r.pollAfterSeconds);
      if (typeof r.userCode !== "string" || !isUserCode(r.userCode) || expiresAt === null || poll === null) return down();
      return ok({ status: "pending", userCode: r.userCode, expiresAt, pollAfterSeconds: poll });
    }
    case "rate_limited": {
      const retry = hintSeconds(r.retryAfterSeconds);
      return retry === null ? down() : ok({ status: "rate_limited", retryAfterSeconds: retry });
    }
    case "refused":
      return r.code === "invalid_request" || r.code === "policy" ? ok({ status: "refused", code: r.code }) : down();
    case "nonce":
      return nonceAnswer(r.reason);
    default:
      return down();
  }
}

async function enrolStatusDispatch(env: Env, tenant: string, tenantDo: DeviceTenantPort, call: Call): Promise<Answer> {
  const r: unknown = await tenantDo.enrolmentStatus({ deviceId: call.keyid, nonce: call.nonce, created: call.created });
  if (!isPlainRecord(r)) return down();
  switch (r.status) {
    case "pending":
    case "expired":
      return ok({ status: r.status });
    case "enrolled": {
      // the tenant's release-signing key (D20); none means the tenant does not serve pp
      const key = serverKeyFor(env, tenant);
      return key === null ? down() : ok({ status: "enrolled", serverKey: key.serverKey, serverKeyId: key.serverKeyId });
    }
    case "unknown":
      return unauth("unknown_device");
    case "nonce":
      return nonceAnswer(r.reason);
    default:
      return down();
  }
}

/** The `refused` codes each create method may answer (PROTOCOL §13.5, §13.10); any other is 503. */
const REFUSAL_CODES: Record<"createDeviceApproval" | "createSignApproval", ReadonlySet<unknown>> = {
  createDeviceApproval: new Set<unknown>(["invalid_request", "policy", "digest_mismatch"]),
  createSignApproval: new Set<unknown>(SIGN_APPROVALS_REFUSAL_CODES),
};

/** `approvals` and `approvals/sign`: the same steps and answers, a different owner method (SB7). */
async function approvalsDispatch(
  tenant: TenantConfig,
  tenantDo: DeviceTenantPort,
  userDo: DeviceUserPort,
  owner: string,
  body: Record<string, unknown>,
  call: Call,
  nowMs: number,
  method: "createDeviceApproval" | "createSignApproval",
): Promise<Answer> {
  // as requestApproval does: the policy and the owner's directory row first
  const [row, policy] = await Promise.all([tenantDo.getUser(owner), tenantDo.currentPolicy()]);
  // the owner must be this device's user and active (an inactive owner's device is not usable)
  if (row === null || typeof row !== "object" || row.userId !== owner || row.status !== "active") return fail("revoked");
  if (!isPlainRecord(policy)) return down();
  const approver: DirectoryUser = toDirectoryUser(row);
  const stale = isStale(row, policy, nowMs);
  // D44: the raw parsed body; the UserDO validates the binding itself
  const r: unknown = await userDo[method]({
    verified: call,
    body,
    tenant: { slug: tenant.tenant, host: tenant.host },
    policy,
    approver,
    approverStale: stale,
  });
  if (!isPlainRecord(r)) return down();
  const http = objectHttp(r);
  if (http !== null) return http;
  const str = (k: string): string | null => (typeof r[k] === "string" ? (r[k] as string) : null);
  switch (r.status) {
    case "pending": {
      const approvalId = str("approvalId");
      const action = str("action");
      const expiresAt = str("expiresAt");
      const url = str("url");
      const { tier, notified } = r;
      if (approvalId === null || !isApprovalId(approvalId) || action === null || expiresAt === null || url === null) return down();
      if ((tier !== 1 && tier !== 2 && tier !== 3) || typeof notified !== "number" || !Number.isSafeInteger(notified) || notified < 0) return down();
      return ok({ status: "pending", approvalId, action, expiresAt, tier, url, notified });
    }
    case "not_enrolled": {
      const enrolUrl = str("enrolUrl");
      return enrolUrl === null ? down() : ok({ status: "not_enrolled", enrolUrl });
    }
    case "cooling_down":
    case "rate_limited":
    case "session_locked": {
      // the real wait, not the 60 s poll cap: `pp` prints it and exits (PROTOCOL §14.1, #56)
      const retry = waitSeconds(r.retryAfterSeconds);
      return retry === null ? down() : ok({ status: r.status, retryAfterSeconds: retry });
    }
    case "refused":
      return REFUSAL_CODES[method].has(r.code) ? ok({ status: "refused", code: r.code }) : down();
    default:
      return down();
  }
}

const STATES: ReadonlySet<unknown> = new Set<unknown>([...DEVICE_APPROVAL_STATES, "not_found"]);

/** `approvals/get` (`{ status, expiresAt? }`) or `approvals/cancel` (`{ status }`) answer. */
function stateAnswer(r: unknown, withExpiry: boolean): Answer {
  if (!isPlainRecord(r)) return down();
  const http = objectHttp(r);
  if (http !== null) return http;
  if (!STATES.has(r.status)) return down();
  if (withExpiry && r.expiresAt !== undefined) {
    if (typeof r.expiresAt !== "string") return down();
    return ok({ status: r.status, expiresAt: r.expiresAt });
  }
  return ok({ status: r.status });
}
