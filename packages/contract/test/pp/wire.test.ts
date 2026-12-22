// SPDX-License-Identifier: Apache-2.0
/**
 * The DeviceApi wire contract (clients/pp/PROTOCOL.md §13, §14.1; plan D9,
 * D15). Every request and response in clients/pp/testdata/wire/*.json and
 * every verdict in child-env.json is consumed, read in place (D4).
 */
import { readdirSync, readFileSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  ALLOW_LISTED_ENV,
  APPROVALS_REFUSAL_CODES,
  APPROVALS_REQUEST_MAX,
  APPROVAL_ID_PATTERN,
  ASSURANCES,
  DEVICE_APPROVAL_STATES,
  DEVICE_CONTRACT,
  DEVICE_HTTP_ERRORS,
  DEVICE_OPTIONAL_MEMBERS,
  DEVICE_RELEASE_CODES,
  DEVICE_REQUEST_MEMBERS,
  DEVICE_SIGN_CODES,
  DEVICE_TARGETS,
  ENROL_REFUSAL_CODES,
  MIN_DEVICE_CONTRACT,
  PLATFORMS,
  PP_CAPABILITY,
  PP_DEPLOYMENT,
  PP_FEATURE,
  PP_PROVIDER,
  PP_SIGN_CAPABILITY,
  PP_TARGET_KIND,
  REFUSED_ENV_EXACT,
  REFUSED_ENV_PREFIXES,
  REQUEST_MAX,
  SIGN_APPROVALS_REFUSAL_CODES,
  SIGN_REQUEST_MAX,
  SSH_SIGN_TARGET_KIND,
  SshReader,
  UNAUTHORIZED_REASONS,
  USER_CODE_PATTERN,
  WAIT_MS_MAX,
  b64urlDecode,
  buildDeviceDisplay,
  buildSignDisplay,
  checkReviewAgainstBinding,
  intentOf,
  checkSignRequest,
  deviceIdOf,
  isAllowListedEnvName,
  isApprovalId,
  isDeviceId,
  isDeviceName,
  isDeviceTarget,
  isEnvName,
  isP256Point,
  isRefusedEnvName,
  isUserCode,
  parseStrictJson,
  readSignRequest,
  requestDigestHex,
  serverKeyIdOf,
  signRequestDigestHex,
  validateBinding,
  validateReviewMember,
} from "../../src/index";

const contractRoot = fileURLToPath(new URL("../..", import.meta.url));
/** clients/pp/testdata through node_modules' real path (see encodings.test.ts). */
const TESTDATA = resolve(realpathSync(join(contractRoot, "node_modules")), "../../../clients/pp/testdata");
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function vector(name: string): any {
  const v = JSON.parse(readFileSync(join(TESTDATA, name), "utf8"));
  expect(v.spdx, name).toBe("Apache-2.0");
  expect(v.version, name).toBe(1);
  return v;
}

const WIRE_FILES = ["approvals-cancel", "approvals-get", "approvals-sign", "approvals-v3", "approvals", "enrol-status", "enrol", "errors", "hello", "release", "sign"];
const SIGN_TARGETS = ["/device/v1/approvals/sign", "/device/v1/sign"];
const ENDPOINT_FILES = WIRE_FILES.filter((f) => f !== "errors");
const ORIGIN = "https://approve-test.invalid";
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const MAIN: any = vector("request-digest.json").cases.find((c: { name: string }) => c.name === "one provider, collected (main scenario)");
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const V3: any = vector("request-digest.json").cases.find((c: { name: string }) => c.name === "git and script providers, with intent (wire/approvals-v3.json)");
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const SIGN_MAIN: any = vector("sign-request.json").cases.find((c: { name: string }) => c.name === "login, direct");

/** The keyid of a vector request, read from its Signature-Input by the vector's own fixed serialisation. */
function keyidOf(headers: Record<string, string>): string {
  const m = /;keyid="([^"]+)";/.exec(headers["signature-input"] ?? "");
  if (!m) throw new Error("no keyid");
  return m[1]!;
}

/** §14.1: a JSON integer ≥ 1 in a 200 body (the client uses min(value, 60), or min(value, 86400) for an `approvals` create refusal). */
const isRetrySeconds = (n: unknown) => Number.isInteger(n) && (n as number) >= 1;
const isTime = (s: unknown) => typeof s === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$/.test(s) && !Number.isNaN(Date.parse(s));

/**
 * Whether a server built on the contract's constants may send `body` with
 * `httpStatus` on `endpoint`: statuses, codes, errors and reasons from the
 * contract's lists, ids and codes by the contract's grammars, seconds as
 * integers from 1 to 60, a server key whose id is its own.
 */
async function serverMaySend(endpoint: string, httpStatus: number, body: Record<string, unknown>, request?: { sign?: { algorithm?: string } }): Promise<boolean> {
  const keys = Object.keys(body).sort().join(",");
  if (httpStatus !== 200) {
    const err = body.error as string;
    if (!Object.hasOwn(DEVICE_HTTP_ERRORS, err)) return false;
    const want = DEVICE_HTTP_ERRORS[err as keyof typeof DEVICE_HTTP_ERRORS];
    if (err === "unavailable" ? httpStatus < 500 || httpStatus > 599 : httpStatus !== want) return false;
    if (err === "unauthorized") return keys === "error,reason" && (UNAUTHORIZED_REASONS as readonly string[]).includes(body.reason as string);
    if (err === "rate_limited" || err === "unavailable") return (keys === "error" || keys === "error,retryAfterSeconds") && (body.retryAfterSeconds === undefined || isRetrySeconds(body.retryAfterSeconds));
    return keys === "error";
  }
  switch (endpoint) {
    case "hello":
      return keys === "contract,features,minContract" && body.contract === DEVICE_CONTRACT && body.minContract === MIN_DEVICE_CONTRACT && Array.isArray(body.features) && body.features.includes(PP_FEATURE);
    case "enrol":
      if (body.status === "pending") return keys === "expiresAt,pollAfterSeconds,status,userCode" && isUserCode(body.userCode as string) && isTime(body.expiresAt) && isRetrySeconds(body.pollAfterSeconds);
      if (body.status === "rate_limited") return keys === "retryAfterSeconds,status" && isRetrySeconds(body.retryAfterSeconds);
      if (body.status === "refused") return keys === "code,status" && (ENROL_REFUSAL_CODES as readonly string[]).includes(body.code as string);
      return false;
    case "enrol/status":
      if (body.status === "pending" || body.status === "expired") return keys === "status";
      if (body.status === "enrolled") {
        if (keys !== "serverKey,serverKeyId,status") return false;
        const point = b64urlDecode(body.serverKey as string);
        return point !== null && isP256Point(point) && (await serverKeyIdOf(point)) === body.serverKeyId;
      }
      return false;
    case "approvals":
    case "approvals/sign":
      if (body.status === "pending") {
        return (
          keys === "action,approvalId,expiresAt,notified,status,tier,url" &&
          isApprovalId(body.approvalId as string) &&
          typeof body.action === "string" &&
          body.action.length <= 160 &&
          isTime(body.expiresAt) &&
          body.tier === 2 &&
          typeof body.url === "string" &&
          Number.isInteger(body.notified)
        );
      }
      if (body.status === "not_enrolled") return keys === "enrolUrl,status" && typeof body.enrolUrl === "string";
      if (["cooling_down", "rate_limited", "session_locked"].includes(body.status as string)) return keys === "retryAfterSeconds,status" && isRetrySeconds(body.retryAfterSeconds);
      if (body.status === "refused") {
        const codes: readonly string[] = endpoint === "approvals/sign" ? SIGN_APPROVALS_REFUSAL_CODES : APPROVALS_REFUSAL_CODES;
        return keys === "code,status" && codes.includes(body.code as string);
      }
      return false;
    case "approvals/get":
    case "approvals/cancel": {
      const states: readonly string[] = [...DEVICE_APPROVAL_STATES, "not_found"];
      if (!states.includes(body.status as string)) return false;
      if (endpoint === "approvals/cancel") return keys === "status";
      if (body.expiresAt !== undefined && !isTime(body.expiresAt)) return false;
      if (body.retryAfterSeconds !== undefined && !isRetrySeconds(body.retryAfterSeconds)) return false;
      return Object.keys(body).every((k) => ["status", "expiresAt", "retryAfterSeconds"].includes(k));
    }
    case "release":
      if (body.ok === true) {
        if (keys !== "leaseSeconds,ok,serverSignature,values") return false;
        const sig = b64urlDecode(body.serverSignature as string);
        return sig !== null && sig.length === 64 && Array.isArray(body.values) && body.values.length >= 1 && Number.isInteger(body.leaseSeconds);
      }
      if (body.ok === false) {
        if (!(DEVICE_RELEASE_CODES as readonly string[]).includes(body.code as string)) return false;
        return keys === "code,ok" || (keys === "code,ok,retryAfterSeconds" && isRetrySeconds(body.retryAfterSeconds));
      }
      return false;
    case "sign": {
      if (body.ok === true) {
        if (keys !== "ok,signature") return false;
        // SB24: string algorithm ‖ string signature, the request's algorithm, its length
        const blob = b64urlDecode(body.signature as string);
        if (blob === null) return false;
        const r = new SshReader(blob);
        const alg = r.name(64);
        const sig = r.string(4096);
        const want = alg === "ssh-ed25519" ? 64 : alg === "ssh-mldsa44-ed25519" ? 2484 : -1;
        return r.done() && alg === request?.sign?.algorithm && sig !== null && sig.length === want;
      }
      if (body.ok === false) {
        if (!(DEVICE_SIGN_CODES as readonly string[]).includes(body.code as string)) return false;
        return keys === "code,ok" || (keys === "code,ok,retryAfterSeconds" && isRetrySeconds(body.retryAfterSeconds));
      }
      return false;
    }
    default:
      throw new Error(`unknown endpoint ${endpoint}`);
  }
}

/**
 * The server's verdict on an `approvals` body (§13.5, revision 3; plan SR-D3, SR-D8): `review` and
 * `binding.intent` both present or both absent; validate the binding; deviceId == keyid; recompute
 * requestDigest; then read the review member and check it against the binding.
 */
async function approvalsVerdict(body: { binding: unknown; requestDigest: string; review?: unknown }, keyid: string): Promise<string> {
  const r = validateBinding(body.binding);
  if (!r.ok) return r.code;
  if (r.binding.deviceId !== keyid) return "invalid_request";
  if ((intentOf(r.binding) !== undefined) !== Object.hasOwn(body, "review")) return "invalid_request";
  if ((await requestDigestHex(r.binding)) !== body.requestDigest) return "digest_mismatch";
  if (Object.hasOwn(body, "review")) {
    const m = validateReviewMember(body.review);
    if (!m.ok) return m.code;
    const c = await checkReviewAgainstBinding(m.member, r.binding);
    if (!c.ok) return c.code;
  }
  return "accepted";
}

/** The server's verdict on an `approvals/sign` body (§13.10): read, recompute with the keyid, check. */
async function signApprovalVerdict(body: { sign: unknown; requestDigest: string }, keyid: string): Promise<string> {
  const r = readSignRequest(body.sign);
  if (!r.ok) return r.code;
  if ((await signRequestDigestHex(keyid, r.sign)) !== body.requestDigest) return "digest_mismatch";
  const c = await checkSignRequest(r.sign);
  return c.ok ? "accepted" : c.code;
}

describe("DeviceApi requests (PROTOCOL.md §13)", () => {
  it("the wire vector directory holds exactly the eleven files this suite consumes", () => {
    expect(readdirSync(join(TESTDATA, "wire")).sort()).toEqual(WIRE_FILES.map((f) => `${f}.json`).sort());
  });

  it("every request in wire/*.json parses with the strict parser and its body matches the binding it names", async () => {
    let ran = 0;
    let expectedCount = 0;
    for (const file of ENDPOINT_FILES) {
      const v = vector(`wire/${file}.json`);
      const target = `/device/v1/${v.endpoint}`;
      expect(isDeviceTarget(target), file).toBe(true);
      const requests = [{ name: "request", request: v.request, server: undefined }, ...(v.negativeRequests ?? [])];
      expectedCount += requests.length;
      for (const { name, request, server } of requests) {
        const label = `${file}: ${name}`;
        expect(request.method, label).toBe("POST");
        expect(request.url, label).toBe(ORIGIN + target);
        expect(request.url.includes("?"), label).toBe(false);
        const cap = SIGN_TARGETS.includes(target) ? SIGN_REQUEST_MAX : target === "/device/v1/approvals" ? APPROVALS_REQUEST_MAX : REQUEST_MAX;
        expect(Buffer.byteLength(request.bodyText, "utf8"), label).toBeLessThanOrEqual(cap);
        const parsed = parseStrictJson(request.bodyText);
        expect(parsed, label).toEqual({ ok: true, value: request.body });
        // every required member, and optional ones only from DEVICE_OPTIONAL_MEMBERS
        const required: readonly string[] = DEVICE_REQUEST_MEMBERS[target as keyof typeof DEVICE_REQUEST_MEMBERS];
        const optional: readonly string[] = DEVICE_OPTIONAL_MEMBERS[target as keyof typeof DEVICE_OPTIONAL_MEMBERS];
        for (const k of required) expect(Object.hasOwn(request.body, k), `${label}: ${k}`).toBe(true);
        for (const k of Object.keys(request.body)) expect(required.includes(k) || optional.includes(k), `${label}: ${k}`).toBe(true);
        if (file === "approvals-v3" && server === undefined) expect(Object.keys(request.body), label).toEqual(["binding", "requestDigest", "review"]);
        const body = request.body;
        const signed = v.endpoint !== "hello";
        expect("signature-input" in request.headers, label).toBe(signed);
        const keyid = signed ? keyidOf(request.headers) : "";
        if (signed) expect(isDeviceId(keyid), label).toBe(true);
        switch (v.endpoint) {
          case "hello":
            expect(body, label).toEqual({});
            break;
          case "enrol/status":
            expect(body, label).toEqual({});
            break;
          case "enrol": {
            const point = b64urlDecode(body.publicKey);
            expect(point !== null && isP256Point(point), label).toBe(true);
            expect(isDeviceName(body.name), label).toBe(true);
            expect((ASSURANCES as readonly string[]).includes(body.assurance), label).toBe(true);
            expect((PLATFORMS as readonly string[]).includes(body.platform), label).toBe(true);
            // proof of possession: the keyid is deviceId(publicKey), else 401 invalid_signature (§13.3)
            const possession = (await deviceIdOf(point!)) === keyid;
            expect(possession, label).toBe(server === undefined);
            if (server !== undefined) expect(server, label).toEqual({ httpStatus: 401, body: { error: "unauthorized", reason: "invalid_signature" } });
            break;
          }
          case "approvals": {
            // §13.5: validate (invalid_request or, for a code-loading passEnv, policy), deviceId == keyid, recompute
            const verdict = await approvalsVerdict(body, keyid);
            if (server === undefined) {
              const want = file === "approvals-v3" ? V3 : MAIN;
              expect(verdict, label).toBe("accepted");
              expect(body.binding, label).toEqual(want.binding);
              expect(body.requestDigest, label).toBe(want.requestDigest);
              if (file === "approvals-v3") {
                // the exact text, member order included, and the action of the same binding without intent
                expect(JSON.stringify(body), label).toBe(request.bodyText);
                const { intent: _, ...plain } = body.binding;
                const withIntent = validateBinding(body.binding);
                const without = validateBinding(plain);
                if (!withIntent.ok || !without.ok) throw new Error(label);
                const a = await buildDeviceDisplay(withIntent.binding, { name: "build-box", assurance: "software" });
                const p = await buildDeviceDisplay(without.binding, { name: "build-box", assurance: "software" });
                expect(a, label).toEqual(p);
                const pending = v.responses.find((x: { name: string }) => x.name === "pending");
                expect(a.ok && a.action, label).toBe(pending.body.action);
              }
            } else {
              expect(server, label).toEqual({ httpStatus: 200, body: { status: "refused", code: verdict } });
            }
            break;
          }
          case "approvals/get":
          case "approvals/cancel": {
            const shapeOk = isApprovalId(body.approvalId) && (v.endpoint === "approvals/cancel" || (Number.isInteger(body.waitMs) && body.waitMs >= 0 && body.waitMs <= WAIT_MS_MAX));
            if (server !== undefined && server.httpStatus === 400) {
              expect(shapeOk, label).toBe(false);
              expect(server.body, label).toEqual({ error: "invalid_request" });
            } else {
              // a well-formed request; any refusal comes from server state (ownership: not_found)
              expect(shapeOk, label).toBe(true);
            }
            break;
          }
          case "release": {
            expect(isApprovalId(body.approvalId), label).toBe(true);
            expect(body.requestDigest, label).toMatch(/^[0-9a-f]{64}$/);
            const point = b64urlDecode(body.recipientKey);
            expect(point !== null && isP256Point(point), label).toBe(true);
            if (server === undefined) {
              expect(body.requestDigest, label).toBe(MAIN.requestDigest);
              expect(body.recipientKey, label).toBe(MAIN.binding.recipientKey);
            } else {
              expect((DEVICE_RELEASE_CODES as readonly string[]).includes(server.body.code), label).toBe(true);
            }
            break;
          }
          case "approvals/sign": {
            const verdict = await signApprovalVerdict(body, keyid);
            if (server === undefined) {
              expect(verdict, label).toBe("accepted");
              expect(body, label).toEqual({ sign: SIGN_MAIN.sign, requestDigest: SIGN_MAIN.requestDigest });
              // the pending action is the contract's own sign action for the vector device
              const r = readSignRequest(body.sign);
              const c = r.ok ? await checkSignRequest(r.sign) : null;
              if (!c?.ok) throw new Error(label);
              const pending = v.responses.find((x: { name: string }) => x.name === "pending");
              expect((await buildSignDisplay(c.facts, { name: "build-box", assurance: "software" })).action, label).toBe(pending.body.action);
            } else {
              expect(server, label).toEqual({ httpStatus: 200, body: { status: "refused", code: verdict } });
            }
            break;
          }
          case "sign": {
            expect(isApprovalId(body.approvalId), label).toBe(true);
            expect(body.requestDigest, label).toMatch(/^[0-9a-f]{64}$/);
            const r = readSignRequest(body.sign);
            expect(r.ok, label).toBe(true);
            if (server === undefined) {
              expect(body.sign, label).toEqual(SIGN_MAIN.sign);
              if (r.ok) expect(await signRequestDigestHex(keyid, r.sign), label).toBe(body.requestDigest);
            } else {
              expect((DEVICE_SIGN_CODES as readonly string[]).includes(server.body.code), label).toBe(true);
            }
            break;
          }
          default:
            throw new Error(`unknown endpoint ${v.endpoint}`);
        }
        ran++;
      }
    }
    expect(ran).toBe(expectedCount);
    expect(ran).toBe(18 + 7 + 5 + 6);
  });

  it("the nine targets, the refused targets and the duplicate-member body of errors.json agree with the contract", () => {
    const v = vector("wire/errors.json");
    expect([...DEVICE_TARGETS]).toEqual([
      "/device/v1/hello",
      "/device/v1/enrol",
      "/device/v1/enrol/status",
      "/device/v1/approvals",
      "/device/v1/approvals/get",
      "/device/v1/approvals/cancel",
      "/device/v1/release",
      "/device/v1/approvals/sign",
      "/device/v1/sign",
    ]);
    expect(Object.isFrozen(DEVICE_TARGETS)).toBe(true);
    let targets = 0;
    for (const t of v.targets) {
      expect(isDeviceTarget(t.target), t.target).toBe(t.accepted);
      if (!t.accepted) expect(t.server, t.target).toEqual({ httpStatus: 404, body: { error: "not_found" } });
      targets++;
    }
    expect(targets).toBe(v.targets.length);
    expect(targets).toBe(13);
    expect(v.targets.filter((t: { accepted: boolean }) => t.accepted).map((t: { target: string }) => t.target)).toEqual([...DEVICE_TARGETS]);
    let bodies = 0;
    for (const b of v.bodies) {
      expect(isDeviceTarget(b.path), b.name).toBe(true);
      expect(parseStrictJson(b.bodyText), b.name).toEqual({ ok: false });
      expect(b.server, b.name).toEqual({ httpStatus: 400, body: { error: "invalid_request" } });
      bodies++;
    }
    expect(bodies).toBe(v.bodies.length);
    expect(bodies).toBe(1);
    for (const t of ["/device/v1/hello?", "/device/v1/hello/", "/device/v1/HELLO", "device/v1/hello", "", "/device/v1/hello\u0000"]) {
      expect(isDeviceTarget(t), JSON.stringify(t)).toBe(false);
    }
    expect(isDeviceTarget(1 as unknown as string)).toBe(false);
  });

  it("every response in wire/*.json uses only the contract's statuses, codes and errors, and every hostile one breaks a contract rule", async () => {
    let ran = 0;
    let expectedCount = 0;
    let hostile = 0;
    for (const file of WIRE_FILES) {
      const v = vector(`wire/${file}.json`);
      expectedCount += v.responses.length;
      for (const r of v.responses) {
        const label = `${file}: ${r.name}`;
        // exit 71: hostile; exit 69: a server older than this contract (hello contract 2), which this server never sends
        const isHostile = r.client?.exit === 71 || r.client?.exit === 69;
        const endpoint = file === "errors" ? "errors" : v.endpoint;
        expect(await serverMaySend(endpoint, r.httpStatus, r.body, v.request?.body), label).toBe(!isHostile);
        if (isHostile) hostile++;
        ran++;
      }
    }
    expect(ran).toBe(expectedCount);
    expect([ran, hostile]).toEqual([64 + 12 + 13 + 2, 16 + 2 + 2 + 1]);
  });
});

describe("DeviceApi constants (PROTOCOL.md §3, §12, §13; plan D9)", () => {
  it("the protocol constants are the documented values", () => {
    expect(DEVICE_CONTRACT).toBe(3);
    expect(MIN_DEVICE_CONTRACT).toBe(1);
    expect(PP_FEATURE).toBe("pp-v1");
    expect(APPROVALS_REQUEST_MAX).toBe(1_835_008);
    expect(APPROVALS_REQUEST_MAX).toBe(SIGN_REQUEST_MAX);
    expect(REQUEST_MAX).toBe(65536);
    expect(WAIT_MS_MAX).toBe(25000);
    expect(PP_DEPLOYMENT).toBe("pp-device");
    expect(PP_PROVIDER).toBe("pp");
    expect(PP_CAPABILITY).toBe("pp:run");
    expect(PP_TARGET_KIND).toBe("device");
    expect(SIGN_REQUEST_MAX).toBe(1_835_008);
    expect(PP_SIGN_CAPABILITY).toBe("pp:ssh-sign");
    expect(SSH_SIGN_TARGET_KIND).toBe("ssh-sign");
    expect([...SIGN_APPROVALS_REFUSAL_CODES]).toEqual(["invalid_request", "policy", "digest_mismatch", "bad_data", "algorithm_not_allowed"]);
    expect([...DEVICE_SIGN_CODES]).toEqual([...DEVICE_RELEASE_CODES, "algorithm_not_allowed", "key_mismatch", "bad_data", "not_signing_key"]);
    expect(Object.isFrozen(SIGN_APPROVALS_REFUSAL_CODES) && Object.isFrozen(DEVICE_SIGN_CODES)).toBe(true);
    expect(DEVICE_HTTP_ERRORS).toEqual({
      invalid_request: 400,
      unauthorized: 401,
      revoked: 403,
      not_found: 404,
      method_not_allowed: 405,
      too_large: 413,
      rate_limited: 429,
      unavailable: 503,
    });
    expect([...UNAUTHORIZED_REASONS]).toEqual(["unknown_device", "stale", "invalid_signature"]);
    expect([...ENROL_REFUSAL_CODES]).toEqual(["invalid_request", "policy"]);
    expect([...APPROVALS_REFUSAL_CODES]).toEqual(["invalid_request", "policy", "digest_mismatch"]);
    expect([...DEVICE_RELEASE_CODES]).toEqual(["no_grant", "not_found", "entry_inactive", "too_short", "unavailable", "policy"]);
    expect([...DEVICE_APPROVAL_STATES]).toEqual(["pending", "approved", "denied", "expired", "failed", "cancelled"]);
    for (const c of [DEVICE_HTTP_ERRORS, UNAUTHORIZED_REASONS, ENROL_REFUSAL_CODES, APPROVALS_REFUSAL_CODES, DEVICE_RELEASE_CODES, DEVICE_APPROVAL_STATES, DEVICE_REQUEST_MEMBERS, DEVICE_OPTIONAL_MEMBERS]) {
      expect(Object.isFrozen(c)).toBe(true);
    }
    for (const members of Object.values(DEVICE_REQUEST_MEMBERS)) expect(Object.isFrozen(members)).toBe(true);
    for (const members of Object.values(DEVICE_OPTIONAL_MEMBERS)) expect(Object.isFrozen(members)).toBe(true);
    expect(Object.keys(DEVICE_REQUEST_MEMBERS)).toEqual([...DEVICE_TARGETS]);
    expect(Object.keys(DEVICE_OPTIONAL_MEMBERS)).toEqual([...DEVICE_TARGETS]);
    // revision 3 (SR-D3): review is the only optional member, on approvals only
    for (const t of DEVICE_TARGETS) expect([...DEVICE_OPTIONAL_MEMBERS[t]], t).toEqual(t === "/device/v1/approvals" ? ["review"] : []);
  });

  it("DEVICE_TARGETS lists the nine targets; DEVICE_REQUEST_MEMBERS of the two sign targets", () => {
    expect(DEVICE_TARGETS.length).toBe(9);
    expect(DEVICE_TARGETS.slice(-2)).toEqual(SIGN_TARGETS);
    expect([...DEVICE_REQUEST_MEMBERS["/device/v1/approvals/sign"]]).toEqual(["sign", "requestDigest"]);
    expect([...DEVICE_REQUEST_MEMBERS["/device/v1/sign"]]).toEqual(["approvalId", "requestDigest", "sign"]);
    for (const t of SIGN_TARGETS) expect(isDeviceTarget(t), t).toBe(true);
    for (const t of ["/device/v1/sign/", "/device/v1/approvals/sign/", "/device/v1/Sign"]) expect(isDeviceTarget(t), t).toBe(false);
    // the cap leaves room for the largest legal body (SB8): message, data and 8 binds at their caps
    expect(SIGN_REQUEST_MAX).toBeGreaterThan(1_398_102 + 87_382 + 8 * (5462 + 171 + 5462));
  });

  it("isApprovalId and isUserCode agree with their pattern text", () => {
    const id = new RegExp(APPROVAL_ID_PATTERN);
    const code = new RegExp(USER_CODE_PATTERN);
    for (const s of ["s4sjL-9Cycp7mqG-tLJbtQ", "_-voY4YxIPExoiHAJ3BuHw", "s4sjL-9Cycp7mqG-tLJbtR", "apr_TEST_0001", "", "s4sjL-9Cycp7mqG-tLJbtQ\n", "K7MX2PQR", "k7mx2pqr", "K7MX2PQRS", "K7MX2PQ0", "ILOU1234"]) {
      expect(isApprovalId(s), JSON.stringify(s)).toBe(id.test(s));
      expect(isUserCode(s), JSON.stringify(s)).toBe(code.test(s));
    }
    expect(isApprovalId("s4sjL-9Cycp7mqG-tLJbtQ")).toBe(true);
    expect(isUserCode("K7MX2PQR")).toBe(true);
    expect(isUserCode("K7MX2PQ0")).toBe(false);
    expect(isApprovalId(1 as unknown as string)).toBe(false);
    expect(isUserCode(null as unknown as string)).toBe(false);
    expect(Object.isFrozen(isApprovalId)).toBe(true);
    expect(Object.isFrozen(isUserCode)).toBe(true);
  });
});

describe("refused child-environment names (PROTOCOL.md §14.1)", () => {
  it("child-env.json verdicts match isRefusedEnvName and the allow-list", () => {
    const v = vector("child-env.json");
    const mapped: string[] = v.mappedNames;
    let ran = 0;
    for (const c of v.passEnv) {
      // pp's own verdict, rebuilt from the contract's predicates (pp-core childenv.rs pass_env_verdict)
      const verdict =
        !isEnvName(c.name) || c.name === "PATH" || isAllowListedEnvName(c.name) || mapped.includes(c.name)
          ? "usage"
          : isRefusedEnvName(c.name)
            ? "refused"
            : "ok";
      expect(verdict, c.name).toBe(c.expect);
      ran++;
    }
    expect(ran).toBe(v.passEnv.length);
    expect(ran).toBe(37);
    // childPath is the client's own PATH for its child (§14.1): no server encoding; counted so a new case is seen
    expect(v.childPath.length).toBe(6);
    expect(Object.keys(v).sort()).toEqual(["childPath", "description", "mappedNames", "passEnv", "provisional", "spdx", "spec", "version"]);
  });

  it("the lists are §14.1's, frozen, and the prefix rule needs the whole prefix", () => {
    expect([...ALLOW_LISTED_ENV]).toEqual(["HOME", "USER", "LOGNAME", "SHELL", "TERM", "LANG", "TZ", "TMPDIR"]);
    // PROTOCOL.md §14.1 / pp-core childenv.rs CODE_LOADING_EXACT then REDIRECTING_EXACT, in order (review 3)
    expect([...REFUSED_ENV_EXACT]).toEqual([
      "GCONV_PATH", "GLIBC_TUNABLES", "NODE_OPTIONS", "NODE_PATH", "RUBYOPT", "RUBYLIB", "PERL5OPT", "PERL5LIB", "PERLLIB",
      "BASH_ENV", "ENV", "SHELLOPTS", "BASHOPTS", "PS4", "PROMPT_COMMAND", "ZDOTDIR", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS",
      "JDK_JAVA_OPTIONS", "CLASSPATH",
      "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "all_proxy", "no_proxy",
      "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
      "EDITOR", "VISUAL", "PAGER", "XDG_CONFIG_HOME", "TERMINFO",
    ]);
    expect(REFUSED_ENV_EXACT.length).toBe(38);
    expect([...REFUSED_ENV_PREFIXES]).toEqual(["LD_", "DYLD_", "MALLOC_", "NPM_CONFIG_", "npm_config_", "PYTHON", "LUA_INIT", "LUA_PATH", "LUA_CPATH", "GIT_", "PP_"]);
    for (const l of [ALLOW_LISTED_ENV, REFUSED_ENV_EXACT, REFUSED_ENV_PREFIXES]) expect(Object.isFrozen(l)).toBe(true);
    for (const n of REFUSED_ENV_EXACT) expect(isRefusedEnvName(n), n).toBe(true);
    for (const n of ["LDFLAGS", "GIT", "PP", "NODE_ENV", "MALLOC", "LUA", "HOME", "PATH", "node_options", "Node_Options"]) expect(isRefusedEnvName(n), n).toBe(false);
    for (const n of ["LD_", "PYTHON", "PYTHONX", "LUA_PATH_5_4", "npm_config_x"]) expect(isRefusedEnvName(n), n).toBe(true);
    for (const n of ["LC_ALL", "LC_CTYPE", "HOME", "TMPDIR"]) expect(isAllowListedEnvName(n), n).toBe(true);
    for (const n of ["LC_", "LC_all", "LC_1", "PATH", "HOMES"]) expect(isAllowListedEnvName(n), n).toBe(false);
    expect(isEnvName("_" + "A".repeat(127))).toBe(true);
    expect(isEnvName("_" + "A".repeat(128))).toBe(false);
    for (const n of ["", "1A", "A-B", "A B", "É"]) expect(isEnvName(n), n).toBe(false);
  });
});

describe("protocol revision 2: --no-masking (PROTOCOL.md §6.1, §13.2; plan NM1, NM12)", () => {
  it("DEVICE_CONTRACT is 3, MIN_DEVICE_CONTRACT is 1, matching wire/hello.json", () => {
    expect(DEVICE_CONTRACT).toBe(3);
    expect(MIN_DEVICE_CONTRACT).toBe(1);
    const ok = vector("wire/hello.json").responses.find((r: { name: string }) => r.name === "ok");
    expect(ok.body.contract).toBe(DEVICE_CONTRACT);
    expect(ok.body.minContract).toBe(MIN_DEVICE_CONTRACT);
    // pp's enrol check (minContract <= 1 <= contract) still accepts this server
    expect(MIN_DEVICE_CONTRACT <= 1 && 1 <= DEVICE_CONTRACT).toBe(true);
    // SR-D4, SR-D31: a contract 2 server makes pp run exit 69
    const old = vector("wire/hello.json").responses.find((r: { client?: { exit?: number } }) => r.client?.exit === 69);
    expect(old.body.contract).toBe(2);
    expect(old.body.contract < DEVICE_CONTRACT).toBe(true);
  });

  it("the unmasked wire text of request-digest.json parses with validateBinding to its case's digest", async () => {
    const cases = vector("request-digest.json").cases.filter((c: { wire?: string; binding: object }) => c.wire !== undefined && Object.hasOwn(c.binding, "masking"));
    expect(cases.length).toBe(3);
    for (const c of cases) {
      const parsed = parseStrictJson(c.wire);
      if (!parsed.ok) throw new Error(`${c.name}: not strict JSON`);
      expect(parsed.value, c.name).toEqual(c.binding);
      expect(Object.keys(parsed.value as object).at(-1), c.name).toBe("masking");
      const r = validateBinding(parsed.value);
      if (!r.ok) throw new Error(`${c.name}: refused ${r.code}`);
      expect(r.binding.masking, c.name).toBe("off");
      expect(await requestDigestHex(r.binding), c.name).toBe(c.requestDigest);
      // the stored form (JSON.stringify of the validated binding) is the wire text
      expect(JSON.stringify(r.binding), c.name).toBe(c.wire);
    }
  });
});
