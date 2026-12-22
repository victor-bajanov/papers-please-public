// SPDX-License-Identifier: BUSL-1.1
/**
 * `POST /device/v1/sign`, the vault Worker's second public route (ssh-agent
 * plan SB7, SB8, SB21-SB23, SB25; card D13, D14, D17, D19; PROTOCOL.md
 * §13.11). It mirrors `release-route.ts` (vault-backend plan §15 "C6
 * order") and signs instead of releasing: the key never leaves the vault.
 *
 * In order, each refusing before the next:
 *  0. the host must be one `DEVICE_RELEASE` names, else 404 with an empty
 *     body (absent or `"{}"` serves no host, D45);
 *  1. the raw path of `request.url`, byte for byte, must be
 *     `/device/v1/sign`, else 404 `not_found`;
 *  2. the method `POST`, else 405; 3. no `?` in `request.url`, else 400;
 *  4. the body is read, stopping at `SIGN_REQUEST_MAX + 1` bytes, else 413;
 *     a signature header over 4096 characters is 400.
 * Then, before the verifier, with no grant spent: the whole vault config
 * valid, the tenant's `DEVICE_SCOPES`, and for every scope an adapter that
 * has `fetchSigningKey` (optional on `ServingAdapter`; an adapter without
 * it cannot sign, so the tenant is `unavailable` here, before anything is
 * asked or fetched). No release key is needed.
 *
 * Then the C6 middle order, as the release route: `checkDeviceRequest`
 * (read-only, the raw request with `rawPath` `/device/v1/sign`, answered as
 * is when it refuses, `unavailable` for anything malformed), then
 * `ready(limit, prime)` (a timeout is `unavailable` with no grant spent),
 * then `verifyDeviceSign` (D14), which consumes the `once` grant. A missing
 * method, a throw, a timeout or an answer that is not exactly the contract's
 * `VerifyDeviceSignResult` is `unavailable`.
 *
 * After `ok: true` the grant is spent, and the vault trusts nothing `pp` or
 * the verifier said until it has re-derived it (D13):
 *  - the body must be exactly `{ approvalId, requestDigest, sign }`, its ids
 *    equal to the answer's, `sign` read by the contract's strict reader,
 *    and `requestDigest` equal to `signRequestDigestHex(deviceId, sign)`;
 *    otherwise `no_grant` (a strict-reader `bad_data` stays `bad_data`);
 *  - `checkSignRequest(sign)` again (`bad_data`, `algorithm_not_allowed`);
 *  - its entry ref and version, key, algorithm and purpose must equal the
 *    verifier's answer, else `no_grant`;
 *  - the key is read through the owner's scope only (`approverRef`; none is
 *    `policy`) with `fetchSigningKey` at the request's `entryVersion` when
 *    given, else the current version, inside the post-verify budget (with
 *    C7's one cold retry); `not_signing_key` (an item with no usable key),
 *    `not_found`, `entry_inactive`; an answer that is not a Connect item
 *    (`malformed_entry`) is `unavailable` as on the release route, and so,
 *    like any other `unavailable` here, the final `no_grant` (below);
 *  - the key is parsed (`parseSigningKey`; a public half that disagrees is
 *    `key_mismatch`, a key that does not parse `not_signing_key`), its type must be the
 *    request's algorithm (`algorithm_not_allowed`) and its public blob the
 *    request's `publicKey` (`key_mismatch`);
 *  - its one-shot `sign` signs `data`.
 * Every failure after `ok: true` that would otherwise be `unavailable` (the
 * key not read in time, a throttled vault, a signing failure) is answered
 * as the final `no_grant` with no retry hint: the grant is spent, so a retry
 * could only meet `no_grant` (the audit line keeps `unavailable`).
 * The answer is `{ ok: true, signature }`, the SSH signature blob in
 * base64url. Budgets and timeouts are the release route's.
 *
 * Only after that answer (`code === "ok"`: the item's key was the request's
 * `publicKey` and signed), the item's title, cleaned (`usableLabel`), goes
 * to the verifier's `noteSignKeyLabel({ tenant, deviceId, approvalId,
 * label })` through `waitUntil`, never awaited, under the verify's limit,
 * every fault swallowed, as the release route's `noteLabels` (key title
 * plan §2.1). Display-only: the title never decides which key is read or
 * any answer, nothing is sent when it shows nothing, and it is in no log.
 *
 * Nothing thrown is ever read into an answer or a log: every refusal is a
 * fixed code. The one line per answer is `vault.device-sign` (SB25): refs,
 * the key fingerprint, algorithm, purpose, the destination's fingerprint and
 * the hop count (login) or the namespace and a repo digest (sshsig; a
 * hash-only sshsig, SB28a, the namespace only, never its hash), code,
 * ms and readiness; never the data, the message, a signature, the user or
 * the item's title.
 */
import {
  b64urlDecode,
  b64urlEncode,
  checkSignRequest,
  isApprovalId,
  isApproverRef,
  isDeviceId,
  parseStrictJson,
  readSignRequest,
  SIGN_LIMITS,
  SIGN_PURPOSES,
  SIGN_REQUEST_MAX,
  signRequestDigestHex,
  SSH_SIGN_ALGORITHMS,
  VERIFY_DEVICE_RELEASE_HTTP,
  VERIFY_DEVICE_RELEASE_REASONS,
  VERIFY_DEVICE_SIGN_CODES,
  type DeviceSignCode,
  type NoteSignKeyLabelArgs,
  type SignFacts,
  type SignRequest,
  type VaultScope,
  type VerifyDeviceReleaseArgs,
} from "@papers-please/contract";
import { ADAPTER_KINDS, CAPABILITIES_BY_KIND, type ServingAdapter } from "../adapters/registry";
import { auditLine, type AuditCode, type AuditEntry } from "../audit/log-line";
import { deviceVar, loadConfig, type VaultConfig } from "../config/load";
import { configOrReport } from "../config/report-invalid";
import { isPlainRecord } from "../config/shared";
import { adapterPort, type AdapterPort } from "../consumer/adapter-port";
import { COLD_RETRY_DELAY_MS, COLD_RETRY_MIN_BUDGET_MS, CONNECT_READY_MS, CONNECT_READY_RETRY_AFTER_S, type ConnectReadiness } from "../consumer/connect-port";
import type { Env } from "../env";
import { freshSigningError, parseSigningKey, SignKeyError, type ParsedSigningKey, type SigningKeyMaterial } from "../sign/key-material";
import { usableLabel } from "../util/clean-label";
import { ownValue } from "../util/own";
import { readCappedBytes, TOO_LARGE } from "../util/read-capped";
import { isUnavailableVaultError } from "../util/vault-error";
import { TIMED_OUT, within } from "../util/within";
import { deviceReleaseByHost, deviceScopeFor, parseDeviceRelease, type DeviceReleaseRegistry } from "./config";
import {
  ADAPTER_TIMEOUT_MS,
  checkAnswerOf,
  POST_READY_RESERVE_MS,
  POST_VERIFY_BUDGET_MS,
  REQUEST_BUDGET_MS,
  SIGNATURE_HEADER_MAX,
  UNAVAILABLE_RETRY_SECONDS,
  VERIFY_TIMEOUT_MS,
} from "./release-route";

/** The sign target (PROTOCOL.md §13.11). */
export const DEVICE_SIGN_PATH = "/device/v1/sign";
/** D15 of phase 4b: a 429 the verifier gave without a hint. */
const RATE_LIMITED_RETRY_SECONDS = 60;
const RETRY_MAX = 60;

type DeviceEnv = Pick<Env, "DEPLOYMENT_NAME" | "CONSUMERS" | "SCOPES" | "ISOLATION_POLICY" | "DEVICE_RELEASE" | "DEVICE_SCOPES">;

export interface DeviceSignDeps {
  /** The vars: `DEVICE_RELEASE` for the host gate, the rest for the audit line and the `config.invalid` key. */
  env: DeviceEnv;
  /** The whole checked vault config, or null (`loadConfig`). */
  config(): VaultConfig | null;
  /** The adapter port (`adapterPort`): builds an adapter for a scope, and `ready` waits for its transport (C6). */
  adapterFor: AdapterPort;
  /** The `VERIFIER` binding, which may lack `checkDeviceRequest` or `verifyDeviceSign`. */
  verifier(): unknown;
  now(): number;
  /** Lets an abandoned (timed-out) call settle quietly after the answer. */
  waitUntil(p: Promise<unknown>): void;
  /** Overrides of the release route's limits (tests). */
  timeouts?: { verifyMs?: number; adapterMs?: number; postVerifyMs?: number; requestMs?: number };
}

// ---------------------------------------------------------------- per-isolate memos

let hostMemo: { raw: unknown; registry: DeviceReleaseRegistry | null } | undefined;

/** `DEVICE_RELEASE` parsed alone, for the host gate only (memoised on the raw text; absent reads `"{}"`, D45). */
function servedHosts(raw: unknown): DeviceReleaseRegistry | null {
  if (hostMemo === undefined || hostMemo.raw !== raw) hostMemo = { raw, registry: parseDeviceRelease(deviceVar(raw)) };
  return hostMemo.registry;
}

/** Configs already reported invalid in this isolate (one `config.invalid` line each). */
const reportedInvalid = new Set<string>();

// ---------------------------------------------------------------- answers

const JSON_TYPE = { "content-type": "application/json", "cache-control": "no-store" } as const;

function answerJson(payload: unknown, status = 200, extra: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(payload), { status, headers: { ...JSON_TYPE, ...extra } });
}

type Code = DeviceSignCode;

/** What `sign` answers: a status, its body and the audit code. */
type Result = { status: number; payload: unknown; code: AuditCode };

/** A 200 refusal (PROTOCOL.md §13.11); `unavailable` always carries a hint. */
function refused(code: Code, retryAfterSeconds?: number): Result {
  const payload = code === "unavailable" ? { ok: false, code, retryAfterSeconds: retryAfterSeconds ?? UNAVAILABLE_RETRY_SECONDS } : { ok: false, code };
  return { status: 200, payload, code };
}

const HTTP_ERROR = { 400: "invalid_request", 401: "unauthorized", 403: "revoked", 404: "not_found", 405: "method_not_allowed", 413: "too_large", 429: "rate_limited" } as const;
type HttpStatus = keyof typeof HTTP_ERROR;
type Reason = (typeof VERIFY_DEVICE_RELEASE_REASONS)[number];

function httpBody(status: HttpStatus, reason?: Reason, retryAfterSeconds?: number): Record<string, unknown> {
  if (status === 401) return { error: HTTP_ERROR[401], reason };
  if (status === 429) return { error: HTTP_ERROR[429], retryAfterSeconds: retryAfterSeconds ?? RATE_LIMITED_RETRY_SECONDS };
  return { error: HTTP_ERROR[status] };
}

// ---------------------------------------------------------------- the request

/** The raw path and whether a `?` follows the origin (as the release route reads them); null for a URL without an origin. */
function rawTarget(url: string): { path: string; hasQuery: boolean } | null {
  const m = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/[^/?#]*/.exec(url);
  if (m === null) return null;
  const rest = url.slice(m[0].length);
  const end = rest.search(/[?#]/);
  return { path: end === -1 ? rest : rest.slice(0, end), hasQuery: rest.includes("?") };
}

/** The raw path of `url` as delivered (no normalisation, no decoding), for the entry's dispatch; null when it has none. */
export function rawPathOf(url: string): string | null {
  return typeof url === "string" ? (rawTarget(url)?.path ?? null) : null;
}

const SIGNATURE_HEADERS = ["content-digest", "signature-input", "signature"] as const;

/** The body's bytes, reading at most `SIGN_REQUEST_MAX + 1`; `TOO_LARGE` past it; null when the stream fails. */
async function readBody(request: Request): Promise<Uint8Array | typeof TOO_LARGE | null> {
  const stream = request.body;
  if (stream === null) return new Uint8Array(0);
  try {
    return await readCappedBytes(stream, SIGN_REQUEST_MAX);
  } catch {
    return null;
  }
}

function clientAddressOf(request: Request): string {
  const a = request.headers.get("cf-connecting-ip");
  return a !== null && /^[0-9A-Fa-f:.]{2,45}$/.test(a) ? a : "unknown";
}

// ---------------------------------------------------------------- the verifier's answer

const REF = /^[A-Za-z0-9._~-]{1,128}$/;
const VERSION = /^[A-Za-z0-9._-]{1,64}$/;
const REQUEST_DIGEST = /^[0-9a-f]{64}$/;
/** The longest base64url text of a `publicKey` (SB9: 2048 bytes). */
const PUBLIC_KEY_MAX_CHARS = Math.ceil((SIGN_LIMITS.publicKey * 4) / 3);

interface Verified {
  readonly deviceId: string;
  readonly approvalId: string;
  readonly requestDigest: string;
  readonly approverRef: string;
  readonly entryRef: string;
  readonly entryVersion?: string;
  readonly publicKey: string;
  readonly algorithm: string;
  readonly purpose: string;
}

type Refusal = { kind: "code"; code: Code } | { kind: "http"; status: HttpStatus; reason?: Reason; retryAfterSeconds?: number };
type Answer = { kind: "ok"; verified: Verified } | Refusal | null;

const OK_MEMBERS: ReadonlySet<string> = new Set(["ok", "tenant", "deviceId", "approvalId", "requestDigest", "approverRef", "entryRef", "entryVersion", "publicKey", "algorithm", "purpose"]);
const CODE_MEMBERS: ReadonlySet<string> = new Set(["ok", "code"]);
const HTTP_MEMBERS: ReadonlySet<string> = new Set(["ok", "http", "reason", "retryAfterSeconds"]);
const CODES: ReadonlySet<string> = new Set(VERIFY_DEVICE_SIGN_CODES);
const STATUSES: ReadonlySet<number> = new Set(VERIFY_DEVICE_RELEASE_HTTP);
const REASONS: ReadonlySet<string> = new Set(VERIFY_DEVICE_RELEASE_REASONS);
const ALGORITHMS: ReadonlySet<string> = new Set(SSH_SIGN_ALGORITHMS);
const PURPOSES: ReadonlySet<string> = new Set(SIGN_PURPOSES);

/** Whether every string-named own member of `o` is in `allowed` (symbols, such as RPC's `Symbol.dispose`, are ignored). */
function closed(o: object, allowed: ReadonlySet<string>): boolean {
  return Object.getOwnPropertyNames(o).every((k) => allowed.has(k));
}

function verifiedOf(r: Record<string, unknown>, tenant: string): Verified | null {
  const deviceId = ownValue(r, "deviceId");
  const approvalId = ownValue(r, "approvalId");
  const requestDigest = ownValue(r, "requestDigest");
  const approverRef = ownValue(r, "approverRef");
  const entryRef = ownValue(r, "entryRef");
  const hasVersion = Object.hasOwn(r, "entryVersion");
  const entryVersion = ownValue(r, "entryVersion");
  const publicKey = ownValue(r, "publicKey");
  const algorithm = ownValue(r, "algorithm");
  const purpose = ownValue(r, "purpose");
  if (ownValue(r, "tenant") !== tenant) return null;
  if (typeof deviceId !== "string" || !isDeviceId(deviceId)) return null;
  if (typeof approvalId !== "string" || !isApprovalId(approvalId)) return null;
  if (typeof requestDigest !== "string" || !REQUEST_DIGEST.test(requestDigest)) return null;
  if (typeof approverRef !== "string" || !isApproverRef(approverRef)) return null;
  if (typeof entryRef !== "string" || !REF.test(entryRef) || entryRef === "." || entryRef === "..") return null;
  if (hasVersion && (typeof entryVersion !== "string" || !VERSION.test(entryVersion))) return null;
  if (typeof publicKey !== "string" || publicKey.length > PUBLIC_KEY_MAX_CHARS) return null;
  const blob = b64urlDecode(publicKey);
  if (blob === null || blob.length === 0 || blob.length > SIGN_LIMITS.publicKey) return null;
  if (typeof algorithm !== "string" || !ALGORITHMS.has(algorithm)) return null;
  if (typeof purpose !== "string" || !PURPOSES.has(purpose)) return null;
  const base = { deviceId, approvalId, requestDigest, approverRef, entryRef, publicKey, algorithm, purpose };
  return Object.freeze(hasVersion ? { ...base, entryVersion: entryVersion as string } : base);
}

/** `verifyDeviceSign`'s answer as one of the contract's three shapes, validated into a fresh object; null for anything else. */
export function signAnswerOf(raw: unknown, tenant: string): Answer {
  try {
    if (!isPlainRecord(raw)) return null;
    const ok = ownValue(raw, "ok");
    if (ok === true) {
      if (!closed(raw, OK_MEMBERS)) return null;
      const verified = verifiedOf(raw, tenant);
      return verified === null ? null : { kind: "ok", verified };
    }
    if (ok !== false) return null;
    const hasCode = Object.hasOwn(raw, "code");
    const hasHttp = Object.hasOwn(raw, "http");
    if (hasCode === hasHttp) return null;
    if (!closed(raw, hasCode ? CODE_MEMBERS : HTTP_MEMBERS)) return null;
    if (hasCode) {
      const code = ownValue(raw, "code");
      return typeof code === "string" && CODES.has(code) ? { kind: "code", code: code as Code } : null;
    }
    const status = ownValue(raw, "http");
    const reason = ownValue(raw, "reason");
    const retry = ownValue(raw, "retryAfterSeconds");
    if (typeof status !== "number" || !STATUSES.has(status) || !(status in HTTP_ERROR)) return null;
    if (status === 401 ? typeof reason !== "string" || !REASONS.has(reason) : Object.hasOwn(raw, "reason")) return null;
    if (retry !== undefined && (typeof retry !== "number" || !Number.isSafeInteger(retry) || retry < 1 || retry > 3600)) return null;
    const out: Refusal = { kind: "http", status: status as HttpStatus };
    if (status === 401) out.reason = reason as Reason;
    if (retry !== undefined) out.retryAfterSeconds = Math.min(retry as number, RETRY_MAX);
    return out;
  } catch {
    return null;
  }
}

/** A verifier refusal as the client gets it (the pre-check's and the verify's alike). */
function refusalAnswer(a: Refusal): Result {
  if (a.kind === "http") return { status: a.status, payload: httpBody(a.status, a.reason, a.retryAfterSeconds), code: HTTP_ERROR[a.status] };
  return refused(a.code);
}

// ---------------------------------------------------------------- the handler

/** Serves `request` (already dispatched here by its raw path) on the vault Worker's default `fetch`. Never throws. */
export async function handleDeviceSign(request: Request, deps: DeviceSignDeps): Promise<Response> {
  const requestStarted = deps.now();
  let url: URL;
  try {
    url = new URL(request.url);
  } catch {
    return new Response(null, { status: 404 });
  }
  const hosts = servedHosts(deps.env.DEVICE_RELEASE);
  const served = hosts === null ? null : deviceReleaseByHost(hosts, url.host);
  // 0. a host no DEVICE_RELEASE entry names: the pre-4b empty 404 (V9)
  if (served === null) return new Response(null, { status: 404 });
  const target = rawTarget(request.url);
  // 1. the exact target
  if (target === null || target.path !== DEVICE_SIGN_PATH) return answerJson(httpBody(404), 404);

  const started = deps.now();
  const line: AuditEntry = { event: "vault.device-sign", tenant: served.tenant };
  const audit = async (code: AuditCode): Promise<void> => {
    Object.assign(line, { code, ms: deps.now() - started });
    await auditLine(deps.env, line).catch(() => undefined);
  };

  // 2. method, 3. query, 4. size, then the bounded signature headers
  if (request.method !== "POST") {
    await audit("method_not_allowed");
    return answerJson(httpBody(405), 405, { allow: "POST" });
  }
  if (target.hasQuery) {
    await audit("invalid_request");
    return answerJson(httpBody(400), 400);
  }
  const body = await readBody(request);
  if (body === TOO_LARGE) {
    await audit("too_large");
    return answerJson(httpBody(413), 413);
  }
  if (body === null) {
    await audit("invalid_request");
    return answerJson(httpBody(400), 400);
  }
  for (const name of SIGNATURE_HEADERS) {
    const value = request.headers.get(name);
    if (value !== null && value.length > SIGNATURE_HEADER_MAX) {
      await audit("invalid_request");
      return answerJson(httpBody(400), 400);
    }
  }

  let result: Result;
  try {
    result = await sign(request, url.host, served.tenant, body, deps, line, requestStarted);
  } catch {
    result = refused("unavailable");
  }
  await audit(result.code);
  return answerJson(result.payload, result.status);
}

/** An adapter for one of the tenant's device scopes, with the scope it serves. */
type ScopedAdapter = { scope: VaultScope; adapter: ServingAdapter };

/**
 * The pre-verifier checks, in order: the whole config (first), the tenant's
 * `DEVICE_RELEASE` entry for this host, a non-empty `DEVICE_SCOPES` entry,
 * and an adapter with `fetchSigningKey` for every scope. Calls neither the
 * verifier nor `ready`; needs no release key.
 */
async function resolveTenant(host: string, tenant: string, deps: DeviceSignDeps): Promise<ReadonlyMap<string, ScopedAdapter> | null> {
  const config = await configOrReport(
    () => deps.config(),
    () => [deps.env.CONSUMERS, deps.env.SCOPES, deps.env.ISOLATION_POLICY, deps.env.DEVICE_RELEASE ?? null, deps.env.DEVICE_SCOPES ?? null],
    reportedInvalid,
    deps.env,
  );
  if (config === null) return null;
  const entry = config.deviceRelease.get(tenant);
  if (entry === undefined || entry.host !== host) return null;
  const scopes = config.deviceScopes.get(tenant);
  if (scopes === undefined || scopes.size === 0) return null;
  const adapters = new Map<string, ScopedAdapter>();
  for (const approverRef of scopes.keys()) {
    const resolved = deviceScopeFor(config.deviceScopes, tenant, approverRef);
    if (resolved === null) return null;
    let adapter: ServingAdapter | undefined;
    try {
      adapter = deps.adapterFor(resolved.kind, resolved.scope);
    } catch {
      adapter = undefined;
    }
    // an adapter that cannot sign (fetchSigningKey is optional) serves no sign request (fail closed)
    if (adapter === undefined || typeof adapter.fetchSigningKey !== "function") return null;
    adapters.set(approverRef, { scope: resolved.scope, adapter });
  }
  return adapters;
}

async function sign(request: Request, host: string, tenant: string, body: Uint8Array, deps: DeviceSignDeps, line: AuditEntry, requestStarted: number): Promise<Result> {
  // Before the verifier: nothing is spent if any of this is missing.
  const adapters = await resolveTenant(host, tenant, deps);
  if (adapters === null) return refused("unavailable");

  const contentDigest = request.headers.get("content-digest");
  const signatureInput = request.headers.get("signature-input");
  const signature = request.headers.get("signature");
  const forwarded: VerifyDeviceReleaseArgs = {
    host,
    method: "POST",
    rawPath: DEVICE_SIGN_PATH,
    query: "",
    ...(contentDigest === null ? {} : { contentDigest }),
    ...(signatureInput === null ? {} : { signatureInput }),
    ...(signature === null ? {} : { signature }),
    body: b64urlEncode(body),
    clientAddress: clientAddressOf(request),
  };

  const verifier = deps.verifier();
  const verifyMs = deps.timeouts?.verifyMs ?? VERIFY_TIMEOUT_MS;

  // C6, 1: the read-only pre-check. Its refusal is answered as is; anything malformed is unavailable.
  let checked: unknown;
  try {
    checked = await within(() => (verifier as { checkDeviceRequest(a: VerifyDeviceReleaseArgs): unknown }).checkDeviceRequest({ ...forwarded }), verifyMs, deps.waitUntil);
  } catch {
    return refused("unavailable");
  }
  const pre = checkAnswerOf(checked, tenant);
  if (pre === null) return refused("unavailable");
  if (pre.kind !== "pass") return refusalAnswer(pre);

  // 2: wait for Connect once; a timeout spends no grant.
  const requestMs = deps.timeouts?.requestMs ?? REQUEST_BUDGET_MS;
  const readyStarted = deps.now();
  const limit = Math.min(CONNECT_READY_MS, Math.floor(requestMs - (readyStarted - requestStarted) - verifyMs - POST_READY_RESERVE_MS));
  const first = adapters.values().next().value;
  const prime = first === undefined ? undefined : (): Promise<number> => first.adapter.prime(first.scope);
  const connect = limit > 0 ? await readiness(deps.adapterFor, limit, prime) : "timeout";
  line.connect = connect;
  line.readyMs = readyMsOf(deps.now() - readyStarted);
  if (connect === "timeout") return refused("unavailable", CONNECT_READY_RETRY_AFTER_S);
  if (!(requestStarted + requestMs - deps.now() >= verifyMs + POST_READY_RESERVE_MS)) return refused("unavailable", CONNECT_READY_RETRY_AFTER_S);

  // 3: verifyDeviceSign (D14) consumes the grant.
  let raw: unknown;
  try {
    raw = await within(() => (verifier as { verifyDeviceSign(a: VerifyDeviceReleaseArgs): unknown }).verifyDeviceSign(forwarded), verifyMs, deps.waitUntil);
  } catch {
    return refused("unavailable");
  }
  const deadline = Math.min(deps.now() + (deps.timeouts?.postVerifyMs ?? POST_VERIFY_BUDGET_MS), requestStarted + requestMs);
  const answer = signAnswerOf(raw, tenant);
  if (answer === null) return refused("unavailable");
  if (answer.kind !== "ok") return refusalAnswer(answer);

  // ok: true. The grant is spent from here on: every refusal below leaves it so, and anything that throws is
  // the final no_grant too (never the retryable unavailable the handler would answer).
  const v = answer.verified;
  line.deviceId = v.deviceId;
  line.approvalId = v.approvalId;
  const title: { label: string | null } = { label: null };
  let result: Result;
  try {
    result = finalOnceSpent(await afterSpend(body, v, adapters, connect, deadline, deps, line, title));
  } catch {
    return finalOnceSpent(refused("unavailable"));
  }
  // only a signature reports the item's title, after the answer is built and without awaiting (key title plan §2.1)
  if (result.status === 200 && result.code === "ok" && title.label !== null) noteKeyLabel(verifier, tenant, v, title.label, deps);
  return result;
}

/**
 * Key title plan §2.1: hands the signing item's cleaned title to
 * `noteSignKeyLabel` through `waitUntil`, never awaited, under the verify's
 * limit. Display-only. A verifier without the method, a throw, a rejection,
 * a hang or any answer changes nothing and is never logged.
 */
function noteKeyLabel(verifier: unknown, tenant: string, v: Verified, label: string, deps: DeviceSignDeps): void {
  try {
    const note = (verifier as { noteSignKeyLabel?: unknown } | null | undefined)?.noteSignKeyLabel;
    if (typeof note !== "function") return;
    const args: NoteSignKeyLabelArgs = { tenant, deviceId: v.deviceId, approvalId: v.approvalId, label };
    const verifyMs = deps.timeouts?.verifyMs ?? VERIFY_TIMEOUT_MS;
    // called as a method, as the release route's noteLabels: on a Workers RPC stub `note.call` would be a
    // remote path of its own, and every stub property is a function, so a build without the method shows
    // up here as a rejection, swallowed below
    deps.waitUntil(within(() => (verifier as { noteSignKeyLabel(a: NoteSignKeyLabelArgs): unknown }).noteSignKeyLabel(args), verifyMs, deps.waitUntil).catch(() => undefined));
  } catch {
    // the signature is already made: nothing here may change it
  }
}

/** `material`'s own string `label`, cleaned, or null when it has none or it shows nothing once cleaned (`usableLabel`). */
function labelOf(material: unknown): string | null {
  try {
    const raw = ownValue(material, "label");
    if (typeof raw !== "string") return null;
    return usableLabel(raw);
  } catch {
    // a title never decides a signature
    return null;
  }
}

/** Everything after the grant is spent: the body re-read and re-checked (D13), then the key and the signature. */
async function afterSpend(
  body: Uint8Array,
  v: Verified,
  adapters: ReadonlyMap<string, ScopedAdapter>,
  connect: ConnectReadiness,
  deadline: number,
  deps: DeviceSignDeps,
  line: AuditEntry,
  title: { label: string | null },
): Promise<Result> {
  const read = await readVerifiedBody(body, v);
  if (read.kind === "refused") return read.result;
  const { sign: signReq, facts } = read;
  noteFacts(line, facts);

  const owner = adapters.get(v.approverRef);
  if (owner === undefined) return refused("policy");
  return fetchAndSign(signReq, facts, owner, connect, deadline, deps, title);
}

/**
 * The grant is spent: a retry of the same request could only meet
 * `no_grant`, so an `unavailable` (a key that could not be read in time, a
 * throttled vault, a signing failure) is answered as the final `no_grant`,
 * with no retry hint, and the owner approves again. The audit line keeps
 * `unavailable`, the real cause.
 */
function finalOnceSpent(r: Result): Result {
  return r.code === "unavailable" ? { status: 200, payload: { ok: false, code: "no_grant" }, code: "unavailable" } : r;
}

type Read = { kind: "read"; sign: SignRequest; facts: SignFacts } | { kind: "refused"; result: Result };

/**
 * The verified body re-read and re-checked (D13): exactly `{ approvalId,
 * requestDigest, sign }`, its ids the answer's, `sign` strictly read, its
 * digest recomputed with the answer's device id, the contract's checks run
 * again, and its facts equal to the answer's.
 */
async function readVerifiedBody(body: Uint8Array, v: Verified): Promise<Read> {
  const noGrant: Read = { kind: "refused", result: refused("no_grant") };
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(body);
  } catch {
    return noGrant;
  }
  const parsed = parseStrictJson(text);
  if (!parsed.ok || !isPlainRecord(parsed.value)) return noGrant;
  const o = parsed.value;
  if (Object.getOwnPropertyNames(o).length !== 3 || !Object.hasOwn(o, "sign")) return noGrant;
  if (ownValue(o, "approvalId") !== v.approvalId || ownValue(o, "requestDigest") !== v.requestDigest) return noGrant;
  const r = readSignRequest(ownValue(o, "sign"));
  if (!r.ok) return r.code === "bad_data" ? { kind: "refused", result: refused("bad_data") } : noGrant;
  const s = r.sign;
  if ((await signRequestDigestHex(v.deviceId, s)) !== v.requestDigest) return noGrant;
  const checked = await checkSignRequest(s);
  if (!checked.ok) return { kind: "refused", result: refused(checked.code) };
  const same =
    s.entryRef === v.entryRef && s.entryVersion === v.entryVersion && s.publicKey === v.publicKey && s.algorithm === v.algorithm && s.purpose === v.purpose && checked.facts.algorithm === v.algorithm;
  if (!same) return noGrant;
  return { kind: "read", sign: s, facts: checked.facts };
}

/** SB25: what the audit line carries of the checked facts; never the data, the message, a signature or the user. */
function noteFacts(line: AuditEntry, facts: SignFacts): void {
  line.ref = facts.entryRef;
  line.keyFingerprint = facts.key.fingerprint;
  line.algorithm = facts.algorithm;
  line.purpose = facts.purpose;
  if (facts.purpose === "login") {
    line.hostKeyRef = facts.login.destination.fingerprint;
    line.hops = facts.login.hops.length;
  } else {
    line.namespace = facts.sshsig.namespace;
    // a hash-only SSHSIG (SB28a) has no repo; its hash is never written
    if (facts.sshsig.hashOnly !== true && facts.sshsig.repo !== undefined) line.repo = facts.sshsig.repo;
  }
}

/** A key-reading error as the route answers it; nothing of the thrown value but its fixed code is read. */
function keyRefusal(e: unknown): Result {
  const fresh = freshSigningError(e);
  if (fresh instanceof SignKeyError) return refused(fresh.code);
  const { code, retryAfterSeconds } = fresh;
  if (code === "not_found") return refused("not_found");
  if (code === "expired") return refused("entry_inactive");
  // an answer that is not a Connect item: unavailable, as the release route answers it (P11 attack suite)
  if (code === "malformed_entry") return refused("unavailable");
  if (code === "throttled" && retryAfterSeconds !== undefined && retryAfterSeconds >= 1) return refused("unavailable", Math.min(retryAfterSeconds, RETRY_MAX));
  return refused("unavailable");
}

/**
 * The key through `owner` (at the request's `entryVersion`, else the
 * current version) inside `deadline` with C7's one cold retry, parsed,
 * checked against the request, and used once to sign `data`. The item's
 * cleaned title is handed out through `title` (as the release route's
 * `fetchAndSeal` hands out `labels`); the caller reports it only after a 200.
 */
async function fetchAndSign(s: SignRequest, facts: SignFacts, owner: ScopedAdapter, connect: ConnectReadiness, deadline: number, deps: DeviceSignDeps, title: { label: string | null }): Promise<Result> {
  const fetchKey = owner.adapter.fetchSigningKey;
  if (typeof fetchKey !== "function") return refused("unavailable");
  const adapterMs = deps.timeouts?.adapterMs ?? ADAPTER_TIMEOUT_MS;
  const remaining = deadline - deps.now();
  if (remaining <= 0) return refused("unavailable");
  const windowEnd = deps.now() + Math.min(adapterMs, remaining);
  const opts = s.entryVersion === undefined ? {} : { version: s.entryVersion };
  // called as a method of the adapter, as the release route calls fetchEntry
  const fetchOnce = (): Promise<SigningKeyMaterial> => owner.adapter.fetchSigningKey!(owner.scope, s.entryRef, opts);
  let material: SigningKeyMaterial;
  try {
    material = await within(fetchOnce, windowEnd - deps.now(), deps.waitUntil);
  } catch (err) {
    if (!(connect === "cold" && retriable(err) && deadline - deps.now() >= COLD_RETRY_MIN_BUDGET_MS && windowEnd - deps.now() > COLD_RETRY_DELAY_MS)) return keyRefusal(err);
    await pause(COLD_RETRY_DELAY_MS);
    const left = windowEnd - deps.now();
    if (left <= 0) return keyRefusal(err);
    try {
      material = await within(fetchOnce, left, deps.waitUntil);
    } catch (again) {
      return keyRefusal(again);
    }
  }

  let key: ParsedSigningKey;
  try {
    key = await parseSigningKey(material);
  } catch (e) {
    // a key that does not parse is final: retrying cannot help (security review L4)
    const fresh = freshSigningError(e);
    return !(fresh instanceof SignKeyError) && fresh.code === "malformed_entry" ? refused("not_signing_key") : keyRefusal(fresh);
  }
  // every way out after the parse lets go of the key at once (P7 security review L3)
  try {
    if (key.type !== facts.algorithm) return refused("algorithm_not_allowed");
    const wanted = b64urlDecode(s.publicKey);
    if (wanted === null || !sameBytes(key.publicBlob, wanted)) return refused("key_mismatch");
    if (deadline - deps.now() <= 0) return refused("unavailable");
    const data = b64urlDecode(s.data);
    if (data === null) return refused("unavailable");
    let blob: Uint8Array;
    try {
      blob = await key.sign(data);
    } catch {
      // the one-shot key throws only a fixed `unavailable`; nothing of it is read
      return refused("unavailable");
    }
    title.label = labelOf(material);
    return { status: 200, payload: { ok: true, signature: b64urlEncode(blob) }, code: "ok" };
  } finally {
    key.drop();
  }
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i]! ^ b[i]!;
  return d === 0;
}

function readyMsOf(diff: number): number {
  if (!Number.isFinite(diff)) return 0;
  return Math.min(CONNECT_READY_MS, Math.max(0, Math.round(diff)));
}

async function readiness(port: AdapterPort, limitMs: number, prime: (() => Promise<number>) | undefined): Promise<ConnectReadiness> {
  try {
    const r: unknown = await port.ready(limitMs, prime);
    return r === "warm" || r === "cold" ? r : "timeout";
  } catch {
    return "timeout";
  }
}

/** C7: only a real `VaultError("unavailable")` is retried; a timeout used its window up. */
function retriable(err: unknown): boolean {
  return err !== TIMED_OUT && isUnavailableVaultError(err);
}

function pause(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** The vault Worker's `fetch` for `POST /device/v1/sign` over its real bindings. */
export function deviceSignFetch(request: Request, env: Env, ctx: Pick<ExecutionContext, "waitUntil">): Promise<Response> {
  const deps: DeviceSignDeps = {
    env,
    config: () => loadConfig(env, ADAPTER_KINDS, CAPABILITIES_BY_KIND),
    adapterFor: adapterPort(env),
    verifier: () => env.VERIFIER,
    now: () => Date.now(),
    waitUntil: (p) => ctx.waitUntil(p),
  };
  return handleDeviceSign(request, deps).catch(() => new Response(null, { status: 404 }));
}
