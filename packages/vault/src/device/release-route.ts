// SPDX-License-Identifier: BUSL-1.1
/**
 * `POST /device/v1/release`, the vault Worker's one public route (phase 4b
 * D2, D3, D15, D27–D30, D43, D45; PROTOCOL.md §11, §13.8, §13.9; B3, B7, B9).
 *
 * In order, each refusing before the next:
 *  0. the host must be one `DEVICE_RELEASE` names, else 404 with an empty
 *     body, exactly as before phase 4b (an absent var reads `"{}"`, D45, so
 *     no host is served and every path stays 404);
 *  1. the raw path of `request.url`, byte for byte, must be
 *     `/device/v1/release`, else 404 `not_found`;
 *  2. the method `POST`, else 405; 3. no `?` in `request.url`, else 400;
 *  4. the body is read, stopping at 65 537 bytes, else 413 (whatever
 *     `Content-Length` says).
 * Then, before the verifier and with nothing marked (D27): the whole vault
 * config valid (`loadConfig`; an invalid one never loads the key), the
 * tenant's `DEVICE_SCOPES`, an adapter for every scope of the tenant (so
 * `CONNECT` and every slot token are present), and the tenant's release
 * key; any missing is `{ ok: false, code: "unavailable", retryAfterSeconds: 30 }`.
 *
 * Then the C6 "middle order" (plan §15), so junk never wakes Connect and a
 * cold start never spends a grant (N5):
 * 1. `env.VERIFIER.checkDeviceRequest`, the read-only pre-check (signature,
 *    freshness, device, policy; no nonce, no grant), with the verify's raw
 *    arguments under `VERIFY_TIMEOUT_MS`. A refusal is answered exactly as
 *    the same refusal from `verifyDeviceRelease`; a missing method, a throw,
 *    a timeout or anything but a well-formed refusal or exactly `{ ok: true }`
 *    is `unavailable`. None of them asks the Connect stub anything.
 * 2. The adapter port's `ready(limit, prime)`, once per request (one
 *    transport for every adapter), primed (R27) with `prime(scope)` of the
 *    first adapter built for the tenant's device scopes, `limit = min(CONNECT_READY_MS, REQUEST_BUDGET_MS -
 *    elapsed - VERIFY_TIMEOUT_MS - POST_READY_RESERVE_MS)`. A `"timeout"`, or
 *    a limit that is not positive, is `{ ok: false, code: "unavailable",
 *    retryAfterSeconds: 5 }` with no grant spent.
 * 3. `verifyDeviceRelease`, as below.
 * Nothing before step 1 calls the verifier or wakes the container: a request
 * refused for its host, path, method, query, size, headers or the config
 * asks neither (plan §5).
 *
 * The raw request goes to `env.VERIFIER.verifyDeviceRelease` (D3); the vault
 * parses nothing it trusts before that. The call sits in a `try` with a
 * 2000 ms limit and never leans on the method's type (D43): a missing
 * method, a throw, a hang, `undefined` or any answer that is not exactly the
 * contract's shape is `unavailable`. An `ok: true` is rebuilt member by
 * member into a fresh object (tenant equal to the host's, every id by its
 * grammar, the entries by the binding's grammars, 1 to 25 unique names). An
 * HTTP answer becomes that status and its §13.9 body; a refusal code
 * becomes `{ ok: false, code }`.
 *
 * Only after `ok: true` (P3 V5) and only through the owner's `DEVICE_SCOPES`
 * entry (D28; none: `policy`): the verified body must name the answer's
 * approval, digest and recipient key; each entry is fetched in name order
 * through the adapter port, its field picked by exact name (D29: missing
 * `not_found`; under 8 bytes `too_short`; over 32 768, a NUL or a lone
 * surrogate `policy`), sealed at once and its plaintext bytes zeroed (D30);
 * the set is signed with the tenant's release key and answered. Any failure
 * after the verify answers the first failing entry's code and releases
 * nothing (all or nothing, B3); the grant stays burned (D27). After a
 * `"cold"` ready only, a fetch failing `unavailable` is tried once more after
 * `COLD_RETRY_DELAY_MS`; both attempts and the pause share that fetch's one
 * window, and no retry starts with under `COLD_RETRY_MIN_BUDGET_MS` of the
 * budget left (C7, R7). That budget ends at the earlier of
 * `POST_VERIFY_BUDGET_MS` after the verifier answered and `REQUEST_BUDGET_MS`
 * after the handler began, so every answer comes inside the client's 10 s read.
 *
 * The vault stores nothing (B9): the only state here is the per-isolate
 * memo of the parsed `DEVICE_RELEASE` text and of loaded release keys
 * (`release-key.ts`). No
 * value, key, body, header or request text reaches a log line, an error or
 * a non-200 body (B7): the one line per answer is `vault.device-release`
 * (`audit/log-line.ts`), refs and codes only; a request that reached `ready`
 * also carries `connect` (its outcome) and `readyMs` (C13).
 */
import {
  b64urlDecode,
  b64urlEncode,
  compareUtf8,
  isApprovalId,
  isApproverRef,
  isDeviceId,
  isEnvName,
  isP256Point,
  isRefusedEnvName,
  isReleaseRef,
  isReleaseVersion,
  parseStrictJson,
  releaseInfo,
  REQUEST_MAX,
  VERIFY_DEVICE_RELEASE_CODES,
  VERIFY_DEVICE_RELEASE_HTTP,
  VERIFY_DEVICE_RELEASE_REASONS,
  type NoteEntryLabelsArgs,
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
import { usableLabel } from "../util/clean-label";
import { ownValue } from "../util/own";
import { readCappedBytes, TOO_LARGE } from "../util/read-capped";
import { C0_C1_CONTROL, hasLoneSurrogate } from "../util/text";
import { freshVaultError, isUnavailableVaultError } from "../util/vault-error";
import { TIMED_OUT, within } from "../util/within";
import { deviceReleaseByHost, deviceScopeFor, parseDeviceRelease, type DeviceReleaseRegistry } from "./config";
import { cachedReleaseKey } from "./release-key";
import { MAX_VALUES, releaseBody, sealValue, signValueSet, VALUE_MAX_BYTES, VALUE_MIN_BYTES, type SealedValue } from "./seal";

/** The one target this Worker serves (PROTOCOL.md §13.1). */
export const DEVICE_RELEASE_PATH = "/device/v1/release";
/** P3 C10 / Q32: the verifier call's limit. */
export const VERIFY_TIMEOUT_MS = 2000;
/** Q32: each adapter call's limit. */
export const ADAPTER_TIMEOUT_MS = 4000;
/**
 * D48: one budget for everything after the verifier answered (every adapter
 * call, sealing, signing), inside the client's 10 s read of the answer.
 * Each adapter call gets `min(ADAPTER_TIMEOUT_MS, remaining)`.
 */
export const POST_VERIFY_BUDGET_MS = 7000;
/**
 * One bound for the whole request, from the handler's first line: the
 * post-verify deadline is the smaller of `POST_VERIFY_BUDGET_MS` after the
 * verifier answered and this after the request arrived, so a slow cold
 * `ready` shortens what follows the verifier instead of pushing the answer
 * past the client's 10 s read (a read timeout there spends the grant with no
 * answer). Before the verifier it sizes the ready limit, and a ready that
 * answers with less left than the verify's limit plus
 * `POST_READY_RESERVE_MS` is `unavailable` with the verifier not called
 * (S2), so the grant is not spent.
 */
export const REQUEST_BUDGET_MS = 9000;
/**
 * C6: the time kept back after `ready` besides the verify's own limit, so the
 * post-verify phase starts with at least this much of `REQUEST_BUDGET_MS`.
 * The ready limit is `min(CONNECT_READY_MS, REQUEST_BUDGET_MS - elapsed -
 * VERIFY_TIMEOUT_MS - POST_READY_RESERVE_MS)`.
 */
export const POST_READY_RESERVE_MS = 500;
/** The longest `content-digest`, `signature-input` or `signature` forwarded to the verifier; longer is 400. */
// Must equal the approvals verifier's SIGNATURE_HEADER_MAX in packages/approval/src/device/http.ts.
export const SIGNATURE_HEADER_MAX = 4096;
/** The hint every `unavailable` carries unless the vault gave a better one (PROTOCOL.md §16: an integer 1..60). */
export const UNAVAILABLE_RETRY_SECONDS = 30;
/** D15: a 429 the verifier gave without a hint. */
const RATE_LIMITED_RETRY_SECONDS = 60;
const RETRY_MAX = 60;

type DeviceEnv = Pick<Env, "DEPLOYMENT_NAME" | "CONSUMERS" | "SCOPES" | "ISOLATION_POLICY" | "DEVICE_RELEASE" | "DEVICE_SCOPES">;

export interface DeviceReleaseDeps {
  /** The vars: `DEVICE_RELEASE` for the host gate, the rest for the audit line and the `config.invalid` key. */
  env: DeviceEnv;
  /** The whole checked vault config, or null (`loadConfig`). */
  config(): VaultConfig | null;
  /**
   * The adapter port (`adapterPort`, R5): called, an adapter for a scope over
   * the vault transport, or undefined when it cannot be built (no `CONNECT`,
   * no slot token, unknown kind); its `ready(limitMs)` waits for that same
   * transport (C6).
   */
  adapterFor: AdapterPort;
  /** The `VERIFIER` binding, which may lack `verifyDeviceRelease` (D43). */
  verifier(): unknown;
  /** The tenant's release-signing key from the checked config, or null (`cachedReleaseKey`). */
  releaseKey(config: VaultConfig, tenant: string): Promise<CryptoKey | null>;
  now(): number;
  /** Lets an abandoned (timed-out) call settle quietly after the answer. */
  waitUntil(p: Promise<unknown>): void;
  /** Overrides of `VERIFY_TIMEOUT_MS`, `ADAPTER_TIMEOUT_MS`, `POST_VERIFY_BUDGET_MS` and `REQUEST_BUDGET_MS` (tests). */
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

/** Every answer of the route: JSON, never stored by a cache. */
const JSON_TYPE = { "content-type": "application/json", "cache-control": "no-store" } as const;

function answerJson(payload: unknown, status = 200, extra: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(payload), { status, headers: { ...JSON_TYPE, ...extra } });
}

type Code = "no_grant" | "not_found" | "entry_inactive" | "too_short" | "unavailable" | "policy";

/** A 200 refusal (PROTOCOL.md §13.8); `unavailable` always carries a hint. */
function refusal(code: Code, retryAfterSeconds?: number): { ok: false; code: Code; retryAfterSeconds?: number } {
  if (code !== "unavailable") return { ok: false, code };
  return { ok: false, code, retryAfterSeconds: retryAfterSeconds ?? UNAVAILABLE_RETRY_SECONDS };
}

/** What `release` answers: a status, its body, the audit code and, for a release, the count of values. */
type Result = { status: number; payload: unknown; code: AuditCode; count?: number };

/** A 200 refusal as the route answers it, audited with its own code. */
function refused(code: Code, retryAfterSeconds?: number): Result {
  return { status: 200, payload: refusal(code, retryAfterSeconds), code };
}

/** The §13.9 error names by status. */
const HTTP_ERROR = { 400: "invalid_request", 401: "unauthorized", 403: "revoked", 404: "not_found", 405: "method_not_allowed", 413: "too_large", 429: "rate_limited" } as const;
type HttpStatus = keyof typeof HTTP_ERROR;
type Reason = (typeof VERIFY_DEVICE_RELEASE_REASONS)[number];

function httpBody(status: HttpStatus, reason?: Reason, retryAfterSeconds?: number): Record<string, unknown> {
  if (status === 401) return { error: HTTP_ERROR[401], reason };
  if (status === 429) return { error: HTTP_ERROR[429], retryAfterSeconds: retryAfterSeconds ?? RATE_LIMITED_RETRY_SECONDS };
  return { error: HTTP_ERROR[status] };
}

// ---------------------------------------------------------------- the request

/**
 * The raw path of an absolute URL as delivered (no normalisation, no
 * decoding), and whether a `?` appears anywhere after the origin, a
 * fragment included (D15 step 3: no `?` in `request.url`).
 */
function rawTarget(url: string): { path: string; hasQuery: boolean } | null {
  const m = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/[^/?#]*/.exec(url);
  if (m === null) return null;
  const rest = url.slice(m[0].length);
  const end = rest.search(/[?#]/);
  return { path: end === -1 ? rest : rest.slice(0, end), hasQuery: rest.includes("?") };
}

const SIGNATURE_HEADERS = ["content-digest", "signature-input", "signature"] as const;

/** The body's bytes, reading at most `REQUEST_MAX + 1`; `TOO_LARGE` past `REQUEST_MAX`; null when the stream fails. */
async function readBody(request: Request): Promise<Uint8Array | typeof TOO_LARGE | null> {
  const stream = request.body;
  if (stream === null) return new Uint8Array(0);
  // the whole call in the try: `getReader()` (a locked or disturbed body) throws before the helper's own try
  try {
    return await readCappedBytes(stream, REQUEST_MAX);
  } catch {
    return null;
  }
}

/** `CF-Connecting-IP` when it looks like one address, else `unknown` (D17). */
function clientAddressOf(request: Request): string {
  const a = request.headers.get("cf-connecting-ip");
  return a !== null && /^[0-9A-Fa-f:.]{2,45}$/.test(a) ? a : "unknown";
}

// ---------------------------------------------------------------- the verifier's answer

/** The binding's grammars (PROTOCOL.md §4.2, §6.1; contract `validateBinding`). */
const BINDING_REF = /^[A-Za-z0-9._~-]{1,128}$/;
const BINDING_VERSION = /^[A-Za-z0-9._-]{1,64}$/;
const REQUEST_DIGEST = /^[0-9a-f]{64}$/;
const ENTRY_KEYS: ReadonlySet<string> = new Set(["name", "ref", "version", "field"]);
const utf8 = new TextEncoder();

interface Entry {
  readonly name: string;
  readonly ref: string;
  readonly version?: string;
  readonly field: string;
}

interface Verified {
  readonly deviceId: string;
  readonly approvalId: string;
  readonly requestDigest: string;
  readonly recipientKey: string;
  readonly recipient: Uint8Array;
  readonly approverRef: string;
  readonly entries: readonly Entry[];
}

type Answer = { kind: "ok"; verified: Verified } | { kind: "code"; code: Code } | { kind: "http"; status: HttpStatus; reason?: Reason; retryAfterSeconds?: number } | null;

function isDecodedField(s: unknown): s is string {
  if (typeof s !== "string" || s === "." || s === ".." || hasLoneSurrogate(s) || C0_C1_CONTROL.test(s) || s.includes("/")) return false;
  const n = utf8.encode(s).length;
  return n >= 1 && n <= 128;
}

function entryOf(raw: unknown): Entry | null {
  if (!isPlainRecord(raw) || !Object.keys(raw).every((k) => ENTRY_KEYS.has(k))) return null;
  const name = ownValue(raw, "name");
  const ref = ownValue(raw, "ref");
  const field = ownValue(raw, "field");
  const hasVersion = Object.hasOwn(raw, "version");
  const version = ownValue(raw, "version");
  if (typeof name !== "string" || !isEnvName(name) || name === "PATH" || isRefusedEnvName(name)) return null;
  if (typeof ref !== "string" || !BINDING_REF.test(ref) || ref === "." || ref === "..") return null;
  if (!isDecodedField(field)) return null;
  if (hasVersion && (typeof version !== "string" || !BINDING_VERSION.test(version))) return null;
  return Object.freeze(hasVersion ? { name, ref, version: version as string, field } : { name, ref, field });
}

function verifiedOf(r: Record<string, unknown>, tenant: string): Verified | null {
  if (Object.hasOwn(r, "code") || Object.hasOwn(r, "http")) return null;
  const deviceId = ownValue(r, "deviceId");
  const approvalId = ownValue(r, "approvalId");
  const requestDigest = ownValue(r, "requestDigest");
  const recipientKey = ownValue(r, "recipientKey");
  const approverRef = ownValue(r, "approverRef");
  const rawEntries = ownValue(r, "entries");
  if (ownValue(r, "tenant") !== tenant) return null;
  if (typeof deviceId !== "string" || !isDeviceId(deviceId)) return null;
  if (typeof approvalId !== "string" || !isApprovalId(approvalId)) return null;
  if (typeof requestDigest !== "string" || !REQUEST_DIGEST.test(requestDigest)) return null;
  if (typeof recipientKey !== "string") return null;
  const recipient = b64urlDecode(recipientKey);
  if (recipient === null || !isP256Point(recipient)) return null;
  if (typeof approverRef !== "string" || !isApproverRef(approverRef)) return null;
  if (!Array.isArray(rawEntries)) return null;
  const list = Array.from(rawEntries as unknown[]);
  if (list.length === 0 || list.length > MAX_VALUES) return null;
  const entries: Entry[] = [];
  const names = new Set<string>();
  for (const raw of list) {
    const e = entryOf(raw);
    if (e === null || names.has(e.name)) return null;
    names.add(e.name);
    entries.push(e);
  }
  return Object.freeze({ deviceId, approvalId, requestDigest, recipientKey, recipient, approverRef, entries: Object.freeze(entries) });
}

const CODES: ReadonlySet<string> = new Set(VERIFY_DEVICE_RELEASE_CODES);
/** The members each of the three answer shapes may have; any other own member makes the answer malformed. */
const OK_MEMBERS: ReadonlySet<string> = new Set(["ok", "tenant", "deviceId", "approvalId", "requestDigest", "recipientKey", "approverRef", "entries"]);
const CODE_MEMBERS: ReadonlySet<string> = new Set(["ok", "code"]);
const HTTP_MEMBERS: ReadonlySet<string> = new Set(["ok", "http", "reason", "retryAfterSeconds"]);

/**
 * Whether every string-named own member of `o` (enumerable or not) is in
 * `allowed`. Symbol-keyed members are ignored and never read: Workers RPC
 * adds `Symbol.dispose` to every object it returns.
 */
function closed(o: object, allowed: ReadonlySet<string>): boolean {
  return Object.getOwnPropertyNames(o).every((k) => allowed.has(k));
}
const STATUSES: ReadonlySet<number> = new Set(VERIFY_DEVICE_RELEASE_HTTP);
const REASONS: ReadonlySet<string> = new Set(VERIFY_DEVICE_RELEASE_REASONS);

/** The verifier's answer as one of the contract's three shapes, validated into a fresh object; null for anything else. */
export function answerOf(raw: unknown, tenant: string): Answer {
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
    const out: { kind: "http"; status: HttpStatus; reason?: Reason; retryAfterSeconds?: number } = { kind: "http", status: status as HttpStatus };
    if (status === 401) out.reason = reason as Reason;
    if (retry !== undefined) out.retryAfterSeconds = Math.min(retry as number, RETRY_MAX);
    return out;
  } catch {
    return null;
  }
}

/** The pre-check's answer (C6): exactly `{ ok: true }` (own members; a symbol such as RPC's `Symbol.dispose` is ignored) is a pass, a well-formed refusal is that refusal, anything else null. */
type CheckAnswer = { kind: "pass" } | Exclude<Answer, null | { kind: "ok" }> | null;
const PASS_MEMBERS: ReadonlySet<string> = new Set(["ok"]);

export function checkAnswerOf(raw: unknown, tenant: string): CheckAnswer {
  try {
    if (!isPlainRecord(raw)) return null;
    const ok = ownValue(raw, "ok");
    if (ok === true) return closed(raw, PASS_MEMBERS) ? { kind: "pass" } : null;
    if (ok !== false) return null;
    const a = answerOf(raw, tenant);
    return a === null || a.kind === "ok" ? null : a;
  } catch {
    return null;
  }
}

/** A verifier refusal as the client gets it, from the pre-check or the full verify alike (one code path). */
function refusalAnswer(a: Exclude<Answer, null | { kind: "ok" }>): Result {
  if (a.kind === "http") return { status: a.status, payload: httpBody(a.status, a.reason, a.retryAfterSeconds), code: HTTP_ERROR[a.status] };
  return refused(a.code);
}

// ---------------------------------------------------------------- after ok: true

type Picked = { ok: true; bytes: Uint8Array } | { ok: false; code: Code; retryAfterSeconds?: number };

/** D29: the field of `material` named exactly `entry.field`, as UTF-8 bytes, or the entry's refusal. */
function pickField(material: unknown, entry: Entry, now: number): Picked {
  if (!isPlainRecord(material)) return { ok: false, code: "unavailable" };
  if (entry.version !== undefined && ownValue(material, "version") !== entry.version) return { ok: false, code: "not_found" };
  const notAfter = ownValue(material, "notAfter");
  if (notAfter !== undefined) {
    if (typeof notAfter !== "number" || !Number.isFinite(notAfter)) return { ok: false, code: "unavailable" };
    if (notAfter <= now) return { ok: false, code: "entry_inactive" };
  }
  const fields = ownValue(material, "fields");
  if (!Array.isArray(fields)) return { ok: false, code: "unavailable" };
  const matching = Array.from(fields as unknown[]).filter((f) => ownValue(f, "name") === entry.field);
  if (matching.length === 0) return { ok: false, code: "not_found" };
  if (matching.length > 1) return { ok: false, code: "unavailable" };
  const value = ownValue(matching[0], "value");
  if (typeof value !== "string") return { ok: false, code: "unavailable" };
  if (hasLoneSurrogate(value)) return { ok: false, code: "policy" };
  const bytes = utf8.encode(value);
  if (bytes.length < VALUE_MIN_BYTES) {
    bytes.fill(0);
    return { ok: false, code: "too_short" };
  }
  if (bytes.length > VALUE_MAX_BYTES || bytes.includes(0)) {
    bytes.fill(0);
    return { ok: false, code: "policy" };
  }
  return { ok: true, bytes };
}

/** An adapter error as a release refusal, through the one sanitiser (`freshVaultError`). */
function adapterRefusal(e: unknown): { ok: false; code: Code; retryAfterSeconds?: number } {
  const { code, retryAfterSeconds } = freshVaultError(e);
  if (code === "not_found") return { ok: false, code: "not_found" };
  if (code === "expired") return { ok: false, code: "entry_inactive" };
  if (code === "throttled" && retryAfterSeconds !== undefined && retryAfterSeconds >= 1) {
    return { ok: false, code: "unavailable", retryAfterSeconds: Math.min(retryAfterSeconds, RETRY_MAX) };
  }
  return { ok: false, code: "unavailable" };
}

/** An adapter error as the route answers it (`adapterRefusal`). */
function refuseFor(e: unknown): Result {
  const r = adapterRefusal(e);
  return refused(r.code, r.retryAfterSeconds);
}

/** Whether the verified request body names exactly the answer's approval, digest and recipient key. */
function bodyMatches(body: Uint8Array, v: Verified): boolean {
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(body);
  } catch {
    return false;
  }
  const parsed = parseStrictJson(text);
  if (!parsed.ok || !isPlainRecord(parsed.value)) return false;
  const o = parsed.value;
  if (Object.keys(o).length !== 3) return false;
  return ownValue(o, "approvalId") === v.approvalId && ownValue(o, "requestDigest") === v.requestDigest && ownValue(o, "recipientKey") === v.recipientKey;
}

// ---------------------------------------------------------------- the handler

/** Serves `request` on the vault Worker's default `fetch`. Never throws. */
export async function handleDeviceRelease(request: Request, deps: DeviceReleaseDeps): Promise<Response> {
  // the whole-request bound starts here, before anything is read
  const requestStarted = deps.now();
  let url: URL;
  try {
    url = new URL(request.url);
  } catch {
    return new Response(null, { status: 404 });
  }
  const hosts = servedHosts(deps.env.DEVICE_RELEASE);
  const served = hosts === null ? null : deviceReleaseByHost(hosts, url.host);
  // 0. a host no DEVICE_RELEASE entry names: as before phase 4b (V9)
  if (served === null) return new Response(null, { status: 404 });
  const target = rawTarget(request.url);
  // 1. the exact target
  if (target === null || target.path !== DEVICE_RELEASE_PATH) return answerJson(httpBody(404), 404);

  const started = deps.now();
  const line: AuditEntry = { event: "vault.device-release", tenant: served.tenant };
  const audit = async (code: AuditCode, extra: Partial<AuditEntry> = {}): Promise<void> => {
    Object.assign(line, extra, { code, ms: deps.now() - started });
    await auditLine(deps.env, line).catch(() => undefined);
  };

  // 2. method, 3. query, 4. size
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
  // the three signature headers go to the verifier as they are: bounded first
  for (const name of SIGNATURE_HEADERS) {
    const value = request.headers.get(name);
    if (value !== null && value.length > SIGNATURE_HEADER_MAX) {
      await audit("invalid_request");
      return answerJson(httpBody(400), 400);
    }
  }

  let result: Result;
  try {
    result = await release(request, url.host, served.tenant, body, deps, line, requestStarted);
  } catch {
    result = refused("unavailable");
  }
  await audit(result.code, result.count === undefined ? {} : { count: result.count });
  return answerJson(result.payload, result.status);
}

/** An adapter for one of the tenant's device scopes, with the scope it serves. */
type ScopedAdapter = { scope: VaultScope; adapter: ServingAdapter };

/** What the pre-verifier checks give `release`: the tenant's adapters by approver and its release key, or the refusal. */
type Resolved = { kind: "resolved"; adapters: ReadonlyMap<string, ScopedAdapter>; key: CryptoKey } | { kind: "refused"; result: Result };

async function release(
  request: Request,
  host: string,
  tenant: string,
  body: Uint8Array,
  deps: DeviceReleaseDeps,
  line: AuditEntry,
  requestStarted: number,
): Promise<Result> {
  // Before the verifier: nothing is marked if any of this is missing (D27).
  const resolved = await resolveTenant(host, tenant, deps);
  if (resolved.kind === "refused") return resolved.result;
  const { adapters, key } = resolved;

  // The verifier (D3, D43): raw parts only, in a fresh object.
  // A header the request lacked is left out; the query is "" (a `?` was refused above).
  const contentDigest = request.headers.get("content-digest");
  const signatureInput = request.headers.get("signature-input");
  const signature = request.headers.get("signature");
  const forwarded: VerifyDeviceReleaseArgs = {
    host,
    method: "POST",
    rawPath: DEVICE_RELEASE_PATH,
    query: "",
    ...(contentDigest === null ? {} : { contentDigest }),
    ...(signatureInput === null ? {} : { signatureInput }),
    ...(signature === null ? {} : { signature }),
    body: b64urlEncode(body),
    clientAddress: clientAddressOf(request),
  };

  const verifier = deps.verifier();
  const verifyMs = deps.timeouts?.verifyMs ?? VERIFY_TIMEOUT_MS;

  // C6 middle order, 1: the read-only pre-check (signature, freshness, device, policy; no nonce, no grant).
  // A refusal is answered as the full verify's would be; a missing method, a throw, a timeout or junk is
  // unavailable. Either way the Connect stub is never asked (N5).
  let checked: unknown;
  try {
    checked = await within(() => (verifier as { checkDeviceRequest(a: VerifyDeviceReleaseArgs): unknown }).checkDeviceRequest({ ...forwarded }), verifyMs, deps.waitUntil);
  } catch {
    return refused("unavailable");
  }
  const pre = checkAnswerOf(checked, tenant);
  if (pre === null) return refused("unavailable");
  if (pre.kind !== "pass") return refusalAnswer(pre);

  // 2: wait for Connect once, inside what the 9 s leave after the verify and a reserve; a timeout spends no grant.
  const requestMs = deps.timeouts?.requestMs ?? REQUEST_BUDGET_MS;
  const readyStarted = deps.now();
  const limit = Math.min(CONNECT_READY_MS, Math.floor(requestMs - (readyStarted - requestStarted) - verifyMs - POST_READY_RESERVE_MS));
  // R27: primed by the first adapter built for the tenant's scopes (every slot of one Connect server starts the same sync)
  const first = adapters.values().next().value;
  const prime = first === undefined ? undefined : (): Promise<number> => first.adapter.prime(first.scope);
  const connect = limit > 0 ? await readiness(deps.adapterFor, limit, prime) : "timeout";
  line.connect = connect;
  line.readyMs = readyMsOf(deps.now() - readyStarted);
  if (connect === "timeout") return refused("unavailable", CONNECT_READY_RETRY_AFTER_S);
  // S2: the ready may have answered late; if what is left of the request budget cannot hold the verify's
  // limit and the reserve, answer before the verify, so the grant stays unspent (fails closed on a bad clock)
  if (!(requestStarted + requestMs - deps.now() >= verifyMs + POST_READY_RESERVE_MS)) return refused("unavailable", CONNECT_READY_RETRY_AFTER_S);

  // 3: the full verify, unchanged: it records the nonce and consumes the grant.
  let raw: unknown;
  try {
    raw = await within(() => (verifier as { verifyDeviceRelease(a: VerifyDeviceReleaseArgs): unknown }).verifyDeviceRelease(forwarded), verifyMs, deps.waitUntil);
  } catch {
    return refused("unavailable");
  }
  // D48: one budget from the moment the verifier answered, and never past the whole-request bound
  const deadline = Math.min(deps.now() + (deps.timeouts?.postVerifyMs ?? POST_VERIFY_BUDGET_MS), requestStarted + requestMs);
  const answer = answerOf(raw, tenant);
  if (answer === null) return refused("unavailable");
  if (answer.kind !== "ok") return refusalAnswer(answer);

  // ok: true. The grant is marked from here on (D27): every refusal below leaves it burned.
  const v = answer.verified;
  line.deviceId = v.deviceId;
  line.approvalId = v.approvalId;

  if (!bodyMatches(body, v)) return refused("unavailable");
  const owner = adapters.get(v.approverRef);
  if (owner === undefined) return refused("policy");
  const labels = new Map<string, string>();
  const result = await fetchAndSeal(v, owner, key, connect, deadline, deps, labels);
  // only a built 200 release reports labels, after it is built and without awaiting (card B)
  if (result.status === 200 && result.code === "ok") noteLabels(verifier, tenant, v, labels, deps);
  return result;
}

/**
 * Approval redesign card B: hands the released entries' cleaned labels to
 * `noteEntryLabels` through `waitUntil`, never awaited, under the verify's
 * limit. Display-only. A verifier without the method, a throw, a rejection,
 * a hang or any answer changes nothing and is never logged; no value, field
 * or body text is in the call. Nothing is sent when no entry has a label.
 */
function noteLabels(verifier: unknown, tenant: string, v: Verified, labels: ReadonlyMap<string, string>, deps: DeviceReleaseDeps): void {
  if (labels.size === 0) return;
  try {
    const note = (verifier as { noteEntryLabels?: unknown } | null | undefined)?.noteEntryLabels;
    if (typeof note !== "function") return;
    const args: NoteEntryLabelsArgs = { tenant, deviceId: v.deviceId, approvalId: v.approvalId, labels: [...labels].map(([ref, label]) => ({ ref, label })) };
    const verifyMs = deps.timeouts?.verifyMs ?? VERIFY_TIMEOUT_MS;
    // called as a method, like checkDeviceRequest: on a Workers RPC stub `note.call` would be a remote
    // path of its own (a DataCloneError), and every stub property is a function, so a build without the
    // method shows up here as a rejection, swallowed below
    deps.waitUntil(within(() => (verifier as { noteEntryLabels(a: NoteEntryLabelsArgs): unknown }).noteEntryLabels(args), verifyMs, deps.waitUntil).catch(() => undefined));
  } catch {
    // the release is already built: nothing here may change it
  }
}

/** `material`'s own string `label`, cleaned, or null when it has none or it shows nothing once cleaned (`usableLabel`). */
function labelOf(material: unknown): string | null {
  try {
    const raw = ownValue(material, "label");
    if (typeof raw !== "string") return null;
    return usableLabel(raw);
  } catch {
    // a label never decides a release
    return null;
  }
}

/**
 * The pre-verifier checks of `release`, in order: the whole config
 * (`configOrReport`, first), the tenant's `DEVICE_RELEASE` entry for this
 * host, a non-empty `DEVICE_SCOPES` entry, an adapter for every scope, and
 * last the tenant's release key. Calls neither the verifier nor `ready`.
 */
async function resolveTenant(host: string, tenant: string, deps: DeviceReleaseDeps): Promise<Resolved> {
  const refuse = (): Resolved => ({ kind: "refused", result: refused("unavailable") });
  const config = await configOrReport(
    () => deps.config(),
    () => [deps.env.CONSUMERS, deps.env.SCOPES, deps.env.ISOLATION_POLICY, deps.env.DEVICE_RELEASE ?? null, deps.env.DEVICE_SCOPES ?? null],
    reportedInvalid,
    deps.env,
  );
  if (config === null) return refuse();
  const entry = config.deviceRelease.get(tenant);
  if (entry === undefined || entry.host !== host) return refuse();
  const scopes = config.deviceScopes.get(tenant);
  if (scopes === undefined || scopes.size === 0) return refuse();
  const adapters = new Map<string, ScopedAdapter>();
  for (const approverRef of scopes.keys()) {
    const resolved = deviceScopeFor(config.deviceScopes, tenant, approverRef);
    if (resolved === null) return refuse();
    let adapter: ServingAdapter | undefined;
    try {
      adapter = deps.adapterFor(resolved.kind, resolved.scope);
    } catch {
      adapter = undefined;
    }
    if (adapter === undefined) return refuse();
    adapters.set(approverRef, { scope: resolved.scope, adapter });
  }
  const key = await deps.releaseKey(config, tenant);
  if (key === null) return refuse();
  return { kind: "resolved", adapters, key };
}

/**
 * After `ok: true` and the body check: each distinct (ref, version) of the
 * verified entries fetched once through `owner` inside `deadline` (D48, with
 * C7's one cold retry), each field picked and sealed at once, and the set
 * signed with `key`; the first failure is the answer and nothing is released.
 * Each distinct ref's cleaned label is put in `labels` as it is fetched; the
 * caller reads it only after an `ok` answer (card B).
 */
async function fetchAndSeal(
  v: Verified,
  owner: ScopedAdapter,
  key: CryptoKey,
  connect: ConnectReadiness,
  deadline: number,
  deps: DeviceReleaseDeps,
  labels: Map<string, string>,
): Promise<Result> {
  const info = releaseInfo(v.deviceId, v.approvalId, v.requestDigest);
  const adapterMs = deps.timeouts?.adapterMs ?? ADAPTER_TIMEOUT_MS;

  // D48: each distinct (ref, version) is fetched once, groups in the name order of their first entry,
  // and every field of a group is picked from that one material (one version of the item).
  const groups = new Map<string, Entry[]>();
  for (const e of [...v.entries].sort((a, b) => compareUtf8(a.name, b.name))) {
    const k = JSON.stringify([e.ref, e.version ?? null]);
    const g = groups.get(k);
    if (g === undefined) groups.set(k, [e]);
    else g.push(e);
  }

  const sealed: SealedValue[] = [];
  for (const group of groups.values()) {
    const { ref, version } = group[0]!;
    // the vault contract's grammar: a ref or version no adapter could serve is not there
    if (!isReleaseRef(ref) || (version !== undefined && !isReleaseVersion(version))) return refused("not_found");
    const remaining = deadline - deps.now();
    if (remaining <= 0) return refused("unavailable");
    // one window for the attempt, and after a cold ready for the pause and the one retry too (C7, R7)
    const windowEnd = deps.now() + Math.min(adapterMs, remaining);
    const fetchOnce = () => owner.adapter.fetchEntry(owner.scope, ref, version === undefined ? {} : { version });
    let material: unknown;
    try {
      material = await within(fetchOnce, windowEnd - deps.now(), deps.waitUntil);
    } catch (err) {
      if (!(connect === "cold" && retriable(err) && deadline - deps.now() >= COLD_RETRY_MIN_BUDGET_MS && windowEnd - deps.now() > COLD_RETRY_DELAY_MS)) {
        return refuseFor(err);
      }
      await pause(COLD_RETRY_DELAY_MS);
      const left = windowEnd - deps.now();
      // the window ran out while pausing: no retry is started
      if (left <= 0) {
        return refuseFor(err);
      }
      try {
        material = await within(fetchOnce, left, deps.waitUntil);
      } catch (again) {
        return refuseFor(again);
      }
    }
    for (const e of group) {
      const picked = pickField(material, e, deps.now());
      if (!picked.ok) return refused(picked.code, picked.retryAfterSeconds);
      // sealed at once; sealValue zeroes the bytes whatever happens
      sealed.push(await sealValue(v.recipient, info, e, picked.bytes));
    }
    // the first label read for each distinct ref, into `labels` (card B); never a value
    if (!labels.has(ref)) {
      const label = labelOf(material);
      if (label !== null) labels.set(ref, label);
    }
    material = undefined;
  }
  if (deadline - deps.now() <= 0) return refused("unavailable");
  const serverSignature = await signValueSet(key, info, sealed);
  return { status: 200, payload: releaseBody(sealed, serverSignature), code: "ok", count: sealed.length };
}

/** N2: the ready wait for the audit line, a whole number of ms in 0..CONNECT_READY_MS; a difference that is not finite is 0. */
function readyMsOf(diff: number): number {
  if (!Number.isFinite(diff)) return 0;
  return Math.min(CONNECT_READY_MS, Math.max(0, Math.round(diff)));
}

/** The port's readiness within `limitMs`; a port that throws, rejects or answers anything else is `"timeout"` (fail closed). */
async function readiness(port: AdapterPort, limitMs: number, prime: (() => Promise<number>) | undefined): Promise<ConnectReadiness> {
  try {
    const r: unknown = await port.ready(limitMs, prime);
    return r === "warm" || r === "cold" ? r : "timeout";
  } catch {
    return "timeout";
  }
}

/**
 * C7 (S1): only an adapter call that failed with a real `VaultError` whose
 * own data property `code` is `"unavailable"` is retried. A timeout used its
 * window up; a plain throw, a look-alike, an inherited or accessor `code`,
 * and every other code are final. (The consumer path's predicate,
 * `isUnavailableVaultError` in `util/vault-error.ts`, with `within`'s
 * timeout marker kept out here.)
 */
function retriable(err: unknown): boolean {
  return err !== TIMED_OUT && isUnavailableVaultError(err);
}

/** The pause before C7's retry; always awaited, so its timer never outlives the request. */
function pause(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** The default `fetch` of the vault Worker over its real bindings. */
export function deviceReleaseFetch(request: Request, env: Env, ctx: Pick<ExecutionContext, "waitUntil">): Promise<Response> {
  const deps: DeviceReleaseDeps = {
    env,
    config: () => loadConfig(env, ADAPTER_KINDS, CAPABILITIES_BY_KIND),
    adapterFor: adapterPort(env),
    verifier: () => env.VERIFIER,
    releaseKey: (config, tenant) => cachedReleaseKey(env, config, tenant),
    now: () => Date.now(),
    waitUntil: (p) => ctx.waitUntil(p),
  };
  return handleDeviceRelease(request, deps).catch(() => new Response(null, { status: 404 }));
}
