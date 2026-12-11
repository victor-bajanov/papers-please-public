// SPDX-License-Identifier: Apache-2.0
/**
 * The RFC 9421 request profile of clients/pp/PROTOCOL.md §9 and its one
 * server verifier (phase 4b plan D5, D14, B4). The port of
 * `crates/pp-sign/src/request.rs`; vectors: signature.json, wire/*.json.
 *
 * `verifyDeviceRequest` runs the §13.1 target check (step 0) and then §9.3
 * steps 1 to 8 in exactly the client verifier's order; the first failure is
 * the result. Step 9 (the nonce) is the caller's, recorded only after this
 * verifier accepted and inside the transaction it authorises (D16).
 *
 * The verifier never throws and never puts request text, a key or a
 * signature into its result: a refusal is `{ ok: false, error, step }` and
 * nothing else. `@authority` is always the configured authority passed in
 * (D14), never a value read from the request; a configured authority that is
 * not canonical refuses every request that reaches it (`bad_signature`, at
 * the client verifier's position, right after step 3). Signatures are
 * checked by WebCrypto; low-S is checked with BigInt, because WebCrypto
 * accepts both forms. WebCrypto and BigInt only; no dependency.
 */
import { b64Decode, b64Encode, sha256, utf8 } from "./bytes.js";
import { deviceIdOf } from "./device-id.js";
import { P256_ORDER, isP256Point, toBigInt } from "./point.js";
import { isDeviceTarget } from "./wire.js";

/** `|now − created|` may be at most this many seconds (§9.3 step 5). */
export const SIGNATURE_WINDOW_SECONDS = 60;

/** The §9.3 errors of steps 1 to 8, in check order (step 9, `replayed_nonce`, is the caller's). */
export const DEVICE_REQUEST_ERRORS = Object.freeze([
  "method_not_allowed",
  "query_not_allowed",
  "missing_header",
  "bad_signature_input",
  "stale",
  "unknown_key",
  "bad_content_digest",
  "bad_signature",
] as const);

/** A §9.3 error, or `not_found` for a target outside the seven (§13.1, step 0). */
export type DeviceRequestError = (typeof DEVICE_REQUEST_ERRORS)[number] | "not_found";

/** A verification step: 0 is the §13.1 target check, 1 to 8 are §9.3. */
type DeviceRequestStep = 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8;

/** The step that produces each error (`not_found` is step 0). */
const STEP: Readonly<Record<DeviceRequestError, DeviceRequestStep>> = Object.freeze({
  not_found: 0,
  method_not_allowed: 1,
  query_not_allowed: 2,
  missing_header: 3,
  bad_signature_input: 4,
  stale: 5,
  unknown_key: 6,
  bad_content_digest: 7,
  bad_signature: 8,
});

/** What the verifier reads headers through: the platform's `Headers` fits (repeated lines joined with ", "). */
export interface DeviceRequestHeaders {
  get(name: string): string | null;
}

export interface VerifyDeviceRequestArgs {
  /** The configured authority (the tenant's `TENANTS` host, D14): lower-case host, `:port` unless 443. Never `Host`. */
  authority: string;
  method: string;
  /** The raw request target without the query, byte for byte. */
  rawPath: string;
  /** The query string; `null` when the target has no `?` at all (`""` for a bare `?`). */
  query: string | null;
  headers: DeviceRequestHeaders;
  /** The exact body bytes received. */
  body: Uint8Array | ArrayBuffer;
  /** Integer Unix seconds. */
  now: number;
  /**
   * The 65-byte point for `keyid` (enrolled; for `enrol`, the body's `publicKey`), or null.
   * A throw is reported as `unknown_key`, indistinguishable from "not enrolled": a caller whose
   * lookup can fail transiently must catch that failure itself and answer `unavailable`
   * whatever this verifier returns (P4B-10 does this).
   */
  lookupKey: (keyid: string) => Promise<Uint8Array | null>;
}

export type VerifyDeviceRequestResult =
  | { ok: true; keyid: string; nonce: string; created: number }
  | { ok: false; error: DeviceRequestError; step: DeviceRequestStep };

const COMPONENTS = '("@method" "@authority" "@path" "content-digest")';
const ALG = "ecdsa-p256-sha256";
const TAG = "papers-please-device-v1";

/** §9.3 step 4, exactly. */
const SIGNATURE_INPUT =
  /^pp=\("@method" "@authority" "@path" "content-digest"\);created=(0|[1-9][0-9]{0,14});nonce="([A-Za-z0-9_-]{21}[AQgw])";keyid="(ppd_[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048])";alg="ecdsa-p256-sha256";tag="papers-please-device-v1"$/;
/** §9.3 step 8: canonical standard base64 of exactly 64 bytes. */
const SIGNATURE = /^pp=:([A-Za-z0-9+/]{85}[AQgw]==):$/;

const HALF_ORDER = (P256_ORDER - 1n) / 2n;

/** `sha-256=:<base64(SHA-256(body))>:` (RFC 9530) over the exact bytes. */
export async function contentDigestOf(body: Uint8Array): Promise<string> {
  return `sha-256=:${b64Encode(await sha256(body))}:`;
}

/** The `Signature-Input` value after `pp=` (§9.1). */
export function signatureParams(created: number, nonce: string, keyid: string): string {
  return `${COMPONENTS};created=${created};nonce="${nonce}";keyid="${keyid}";alg="${ALG}";tag="${TAG}"`;
}

/** The RFC 9421 §2.5 signature base of §9.2: five lines joined by LF, no trailing LF. */
export function signatureBase(method: string, authority: string, path: string, contentDigest: string, params: string): string {
  return `"@method": ${method}\n"@authority": ${authority}\n"@path": ${path}\n"content-digest": ${contentDigest}\n"@signature-params": ${params}`;
}

const DNS_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const PORT = /^[1-9][0-9]{0,4}$/;

/**
 * Whether `a` is a canonical `@authority` (§9.2): a lower-case DNS name
 * (labels of 1–63 `[a-z0-9-]`, not starting or ending with `-`, no empty
 * label, no trailing dot, at most 253 characters; dotted IPv4 fits) with an
 * optional port of 1–65535 without leading zeros, never 443 or 80. Stricter
 * than the client in one way: a bracketed IPv6 literal is refused (a tenant
 * host is a DNS name). This is PROTOCOL §9.2's form, which allows a port
 * (the http test origin is `127.0.0.1:8787`); D14's stricter rule for a
 * configured tenant host (no port) is the caller's.
 */
export function isCanonicalAuthority(a: unknown): a is string {
  if (typeof a !== "string") return false;
  const colon = a.indexOf(":");
  const host = colon < 0 ? a : a.slice(0, colon);
  const port = colon < 0 ? null : a.slice(colon + 1);
  if (host.length === 0 || host.length > 253) return false;
  for (const label of host.split(".")) if (!DNS_LABEL.test(label)) return false;
  if (port !== null) {
    if (!PORT.test(port)) return false;
    const n = Number(port);
    if (n > 65535 || n === 443 || n === 80) return false;
  }
  return true;
}

function refuse(error: DeviceRequestError): VerifyDeviceRequestResult {
  return { ok: false, error, step: STEP[error] };
}

/** One header, read once; anything but a string (a throw included) is absent. */
function readHeader(headers: DeviceRequestHeaders, name: string): string | null {
  try {
    const v = headers.get(name);
    return typeof v === "string" ? v : null;
  } catch {
    return null;
  }
}

/** A private copy of the body bytes, or null for anything else. */
function bodyBytes(body: unknown): Uint8Array | null {
  if (body instanceof Uint8Array) return new Uint8Array(body);
  if (body instanceof ArrayBuffer) return new Uint8Array(body.slice(0));
  return null;
}

/** The enrolled point for `keyid`, only if it is a valid point that hashes to `keyid` (Q4). */
async function resolveKey(lookupKey: unknown, keyid: string): Promise<Uint8Array | null> {
  try {
    if (typeof lookupKey !== "function") return null;
    const found: unknown = await lookupKey(keyid);
    if (!(found instanceof Uint8Array)) return null;
    const point = new Uint8Array(found);
    if (!isP256Point(point)) return null;
    return (await deviceIdOf(point)) === keyid ? point : null;
  } catch {
    return null;
  }
}

/** Step 8 after the shape check: range, low-S, then ECDSA over the rebuilt base. */
async function signatureVerifies(point: Uint8Array, sigText: string, base: string): Promise<boolean> {
  try {
    const m = SIGNATURE.exec(sigText);
    if (m === null) return false;
    const raw = b64Decode(m[1]!);
    if (raw === null || raw.length !== 64) return false;
    const r = toBigInt(raw.subarray(0, 32));
    const s = toBigInt(raw.subarray(32, 64));
    if (r <= 0n || r >= P256_ORDER || s <= 0n || s > HALF_ORDER) return false;
    const key = await crypto.subtle.importKey("raw", new Uint8Array(point), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    return (await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, new Uint8Array(raw), new Uint8Array(utf8(base)))) === true;
  } catch {
    return false;
  }
}

async function verify(args: VerifyDeviceRequestArgs): Promise<VerifyDeviceRequestResult> {
  // Every member is read exactly once, here, and only the locals are used after.
  const { authority, method, rawPath, query, headers, body, now, lookupKey } = args;

  // 0. Exact target (§13.1): anything else is 404 before verification.
  if (!isDeviceTarget(rawPath)) return refuse("not_found");
  // 1, 2.
  if (method !== "POST") return refuse("method_not_allowed");
  if (query !== null) return refuse("query_not_allowed");
  // 3.
  const h: DeviceRequestHeaders | null = headers !== null && typeof headers === "object" ? headers : null;
  const digestHeader = h === null ? null : readHeader(h, "content-digest");
  const inputHeader = h === null ? null : readHeader(h, "signature-input");
  const sigHeader = h === null ? null : readHeader(h, "signature");
  if (digestHeader === null || inputHeader === null || sigHeader === null) return refuse("missing_header");
  // The configured authority must be canonical (§9.2): a misconfiguration fails closed here.
  if (!isCanonicalAuthority(authority)) return refuse("bad_signature");
  // 4.
  const parsed = SIGNATURE_INPUT.exec(inputHeader);
  if (parsed === null) return refuse("bad_signature_input");
  const params = inputHeader.slice("pp=".length);
  const created = Number(parsed[1]);
  const nonce = parsed[2]!;
  const keyid = parsed[3]!;
  // 5.
  if (typeof now !== "number" || !Number.isSafeInteger(now) || now < 0 || Math.abs(now - created) > SIGNATURE_WINDOW_SECONDS) {
    return refuse("stale");
  }
  // 6.
  const point = await resolveKey(lookupKey, keyid);
  if (point === null) return refuse("unknown_key");
  // 7.
  const bytes = bodyBytes(body);
  if (bytes === null || digestHeader !== (await contentDigestOf(bytes))) return refuse("bad_content_digest");
  // 8.
  const base = signatureBase("POST", authority, rawPath, digestHeader, params);
  if (!(await signatureVerifies(point, sigHeader, base))) return refuse("bad_signature");
  return { ok: true, keyid, nonce, created };
}

/**
 * Verifies one received device request (§9.3 steps 1–8, after the §13.1
 * target check). Never throws: an unexpected failure anywhere is
 * `bad_signature`, never an acceptance.
 */
export async function verifyDeviceRequest(args: VerifyDeviceRequestArgs): Promise<VerifyDeviceRequestResult> {
  try {
    return await verify(args);
  } catch {
    return refuse("bad_signature");
  }
}
