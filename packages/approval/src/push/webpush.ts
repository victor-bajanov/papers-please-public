// SPDX-License-Identifier: BUSL-1.1
/**
 * Web Push sender for Workers (§5.6, Q20): RFC 8291 message encryption
 * (aes128gcm, one RFC 8188 record) and RFC 8292 VAPID (ES256 JWT), WebCrypto
 * and `fetch` only. Lifted from spikes/webpush/src/webpush.ts (which
 * reproduces the RFC 8291 vector byte for byte) with the phase 1 changes:
 * a fourth outcome `config`, a bounded and cleaned push-service `reason`, a
 * 1500 ms timeout, a full-JWK VAPID import that refuses a mismatched key, and
 * a notifier that builds its own fixed payload from the tenant host.
 *
 * G8: a payload is one of the fixed JSON documents of `PUSH_PAYLOAD_KINDS`
 * (a closed list) whose only variable part is the approval id (checked to be
 * an id) on the tenant's own origin.
 * Every malformed input is refused with `invalid_request` (§6 "Errors").
 */
import { cleanDialogText } from "../util/clean-text";
import { pushEndpoint } from "./hosts";
import { b64url, b64urlDecode, concatBytes, constantTimeEqual, utf8, utf8Decode } from "../util/bytes";
import { refusal } from "../util/errors";
import { isId } from "../util/ids";
import { isRecord } from "../util/record";
import { readCapped } from "../util/stream";
import { isTenantHost } from "../config/tenants";

type Bytes = Uint8Array<ArrayBuffer>;

const MAX_BODY = 4096; // RFC 8030 §7.2: push services must accept at least 4096 octets of body
const RECORD_SIZE = 4096;
const HEADER_LEN = 16 + 4 + 1 + 65;
const TAG_LEN = 16;

/** Per-request timeout of a push (Q20): a timeout is `retry`. */
export const PUSH_TIMEOUT_MS = 1500;
/** Every payload is padded to this record length, so approval and recovery pushes are the same size. */
export const PUSH_PAD = 512;
/** Longest push-service `reason` kept, in code points. */
export const REASON_MAX = 64;
/** Most bytes of an error response body read when looking for `reason`. */
const REASON_BODY_MAX = 1024;

async function hkdf(salt: Uint8Array, ikm: Uint8Array, info: Uint8Array, bytes: number): Promise<Bytes> {
  const key = await crypto.subtle.importKey("raw", ikm as Bytes, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: salt as Bytes, info: info as Bytes }, key, bytes * 8);
  return new Uint8Array(bits);
}

export interface SenderKeys {
  /** 65-octet uncompressed P-256 point. */
  publicRaw: Uint8Array;
  /** ECDH private key. */
  privateKey: CryptoKey;
}

async function ephemeralKeys(): Promise<SenderKeys> {
  const kp = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"])) as CryptoKeyPair;
  const publicRaw = new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
  return { publicRaw, privateKey: kp.privateKey };
}

/**
 * RFC 8291 §3-4: encrypt one push message as a single aes128gcm record.
 * `salt` and `senderKeys` are injectable for the RFC test vector only; in
 * production both are fresh per message (RFC 8291 §3.1), and the
 * key-exchange key is never the VAPID key (RFC 8292 §3.2).
 * `padTo` fixes the padded record length (plaintext + delimiter + zeros).
 */
export async function encryptPayload(p: {
  plaintext: Uint8Array;
  uaPublic: Uint8Array;
  authSecret: Uint8Array;
  salt?: Uint8Array;
  senderKeys?: SenderKeys;
  padTo?: number;
}): Promise<Bytes> {
  const recordLen = Math.max(p.plaintext.length + 1, p.padTo ?? 0);
  if (HEADER_LEN + recordLen + TAG_LEN > MAX_BODY) throw refusal("invalid_request");
  if (p.uaPublic.length !== 65 || p.uaPublic[0] !== 0x04 || p.authSecret.length !== 16) throw refusal("invalid_request");
  const salt = p.salt ?? crypto.getRandomValues(new Uint8Array(16));
  const sender = p.senderKeys ?? (await ephemeralKeys());

  let uaKey: CryptoKey;
  try {
    uaKey = await crypto.subtle.importKey("raw", p.uaPublic as Bytes, { name: "ECDH", namedCurve: "P-256" }, false, []);
  } catch {
    throw refusal("invalid_request"); // not a point on the curve
  }
  const ecdhSecret = new Uint8Array(
    await crypto.subtle.deriveBits(
      // workers-types names this member `$public`; the runtime takes `public` (WebCrypto spec).
      { name: "ECDH", public: uaKey } as unknown as SubtleCryptoDeriveKeyAlgorithm,
      sender.privateKey,
      256,
    ),
  );
  const keyInfo = concatBytes(utf8("WebPush: info\0"), p.uaPublic, sender.publicRaw);
  const ikm = await hkdf(p.authSecret, ecdhSecret, keyInfo, 32);
  const cek = await hkdf(salt, ikm, utf8("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hkdf(salt, ikm, utf8("Content-Encoding: nonce\0"), 12);

  const record = new Uint8Array(recordLen);
  record.set(p.plaintext);
  record[p.plaintext.length] = 0x02; // last-record delimiter, then zero padding
  const aes = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, aes, record));

  const header = new Uint8Array(HEADER_LEN);
  header.set(salt, 0);
  new DataView(header.buffer).setUint32(16, RECORD_SIZE);
  header[20] = 65;
  header.set(sender.publicRaw, 21);
  return concatBytes(header, ct);
}

// ---------------- VAPID (RFC 8292) ----------------

export interface VapidKeys {
  /** 65-octet uncompressed P-256 point. */
  publicRaw: Bytes;
  /** The same point, base64url (the `k=` of the Authorization header). */
  publicKey: string;
  /** ECDSA P-256, sign only, not extractable. */
  privateKey: CryptoKey;
}

const PLACEHOLDER = /^PASTE_/;

function decodeOrNull(s: unknown): Bytes | null {
  if (typeof s !== "string") return null;
  try {
    return b64urlDecode(s);
  } catch {
    return null;
  }
}

/**
 * Imports the VAPID key pair from `VAPID_PRIVATE_KEY` (the full P-256 private
 * JWK as JSON: `kty, crv, x, y, d`) and `VAPID_PUBLIC_KEY` (base64url raw
 * point). Refuses (`invalid_request`) a placeholder, anything that is not an
 * EC P-256 private JWK, a JWK whose `x,y` differ from the public key, and a
 * `d` that does not belong to that point (a sign/verify self-test).
 */
export async function importVapidJwk(jwkJson: string, publicB64: string): Promise<VapidKeys> {
  if (typeof jwkJson !== "string" || typeof publicB64 !== "string") throw refusal("invalid_request");
  if (PLACEHOLDER.test(jwkJson) || PLACEHOLDER.test(publicB64)) throw refusal("invalid_request");
  const publicRaw = decodeOrNull(publicB64);
  if (publicRaw === null || publicRaw.length !== 65 || publicRaw[0] !== 0x04) throw refusal("invalid_request");
  let jwk: unknown;
  try {
    jwk = JSON.parse(jwkJson);
  } catch {
    throw refusal("invalid_request");
  }
  if (!isRecord(jwk) || jwk.kty !== "EC" || jwk.crv !== "P-256") throw refusal("invalid_request");
  const x = decodeOrNull(jwk.x);
  const y = decodeOrNull(jwk.y);
  const d = decodeOrNull(jwk.d);
  if (x === null || y === null || d === null || x.length !== 32 || y.length !== 32 || d.length !== 32) {
    throw refusal("invalid_request");
  }
  if (!constantTimeEqual(concatBytes(Uint8Array.of(0x04), x, y), publicRaw)) throw refusal("invalid_request");
  let privateKey: CryptoKey;
  let verifyKey: CryptoKey;
  try {
    // Only the five members are passed: no `key_ops`, `alg` or `ext` from the secret can change usage.
    privateKey = await crypto.subtle.importKey(
      "jwk",
      { kty: "EC", crv: "P-256", x: b64url(x), y: b64url(y), d: b64url(d) },
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign"],
    );
    verifyKey = await crypto.subtle.importKey("raw", publicRaw, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  } catch {
    throw refusal("invalid_request");
  }
  const probe = utf8("papers-please vapid self-test");
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, probe);
  if (!(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, verifyKey, sig, probe))) throw refusal("invalid_request");
  return { publicRaw, publicKey: b64url(publicRaw), privateKey };
}

const DEFAULT_JWT_TTL = 12 * 3600;

/** Whether `s` is an acceptable VAPID `sub` (Apple requires an `https:` URL or `mailto:`). */
export function isVapidSubject(s: unknown): s is string {
  return typeof s === "string" && /^(https:\/\/|mailto:)/.test(s) && s.length <= 512;
}

/** An ES256 VAPID JWT. `now` is in seconds. */
export async function vapidJwt(p: {
  audience: string;
  subject: string;
  privateKey: CryptoKey;
  now: number;
  ttlSeconds?: number;
}): Promise<string> {
  let origin: string;
  try {
    origin = new URL(p.audience).origin;
  } catch {
    throw refusal("invalid_request");
  }
  if (origin !== p.audience) throw refusal("invalid_request"); // aud must be the push service origin
  if (!isVapidSubject(p.subject)) throw refusal("invalid_request");
  const ttl = p.ttlSeconds ?? DEFAULT_JWT_TTL;
  if (!(ttl > 0 && ttl <= 24 * 3600)) throw refusal("invalid_request"); // RFC 8292 §2: exp within 24 h
  if (!Number.isFinite(p.now)) throw refusal("invalid_request");
  const now = Math.floor(p.now);
  const enc = (o: unknown) => b64url(utf8(JSON.stringify(o)));
  const signingInput = `${enc({ typ: "JWT", alg: "ES256" })}.${enc({ aud: p.audience, exp: now + ttl, sub: p.subject })}`;
  // WebCrypto ECDSA emits raw r||s (64 octets), which is the JWS ES256 form.
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, p.privateKey, utf8(signingInput)));
  return `${signingInput}.${b64url(sig)}`;
}

/** Most audiences a token cache holds. */
export const VAPID_TOKEN_CACHE_MAX = 64;

/**
 * One token per audience, re-signed at most hourly (Apple's stated limit).
 * Bounded: tokens an hour old are dropped on insert, and past
 * `VAPID_TOKEN_CACHE_MAX` entries the oldest go.
 */
export class VapidTokenCache {
  private readonly tokens = new Map<string, { token: string; issued: number }>();
  constructor(private readonly opts: { subject: string; privateKey: CryptoKey }) {}

  get size(): number {
    return this.tokens.size;
  }

  /** `now` is in seconds. */
  async get(audience: string, now: number): Promise<string> {
    const hit = this.tokens.get(audience);
    if (hit && now - hit.issued < 3600 && now >= hit.issued) return hit.token;
    const token = await vapidJwt({ audience, subject: this.opts.subject, privateKey: this.opts.privateKey, now });
    for (const [aud, t] of this.tokens) {
      if (now - t.issued >= 3600 || now < t.issued) this.tokens.delete(aud);
    }
    this.tokens.delete(audience);
    while (this.tokens.size >= VAPID_TOKEN_CACHE_MAX) {
      const oldest = this.tokens.keys().next();
      if (oldest.done) break;
      this.tokens.delete(oldest.value);
    }
    this.tokens.set(audience, { token, issued: now });
    return token;
  }
}

// ---------------- Request ----------------

export interface PushSubscriptionJSON {
  endpoint: string;
  keys: { p256dh: string; auth: string };
}

export type Urgency = "very-low" | "low" | "normal" | "high";

export interface VapidSigner {
  publicKey: string;
  privateKey: CryptoKey;
  subject: string;
}

/** The POST a push service receives. `now` is in seconds. */
export async function buildPushRequest(p: {
  subscription: PushSubscriptionJSON;
  payload: string | Uint8Array;
  vapid: VapidSigner;
  ttlSeconds: number;
  urgency: Urgency;
  now: number;
  topic?: string;
  tokenCache?: VapidTokenCache;
  padTo?: number;
  signal?: AbortSignal;
}): Promise<Request> {
  if (!Number.isInteger(p.ttlSeconds) || p.ttlSeconds <= 0) throw refusal("invalid_request"); // Apple rejects a missing or non-positive TTL
  // Q20 SSRF control, again at send time: only an allow-listed push service.
  const endpoint = pushEndpoint(p.subscription.endpoint);
  if (endpoint === null) throw refusal("invalid_request");
  const body = await encryptPayload({
    plaintext: typeof p.payload === "string" ? utf8(p.payload) : p.payload,
    uaPublic: b64urlDecode(p.subscription.keys.p256dh),
    authSecret: b64urlDecode(p.subscription.keys.auth),
    ...(p.padTo !== undefined ? { padTo: p.padTo } : {}),
  });
  const token = p.tokenCache
    ? await p.tokenCache.get(endpoint.origin, p.now)
    : await vapidJwt({ audience: endpoint.origin, subject: p.vapid.subject, privateKey: p.vapid.privateKey, now: p.now });
  const headers = new Headers({
    "Content-Encoding": "aes128gcm",
    "Content-Type": "application/octet-stream",
    "Content-Length": String(body.length),
    TTL: String(p.ttlSeconds),
    Urgency: p.urgency,
    Authorization: `vapid t=${token}, k=${p.vapid.publicKey}`,
  });
  if (p.topic) headers.set("Topic", p.topic);
  return new Request(endpoint.toString(), {
    method: "POST",
    headers,
    body,
    redirect: "manual",
    ...(p.signal ? { signal: p.signal } : {}),
  });
}

export type PushOutcome = "ok" | "gone" | "retry" | "config";

/**
 * §5.6 table: 2xx ok; 404/410 gone (delete the subscription); 400/403/413
 * config (a deployment fault: no retry, not counted in `failures`); anything
 * else retry.
 */
export function classifyPushResponse(status: number): PushOutcome {
  if (status >= 200 && status < 300) return "ok";
  if (status === 404 || status === 410) return "gone";
  if (status === 400 || status === 403 || status === 413) return "config";
  return "retry";
}

export interface NotifyResult {
  outcome: PushOutcome;
  /** The push service's HTTP status; `null` when no response came (timeout, network, not sent). */
  status: number | null;
  /** The push service's JSON `reason` (Apple), cleaned and cut at `REASON_MAX` code points. */
  reason?: string;
}

/** Reads at most `REASON_BODY_MAX` bytes of `res`; `null` if the body is longer or unreadable. */
async function boundedText(res: Response): Promise<string | null> {
  if (res.body === null) return null;
  const r = await readCapped(res.body, REASON_BODY_MAX);
  if (!r.ok) return null;
  try {
    return utf8Decode(r.bytes);
  } catch {
    return null;
  }
}

/** The cleaned `reason` of a push service's error body, or undefined. */
async function readReason(res: Response): Promise<string | undefined> {
  const text = await boundedText(res);
  if (text === null) return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return undefined;
  }
  if (!isRecord(parsed) || typeof parsed.reason !== "string") return undefined;
  const cleaned = [...cleanDialogText(parsed.reason).trim()].slice(0, REASON_MAX).join("");
  return cleaned === "" ? undefined : cleaned;
}

/**
 * `work`, or undefined once `deadline` has fired (then `onAbort` runs, to
 * release the stalled body). Holds no create RPC past the push timeout.
 */
function beforeDeadline<T>(work: Promise<T>, deadline: AbortSignal, onAbort: () => unknown): Promise<T | undefined> {
  if (deadline.aborted) {
    onAbort();
    return Promise.resolve(undefined);
  }
  return new Promise<T | undefined>((resolve) => {
    const abort = () => {
      onAbort();
      resolve(undefined);
    };
    deadline.addEventListener("abort", abort, { once: true });
    work.then(
      (v) => {
        deadline.removeEventListener("abort", abort);
        resolve(v);
      },
      () => {
        deadline.removeEventListener("abort", abort);
        resolve(undefined);
      },
    );
  });
}

// ---------------- Notifier (design §5.6) ----------------

/** The payloads a notifier sends; a closed list, each with fixed text (G8). */
export const PUSH_PAYLOAD_KINDS = ["approval", "recovery", "suspended-owner", "suspended-admin", "standing-use", "standing-digest", "review-fallback", "review-read"] as const;
export type PushPayloadKind = (typeof PUSH_PAYLOAD_KINDS)[number];

/** Fixed titles of the suspension notices (§5.8, decision 37); the body is the fixed "Open to review." and only the host varies (G8). */
export const SUSPENDED_PAYLOAD_TITLE: Readonly<Record<"owner" | "admin", string>> = Object.freeze({
  owner: "A passkey was suspended",
  admin: "A passkey in your tenant was suspended",
});

/**
 * Fixed titles of the standing approval notices (plan 2026-12-08 §4.4, S7,
 * SA-R6): one auto-approved use (link `/r/<approvalId>`) and the daily
 * digest (link `/grants`, where the counts are). No label, action, device,
 * request text, count or standing id is ever in a payload (G8).
 */
export const STANDING_PAYLOAD_TITLE: Readonly<Record<"use" | "digest", string>> = Object.freeze({
  use: "Approved by a standing approval",
  digest: "Standing approvals were used",
});

/**
 * Fixed titles of the script review notices (script-review plan SR-D19): an
 * approval a standing approval would have decided but the review did not
 * pass (link `/r/<approvalId>`, where the page names the reason), and an
 * admin having read a review of the user's request (link `/`). The reason,
 * the intent and the review text are never in a payload (G8).
 */
export const REVIEW_PAYLOAD_TITLE: Readonly<Record<"fallback" | "read", string>> = Object.freeze({
  fallback: "Approval needed: the review did not pass",
  read: "An admin read a review of your request",
});

export interface Notifier {
  readonly id: string;
  /** True only when nobody but this deployment can deliver through it. */
  readonly senderAuthenticated: true;
  /** Never throws. `approvalId` is required for the approval, standing-use and review-fallback payloads and ignored for every other kind. */
  notify(sub: PushSubscriptionJSON, n: { approvalId?: string; ttlSeconds: number }): Promise<NotifyResult>;
}

/** The Declarative Web Push document (WebKit): fixed text plus the navigate URL, nothing else. */
function declarative(title: string, navigate: string): string {
  return JSON.stringify({ web_push: 8030, notification: { title, body: "Open to review.", navigate } });
}

/**
 * The payload of `kind` for tenant `host`, or null when `approvalId` is not
 * an id (G8, P6: the only variable part is a checked id on the tenant origin).
 */
export function pushPayload(kind: PushPayloadKind, host: string, approvalId?: string): string | null {
  if (!isTenantHost(host)) return null;
  switch (kind) {
    case "approval":
      if (!isId(approvalId)) return null;
      return declarative("Approval pending", `https://${host}/r/${approvalId}`);
    case "recovery":
      return declarative("Account recovery started", `https://${host}/devices`);
    case "suspended-owner":
      return declarative(SUSPENDED_PAYLOAD_TITLE.owner, `https://${host}/devices`);
    case "suspended-admin":
      return declarative(SUSPENDED_PAYLOAD_TITLE.admin, `https://${host}/admin/audit`);
    case "standing-use":
      if (!isId(approvalId)) return null;
      return declarative(STANDING_PAYLOAD_TITLE.use, `https://${host}/r/${approvalId}`);
    case "standing-digest":
      return declarative(STANDING_PAYLOAD_TITLE.digest, `https://${host}/grants`);
    case "review-fallback":
      if (!isId(approvalId)) return null;
      return declarative(REVIEW_PAYLOAD_TITLE.fallback, `https://${host}/r/${approvalId}`);
    case "review-read":
      return declarative(REVIEW_PAYLOAD_TITLE.read, `https://${host}/`);
    default:
      return null;
  }
}

export interface WebPushNotifierOptions {
  vapid: VapidSigner;
  /** The tenant host from `TENANTS`; every `navigate` is on `https://<host>`. */
  host: string;
  payload: PushPayloadKind;
  /** Shared per-isolate cache (`vapid.ts`); a private one when absent. */
  tokens?: VapidTokenCache;
  fetch?: (r: Request) => Promise<Response>;
  /** Milliseconds since the epoch; for the JWT `exp`. */
  now?: () => number;
  timeoutMs?: number;
}

export class WebPushNotifier implements Notifier {
  readonly id = "webpush";
  readonly senderAuthenticated = true as const;
  private readonly cache: VapidTokenCache;
  private readonly doFetch: (r: Request) => Promise<Response>;
  private readonly now: () => number;

  constructor(private readonly opts: WebPushNotifierOptions) {
    if (!isTenantHost(opts.host)) throw refusal("invalid_request");
    if (!(PUSH_PAYLOAD_KINDS as readonly unknown[]).includes(opts.payload)) throw refusal("invalid_request");
    this.cache = opts.tokens ?? new VapidTokenCache({ subject: opts.vapid.subject, privateKey: opts.vapid.privateKey });
    this.doFetch = opts.fetch ?? ((r) => fetch(r));
    this.now = opts.now ?? (() => Date.now());
  }

  async notify(sub: PushSubscriptionJSON, n: { approvalId?: string; ttlSeconds: number }): Promise<NotifyResult> {
    const payload = pushPayload(this.opts.payload, this.opts.host, n.approvalId);
    if (payload === null) return { outcome: "config", status: null };
    // Callers compute the remaining lifetime; a fraction is floored, under a second is not sendable.
    const ttlSeconds = Math.floor(n.ttlSeconds);
    if (!Number.isSafeInteger(ttlSeconds) || ttlSeconds <= 0) return { outcome: "config", status: null };
    const deadline = AbortSignal.timeout(this.opts.timeoutMs ?? PUSH_TIMEOUT_MS);
    let req: Request;
    try {
      req = await buildPushRequest({
        subscription: sub,
        payload,
        vapid: this.opts.vapid,
        ttlSeconds,
        urgency: "high",
        now: this.now() / 1000,
        tokenCache: this.cache,
        padTo: PUSH_PAD,
        signal: deadline,
      });
    } catch {
      // A stored subscription or a TTL we cannot send with: retrying will not help.
      return { outcome: "config", status: null };
    }
    let res: Response;
    try {
      res = await this.doFetch(req);
    } catch {
      return { outcome: "retry", status: null }; // timeout or network
    }
    const outcome = classifyPushResponse(res.status);
    if (outcome === "ok") {
      await res.body?.cancel().catch(() => {});
      return { outcome, status: res.status };
    }
    const reason = await beforeDeadline(readReason(res), deadline, () => res.body?.cancel().catch(() => {}));
    return reason === undefined ? { outcome, status: res.status } : { outcome, status: res.status, reason };
  }
}
