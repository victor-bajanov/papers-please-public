// SPDX-License-Identifier: BUSL-1.1
/**
 * A TypeScript `pp` device for the chain suite (phase 4b P4B-15, D36). Test
 * only: never deployed, never imported by `src/**`.
 *
 * It speaks the wire contract as `clients/pp` does, built from the
 * contract's own encoders (`contentDigestOf`, `signatureParams`,
 * `signatureBase`, `validateBinding`, `requestDigestHex`, `releaseInfo`,
 * `valueAad`, `releaseSignatureMessage`, `verifyReleaseSignature`,
 * `serverKeyIdOf`):
 *
 * - signs with a `signature.json` test key ("TEST KEY — never enrol"),
 *   WebCrypto ECDSA P-256 normalised to low S (PROTOCOL §9.2); the
 *   vectors' signatures are RFC 6979 deterministic, this signer is
 *   randomised, so a vector's signature is matched by verifying, as the
 *   vector file allows;
 * - builds the binding of `request-digest.json`'s main scenario (its
 *   mapping replaceable, so the chain can map onto the fake Connect's
 *   seeded entry) and its `requestDigest`;
 * - pins the server key `enrol/status` answers (after checking
 *   `serverKeyId` = `pps_` ‖ base64url(SHA-256(point)), PROTOCOL §13.4);
 * - opens a `release` answer with PROTOCOL §11.4's checks in order: the
 *   name set, the pinned key's `serverSignature`, then each value opened
 *   with a single-shot HPKE OpenBase (RFC 9180 §5.1, written here
 *   independently of the contract's seal) under the recipient key of
 *   `hpke-release.json`, and its size and NUL rules.
 *
 * The approvals targets (the six of phase 4b and `approvals/sign`) go to
 * the approvals Worker (`SELF`, this runner), `release` and `sign` to the
 * vault Worker (`CHAIN_VAULT`), as the edge's routes do (D2; pp ssh-agent
 * SB33). For signing (pp ssh-agent P9) it sends a `sign` request built by
 * the caller and computes its `requestDigest` with the contract's reader
 * and `signRequestDigestHex`, as `pp` does (SB10, SB28a). A recording transport instead captures the
 * exact request (method, URL, headers, body text) for the wire tests.
 */
import { env, SELF } from "cloudflare:test";
import {
  b64Decode,
  b64Encode,
  b64urlDecode,
  b64urlEncode,
  compareUtf8,
  contentDigestOf,
  deviceIdOf,
  isP256Point,
  P256_ORDER,
  readSignRequest,
  releaseInfo,
  releaseSignatureMessage,
  requestDigestHex,
  serverKeyIdOf,
  signatureBase,
  signatureParams,
  signRequestDigestHex,
  utf8,
  validateBinding,
  valueAad,
  verifyReleaseSignature,
  type Binding,
  type ReleaseSignedValue,
} from "@papers-please/contract";
import hpkeReleaseJson from "../../../../../clients/pp/testdata/hpke-release.json";
import releaseSignatureJson from "../../../../../clients/pp/testdata/release-signature.json";
import requestDigestJson from "../../../../../clients/pp/testdata/request-digest.json";
import signatureJson from "../../../../../clients/pp/testdata/signature.json";
import approvalsJson from "../../../../../clients/pp/testdata/wire/approvals.json";
import approvalsV3Json from "../../../../../clients/pp/testdata/wire/approvals-v3.json";
import approvalsCancelJson from "../../../../../clients/pp/testdata/wire/approvals-cancel.json";
import approvalsGetJson from "../../../../../clients/pp/testdata/wire/approvals-get.json";
import enrolJson from "../../../../../clients/pp/testdata/wire/enrol.json";
import enrolStatusJson from "../../../../../clients/pp/testdata/wire/enrol-status.json";
import helloJson from "../../../../../clients/pp/testdata/wire/hello.json";
import releaseJson from "../../../../../clients/pp/testdata/wire/release.json";
import approvalsSignJson from "../../../../../clients/pp/testdata/wire/approvals-sign.json";
import signJson from "../../../../../clients/pp/testdata/wire/sign.json";
import { ACME_DEVICE_HOST } from "../topology";

// ---------------------------------------------------------------------------
// The vectors (clients/pp/testdata, read in place and read only: D4, B1)

/** A wire example: one request as `pp` sends it. */
export interface WireVector {
  endpoint: string;
  signedBy: string;
  now: number;
  /** `body` is the parsed form of `bodyText`; its members are the inputs the client builds the same request from. */
  request: { method: string; url: string; headers: Record<string, string>; body: Readonly<Record<"name" | "assurance" | "platform" | "approvalId" | "requestDigest", string> & { waitMs: number }>; bodyText: string };
}

const asWire = (j: unknown): WireVector => j as WireVector;
export const HELLO_VECTOR = helloJson as unknown as { now: number; request: { url: string; headers: Record<string, string>; bodyText: string } };
export const ENROL_VECTOR = asWire(enrolJson);
export const ENROL_STATUS_VECTOR = asWire(enrolStatusJson);
export const APPROVALS_VECTOR = asWire(approvalsJson);
export const GET_VECTOR = asWire(approvalsGetJson);
export const CANCEL_VECTOR = asWire(approvalsCancelJson);
export const RELEASE_VECTOR = asWire(releaseJson);

/** Revision 3 `approvals` (PROTOCOL §13.5): a binding with `intent` and the `review` member, sent as given. */
export interface ApprovalsV3WireVector extends Omit<WireVector, "request"> {
  request: Omit<WireVector["request"], "body"> & { body: { binding: Record<string, unknown>; requestDigest: string; review: Record<string, unknown> } };
}
export const APPROVALS_V3_VECTOR = approvalsV3Json as unknown as ApprovalsV3WireVector;

/** A signing wire example (pp ssh-agent SB7): its body carries the wire `sign` member the client is given. */
export interface SignWireVector extends Omit<WireVector, "request"> {
  request: Omit<WireVector["request"], "body"> & { body: { sign: Record<string, unknown>; requestDigest: string; approvalId?: string } };
}
export const APPROVALS_SIGN_VECTOR = approvalsSignJson as unknown as SignWireVector;
export const SIGN_VECTOR = signJson as unknown as SignWireVector;

export const SIGNATURE_VECTORS = signatureJson as unknown as {
  keys: Array<{ id: string; label: string; d: string; pkcs8: string; publicKey: string; deviceId: string }>;
  signing: Array<{
    name: string;
    key: string;
    input: { method: string; authority: string; path: string; bodyText: string; created: number; nonce: string };
    expect: { contentDigest: string; signatureBase: string; signatureInput: string; signature: string };
  }>;
};

interface MainScenarioBinding {
  deviceId: string;
  recipientKey: string;
  cwd: string;
  program: string;
  argv: string[];
  env: MappingEntry[];
  passEnv: string[];
  context: unknown[];
}

const MAIN_CASE = (requestDigestJson as unknown as { cases: Array<{ name: string; binding?: MainScenarioBinding; requestDigest?: string }> }).cases.find(
  (c) => c.name === "one provider, collected (main scenario)",
);
if (MAIN_CASE?.binding === undefined) throw new Error("device-client: request-digest.json has no main scenario");
/** request-digest.json's main scenario binding (and its digest). */
export const MAIN_SCENARIO: Readonly<MainScenarioBinding> & { requestDigest: string } = { ...MAIN_CASE.binding, requestDigest: MAIN_CASE.requestDigest! };

function fromHex(s: string): Uint8Array {
  if (!/^(?:[0-9a-f]{2})*$/.test(s)) throw new Error("device-client: not lower-case hex");
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}

const H = hpkeReleaseJson as unknown as { recipient: { label: string; skR: string; pkR: string; pkRBase64url: string } };
const R = releaseSignatureJson as unknown as { serverKey: { label: string; d: string; publicKey: string; serverKeyId: string } };

/** hpke-release.json's recipient (TEST KEY): the main scenario's `recipientKey`. */
export const TEST_RECIPIENT = { pk: fromHex(H.recipient.pkR), skHex: H.recipient.skR, recipientKey: H.recipient.pkRBase64url } as const;

/** release-signature.json's test server key (TEST KEY): its point, id, and the JWK a `PP_RELEASE_KEY_*` secret holds (D20). */
export const TEST_SERVER_KEY = (() => {
  const point = fromHex(R.serverKey.publicKey);
  return {
    point,
    serverKeyId: R.serverKey.serverKeyId,
    jwk: { kty: "EC", crv: "P-256", x: b64urlEncode(point.subarray(1, 33)), y: b64urlEncode(point.subarray(33, 65)), d: b64urlEncode(fromHex(R.serverKey.d)) },
  } as const;
})();

// ---------------------------------------------------------------------------
// Transport

/** One request exactly as the client sent it. */
export interface SentRequest {
  method: string;
  url: string;
  headers: Record<string, string>;
  bodyText: string;
}

/**
 * A device answer: the status and the JSON body (null when it is not JSON);
 * also, not enumerable (so equality checks compare only status and body),
 * the raw text, the response headers and the round trip in ms as the
 * client measured it.
 */
export interface DeviceAnswer {
  status: number;
  body: Record<string, unknown>;
  text: string;
  headers: Headers;
  ms: number;
}

/** Which vault Worker the chain sends `release` to: vault-chain, or vault-chain-slow (whose verifier answers late). */
export type VaultBinding = "CHAIN_VAULT" | "CHAIN_VAULT_SLOW";

type Transport = (req: SentRequest, vault: VaultBinding) => Promise<Response>;

let ipCounter = 0;
/** A fresh client address per request (TEST-NET-3), so the per-address device limit never trips across tests. */
function nextIp(): string {
  ipCounter = (ipCounter + 1) % 250;
  return `203.0.113.${ipCounter + 1}`;
}

/** The vault Worker's two device targets (D2; pp ssh-agent SB33); every other target is the approvals Worker's. */
const VAULT_PATHS: ReadonlySet<string> = new Set(["/device/v1/release", "/device/v1/sign"]);

/** The chain: the approvals Worker for its targets, the vault Worker for `release` and `sign` (D2). */
const chainTransport: Transport = (req, vaultBinding) => {
  const vault = (env as unknown as Record<VaultBinding, Fetcher>)[vaultBinding];
  const target = VAULT_PATHS.has(new URL(req.url).pathname) ? vault : SELF;
  return target.fetch(req.url, { method: req.method, headers: { ...req.headers, "cf-connecting-ip": nextIp() }, body: req.bodyText });
};

function recordingTransport(record: SentRequest[]): Transport {
  return async (req) => {
    record.push(structuredClone(req));
    return new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
  };
}

// ---------------------------------------------------------------------------
// The release opener (RFC 9180 §5.1 OpenBase, DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-128-GCM)

const te = new TextEncoder();
function cat(...xs: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(xs.reduce((n, x) => n + x.length, 0));
  let at = 0;
  for (const x of xs) {
    out.set(x, at);
    at += x.length;
  }
  return out;
}
const be2 = (n: number) => Uint8Array.of(n >> 8, n & 0xff);
const KEM_SUITE = cat(te.encode("KEM"), be2(0x10));
const HPKE_SUITE = cat(te.encode("HPKE"), be2(0x10), be2(1), be2(1));

async function hmac(key: Uint8Array, data: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  // an empty salt is HashLen zero bytes (RFC 5869 §2.2)
  const k = await crypto.subtle.importKey("raw", key.length === 0 ? new Uint8Array(32) : cat(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, cat(data)));
}
const labeledExtract = (suite: Uint8Array, salt: Uint8Array, label: string, ikm: Uint8Array) => hmac(salt, cat(te.encode("HPKE-v1"), suite, te.encode(label), ikm));
async function labeledExpand(suite: Uint8Array, prk: Uint8Array, label: string, info: Uint8Array, len: number): Promise<Uint8Array<ArrayBuffer>> {
  const labeled = cat(be2(len), te.encode("HPKE-v1"), suite, te.encode(label), info);
  let t: Uint8Array = new Uint8Array(0);
  let out: Uint8Array<ArrayBuffer> = new Uint8Array(0);
  for (let i = 1; out.length < len; i++) {
    t = await hmac(prk, cat(t, labeled, Uint8Array.of(i)));
    out = cat(out, t);
  }
  return out.slice(0, len);
}

async function recipientPrivateKey(): Promise<CryptoKey> {
  const pk = TEST_RECIPIENT.pk;
  const jwk = { kty: "EC", crv: "P-256", d: b64urlEncode(fromHex(TEST_RECIPIENT.skHex)), x: b64urlEncode(pk.subarray(1, 33)), y: b64urlEncode(pk.subarray(33, 65)) };
  return crypto.subtle.importKey("jwk", jwk, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
}

/** Single-shot OpenBase (sequence 0); null on any failure. */
async function openBase(enc: Uint8Array, info: Uint8Array, aad: Uint8Array, ct: Uint8Array): Promise<Uint8Array | null> {
  try {
    const pkE = await crypto.subtle.importKey("raw", cat(enc), { name: "ECDH", namedCurve: "P-256" }, false, []);
    // a variable, not a literal: the workers-types spell the member `$public`
    const ecdh = { name: "ECDH", public: pkE };
    const dh = new Uint8Array(await crypto.subtle.deriveBits(ecdh, await recipientPrivateKey(), 256));
    const eae = await labeledExtract(KEM_SUITE, new Uint8Array(0), "eae_prk", dh);
    const shared = await labeledExpand(KEM_SUITE, eae, "shared_secret", cat(enc, TEST_RECIPIENT.pk), 32);
    const empty = new Uint8Array(0);
    const ksc = cat(Uint8Array.of(0), await labeledExtract(HPKE_SUITE, empty, "psk_id_hash", empty), await labeledExtract(HPKE_SUITE, empty, "info_hash", info));
    const secret = await labeledExtract(HPKE_SUITE, shared, "secret", empty);
    const key = await crypto.subtle.importKey("raw", await labeledExpand(HPKE_SUITE, secret, "key", ksc, 16), "AES-GCM", false, ["decrypt"]);
    const iv = await labeledExpand(HPKE_SUITE, secret, "base_nonce", ksc, 12);
    return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: cat(aad), tagLength: 128 }, key, cat(ct)));
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// The device

/** One variable of a binding's mapping. */
export interface MappingEntry {
  name: string;
  ref: string;
  version?: string;
  field: string;
}

/** A run of the main scenario: the binding as sent (member order kept), as validated, and its digest (set by `approvals`, which computes it). */
export interface ScenarioRun {
  wire: MainScenarioBinding;
  binding: Binding;
  requestDigest: string;
}

export type OpenResult = { ok: true; plaintexts: Record<string, string> } | { ok: false; code: string };

export interface DeviceOptions {
  /** The configured server authority (PROTOCOL §9.2): the tenant's host. */
  authority: string;
  transport: Transport;
  /** Integer Unix seconds for `created` (default: the clock). */
  now?: number;
  /** A fixed nonce, or a Signature-Input text to take it from (default: 16 random bytes). */
  nonce?: string;
}

export class DeviceClient {
  /** The server key pinned from `enrol/status` (PROTOCOL §13.4), once enrolled. */
  pinnedServerKeyId: string | null = null;
  private pinnedServerPoint: Uint8Array | null = null;
  /** The last user code `enrol` answered (the log scan looks for it, B7). */
  lastUserCode: string | null = null;

  private constructor(
    readonly deviceId: string | null,
    readonly publicPoint: Uint8Array,
    private readonly signingKey: CryptoKey | null,
    /** base64url of the private scalar (public test data; the log scan looks for it). */
    readonly privateScalarB64url: string,
    private readonly o: DeviceOptions,
  ) {}

  static async create(keyId: string | null, o: DeviceOptions): Promise<DeviceClient> {
    if (keyId === null) return new DeviceClient(null, new Uint8Array(65), null, "", o);
    const k = SIGNATURE_VECTORS.keys.find((x) => x.id === keyId);
    if (k === undefined || k.label !== "TEST KEY — never enrol") throw new Error(`device-client: no test key ${keyId}`);
    const point = fromHex(k.publicKey);
    if (!isP256Point(point) || (await deviceIdOf(point)) !== k.deviceId) throw new Error(`device-client: ${keyId} does not match its device id`);
    const pkcs8 = b64Decode(k.pkcs8);
    if (pkcs8 === null) throw new Error("device-client: bad pkcs8");
    const signingKey = await crypto.subtle.importKey("pkcs8", cat(pkcs8), { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
    return new DeviceClient(k.deviceId, point, signingKey, b64urlEncode(fromHex(k.d)), o);
  }

  /** The device's public key, base64url of the 65-byte point. */
  get publicKey(): string {
    return b64urlEncode(this.publicPoint);
  }

  private nonce(): string {
    const n = this.o.nonce;
    if (n === undefined) return b64urlEncode(crypto.getRandomValues(new Uint8Array(16)));
    const m = /nonce="([^"]+)"/.exec(n);
    return m === null ? n : m[1]!;
  }

  /** PROTOCOL §9.2: the three headers over the exact body bytes, the signature normalised to low S. */
  private async sign(path: string, bodyText: string): Promise<Record<string, string>> {
    if (this.signingKey === null || this.deviceId === null) throw new Error("device-client: no key");
    const digest = await contentDigestOf(utf8(bodyText));
    const params = signatureParams(this.o.now ?? Math.floor(Date.now() / 1000), this.nonce(), this.deviceId);
    const base = signatureBase("POST", this.o.authority, path, digest, params);
    const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, this.signingKey, cat(utf8(base))));
    let s = 0n;
    for (const x of sig.subarray(32)) s = (s << 8n) | BigInt(x);
    if (s > (P256_ORDER - 1n) / 2n) s = P256_ORDER - s;
    for (let i = 63; i >= 32; i--) {
      sig[i] = Number(s & 0xffn);
      s >>= 8n;
    }
    return { "content-digest": digest, "signature-input": `pp=${params}`, signature: `pp=:${b64Encode(sig)}:` };
  }

  private async send(path: string, bodyText: string, signed: boolean, vault: VaultBinding = "CHAIN_VAULT"): Promise<DeviceAnswer> {
    const headers: Record<string, string> = { "content-type": "application/json", ...(signed ? await this.sign(path, bodyText) : {}) };
    const started = Date.now();
    const res = await this.o.transport({ method: "POST", url: `https://${this.o.authority}${path}`, headers, bodyText }, vault);
    const text = await res.text();
    const ms = Date.now() - started;
    let body: Record<string, unknown> = null as unknown as Record<string, unknown>;
    try {
      body = JSON.parse(text) as Record<string, unknown>;
    } catch {
      // a non-JSON answer (the vault's empty 404) keeps `body` null
    }
    // `text`, `headers` and `ms` are not enumerable, so `toEqual({ status, body })` compares the answer itself
    const answer = { status: res.status, body } as DeviceAnswer;
    Object.defineProperty(answer, "text", { value: text, enumerable: false });
    Object.defineProperty(answer, "headers", { value: res.headers, enumerable: false });
    Object.defineProperty(answer, "ms", { value: ms, enumerable: false });
    return answer;
  }

  /** Any signed POST (the signing vectors). */
  signedRaw(path: string, bodyText: string): Promise<DeviceAnswer> {
    return this.send(path, bodyText, true);
  }

  hello(): Promise<DeviceAnswer> {
    return this.send("/device/v1/hello", "{}", false);
  }

  async enrol(a: { name: string; assurance: string; platform: string }): Promise<DeviceAnswer> {
    const r = await this.send("/device/v1/enrol", JSON.stringify({ publicKey: this.publicKey, name: a.name, assurance: a.assurance, platform: a.platform }), true);
    if (r.body?.status === "pending" && typeof r.body.userCode === "string") this.lastUserCode = r.body.userCode;
    return r;
  }

  /** `enrol/status`; on `enrolled` the server key is checked against its id and pinned (PROTOCOL §13.4). */
  async enrolStatus(): Promise<DeviceAnswer> {
    const r = await this.send("/device/v1/enrol/status", "{}", true);
    if (r.status === 200 && r.body?.status === "enrolled") {
      const point = typeof r.body.serverKey === "string" ? b64urlDecode(r.body.serverKey) : null;
      if (point === null || !isP256Point(point) || (await serverKeyIdOf(point)) !== r.body.serverKeyId) throw new Error("device-client: enrolled with a bad server key");
      this.pinnedServerPoint = point;
      this.pinnedServerKeyId = r.body.serverKeyId as string;
    }
    return r;
  }

  /** request-digest.json's main scenario for this device, its mapping optionally replaced. */
  mainScenario(mapping?: readonly MappingEntry[]): ScenarioRun {
    if (this.deviceId === null) throw new Error("device-client: no key");
    const wire: MainScenarioBinding = {
      deviceId: this.deviceId,
      recipientKey: TEST_RECIPIENT.recipientKey,
      cwd: MAIN_SCENARIO.cwd,
      program: MAIN_SCENARIO.program,
      argv: [...MAIN_SCENARIO.argv],
      env: (mapping ?? MAIN_SCENARIO.env).map((m) => ({ ...m })),
      passEnv: [...MAIN_SCENARIO.passEnv],
      context: structuredClone(MAIN_SCENARIO.context),
    };
    const v = validateBinding(structuredClone(wire));
    if (!v.ok) throw new Error(`device-client: binding refused (${v.code})`);
    return { wire, binding: v.binding, requestDigest: "" };
  }

  async approvals(run: ScenarioRun): Promise<DeviceAnswer> {
    const requestDigest = await requestDigestHex(run.binding);
    run.requestDigest = requestDigest;
    return this.send("/device/v1/approvals", JSON.stringify({ binding: run.wire, requestDigest }), true);
  }

  /** Revision 3 `approvals`: the given binding (with `intent`) and `review` member, the digest computed here. */
  async approvalsV3(body: { binding: Record<string, unknown>; review: Record<string, unknown> }): Promise<DeviceAnswer> {
    const v = validateBinding(structuredClone(body.binding));
    if (!v.ok) throw new Error(`device-client: binding refused (${v.code})`);
    const requestDigest = await requestDigestHex(v.binding);
    return this.send("/device/v1/approvals", JSON.stringify({ binding: body.binding, requestDigest, review: body.review }), true);
  }

  get(approvalId: string, waitMs: number): Promise<DeviceAnswer> {
    return this.send("/device/v1/approvals/get", JSON.stringify({ approvalId, waitMs }), true);
  }

  cancel(approvalId: string): Promise<DeviceAnswer> {
    return this.send("/device/v1/approvals/cancel", JSON.stringify({ approvalId }), true);
  }

  /** `release`, to vault-chain unless `o.vault` names the slow-verifier vault. */
  release(approvalId: string, requestDigest: string, o: { vault?: VaultBinding } = {}): Promise<DeviceAnswer> {
    return this.send("/device/v1/release", JSON.stringify({ approvalId, requestDigest, recipientKey: TEST_RECIPIENT.recipientKey }), true, o.vault);
  }

  /** The `requestDigest` of the wire `sign` member for this device (SB10), through the contract's reader. */
  async signDigest(sign: Record<string, unknown>): Promise<string> {
    if (this.deviceId === null) throw new Error("device-client: no key");
    const r = readSignRequest(structuredClone(sign));
    if (!r.ok) throw new Error(`device-client: sign request does not read (${r.code})`);
    return signRequestDigestHex(this.deviceId, r.sign);
  }

  /** `approvals/sign` (PROTOCOL §13.10) for the wire `sign` member; also returns the digest it sent. */
  async approvalsSign(sign: Record<string, unknown>): Promise<{ answer: DeviceAnswer; requestDigest: string }> {
    const requestDigest = await this.signDigest(sign);
    return { answer: await this.send("/device/v1/approvals/sign", JSON.stringify({ sign, requestDigest }), true), requestDigest };
  }

  /** `sign` (PROTOCOL §13.11) to vault-chain: `{ approvalId, requestDigest, sign }`. */
  signRequest(approvalId: string, requestDigest: string, sign: Record<string, unknown>): Promise<DeviceAnswer> {
    return this.send("/device/v1/sign", JSON.stringify({ approvalId, requestDigest, sign }), true);
  }

  /** PROTOCOL §11.4 checks 1-8 in order, as `pp` runs them, with the pinned server key. */
  async openRelease(body: Record<string, unknown>, a: { approvalId: string; requestDigest: string; mapping: readonly MappingEntry[] }): Promise<OpenResult> {
    if (this.deviceId === null || this.pinnedServerPoint === null) return { ok: false, code: "not_enrolled" };
    if (body?.ok !== true || !Array.isArray(body.values)) return { ok: false, code: "unexpected_response" };
    const values = body.values as Array<Record<string, unknown>>;
    const names = values.map((v) => v?.name);
    if (!names.every((n): n is string => typeof n === "string")) return { ok: false, code: "unexpected_response" };
    if (new Set(names).size !== names.length) return { ok: false, code: "duplicate_name" };
    const want = a.mapping.map((m) => m.name);
    if (names.length !== want.length || !want.every((n) => names.includes(n))) return { ok: false, code: "name_set_mismatch" };
    const decoded: ReleaseSignedValue[] = [];
    for (const v of values) {
      const enc = typeof v.enc === "string" ? b64urlDecode(v.enc) : null;
      const ct = typeof v.ct === "string" ? b64urlDecode(v.ct) : null;
      if (enc === null || ct === null || enc.length !== 65 || ct.length < 24 || ct.length > 32784) return { ok: false, code: "open_failed" };
      decoded.push({ name: v.name as string, enc, ct });
    }
    const info = releaseInfo(this.deviceId, a.approvalId, a.requestDigest);
    if (typeof body.serverSignature !== "string" || !(await verifyReleaseSignature(this.pinnedServerPoint, releaseSignatureMessage(info, decoded), body.serverSignature))) {
      return { ok: false, code: "bad_server_signature" };
    }
    const plaintexts: Record<string, string> = {};
    for (const m of [...a.mapping].sort((x, y) => compareUtf8(x.name, y.name))) {
      const d = decoded.find((x) => x.name === m.name)!;
      const pt = await openBase(d.enc, info, valueAad(m.name, m.ref, m.version, m.field), d.ct);
      if (pt === null) return { ok: false, code: "open_failed" };
      if (pt.length < 8) return { ok: false, code: "too_short" };
      if (pt.length > 32768) return { ok: false, code: "too_long" };
      if (pt.includes(0)) return { ok: false, code: "contains_nul" };
      plaintexts[m.name] = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(pt);
    }
    return { ok: true, plaintexts };
  }
}

/** The chain's device: `keyId` (default test-key-1, the main scenario's device) against the real Workers on `authority` (default acme). */
export function chainDevice(o: { authority?: string; keyId?: string } = {}): Promise<DeviceClient> {
  return DeviceClient.create(o.keyId ?? "test-key-1", { authority: o.authority ?? ACME_DEVICE_HOST, transport: chainTransport });
}

/** A device that records what it sends, on the vectors' authority unless told otherwise; `keyId` null for the unsigned `hello`. */
export function vectorDevice(keyId: string | null, o: { record: SentRequest[]; now?: number; nonce?: string; authority?: string }): Promise<DeviceClient> {
  return DeviceClient.create(keyId, {
    authority: o.authority ?? SIGNATURE_VECTORS_AUTHORITY,
    transport: recordingTransport(o.record),
    ...(o.now === undefined ? {} : { now: o.now }),
    ...(o.nonce === undefined ? {} : { nonce: o.nonce }),
  });
}

const SIGNATURE_VECTORS_AUTHORITY = (signatureJson as unknown as { authority: string }).authority;
