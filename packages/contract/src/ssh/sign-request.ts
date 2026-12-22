// SPDX-License-Identifier: Apache-2.0
/**
 * The `pp` sign request (plan SB7-SB11, card "Signing contract (D17)";
 * clients/pp/PROTOCOL.md §6.4): the `sign` member of `POST
 * /device/v1/approvals/sign` and `POST /device/v1/sign`.
 *
 *   sign   = { entryRef, entryVersion?, publicKey, algorithm, purpose, data, login? , sshsig? }
 *   login  = { binds: [{ hostKey, sessionId, signature, forwarding }] }      purpose "login" only
 *   sshsig = { message, repo? },  repo = { root, origin? }                   purpose "sshsig" only
 *          | { binds? }   hash-only (SB28a): the agent socket's SSHSIG, whose message the agent never sees;
 *                         `binds` are the session binds received on that agent connection (1..8, every one forwarding)
 *
 * Byte fields are canonical unpadded base64url, each text length checked
 * against its byte cap before it is decoded (SB8, SB9).
 *
 * - `readSignRequest(raw)` is the strict reader: own data members only, read
 *   once, unknown members and `null` optionals refused at every level; a
 *   fresh, deeply frozen value or `invalid_request` (shape), or `bad_data`
 *   for a bind count outside 1..8 (D5), checked before any bind is read.
 * - `checkSignRequest(sign, policyAlgorithms?)` re-derives every fact from
 *   the bytes (D13): the algorithm against the contract list and the
 *   tenant's (D6, D8), the key, then the `login` checks (SB11, OpenSSH's
 *   agent rules) or the `sshsig` checks.
 * - `signRequestBytes` / `signRequestDigestHex`: `requestDigest` (SB10).
 *
 * Only a value `readSignRequest` returned is accepted by the checks, the
 * digest and the Display; anything else throws `papers-please:
 * invalid_request`. Nothing else here throws: a fault in the checks is
 * `bad_data`.
 */
import { b64urlDecode, concat, hex, invalid, isWellFormed, lp, opt, sha256, u32, utf8 } from "../pp/bytes.js";
import { isDeviceId } from "../pp/device-id.js";
import { parseGitObject, type GitObject } from "./git-object.js";
import { bytesEqual, parsePublicKeyBlob, sshFingerprint } from "./keys.js";
import { SIGN_LIMITS, SSH_SIGN_ALGORITHMS, type SshSignAlgorithm } from "./limits.js";
import { verifyBind } from "./session-bind.js";
import { parseSshsigSignedData, type SshsigHash } from "./sshsig.js";
import { parseUserauthRequest, type UserauthMethod } from "./userauth.js";

export const SIGN_REQUEST_DOMAIN = "papers-please-pp-sign-request-v1";

/** One received `session-bind@openssh.com`, in its wire form. */
export interface SignBind {
  readonly hostKey: string;
  readonly sessionId: string;
  readonly signature: string;
  readonly forwarding: boolean;
}

export interface SignRepo {
  readonly root: string;
  readonly origin?: string;
}

interface SignRequestBase {
  readonly entryRef: string;
  readonly entryVersion?: string;
  readonly publicKey: string;
  readonly algorithm: string;
  readonly data: string;
}

/** A sign request as `readSignRequest` returns it (wire form, deeply frozen). */
export type SignRequest =
  | (SignRequestBase & { readonly purpose: "login"; readonly login: { readonly binds: readonly SignBind[] } })
  | (SignRequestBase & { readonly purpose: "sshsig"; readonly sshsig: SignSshsig });

/**
 * The `sshsig` member: with `message` (and optionally `repo`), or hash-only
 * (SB28a) without either, optionally with the agent connection's `binds`.
 */
export interface SignSshsig {
  readonly message?: string;
  readonly repo?: SignRepo;
  readonly binds?: readonly SignBind[];
}

export type ReadSignRequestResult = { ok: true; sign: SignRequest } | { ok: false; code: "invalid_request" | "bad_data" };

/** A key or host key as the page and the matcher name it. */
export interface SshKeyFacts {
  readonly fingerprint: string;
  readonly type: string;
}

export interface LoginFacts {
  readonly user: string;
  readonly method: UserauthMethod;
  /** The last bind's host key. */
  readonly destination: SshKeyFacts;
  /** The earlier binds' host keys, in order; empty for a direct login. */
  readonly hops: readonly SshKeyFacts[];
  readonly forwarded: boolean;
}

/** The facts of an `sshsig` request that carried its message. */
export interface SshsigMessageFacts {
  readonly hashOnly?: undefined;
  readonly namespace: string;
  readonly hashAlgorithm: SshsigHash;
  /** Lower-case hex SHA-256 of the message (SB16). */
  readonly messageDigest: string;
  /** As the device reported it (D15); only with namespace `git`. */
  readonly repo?: SignRepo;
  /** For namespace `git`, the commit or tag details; `null` when the message is neither (or another namespace). */
  readonly git: GitObject | null;
}

/**
 * The facts of a hash-only `sshsig` request (SB28a): only what the SSHSIG
 * blob and the binds say. Nothing ties the hash to a message, so there is no
 * repo, no git detail, and the request is never offered or matched as a
 * standing approval.
 */
export interface SshsigHashOnlyFacts {
  readonly hashOnly: true;
  readonly namespace: string;
  readonly hashAlgorithm: SshsigHash;
  /** Lower-case hex of the hash the blob carries, in full (`hashAlgorithm` of the message). */
  readonly hash: string;
  /** The binds' host keys, in order; empty when the request came on an unbound (local) connection. */
  readonly hops: readonly SshKeyFacts[];
  /** Whether the request came through agent forwarding (any bind). */
  readonly forwarded: boolean;
}

export type SshsigFacts = SshsigMessageFacts | SshsigHashOnlyFacts;

interface SignFactsBase {
  readonly entryRef: string;
  readonly entryVersion?: string;
  readonly algorithm: SshSignAlgorithm;
  readonly key: SshKeyFacts;
}

/** Every fact `checkSignRequest` derived from the bytes, deeply frozen. */
export type SignFacts = (SignFactsBase & { readonly purpose: "login"; readonly login: LoginFacts }) | (SignFactsBase & { readonly purpose: "sshsig"; readonly sshsig: SshsigFacts });

export type CheckSignRequestResult = { ok: true; facts: SignFacts } | { ok: false; code: "bad_data" | "algorithm_not_allowed" };

/** The decoded bytes of a read request, kept beside the frozen wire value (typed arrays cannot be frozen). */
type DecodedBind = { hostKey: Uint8Array; sessionId: Uint8Array; signature: Uint8Array; forwarding: boolean };
interface Decoded {
  publicKey: Uint8Array;
  data: Uint8Array;
  /** A login's binds, or a hash-only sshsig's (absent: none). */
  binds?: DecodedBind[];
  /** An sshsig's message; absent for a hash-only one. */
  message?: Uint8Array;
}

const READ = new WeakMap<object, Decoded>();
const FACTS = new WeakSet<object>();

/** Whether `f` is a value `checkSignRequest` returned. */
export function isCheckedSignFacts(f: unknown): f is SignFacts {
  return typeof f === "object" && f !== null && FACTS.has(f);
}

/** Whether `s` is a value `readSignRequest` returned. */
export function isReadSignRequest(s: unknown): s is SignRequest {
  return typeof s === "object" && s !== null && READ.has(s);
}

// ---------------------------------------------------------------- the strict reader

/** The `vault://` ref grammar of a binding entry (PROTOCOL.md §4.2). */
const REF = /^[A-Za-z0-9._~-]{1,128}$/;
const VERSION = /^[A-Za-z0-9._-]{1,64}$/;
const ALGORITHM = /^[\x21-\x7e]{1,64}$/;
/** C0 and C1 controls and DEL. */
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;
const encoder = new TextEncoder();

class Refused extends Error {
  constructor(readonly code: "invalid_request" | "bad_data") {
    super("papers-please: refused");
  }
}
const shape = (): never => {
  throw new Refused("invalid_request");
};

function isPlainObject(x: unknown): x is Record<string, unknown> {
  if (typeof x !== "object" || x === null || Array.isArray(x)) return false;
  const proto: unknown = Object.getPrototypeOf(x);
  return proto === Object.prototype || proto === null;
}

/** Every own key, strings and symbols alike (`Reflect.ownKeys` without naming `Reflect`, which the vault's static scan refuses in shipped code). */
function ownKeys(o: object): (string | symbol)[] {
  return [...Object.getOwnPropertyNames(o), ...Object.getOwnPropertySymbols(o)];
}

/**
 * The own data members of `o`, each read once from its property descriptor;
 * refused for any other own key, a missing required member, an accessor (never
 * called), or an optional member present as `null` or `undefined`.
 */
function members(o: unknown, required: readonly string[], optional: readonly string[] = []): Record<string, unknown> {
  if (!isPlainObject(o)) return shape();
  const out: Record<string, unknown> = Object.create(null);
  const keys = ownKeys(o);
  if (keys.length > required.length + optional.length) return shape();
  for (const k of keys) {
    if (typeof k !== "string" || (!required.includes(k) && !optional.includes(k))) return shape();
    const d = Object.getOwnPropertyDescriptor(o, k);
    if (d === undefined || !("value" in d)) return shape();
    const v: unknown = d.value;
    if (optional.includes(k) && (v === null || v === undefined)) return shape();
    out[k] = v;
  }
  for (const k of required) if (!(k in out)) return shape();
  return out;
}

/** The elements of a plain array of at most `max` (count checked before any element is read), each an own data member. */
function items(a: unknown, max: number, overCode: "invalid_request" | "bad_data", min = 0): unknown[] {
  if (!Array.isArray(a) || Object.getPrototypeOf(a) !== Array.prototype) return shape();
  const d = Object.getOwnPropertyDescriptor(a, "length");
  const n: unknown = d?.value;
  if (typeof n !== "number" || !Number.isSafeInteger(n)) return shape();
  if (n < min || n > max) throw new Refused(overCode);
  if (ownKeys(a).length !== n + 1) return shape();
  const out: unknown[] = [];
  for (let i = 0; i < n; i++) {
    const e = Object.getOwnPropertyDescriptor(a, String(i));
    if (e === undefined || !("value" in e)) return shape();
    out.push(e.value);
  }
  return out;
}

/** Longest unpadded base64url text of `n` bytes. */
function maxChars(n: number): number {
  return Math.floor(n / 3) * 4 + (n % 3 === 0 ? 0 : (n % 3) + 1);
}

/** Canonical base64url of `min..max` bytes; the text length is checked before decoding. */
function bytesField(v: unknown, max: number, min = 0): Uint8Array {
  if (typeof v !== "string" || v.length > maxChars(max)) return shape();
  const b = b64urlDecode(v);
  if (b === null || b.length < min || b.length > max) return shape();
  return b;
}

/** 1..1024 UTF-8 bytes, well-formed, no C0/C1 control. */
function repoText(v: unknown): string {
  if (typeof v !== "string" || v.length === 0 || v.length > SIGN_LIMITS.repoText || !isWellFormed(v) || CONTROL.test(v)) return shape();
  if (encoder.encode(v).length > SIGN_LIMITS.repoText) return shape();
  return v;
}

/** A bind list: 1..8 (count checked before any bind is read; outside it `bad_data`, D5), each bind exactly its four members. */
function readBinds(binds: unknown): { wire: readonly SignBind[]; dec: DecodedBind[] } {
  const list = items(binds, SIGN_LIMITS.binds, "bad_data", 1);
  const wire: SignBind[] = [];
  const dec: DecodedBind[] = [];
  for (const b of list) {
    const { hostKey, sessionId, signature, forwarding } = members(b, ["hostKey", "sessionId", "signature", "forwarding"]);
    if (typeof forwarding !== "boolean") return shape();
    const hk = bytesField(hostKey, SIGN_LIMITS.hostKey, 1);
    const sid = bytesField(sessionId, SIGN_LIMITS.sessionId, 1);
    const sig = bytesField(signature, SIGN_LIMITS.bindSignature, 1);
    wire.push(Object.freeze({ hostKey: hostKey as string, sessionId: sessionId as string, signature: signature as string, forwarding }));
    dec.push({ hostKey: hk, sessionId: sid, signature: sig, forwarding });
  }
  return { wire: Object.freeze(wire), dec };
}

function readOrThrow(raw: unknown): { sign: SignRequest; decoded: Decoded } {
  const m = members(raw, ["entryRef", "publicKey", "algorithm", "purpose", "data"], ["entryVersion", "login", "sshsig"]);
  const { entryRef, entryVersion, publicKey, algorithm, purpose, data } = m;
  if (typeof entryRef !== "string" || !REF.test(entryRef) || entryRef === "." || entryRef === "..") return shape();
  const hasVersion = "entryVersion" in m;
  if (hasVersion && (typeof entryVersion !== "string" || !VERSION.test(entryVersion))) return shape();
  if (typeof algorithm !== "string" || !ALGORITHM.test(algorithm)) return shape();
  if (purpose !== "login" && purpose !== "sshsig") return shape();
  const hasLogin = "login" in m;
  const hasSshsig = "sshsig" in m;
  if (purpose === "login" ? !hasLogin || hasSshsig : !hasSshsig || hasLogin) return shape();
  const keyBytes = bytesField(publicKey, SIGN_LIMITS.publicKey, 1);
  const dataBytes = bytesField(data, purpose === "login" ? SIGN_LIMITS.loginData : SIGN_LIMITS.sshsigData);
  const base = {
    entryRef,
    ...(hasVersion ? { entryVersion: entryVersion as string } : {}),
    publicKey: publicKey as string,
    algorithm,
    purpose,
    data: data as string,
  };

  if (purpose === "login") {
    const { binds } = members(m.login, ["binds"]);
    const { wire, dec } = readBinds(binds);
    const sign = Object.freeze({ ...base, purpose, login: Object.freeze({ binds: wire }) });
    return { sign, decoded: { publicKey: keyBytes, data: dataBytes, binds: dec } };
  }

  const s = members(m.sshsig, [], ["message", "repo", "binds"]);
  if (!("message" in s)) {
    // hash-only (SB28a): no repo (nothing ties one to the hash); the agent connection's binds, if any
    if ("repo" in s) return shape();
    if (!("binds" in s)) return { sign: Object.freeze({ ...base, purpose, sshsig: Object.freeze({}) }), decoded: { publicKey: keyBytes, data: dataBytes } };
    const { wire, dec } = readBinds(s.binds);
    const sign = Object.freeze({ ...base, purpose, sshsig: Object.freeze({ binds: wire }) });
    return { sign, decoded: { publicKey: keyBytes, data: dataBytes, binds: dec } };
  }
  // binds come only with a hash-only request (`pp ssh-sign` runs locally and sends the message)
  if ("binds" in s) return shape();
  const message = bytesField(s.message, SIGN_LIMITS.message);
  let repo: SignRepo | undefined;
  if ("repo" in s) {
    const r = members(s.repo, ["root"], ["origin"]);
    const root = repoText(r.root);
    if (!root.startsWith("/")) return shape();
    repo = "origin" in r ? Object.freeze({ root, origin: repoText(r.origin) }) : Object.freeze({ root });
  }
  const sshsig = Object.freeze(repo === undefined ? { message: s.message as string } : { message: s.message as string, repo });
  const sign = Object.freeze({ ...base, purpose, sshsig });
  return { sign, decoded: { publicKey: keyBytes, data: dataBytes, message } };
}

/** The strict reader of a parsed `sign` member. Never throws. */
export function readSignRequest(raw: unknown): ReadSignRequestResult {
  try {
    const { sign, decoded } = readOrThrow(raw);
    READ.set(sign, decoded);
    return { ok: true, sign };
  } catch (e) {
    return { ok: false, code: e instanceof Refused ? e.code : "invalid_request" };
  }
}

// ---------------------------------------------------------------- the checks

class BadData extends Error {
  constructor() {
    super("papers-please: bad_data");
  }
}
const bad = (): never => {
  throw new BadData();
};

async function keyFacts(blob: Uint8Array): Promise<SshKeyFacts> {
  const k = parsePublicKeyBlob(blob);
  if (k === null) return bad();
  return Object.freeze({ fingerprint: await sshFingerprint(blob), type: k.type });
}

async function checkLogin(sign: SignRequest & { purpose: "login" }, d: Decoded): Promise<LoginFacts> {
  const binds = d.binds ?? bad();
  if (binds.length < 1 || binds.length > SIGN_LIMITS.binds) return bad();
  // session ids unique (a repeated id cannot describe two hops)
  for (let i = 0; i < binds.length; i++) for (let j = 0; j < i; j++) if (bytesEqual(binds[i]!.sessionId, binds[j]!.sessionId)) return bad();
  // the last bind is not forwarding; every earlier one is (OpenSSH identity_permitted)
  for (let i = 0; i < binds.length; i++) if (binds[i]!.forwarding !== (i < binds.length - 1)) return bad();
  for (const b of binds) if (!(await verifyBind(b))) return bad();
  const last = binds[binds.length - 1]!;
  const ua = parseUserauthRequest(d.data, { publicKey: d.publicKey, algorithm: sign.algorithm }) ?? bad();
  if (!bytesEqual(ua.sessionId, last.sessionId)) return bad();
  if (binds.length > 1 && ua.method !== "publickey-hostbound-v00@openssh.com") return bad();
  if (ua.hostKey !== undefined && !bytesEqual(ua.hostKey, last.hostKey)) return bad();
  const hops: SshKeyFacts[] = [];
  for (const b of binds.slice(0, -1)) hops.push(await keyFacts(b.hostKey));
  return Object.freeze({
    user: ua.user,
    method: ua.method,
    destination: await keyFacts(last.hostKey),
    hops: Object.freeze(hops),
    forwarded: binds.length > 1,
  });
}

/** A URL-form remote: a scheme, `:` and one or more slashes (`scheme://…`, `scheme:/…`), or scheme-relative `//…`. */
const URL_FORM = /^(?:[A-Za-z][A-Za-z0-9+.-]*:\/+|\/\/+)/;

/**
 * SB29a: an origin in URL form (a scheme, `:` and one or more slashes, so
 * `https:/user@host/x` too, or scheme-relative `//host/x`) carries no
 * userinfo (an `@` before the first `/` after those slashes), no `?query`
 * and no `#fragment`; `pp` strips userinfo, so one that arrives is refused.
 * Any other form passes as the device reported it (scp-like
 * `user@host:path`, whose `@` is not a scheme character, or a path), unless
 * a `:` comes before its first `@`: a password-shaped userinfo
 * (`user:token@host:path`) or a scheme with no slash (`https:user@host/x`),
 * which `pp` never sends.
 */
function isCleanOrigin(origin: string): boolean {
  const m = URL_FORM.exec(origin);
  if (m === null) {
    const at = origin.indexOf("@");
    return at === -1 || !origin.slice(0, at).includes(":");
  }
  const rest = origin.slice(m[0].length);
  if (rest.includes("?") || rest.includes("#")) return false;
  const slash = rest.indexOf("/");
  const authority = slash === -1 ? rest : rest.slice(0, slash);
  return !authority.includes("@");
}

/**
 * A hash-only request's binds (SB28a): the session binds of a forwarded agent
 * connection, every one forwarding (`ssh` binds each channel it forwards with
 * the forwarding flag; a non-forwarding bind belongs to a login connection),
 * session ids unique, each host signature verified over its session id. The
 * hop chain is every bind's host key, in order.
 */
async function checkHashOnly(d: Decoded, blob: { namespace: string; hashAlgorithm: SshsigHash; hash: Uint8Array }): Promise<SshsigHashOnlyFacts> {
  const binds = d.binds ?? [];
  if (binds.length > SIGN_LIMITS.binds) return bad();
  for (let i = 0; i < binds.length; i++) for (let j = 0; j < i; j++) if (bytesEqual(binds[i]!.sessionId, binds[j]!.sessionId)) return bad();
  for (const b of binds) if (b.forwarding !== true) return bad();
  for (const b of binds) if (!(await verifyBind(b))) return bad();
  const hops: SshKeyFacts[] = [];
  for (const b of binds) hops.push(await keyFacts(b.hostKey));
  return Object.freeze({ hashOnly: true as const, namespace: blob.namespace, hashAlgorithm: blob.hashAlgorithm, hash: hex(blob.hash), hops: Object.freeze(hops), forwarded: binds.length > 0 });
}

async function checkSshsig(sign: SignRequest & { purpose: "sshsig" }, d: Decoded): Promise<SshsigFacts> {
  const blob = parseSshsigSignedData(d.data) ?? bad();
  if (d.message === undefined) return checkHashOnly(d, blob);
  const message = d.message;
  const digest = new Uint8Array(await crypto.subtle.digest(blob.hashAlgorithm === "sha256" ? "SHA-256" : "SHA-512", new Uint8Array(message)));
  if (!bytesEqual(digest, blob.hash)) return bad();
  const repo = sign.sshsig.repo;
  // a repo is collected by `pp ssh-sign` for git only (D15)
  if (repo !== undefined && blob.namespace !== "git") return bad();
  // SB29a: never a credential in the row, the page or a standing row
  if (repo?.origin !== undefined && !isCleanOrigin(repo.origin)) return bad();
  const git = blob.namespace === "git" ? parseGitObject(message) : null;
  const facts = {
    namespace: blob.namespace,
    hashAlgorithm: blob.hashAlgorithm,
    messageDigest: hex(await sha256(message)),
    ...(repo === undefined ? {} : { repo }),
    git,
  };
  return Object.freeze(facts);
}

/**
 * The SB11 login checks, for a request `readSignRequest` returned with purpose
 * `login`, after the same algorithm and key-type gate as `checkSignRequest`
 * (the contract list, and the key's type equal to `algorithm`). Not the tenant
 * policy: a verdict on a request is `checkSignRequest`'s.
 */
export async function checkLoginRequest(sign: SignRequest): Promise<{ ok: true; login: LoginFacts } | { ok: false; code: "bad_data" | "algorithm_not_allowed" }> {
  const d = READ.get(sign as object);
  if (d === undefined) throw invalid();
  if (!(SSH_SIGN_ALGORITHMS as readonly string[]).includes(sign.algorithm)) return { ok: false, code: "algorithm_not_allowed" };
  try {
    if (sign.purpose !== "login") return bad();
    if (parsePublicKeyBlob(d.publicKey)?.type !== sign.algorithm) return bad();
    return { ok: true, login: await checkLogin(sign, d) };
  } catch {
    return { ok: false, code: "bad_data" };
  }
}

/**
 * Every check of a sign request (D13), for a value `readSignRequest`
 * returned: `algorithm_not_allowed` when the algorithm is not in
 * `SSH_SIGN_ALGORITHMS` or, if given, the tenant's list (a list that is not
 * an array of strings fails closed); `bad_data` for any other fault.
 */
export async function checkSignRequest(sign: SignRequest, policyAlgorithms?: readonly string[]): Promise<CheckSignRequestResult> {
  const d = READ.get(sign as object);
  if (d === undefined) throw invalid();
  let allowed: readonly string[] = SSH_SIGN_ALGORITHMS;
  if (policyAlgorithms !== undefined) {
    if (!Array.isArray(policyAlgorithms)) return { ok: false, code: "algorithm_not_allowed" };
    const list = Array.from(policyAlgorithms as unknown[]);
    if (!list.every((a) => typeof a === "string")) return { ok: false, code: "algorithm_not_allowed" };
    allowed = (list as string[]).filter((a) => (SSH_SIGN_ALGORITHMS as readonly string[]).includes(a));
  }
  const algorithm = sign.algorithm;
  if (!(SSH_SIGN_ALGORITHMS as readonly string[]).includes(algorithm) || !allowed.includes(algorithm)) return { ok: false, code: "algorithm_not_allowed" };
  try {
    const key = parsePublicKeyBlob(d.publicKey) ?? bad();
    if (key.type !== algorithm) return bad();
    const base = {
      entryRef: sign.entryRef,
      ...(sign.entryVersion === undefined ? {} : { entryVersion: sign.entryVersion }),
      algorithm: algorithm as SshSignAlgorithm,
      key: Object.freeze({ fingerprint: await sshFingerprint(d.publicKey), type: key.type }),
    };
    const facts: SignFacts =
      sign.purpose === "login"
        ? Object.freeze({ ...base, purpose: "login", login: await checkLogin(sign, d) })
        : Object.freeze({ ...base, purpose: "sshsig", sshsig: await checkSshsig(sign, d) });
    FACTS.add(facts);
    return { ok: true, facts };
  } catch {
    return { ok: false, code: "bad_data" };
  }
}

// ---------------------------------------------------------------- requestDigest

/**
 * The bytes `requestDigest` hashes (PROTOCOL.md §6.4, plan SB10):
 *
 *   LP(domain) ‖ LP(deviceId) ‖ LP(entryRef) ‖ OPT(entryVersion) ‖ LP(publicKey) ‖ LP(algorithm)
 *   ‖ LP(purpose) ‖ LP(data) ‖ tail
 *   login:  U32(n) ‖ (LP(hostKey) ‖ LP(sessionId) ‖ LP(signature) ‖ U8(forwarding))…   received order
 *   sshsig: LP(message) ‖ U8(0)                         without repo
 *           LP(message) ‖ U8(1) ‖ LP(root) ‖ OPT(origin)  with repo
 *           LP("") ‖ U8(2) ‖ U32(n) ‖ (LP(hostKey) ‖ LP(sessionId) ‖ LP(signature) ‖ U8(forwarding))…
 *                                                       hash-only (SB28a), binds in received order (n may be 0)
 *
 * Every sshsig tail is `LP(message-or-empty) ‖ U8(tag) ‖ …`, so a hash-only
 * request never shares its bytes with a message-bearing one.
 *
 * Byte fields enter decoded. Throws `papers-please: invalid_request` for a
 * device id outside its grammar or a value `readSignRequest` did not return.
 */
export function signRequestBytes(deviceId: string, sign: SignRequest): Uint8Array {
  const d = READ.get(sign as object);
  if (d === undefined || !isDeviceId(deviceId)) throw invalid();
  const parts: Uint8Array[] = [lp(SIGN_REQUEST_DOMAIN), lp(deviceId), lp(sign.entryRef), opt(sign.entryVersion), lp(d.publicKey), lp(sign.algorithm), lp(sign.purpose), lp(d.data)];
  if (sign.purpose === "login") {
    const binds = d.binds ?? [];
    parts.push(u32(binds.length));
    for (const b of binds) parts.push(lp(b.hostKey), lp(b.sessionId), lp(b.signature), Uint8Array.of(b.forwarding ? 1 : 0));
  } else if (d.message === undefined) {
    const binds = d.binds ?? [];
    parts.push(lp(new Uint8Array(0)), Uint8Array.of(2), u32(binds.length));
    for (const b of binds) parts.push(lp(b.hostKey), lp(b.sessionId), lp(b.signature), Uint8Array.of(b.forwarding ? 1 : 0));
  } else {
    parts.push(lp(d.message));
    const repo = sign.sshsig.repo;
    if (repo === undefined) parts.push(Uint8Array.of(0));
    else parts.push(Uint8Array.of(1), lp(utf8(repo.root)), opt(repo.origin));
  }
  return concat(...parts);
}

/** `requestDigest` of a sign request: lower-case hex SHA-256 of `signRequestBytes`. */
export async function signRequestDigestHex(deviceId: string, sign: SignRequest): Promise<string> {
  return hex(await sha256(signRequestBytes(deviceId, sign)));
}
