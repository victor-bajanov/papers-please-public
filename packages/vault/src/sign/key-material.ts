// SPDX-License-Identifier: BUSL-1.1
/**
 * SSH signing keys as the vault reads them (D9, D19, plan SB14; spike
 * `spikes/ssh-agent-entry-format`, findings 2 and 5 to 9).
 *
 * `parseSigningKey(material)` accepts exactly two forms:
 * - `pkcs8-pem` (the vault's SSH Key items, field type `SSHKEY`): a `PRIVATE
 *   KEY` PEM whose DER is the exact 83-byte Ed25519 PKCS#8 v2 layout
 *   `3051020101 300506032b6570 04220420 <seed 32> 812100 <public 32>`.
 *   workerd refuses v2 (finding 9), so the seed is rebuilt into the 48-byte
 *   v1 layout `302e020100300506032b657004220420 ‖ seed` and imported. Any
 *   other DER (v1, another length, order, OID or version) is refused.
 * - `openssh-base64` (D9): one line of canonical base64 of an `OPENSSH
 *   PRIVATE KEY` PEM holding `openssh-key-v1`, cipher and KDF `none`, empty
 *   KDF options, one key, equal check ints, padding `1, 2, 3, …` (fewer than
 *   8 bytes, to a multiple of 8), type `ssh-ed25519` (public 32 ‖ private
 *   seed ‖ public 64) or `ssh-mldsa44-ed25519` (public ML-DSA-44 1312 ‖
 *   Ed25519 32; private ML-DSA-44 seed 32 ‖ Ed25519 seed 32; finding 5).
 * A structural fault is `malformed_entry` (a `VaultError`). The public key
 * derived from the seeds (WebCrypto `getPublicKey`) must equal every public
 * half the item carries: the PKCS#8's attached key, the file's public blob
 * and its private section's public key (and, for `ssh-ed25519`, the copy
 * inside its private string), and the item's `.pub` line when present;
 * any difference is `key_mismatch` (a `SignKeyError`). A `.pub` line that is
 * not `type SP base64 [SP comment]` is `malformed_entry`.
 *
 * Invariant 7 (the key lives only in the signing call): the seeds and the
 * PKCS#8 bytes handed to `importKey` are zeroed as soon as it returns, as
 * are the decoded key bytes; the imported keys are not extractable and are
 * held only by the returned `sign`, which is one-shot: it drops them on its
 * first call. Nothing here keeps a key, a seed or a `CryptoKey` across calls.
 * WebCrypto only (D3); ML-DSA-44 needs `webcrypto_modern_algorithms` (D20).
 * A WebCrypto failure is `unavailable`. Errors carry fixed text only.
 */
import { b64Decode, SIGN_LIMITS, SshReader, VaultError, type SshSignAlgorithm } from "@papers-please/contract";
import { ownValue } from "../util/own";
import { freshVaultError } from "../util/vault-error";
import { sshSignatureBlob, type SigningKeys } from "./ssh-signer";

/** The one key an item holds, as the signing reader found it (`signing-key.ts`). Never released, never logged. */
export interface SigningKeyMaterial {
  readonly kind: "pkcs8-pem" | "openssh-base64";
  readonly value: string;
  /** The item's `.pub` line, when it has one. */
  readonly publicLine?: string;
  /**
   * The item's title, cleaned (`usableLabel`), when it shows something.
   * Display-only: the sign route reports it to the verifier after a 200;
   * never parsed here, never logged, and it never decides anything.
   */
  readonly label?: string;
}

export const SIGN_KEY_ERROR_CODES = Object.freeze(["not_signing_key", "key_mismatch"] as const);
export type SignKeyErrorCode = (typeof SIGN_KEY_ERROR_CODES)[number];

const SIGN_KEY_ERROR_TEXT: Record<SignKeyErrorCode, string> = {
  not_signing_key: "vault entry holds no signing key",
  key_mismatch: "vault entry key does not match",
};

/**
 * A signing refusal that is not a `VaultError`: the entry holds no key
 * (`not_signing_key`, D19) or its key disagrees with a public half it must
 * equal (`key_mismatch`). Fixed text per code, never a value.
 */
export class SignKeyError extends Error {
  readonly code: SignKeyErrorCode;

  constructor(code: SignKeyErrorCode) {
    super(`papers-please vault: ${SIGN_KEY_ERROR_TEXT[code]}`);
    this.name = "SignKeyError";
    this.code = code;
  }
}

/** A parsed signing key: its type, its public key blob, and the one-shot `sign` that alone holds the imported keys. */
export interface ParsedSigningKey {
  readonly type: SshSignAlgorithm;
  /** `string type ‖ string key`, derived from the seeds. */
  readonly publicBlob: Uint8Array;
  /** The SSH signature blob of `data` (`ssh-signer.ts`). Once only: a second call rejects. Every refusal is `VaultError("unavailable")`, and it spends the key. */
  sign(data: Uint8Array): Promise<Uint8Array>;
  /**
   * Lets go of the imported keys now, not when the collector runs: `sign`
   * then refuses as after a signature. Idempotent; never throws. The seeds
   * were zeroed at import, and the keys are non-extractable `CryptoKey`s,
   * which no script can wipe, so dropping the only reference is the release.
   */
  drop(): void;
}

/** A `pkcs8-pem` value, in characters (the 83-byte key's PEM is about 170). */
export const PKCS8_PEM_MAX_CHARS = 1024;
/** An `openssh-base64` value, in characters (a `ssh-mldsa44-ed25519` file is about 5300). */
export const OPENSSH_LINE_MAX_CHARS = 8192;
/** A `.pub` line, in characters. */
export const PUBLIC_LINE_MAX_CHARS = 8192;
/** An OpenSSH private section, bytes (a `ssh-mldsa44-ed25519` one is 1480 with a short comment). */
const PRIVATE_SECTION_MAX = 6144;
const COMMENT_MAX = 2048;

const ED25519 = 32;
const MLDSA44_PUBLIC = 1312;
const SEED = 32;
const PKCS8_V2_HEAD = hexBytes("3051020101300506032b657004220420");
const PKCS8_V2_MID = hexBytes("812100");
const PKCS8_V2_LENGTH = PKCS8_V2_HEAD.length + SEED + PKCS8_V2_MID.length + ED25519;
const PKCS8_V1_HEAD = hexBytes("302e020100300506032b657004220420");
const OPENSSH_MAGIC = "openssh-key-v1\0";

const BASE64_LINE = /^[A-Za-z0-9+/]+={0,2}$/;
const PUBLIC_LINE = /^([\x21-\x7e]+) ([A-Za-z0-9+/]+={0,2})(?: ([^\p{Cc}]*))?$/u;

const encoder = new TextEncoder();

function hexBytes(h: string): Uint8Array {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(2 * i, 2 * i + 2), 16);
  return out;
}

function malformed(): never {
  throw new VaultError("malformed_entry");
}

function mismatch(): never {
  throw new SignKeyError("key_mismatch");
}

function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i]! ^ b[i]!;
  return d === 0;
}

function startsWith(b: Uint8Array, head: Uint8Array, at = 0): boolean {
  return b.length >= at + head.length && equal(b.subarray(at, at + head.length), head);
}

function sshString(b: Uint8Array): Uint8Array {
  const out = new Uint8Array(4 + b.length);
  const n = b.length;
  out.set([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
  out.set(b, 4);
  return out;
}

function blobOf(type: SshSignAlgorithm, key: Uint8Array): Uint8Array {
  const t = sshString(encoder.encode(type));
  const k = sshString(key);
  const out = new Uint8Array(t.length + k.length);
  out.set(t);
  out.set(k, t.length);
  return out;
}

/**
 * The decoded body of a PEM with exactly `label`: a BEGIN line, one or more
 * non-empty base64 lines, an END line, at most one final line end; `\n` or
 * `\r\n`. Canonical padded base64 only. `null` otherwise.
 */
function pemBody(text: string, label: string): Uint8Array | null {
  let t = text;
  if (t.endsWith("\r\n")) t = t.slice(0, -2);
  else if (t.endsWith("\n")) t = t.slice(0, -1);
  const lines = t.split(/\r?\n/);
  if (lines.length < 3 || lines[0] !== `-----BEGIN ${label}-----` || lines[lines.length - 1] !== `-----END ${label}-----`) return null;
  const body = lines.slice(1, -1);
  if (body.some((l) => !BASE64_LINE.test(l))) return null;
  // Known floor (review F5): for non-canonical base64, the contract's `b64Decode` decodes, then drops the bytes
  // unzeroed when re-encoding differs (here and for the D9 line in `parseOpenssh`); JS strings cannot be wiped either.
  return b64Decode(body.join(""));
}

/** The `.pub` line's type word and blob; `malformed_entry` when it is not a `.pub` line. One final line end is allowed. */
function parsePublicLine(line: string): { word: string; blob: Uint8Array } {
  let t = line;
  if (t.endsWith("\r\n")) t = t.slice(0, -2);
  else if (t.endsWith("\n")) t = t.slice(0, -1);
  const m = PUBLIC_LINE.exec(t);
  if (m === null) malformed();
  const blob = b64Decode(m[2]!);
  if (blob === null || blob.length > SIGN_LIMITS.publicKey) malformed();
  return { word: m[1]!, blob };
}

/** What a parse found, before any key is imported. Every byte array here is the parser's own, zeroed afterwards. */
interface Found {
  type: SshSignAlgorithm;
  /** The Ed25519 seed, and for the composite the ML-DSA-44 seed. */
  edSeed: Uint8Array;
  mlSeed?: Uint8Array;
  /** Public halves the key must equal, as blobs (`string type ‖ string key`). */
  claimedBlobs: Uint8Array[];
  /** Raw Ed25519 public keys the derived one must equal (the PKCS#8's attached key; `ssh-ed25519`'s private copy). */
  claimedEd: Uint8Array[];
  /** Buffers to zero once the keys are imported. */
  wipe: Uint8Array[];
}

function parsePkcs8(value: string): Found {
  if (value.length > PKCS8_PEM_MAX_CHARS) malformed();
  const der = pemBody(value, "PRIVATE KEY");
  if (der === null) malformed();
  if (der.length !== PKCS8_V2_LENGTH || !startsWith(der, PKCS8_V2_HEAD) || !startsWith(der, PKCS8_V2_MID, PKCS8_V2_HEAD.length + SEED)) {
    der.fill(0);
    malformed();
  }
  const seedAt = PKCS8_V2_HEAD.length;
  const edSeed = der.subarray(seedAt, seedAt + SEED);
  const attached = der.slice(seedAt + SEED + PKCS8_V2_MID.length);
  return { type: "ssh-ed25519", edSeed, claimedBlobs: [], claimedEd: [attached], wipe: [der] };
}

function asciiText(b: Uint8Array): string | null {
  let s = "";
  for (const x of b) {
    if (x > 0x7e) return null;
    s += String.fromCharCode(x);
  }
  return s;
}

function parseOpenssh(value: string): Found {
  if (value.length > OPENSSH_LINE_MAX_CHARS || !BASE64_LINE.test(value)) malformed();
  const pemBytes = b64Decode(value);
  if (pemBytes === null) malformed();
  const text = asciiText(pemBytes);
  pemBytes.fill(0);
  if (text === null) malformed();
  const bin = pemBody(text, "OPENSSH PRIVATE KEY");
  if (bin === null) malformed();
  const wipe: Uint8Array[] = [bin];
  try {
    const r = new SshReader(bin);
    const magic = r.raw(OPENSSH_MAGIC.length);
    if (magic === null || asciiText(magic) !== OPENSSH_MAGIC) malformed();
    if (r.name(64) !== "none" || r.name(64) !== "none" || r.string(0) === null || r.u32() !== 1) malformed();
    const outerBlob = r.string(SIGN_LIMITS.publicKey);
    const section = r.string(PRIVATE_SECTION_MAX);
    // the section is a copy holding both seeds: registered for wiping before any check can refuse (review F2)
    if (section !== null) wipe.push(section);
    if (outerBlob === null || section === null || !r.done()) malformed();
    if (section.length % 8 !== 0) malformed();
    const p = new SshReader(section);
    const check1 = p.u32();
    const check2 = p.u32();
    if (check1 === null || check1 !== check2) malformed();
    const type = p.name(SIGN_LIMITS.algorithmName);
    let found: Found;
    if (type === "ssh-ed25519") {
      const pub = p.string(ED25519);
      const priv = p.string(2 * ED25519);
      if (pub === null || priv === null) malformed();
      wipe.push(priv);
      if (pub.length !== ED25519 || priv.length !== 2 * ED25519) malformed();
      found = { type, edSeed: priv.subarray(0, SEED), claimedBlobs: [outerBlob, blobOf(type, pub)], claimedEd: [priv.slice(SEED)], wipe };
    } else if (type === "ssh-mldsa44-ed25519") {
      const pub = p.string(MLDSA44_PUBLIC + ED25519);
      const priv = p.string(2 * SEED);
      if (pub === null || priv === null) malformed();
      wipe.push(priv);
      if (pub.length !== MLDSA44_PUBLIC + ED25519 || priv.length !== 2 * SEED) malformed();
      found = { type, mlSeed: priv.subarray(0, SEED), edSeed: priv.subarray(SEED), claimedBlobs: [outerBlob, blobOf(type, pub)], claimedEd: [], wipe };
    } else {
      return malformed();
    }
    if (p.string(COMMENT_MAX) === null) malformed();
    const n = p.remaining;
    const padding = n < 8 ? p.raw(n) : null;
    if (padding === null || !p.done() || !padding.every((x, i) => x === i + 1)) malformed();
    return found;
  } catch (e) {
    for (const b of wipe) b.fill(0);
    throw e;
  }
}

/** A Ed25519 private key from its seed (v1 PKCS#8, zeroed after import) and its raw public key. */
async function importEd25519(seed: Uint8Array): Promise<{ key: CryptoKey; publicKey: Uint8Array }> {
  const der = new Uint8Array(PKCS8_V1_HEAD.length + SEED);
  der.set(PKCS8_V1_HEAD);
  der.set(seed, PKCS8_V1_HEAD.length);
  let key: CryptoKey;
  try {
    key = await crypto.subtle.importKey("pkcs8", der, { name: "Ed25519" }, false, ["sign"]);
  } finally {
    der.fill(0);
  }
  return { key, publicKey: await publicOf(key, "raw") };
}

/** A ML-DSA-44 private key from its 32-byte seed (zeroed after import) and its raw public key. */
async function importMldsa44(seed: Uint8Array): Promise<{ key: CryptoKey; publicKey: Uint8Array }> {
  const s = new Uint8Array(seed);
  let key: CryptoKey;
  try {
    key = await crypto.subtle.importKey("raw-seed" as "raw", s, { name: "ML-DSA-44" }, false, ["sign"]);
  } finally {
    s.fill(0);
  }
  return { key, publicKey: await publicOf(key, "raw-public") };
}

/** The raw public key of a private `CryptoKey` (WebCrypto modern algorithms' `getPublicKey`). */
async function publicOf(key: CryptoKey, format: "raw" | "raw-public"): Promise<Uint8Array> {
  const subtle = crypto.subtle as SubtleCrypto & { getPublicKey(key: CryptoKey, usages: string[]): Promise<CryptoKey> };
  const pub = await subtle.getPublicKey(key, ["verify"]);
  return new Uint8Array((await crypto.subtle.exportKey(format as "raw", pub)) as ArrayBuffer);
}

/** Reads `material` once, as own data members, into fresh values. */
function readMaterial(material: unknown): { kind: SigningKeyMaterial["kind"]; value: string; publicLine?: string } {
  if (typeof material !== "object" || material === null) malformed();
  const kind = ownValue(material, "kind");
  const value = ownValue(material, "value");
  const publicLine = ownValue(material, "publicLine");
  if ((kind !== "pkcs8-pem" && kind !== "openssh-base64") || typeof value !== "string") malformed();
  if (publicLine !== undefined && (typeof publicLine !== "string" || publicLine.length > PUBLIC_LINE_MAX_CHARS)) malformed();
  return { kind, value, ...(publicLine !== undefined ? { publicLine } : {}) };
}

/**
 * A fresh signing refusal from any thrown value: a real `SignKeyError` whose
 * own data property `code` is one of its codes keeps that code; anything else
 * goes through `freshVaultError` (a contract code kept, else `unavailable`).
 * So nothing thrown on the way (a WebCrypto failure, a forged error) carries
 * text or a foreign code out.
 */
export function freshSigningError(e: unknown): VaultError | SignKeyError {
  if (e instanceof SignKeyError) {
    let code: unknown;
    try {
      code = Object.getOwnPropertyDescriptor(e, "code")?.value;
    } catch {
      return new VaultError("unavailable");
    }
    return code === "not_signing_key" || code === "key_mismatch" ? new SignKeyError(code) : new VaultError("unavailable");
  }
  return freshVaultError(e);
}

/**
 * The signing key `material` holds: its type, its public key blob, and a
 * one-shot `sign`. Refuses with `malformed_entry` (structure), `key_mismatch`
 * (a public half that disagrees) or `unavailable` (WebCrypto).
 */
export async function parseSigningKey(material: SigningKeyMaterial): Promise<ParsedSigningKey> {
  let found: Found | undefined;
  try {
    const m = readMaterial(material);
    const line = m.publicLine === undefined ? undefined : parsePublicLine(m.publicLine);
    found = m.kind === "pkcs8-pem" ? parsePkcs8(m.value) : parseOpenssh(m.value);
    const { type } = found;
    let ml: { key: CryptoKey; publicKey: Uint8Array } | undefined;
    if (found.mlSeed !== undefined) ml = await importMldsa44(found.mlSeed);
    const ed = await importEd25519(found.edSeed);
    for (const b of found.wipe) b.fill(0);
    const derived = blobOf(type, ml === undefined ? ed.publicKey : concat(ml.publicKey, ed.publicKey));
    if (ml !== undefined && ml.publicKey.length !== MLDSA44_PUBLIC) mismatch();
    if (ed.publicKey.length !== ED25519) mismatch();
    for (const k of found.claimedEd) if (!equal(k, ed.publicKey)) mismatch();
    for (const b of found.claimedBlobs) if (!equal(b, derived)) mismatch();
    if (line !== undefined && (line.word !== type || !equal(line.blob, derived))) mismatch();
    let keys: SigningKeys | undefined = { ed25519: ed.key, ...(ml !== undefined ? { mldsa44: ml.key } : {}) };
    // every refusal of sign (a second call, bad data, a WebCrypto throw) is a fresh, fixed-text `unavailable` (review F3)
    const sign = async (data: Uint8Array): Promise<Uint8Array> => {
      const k = keys;
      keys = undefined;
      if (k === undefined) throw new VaultError("unavailable");
      try {
        return await sshSignatureBlob(type, data, k);
      } catch {
        throw new VaultError("unavailable");
      }
    };
    const drop = (): void => {
      keys = undefined;
    };
    return Object.freeze({ type, publicBlob: derived, sign, drop });
  } catch (e) {
    throw freshSigningError(e);
  } finally {
    if (found !== undefined) for (const b of found.wipe) b.fill(0);
  }
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
}
