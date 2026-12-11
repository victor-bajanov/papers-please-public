// SPDX-License-Identifier: Apache-2.0
// PROVISIONAL (phase 4a): the RFC 9421 profile of PROTOCOL.md §9, signer and
// strict verifier, used only to generate and check the vectors.

import { b64, fromB64, sha256, utf8 } from "./enc.mjs";
import { N, bytesToInt, signDeterministic, webcryptoVerify } from "./p256.mjs";

export const LABEL = "pp";
export const ALG = "ecdsa-p256-sha256";
export const TAG = "papers-please-device-v1";
export const COMPONENTS = ['"@method"', '"@authority"', '"@path"', '"content-digest"'];
export const WINDOW_SECONDS = 60;

export async function contentDigest(body) {
  return `sha-256=:${b64(await sha256(body))}:`;
}

/** The value of the `pp` member of Signature-Input; also the `@signature-params` line. */
export function signatureParams({ created, nonce, keyid, components = COMPONENTS, alg = ALG, tag = TAG, order }) {
  const params = { created: String(created), nonce: `"${nonce}"`, keyid: `"${keyid}"`, alg: `"${alg}"`, tag: `"${tag}"` };
  const keys = order ?? ["created", "nonce", "keyid", "alg", "tag"];
  return `(${components.join(" ")})` + keys.map((k) => `;${k}=${params[k]}`).join("");
}

/**
 * The RFC 9421 §2.5 signature base. `values` maps a component identifier
 * (with quotes) to its value. Lines are joined with LF; no trailing LF.
 */
export function signatureBase(values, paramsValue, components = COMPONENTS) {
  const lines = components.map((c) => {
    if (!(c in values)) throw new Error(`no value for ${c}`);
    return `${c}: ${values[c]}`;
  });
  lines.push(`"@signature-params": ${paramsValue}`);
  return lines.join("\n");
}

export function componentValues({ method, authority, path, contentDigest: cd, extra = {} }) {
  return { '"@method"': method, '"@authority"': authority, '"@path"': path, '"content-digest"': cd, ...extra };
}

export async function sign(d, base) {
  return (await signDeterministic(d, utf8(base))).lowS;
}

const SIG_INPUT_RE =
  /^pp=\("@method" "@authority" "@path" "content-digest"\);created=(0|[1-9][0-9]{0,14});nonce="([A-Za-z0-9_-]{21}[AQgw])";keyid="(ppd_[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048])";alg="ecdsa-p256-sha256";tag="papers-please-device-v1"$/;
const SIG_RE = /^pp=:([A-Za-z0-9+/]{85}[AQgw]==):$/;

/**
 * Strict verifier. `req` = { method, authority, path, query (string|null),
 * headers: { "content-digest"?, "signature-input"?, "signature"? }, body: Uint8Array }.
 * `lookup(keyid)` returns the 65-byte public key or null. `seen(keyid, nonce)`
 * returns true while the pair is recorded (kept until now > created + 60). Never throws on malformed input.
 * Returns { ok: true, keyid, nonce } or { ok: false, error }.
 */
export async function verify(req, now, lookup, seen) {
  const fail = (error) => ({ ok: false, error });
  if (req.method !== "POST") return fail("method_not_allowed");
  if (req.query !== null) return fail("query_not_allowed");
  const h = req.headers;
  for (const name of ["content-digest", "signature-input", "signature"]) {
    if (typeof h[name] !== "string") return fail("missing_header");
  }
  const m = SIG_INPUT_RE.exec(h["signature-input"]);
  if (!m) return fail("bad_signature_input");
  const created = Number(m[1]);
  const nonce = m[2];
  const keyid = m[3];
  if (Math.abs(now - created) > WINDOW_SECONDS) return fail("stale");
  const pub = lookup(keyid);
  if (!pub) return fail("unknown_key");
  if (h["content-digest"] !== (await contentDigest(req.body))) return fail("bad_content_digest");
  const sm = SIG_RE.exec(h["signature"]);
  if (!sm) return fail("bad_signature");
  let sig;
  try {
    sig = fromB64(sm[1]);
  } catch {
    return fail("bad_signature");
  }
  const r = bytesToInt(sig.subarray(0, 32));
  const s = bytesToInt(sig.subarray(32));
  if (r === 0n || r >= N || s === 0n || s > N / 2n) return fail("bad_signature");
  const base = signatureBase(
    componentValues({ method: req.method, authority: req.authority, path: req.path, contentDigest: h["content-digest"] }),
    h["signature-input"].slice(LABEL.length + 1),
  );
  let valid = false;
  try {
    valid = await webcryptoVerify(pub, sig, utf8(base));
  } catch {
    valid = false;
  }
  if (!valid) return fail("bad_signature");
  if (seen(keyid, nonce)) return fail("replayed_nonce");
  return { ok: true, keyid, nonce };
}

