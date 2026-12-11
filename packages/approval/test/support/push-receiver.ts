// SPDX-License-Identifier: BUSL-1.1
/**
 * RFC 8291 receiver side, written independently of src/push, for tests only
 * (lifted from spikes/webpush/test/receiver.ts). Decrypts what the sender
 * produced so a test can read the plaintext a push service would carry.
 */
import { b64url, b64urlDecode } from "../../src/util/bytes";

type Bytes = Uint8Array<ArrayBuffer>;

export function ecPrivateJwk(publicRaw: Uint8Array, d: string): JsonWebKey {
  return {
    kty: "EC",
    crv: "P-256",
    x: b64url(publicRaw.slice(1, 33)),
    y: b64url(publicRaw.slice(33, 65)),
    d,
    ext: true,
  };
}

/** Receiver side of RFC 8291: the plaintext of an aes128gcm push body for the given user-agent keys. */
export async function decrypt(body: Uint8Array, uaPublicB64: string, uaPrivateD: string, authB64: string): Promise<Bytes> {
  const salt = body.slice(0, 16);
  const rs = new DataView(body.buffer, body.byteOffset).getUint32(16);
  if (rs !== 4096) throw new Error(`rs ${rs}`);
  const idlen = body[20]!;
  if (idlen !== 65) throw new Error(`idlen ${idlen}`);
  const asPublic = body.slice(21, 21 + idlen);
  const ct = body.slice(21 + idlen);
  const uaPublic = b64urlDecode(uaPublicB64);
  const uaPriv = await crypto.subtle.importKey("jwk", ecPrivateJwk(uaPublic, uaPrivateD), { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  const asPubKey = await crypto.subtle.importKey("raw", asPublic, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const ecdh = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "ECDH", public: asPubKey } as unknown as SubtleCryptoDeriveKeyAlgorithm, uaPriv, 256),
  );
  const enc = new TextEncoder();
  const hkdf = async (s: Uint8Array, ikm: Uint8Array, info: Uint8Array, len: number) => {
    const k = await crypto.subtle.importKey("raw", ikm as Bytes, "HKDF", false, ["deriveBits"]);
    return new Uint8Array(
      await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: s as Bytes, info: info as Bytes }, k, len * 8),
    );
  };
  const keyInfo = new Uint8Array([...enc.encode("WebPush: info\0"), ...uaPublic, ...asPublic]);
  const ikm = await hkdf(b64urlDecode(authB64), ecdh, keyInfo, 32);
  const cek = await hkdf(salt, ikm, enc.encode("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hkdf(salt, ikm, enc.encode("Content-Encoding: nonce\0"), 12);
  const key = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["decrypt"]);
  const padded = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce }, key, ct));
  let end = padded.length - 1;
  while (padded[end] === 0) end--;
  if (padded[end] !== 0x02) throw new Error("missing last-record delimiter");
  return padded.slice(0, end);
}

/** RFC 8291 Appendix A user-agent keys: a subscription a test can decrypt pushes for. */
export const UA = {
  publicKey: "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
  privateD: "q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94",
  auth: "BTBZMqHH6r4Tts7J_aSIgg",
} as const;

/** The plaintext JSON of a captured push request, decrypted with the `UA` keys. */
export async function decryptJson(req: Request): Promise<unknown> {
  const body = new Uint8Array(await req.arrayBuffer());
  return JSON.parse(new TextDecoder().decode(await decrypt(body, UA.publicKey, UA.privateD, UA.auth)));
}
