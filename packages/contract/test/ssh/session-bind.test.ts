// SPDX-License-Identifier: Apache-2.0
/** `session-bind@openssh.com` host signatures (OpenSSH PROTOCOL.agent §4.7; ssh-agent.c process_ext_session_bind), plan SB12. */
import { describe, expect, it } from "vitest";
import { verifyBind } from "../../src/index";
import { cat, hostKey, mpint, pubBlob, str, vectorText, type HostAlg } from "./helpers";

const SID = new Uint8Array(32).map((_, i) => i + 1);

describe("session-bind host signatures", () => {
  it("binds signed by ed25519, ecdsa 256/384/521, rsa-sha2-256/512 host keys verify (keys generated in the test); a flipped byte fails; ssh-rsa SHA-1 and an ML-DSA host key fail (SB12)", async () => {
    const algs: HostAlg[] = ["ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "rsa-sha2-256", "rsa-sha2-512"];
    for (const alg of algs) {
      const k = await hostKey(alg);
      const signature = await k.sign(SID);
      expect(await verifyBind({ hostKey: k.blob, sessionId: SID, signature }), alg).toBe(true);
      // one flipped byte in the signature, the session id or the key
      const s2 = signature.slice();
      s2[s2.length - 1]! ^= 1;
      expect(await verifyBind({ hostKey: k.blob, sessionId: SID, signature: s2 }), `${alg} sig`).toBe(false);
      const sid2 = SID.slice();
      sid2[0]! ^= 1;
      expect(await verifyBind({ hostKey: k.blob, sessionId: sid2, signature }), `${alg} sid`).toBe(false);
      const other = await hostKey(alg);
      expect(await verifyBind({ hostKey: other.blob, sessionId: SID, signature }), `${alg} other key`).toBe(false);
      // trailing bytes after the signature blob
      expect(await verifyBind({ hostKey: k.blob, sessionId: SID, signature: cat(signature, Uint8Array.of(0)) }), `${alg} trailing`).toBe(false);
    }
    // ssh-rsa with a SHA-1 signature: refused though it is valid
    const sha1 = await hostKey("ssh-rsa");
    expect(await verifyBind({ hostKey: sha1.blob, sessionId: SID, signature: await sha1.sign(SID) })).toBe(false);
    // an ML-DSA (hybrid) host key is never verifiable here
    const hybrid = pubBlob(vectorText("mldsa44-ed25519.pub"));
    expect(await verifyBind({ hostKey: hybrid, sessionId: SID, signature: cat(str("ssh-mldsa44-ed25519"), str(new Uint8Array(2484))) })).toBe(false);
  });

  it("a signature algorithm other than the key's, a bad session id length, malformed ECDSA integers: false, never a throw", async () => {
    const ed = await hostKey("ssh-ed25519");
    const ec = await hostKey("ecdsa-sha2-nistp256");
    const rsa = await hostKey("rsa-sha2-256");
    // the ECDSA signature presented under the Ed25519 key, and an ECDSA signature naming another curve
    expect(await verifyBind({ hostKey: ed.blob, sessionId: SID, signature: await ec.sign(SID) })).toBe(false);
    const ecSig = await ec.sign(SID);
    const inner = ecSig.subarray(4 + 19);
    expect(await verifyBind({ hostKey: ec.blob, sessionId: SID, signature: cat(str("ecdsa-sha2-nistp384"), inner) })).toBe(false);
    // r = 0, s = 0, a negative r, r ≥ n
    const n256 = Uint8Array.from(Buffer.from("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", "hex"));
    for (const [r, s] of [
      [new Uint8Array(0), Uint8Array.of(1)],
      [Uint8Array.of(1), new Uint8Array(0)],
    ]) {
      expect(await verifyBind({ hostKey: ec.blob, sessionId: SID, signature: cat(str("ecdsa-sha2-nistp256"), str(cat(mpint(r!), mpint(s!)))) })).toBe(false);
    }
    expect(await verifyBind({ hostKey: ec.blob, sessionId: SID, signature: cat(str("ecdsa-sha2-nistp256"), str(cat(str(Uint8Array.of(0x80)), mpint(Uint8Array.of(1))))) })).toBe(false);
    expect(await verifyBind({ hostKey: ec.blob, sessionId: SID, signature: cat(str("ecdsa-sha2-nistp256"), str(cat(mpint(n256), mpint(Uint8Array.of(1))))) })).toBe(false);
    // an RSA signature longer than the modulus
    const rsaSig = await rsa.sign(SID);
    expect(await verifyBind({ hostKey: rsa.blob, sessionId: SID, signature: cat(str("rsa-sha2-256"), str(cat(Uint8Array.of(0), rsaSig.subarray(4 + 12 + 4)))) })).toBe(false);
    // session id empty or over 128 bytes
    expect(await verifyBind({ hostKey: ed.blob, sessionId: new Uint8Array(0), signature: await ed.sign(new Uint8Array(0)) })).toBe(false);
    const long = new Uint8Array(129);
    expect(await verifyBind({ hostKey: ed.blob, sessionId: long, signature: await ed.sign(long) })).toBe(false);
    // not bytes at all
    expect(await verifyBind({ hostKey: "x", sessionId: SID, signature: SID } as unknown as Parameters<typeof verifyBind>[0])).toBe(false);
    expect(await verifyBind(null as unknown as Parameters<typeof verifyBind>[0])).toBe(false);
  });

  it("a small-order or non-canonical Ed25519 host key never verifies, whatever the signature (F4)", async () => {
    const h = (x: string) => Uint8Array.from(Buffer.from(x, "hex"));
    const identity = h("01" + "00".repeat(31));
    // the identity point as host key, R = identity, S = 0: valid for every message under plain Ed25519
    const sig = cat(str("ssh-ed25519"), str(cat(identity, new Uint8Array(32))));
    expect(await verifyBind({ hostKey: cat(str("ssh-ed25519"), str(identity)), sessionId: SID, signature: sig })).toBe(false);
    const small = [
      "01" + "00".repeat(31),
      "ec" + "ff".repeat(30) + "7f",
      "00".repeat(32),
      "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
      "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    ];
    for (const y of small) {
      for (const signBit of [0, 0x80]) {
        const k = h(y);
        k[31]! |= signBit;
        expect(await verifyBind({ hostKey: cat(str("ssh-ed25519"), str(k)), sessionId: SID, signature: sig }), `${y} ${signBit}`).toBe(false);
      }
    }
    // non-canonical y (y ≥ p), e.g. p + 1, which is the identity again
    expect(await verifyBind({ hostKey: cat(str("ssh-ed25519"), str(h("ee" + "ff".repeat(30) + "7f"))), sessionId: SID, signature: sig })).toBe(false);
    // an ordinary key still verifies
    const ok = await hostKey("ssh-ed25519");
    expect(await verifyBind({ hostKey: ok.blob, sessionId: SID, signature: await ok.sign(SID) })).toBe(true);
  });
});
