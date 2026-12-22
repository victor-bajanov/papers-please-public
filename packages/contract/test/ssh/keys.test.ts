// SPDX-License-Identifier: Apache-2.0
/** SSH public key blobs and fingerprints (RFC 4253 §6.6, RFC 5656 §3.1, RFC 8709 §4, OpenSSH's composite key). */
import { describe, expect, it } from "vitest";
import { parsePublicKeyBlob, sshFingerprint } from "../../src/index";
import { cat, fromB64, hostKey, mpint, opensshFingerprint, pubBlob, str, u32, vectorText } from "./helpers";

/** OpenSSH's regress/unittests/sshkey/testdata at the vectors' commit: `.pub` lines and their `.fp` files. */
const SSHKEY_FP = [
  ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFOG6kY7Rf4UtCFvPwKgo/BztXck2xC4a2WyA34XtIwZ ED25519 test key #1", "SHA256:L3k/oJubblSY0lB9Ulsl7emDMnRPKm/8udf2ccwk560"],
  ["ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBAxZW5ZDq1vcnSlYbTPvQGN3PbGgRO0ht5Rcd/JwWr5AAw2iPY4d/5Lxvybfb6ZttqsKJJUwhg38wpF5CCmlpQc= ECDSA test key #1", "SHA256:8ty77fOpABat1y88aNdclQTfU+lVvWe7jYZGw8VYtfg"],
  ["ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDLV5lUTt7FrADseB/CGhEZzpoojjEW5y8+ePvLppmK3MmMI18ud6vxzpK3bwZLYkVSyfJYI0HmIuGhdu7yMrW6wb84gbq8C31Xoe9EORcIUuGSvDKdNSM1SjlhDquRblDFB8kToqXyx1lqrXecXylxIUOL0jE+u0rU1967pDJx+w== RSA test key #1", "SHA256:l6itGumSMcRBBAFteCgmjQBIXqLK/jFGUH3viHX1RmE"],
] as const;

describe("public key blobs", () => {
  it("ssh-ed25519 and ssh-mldsa44-ed25519 public blobs parse (OpenSSH's .pub vectors); fingerprints equal OpenSSH's .fp form", async () => {
    const ed = pubBlob(vectorText("ed25519.pub"));
    const k = parsePublicKeyBlob(ed);
    expect(k?.type).toBe("ssh-ed25519");
    expect(k && k.type === "ssh-ed25519" ? k.key.length : 0).toBe(32);
    const hy = pubBlob(vectorText("mldsa44-ed25519.pub"));
    const h = parsePublicKeyBlob(hy);
    expect(h?.type).toBe("ssh-mldsa44-ed25519");
    if (h?.type !== "ssh-mldsa44-ed25519") throw new Error("type");
    expect([h.mldsa.length, h.ed25519.length]).toEqual([1312, 32]);
    // the composite key is ML-DSA-44 (1312) then Ed25519 (32), one string
    expect(cat(h.mldsa, h.ed25519)).toEqual(hy.subarray(4 + 19 + 4));
    for (const blob of [ed, hy]) expect(await sshFingerprint(blob)).toBe(opensshFingerprint(blob));
    for (const [line, fp] of SSHKEY_FP) expect(await sshFingerprint(pubBlob(line))).toBe(fp);
    expect(await sshFingerprint(ed)).toMatch(/^SHA256:[A-Za-z0-9+/]{43}$/);
  });

  it("ecdsa 256/384/521 and ssh-rsa host blobs parse; RSA under 2048 or over 8192 bits, a wrong curve name, a point not on the curve, trailing bytes: null", async () => {
    expect(parsePublicKeyBlob(pubBlob(SSHKEY_FP[1][0]))?.type).toBe("ecdsa-sha2-nistp256");
    for (const alg of ["ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"] as const) {
      const { blob } = await hostKey(alg);
      expect(parsePublicKeyBlob(blob)?.type, alg).toBe(alg);
      expect(parsePublicKeyBlob(cat(blob, Uint8Array.of(0))), `${alg} trailing`).toBeNull();
      // the curve identifier must name the type's own curve
      const wrong = alg === "ecdsa-sha2-nistp256" ? "nistp384" : "nistp256";
      const id = alg.slice("ecdsa-sha2-".length);
      const point = blob.subarray(4 + alg.length + 4 + id.length);
      expect(parsePublicKeyBlob(cat(str(alg), str(wrong), point)), `${alg} wrong curve`).toBeNull();
      // a point off the curve: flip the last byte of y
      const off = blob.slice();
      off[off.length - 1]! ^= 1;
      expect(parsePublicKeyBlob(off), `${alg} off curve`).toBeNull();
      // compressed and infinity encodings
      const size = (point.length - 5) / 2;
      expect(parsePublicKeyBlob(cat(str(alg), str(id), str(cat(Uint8Array.of(2), point.subarray(5, 5 + size)))))).toBeNull();
      expect(parsePublicKeyBlob(cat(str(alg), str(id), str(Uint8Array.of(0))))).toBeNull();
    }
    const rsa = await hostKey("rsa-sha2-256", 2048);
    const parsed = parsePublicKeyBlob(rsa.blob);
    expect(parsed?.type).toBe("ssh-rsa");
    expect(parsed && parsed.type === "ssh-rsa" ? parsed.bits : 0).toBe(2048);
    expect(parsePublicKeyBlob(cat(rsa.blob, Uint8Array.of(0)))).toBeNull();
    // OpenSSH's 1024-bit test key is too small
    expect(parsePublicKeyBlob(pubBlob(SSHKEY_FP[2][0]))).toBeNull();
    // 8192 bits is the largest accepted, 8193 is refused (moduli built by hand: only the size is read)
    const modulus = (bits: number) => {
      const m = new Uint8Array(Math.ceil(bits / 8)).fill(0xff);
      m[0] = (1 << (bits % 8 || 8)) - 1;
      return m;
    };
    expect(parsePublicKeyBlob(cat(str("ssh-rsa"), mpint(Uint8Array.of(1, 0, 1)), mpint(modulus(8192))))?.type).toBe("ssh-rsa");
    expect(parsePublicKeyBlob(cat(str("ssh-rsa"), mpint(Uint8Array.of(1, 0, 1)), mpint(modulus(8193))))).toBeNull();
    expect(parsePublicKeyBlob(cat(str("ssh-rsa"), mpint(Uint8Array.of(1, 0, 1)), mpint(modulus(2047))))).toBeNull();
    // an even or tiny exponent, a non-canonical mpint (superfluous leading zero), a negative modulus
    expect(parsePublicKeyBlob(cat(str("ssh-rsa"), mpint(Uint8Array.of(1, 0, 0)), mpint(modulus(2048))))).toBeNull();
    expect(parsePublicKeyBlob(cat(str("ssh-rsa"), mpint(Uint8Array.of(1)), mpint(modulus(2048))))).toBeNull();
    expect(parsePublicKeyBlob(cat(str("ssh-rsa"), str(Uint8Array.of(0, 1, 0, 1)), mpint(modulus(2048))))).toBeNull();
    expect(parsePublicKeyBlob(cat(str("ssh-rsa"), mpint(Uint8Array.of(1, 0, 1)), str(modulus(2048))))).toBeNull();
  });

  it("an sk- type and a certificate type: null", async () => {
    const ed = pubBlob(vectorText("ed25519.pub"));
    const raw = ed.subarray(4 + 11 + 4);
    expect(parsePublicKeyBlob(cat(str("sk-ssh-ed25519@openssh.com"), str(raw), str("ssh:")))).toBeNull();
    expect(parsePublicKeyBlob(cat(str("ssh-ed25519-cert-v01@openssh.com"), str(new Uint8Array(32)), str(raw)))).toBeNull();
    const ec = (await hostKey("ecdsa-sha2-nistp256")).blob;
    expect(parsePublicKeyBlob(cat(str("sk-ecdsa-sha2-nistp256@openssh.com"), ec.subarray(4 + 19), str("ssh:")))).toBeNull();
    expect(parsePublicKeyBlob(cat(str("ssh-dss"), str(new Uint8Array(4))))).toBeNull();
  });

  it("wrong sizes, an empty or non-byte input: null; never throws", () => {
    expect(parsePublicKeyBlob(cat(str("ssh-ed25519"), str(new Uint8Array(31))))).toBeNull();
    expect(parsePublicKeyBlob(cat(str("ssh-mldsa44-ed25519"), str(new Uint8Array(1343))))).toBeNull();
    expect(parsePublicKeyBlob(new Uint8Array(0))).toBeNull();
    expect(parsePublicKeyBlob(u32(0xffffffff))).toBeNull();
    expect(parsePublicKeyBlob("ssh-ed25519" as unknown as Uint8Array)).toBeNull();
    expect(parsePublicKeyBlob(fromB64("AAAA"))).toBeNull();
  });
});
