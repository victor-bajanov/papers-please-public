// SPDX-License-Identifier: Apache-2.0
/** The SSHSIG signed-data blob an `sshsig` sign request carries as `data` (OpenSSH PROTOCOL.sshsig). */
import { webcrypto } from "node:crypto";
import { describe, expect, it } from "vitest";
import { parseSshsigSignedData } from "../../src/index";
import { cat, parseArmouredSshsig, pubBlob, sha, sshsigSignedData, str, vectorFile, vectorText } from "./helpers";

const MESSAGE = vectorFile("signed-data");
const NAMESPACE = vectorText("namespace").trim();

describe("SSHSIG signed data", () => {
  it("OpenSSH's signed-data for namespace unittest parses: sha512, its hash equals SHA-512 of the message", async () => {
    expect(MESSAGE.length).toBe(35);
    expect(NAMESPACE).toBe("unittest");
    for (const name of ["ed25519.sig", "mldsa44-ed25519.sig"]) {
      const sig = parseArmouredSshsig(vectorText(name));
      expect(sig.namespace, name).toBe(NAMESPACE);
      const blob = sshsigSignedData(sig.namespace, sig.hashAlgorithm, sha("sha512", MESSAGE), sig.reserved);
      const parsed = parseSshsigSignedData(blob);
      expect(parsed, name).toEqual({ namespace: "unittest", hashAlgorithm: "sha512", hash: sha("sha512", MESSAGE) });
    }
    // The construction is OpenSSH's: its Ed25519 signature verifies over the blob we rebuilt and parsed.
    const sig = parseArmouredSshsig(vectorText("ed25519.sig"));
    const blob = sshsigSignedData(sig.namespace, sig.hashAlgorithm, sha("sha512", MESSAGE));
    const pub = pubBlob(vectorText("ed25519.pub"));
    expect(sig.publicKey).toEqual(pub);
    const key = await webcrypto.subtle.importKey("raw", pub.subarray(4 + 11 + 4), { name: "Ed25519" }, false, ["verify"]);
    const raw = sig.signature.subarray(4 + 11 + 4);
    expect(await webcrypto.subtle.verify({ name: "Ed25519" }, key, raw, blob)).toBe(true);
    expect(parseSshsigSignedData(sshsigSignedData("git", "sha256", sha("sha256", MESSAGE)))?.hashAlgorithm).toBe("sha256");
  });

  it("non-empty reserved, an unknown hash, an empty namespace, a wrong preamble: null", () => {
    const h512 = sha("sha512", MESSAGE);
    const bad: Array<[string, Uint8Array]> = [
      ["non-empty reserved", sshsigSignedData("git", "sha512", h512, Uint8Array.of(0))],
      ["unknown hash", sshsigSignedData("git", "sha1", sha("sha256", MESSAGE).subarray(0, 20))],
      ["sha512 name, sha256 length", sshsigSignedData("git", "sha512", sha("sha256", MESSAGE))],
      ["sha256 name, sha512 length", sshsigSignedData("git", "sha256", h512)],
      ["empty namespace", sshsigSignedData("", "sha512", h512)],
      ["namespace with a space", sshsigSignedData("my ns", "sha512", h512)],
      ["namespace of 65 characters", sshsigSignedData("n".repeat(65), "sha512", h512)],
      ["wrong preamble", cat(new TextEncoder().encode("SSHSIH"), sshsigSignedData("git", "sha512", h512).subarray(6))],
      ["preamble as a string", cat(str("SSHSIG"), sshsigSignedData("git", "sha512", h512).subarray(6))],
      ["trailing byte", cat(sshsigSignedData("git", "sha512", h512), Uint8Array.of(0))],
      ["truncated", sshsigSignedData("git", "sha512", h512).subarray(0, 40)],
      ["empty", new Uint8Array(0)],
    ];
    for (const [name, data] of bad) expect(parseSshsigSignedData(data), name).toBeNull();
    expect(parseSshsigSignedData(null as unknown as Uint8Array)).toBeNull();
  });
});
