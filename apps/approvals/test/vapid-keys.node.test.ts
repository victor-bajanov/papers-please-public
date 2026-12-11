// SPDX-License-Identifier: BUSL-1.1
/**
 * scripts/vapid-keys.mjs: local VAPID key generation (lifted from the phase 0
 * device kit, plan P1-14). The private key is the full P-256 JWK (plan Q20).
 */
import { execFileSync, spawnSync } from "node:child_process";
import { webcrypto } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";

const script = join(import.meta.dirname, "..", "..", "..", "scripts", "vapid-keys.mjs");
const b64 = (s: string) => Buffer.from(s, "base64url");

interface KeyFile {
  publicKey: string;
  privateJwk: { kty: string; crv: string; x: string; y: string; d: string };
}

describe("vapid-keys.mjs", () => {
  const dir = mkdtempSync(join(tmpdir(), "p14-vapid-"));
  const file = join(dir, "keys.json");
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  it("generates a P-256 pair into a 0600 file and prints the public key but never the private one", () => {
    const out = execFileSync("node", [script, "generate", "--file", file], { encoding: "utf8" });
    expect(statSync(file).mode & 0o777).toBe(0o600);
    const keys = JSON.parse(readFileSync(file, "utf8")) as KeyFile;
    const pub = b64(keys.publicKey);
    expect(pub.length).toBe(65);
    expect(pub[0]).toBe(4);
    expect(keys.privateJwk.kty).toBe("EC");
    expect(keys.privateJwk.crv).toBe("P-256");
    expect(b64(keys.privateJwk.d).length).toBe(32);
    expect(Object.keys(keys).sort()).toEqual(["privateJwk", "publicKey"]);
    expect(out).toContain(keys.publicKey);
    expect(out).not.toContain(keys.privateJwk.d);
  });

  it("the private JWK's x and y match the public key, and the halves sign and verify together", async () => {
    const keys = JSON.parse(readFileSync(file, "utf8")) as KeyFile;
    const pub = b64(keys.publicKey);
    expect(keys.privateJwk.x).toBe(pub.subarray(1, 33).toString("base64url"));
    expect(keys.privateJwk.y).toBe(pub.subarray(33).toString("base64url"));

    const priv = await webcrypto.subtle.importKey("jwk", keys.privateJwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
    const verifyKey = await webcrypto.subtle.importKey("raw", pub, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    const msg = new TextEncoder().encode("x");
    const sig = await webcrypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, priv, msg);
    expect(await webcrypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, verifyKey, sig, msg)).toBe(true);
  });

  it("get prints one value with no trailing newline, for piping into wrangler secret put", () => {
    const keys = JSON.parse(readFileSync(file, "utf8")) as KeyFile;
    expect(execFileSync("node", [script, "get", "public", "--file", file], { encoding: "utf8" })).toBe(keys.publicKey);
    const jwk = execFileSync("node", [script, "get", "private-jwk", "--file", file], { encoding: "utf8" });
    expect(jwk.endsWith("\n")).toBe(false);
    expect(JSON.parse(jwk)).toEqual(keys.privateJwk);
  });

  it("refuses to overwrite an existing key file", () => {
    const before = readFileSync(file, "utf8");
    const r = spawnSync("node", [script, "generate", "--file", file], { encoding: "utf8" });
    expect(r.status).not.toBe(0);
    expect(readFileSync(file, "utf8")).toBe(before);
  });

  it("refuses a missing --file and an unknown get target with exit 2", () => {
    expect(spawnSync("node", [script, "generate"], { encoding: "utf8" }).status).toBe(2);
    expect(spawnSync("node", [script, "get", "private", "--file", file], { encoding: "utf8" }).status).toBe(2);
    expect(spawnSync("node", [script, "rotate", "--file", file], { encoding: "utf8" }).status).toBe(2);
  });
});
