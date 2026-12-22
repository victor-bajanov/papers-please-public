// SPDX-License-Identifier: BUSL-1.1
// Signing key parsing (D9, D19, plan SB14; spike findings 2, 5-9): a 1Password
// SSH Key item's PKCS#8 (only the exact 83-byte Ed25519 v2 layout, rebuilt as
// v1 because workerd refuses v2) and a D9 item's OpenSSH private key file
// (unencrypted openssh-key-v1, one key, ssh-ed25519 or ssh-mldsa44-ed25519).
// The public key derived from the seeds must equal every public half the item
// carries. Runs in the workers pool, with the vault's D20 flag: the
// ssh-mldsa44-ed25519 cases are the first ML-DSA-44 imports in a vault pool.
import { VaultError } from "@papers-please/contract";
import { afterEach, describe, expect, it, vi } from "vitest";
import { freshSigningError, parseSigningKey, SignKeyError, type SigningKeyMaterial } from "../../src/sign/key-material";
import * as V from "../fixtures/openssh/vectors";

const ed = V.opensshParts(V.VECTORS.ed25519.key);
const edSeed = ed.seeds.slice(0, 32);
const edPub = ed.publicKey;
const edBlob = V.pubLineBlob(V.VECTORS.ed25519.pub);
const edPubLine = V.VECTORS.ed25519.pub.trimEnd();
const ml = V.opensshParts(V.VECTORS.mldsa44.key);
const mlBlob = V.pubLineBlob(V.VECTORS.mldsa44.pub);
const mlPubLine = V.VECTORS.mldsa44.pub.trimEnd();

const pem = (der: Uint8Array): SigningKeyMaterial => ({ kind: "pkcs8-pem", value: V.pkcs8Pem(der) });
const openssh = (fileText: string, publicLine?: string): SigningKeyMaterial => ({ kind: "openssh-base64", value: V.d9Line(fileText), ...(publicLine !== undefined ? { publicLine } : {}) });
const otherEdBlob = V.cat(V.str("ssh-ed25519"), new Uint8Array(32).fill(0x11));
const lineOf = (blob: Uint8Array, comment = ""): string => `${V.ascii(new V.Reader(blob).str())} ${V.b64(blob)}${comment}`;

async function refusal(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    if (e instanceof VaultError || e instanceof SignKeyError) return e.code;
    throw e;
  }
  throw new Error("expected a refusal");
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("sign/key-material: the vectors and the test encoders agree", () => {
  it("rebuilding OpenSSH's files from their parts gives the same text (so the variants below differ only where they say)", () => {
    expect(V.opensshFile(ed)).toBe(V.VECTORS.ed25519.key);
    expect(V.opensshFile(ml)).toBe(V.VECTORS.mldsa44.key);
    expect(ed.type).toBe("ssh-ed25519");
    expect(ml.type).toBe("ssh-mldsa44-ed25519");
    expect(ml.seeds.length).toBe(64);
    expect(ml.publicKey.length).toBe(1344);
  });
});

describe("sign/key-material: PKCS#8 (SSH Key items)", () => {
  it("the 83-byte Ed25519 v2 PKCS#8 is accepted and rebuilt as v1", async () => {
    const imports: { format: string; data: Uint8Array }[] = [];
    const real = crypto.subtle.importKey.bind(crypto.subtle);
    vi.spyOn(crypto.subtle, "importKey").mockImplementation(((format: string, data: Uint8Array, ...rest: unknown[]) => {
      imports.push({ format, data: new Uint8Array(data).slice() });
      return (real as (...a: unknown[]) => Promise<CryptoKey>)(format, data, ...rest);
    }) as typeof crypto.subtle.importKey);
    const v2 = V.pkcs8v2(edSeed, edPub);
    expect(v2.length).toBe(83);
    const k = await parseSigningKey({ ...pem(v2), publicLine: edPubLine });
    expect(k.type).toBe("ssh-ed25519");
    expect(V.equalBytes(k.publicBlob, edBlob)).toBe(true);
    expect(imports.filter((i) => i.format === "pkcs8").map((i) => [...i.data])).toEqual([[...V.pkcs8v1(edSeed)]]);
    // without a public line too (the line is optional)
    expect(V.equalBytes((await parseSigningKey(pem(v2))).publicBlob, edBlob)).toBe(true);
  });

  it("CRLF line ends and a PEM without its final newline are read the same", async () => {
    const text = V.pkcs8Pem(V.pkcs8v2(edSeed, edPub));
    for (const value of [text.replace(/\n/g, "\r\n"), text.trimEnd()]) {
      expect(V.equalBytes((await parseSigningKey({ kind: "pkcs8-pem", value })).publicBlob, edBlob)).toBe(true);
    }
  });

  it("48-byte v1, an 84-byte or reordered layout, another OID, another version: refused", async () => {
    const h = V.hexBytes;
    const bad = [
      V.pkcs8v1(edSeed),
      V.cat(V.pkcs8v2(edSeed, edPub), Uint8Array.of(0)),
      V.cat(h("3052020101300506032b657004220420"), edSeed, h("81220000"), edPub),
      // [1] before the private key
      V.cat(h("3051020101300506032b6570812100"), edPub, h("04220420"), edSeed),
      // X25519 (1.3.101.110) and Ed448's arc (1.3.101.113)
      V.cat(h("3051020101300506032b656e04220420"), edSeed, h("812100"), edPub),
      V.cat(h("3051020101300506032b657104220420"), edSeed, h("812100"), edPub),
      // version 0 with a public key attached, version 2
      V.cat(h("3051020100300506032b657004220420"), edSeed, h("812100"), edPub),
      V.cat(h("3051020102300506032b657004220420"), edSeed, h("812100"), edPub),
      // [0] attributes in place of [1]
      V.cat(h("3051020101300506032b657004220420"), edSeed, h("802100"), edPub),
      new Uint8Array(0),
    ];
    for (const der of bad) expect(await refusal(parseSigningKey(pem(der)))).toBe("malformed_entry");
  });

  it("a PEM with another label, no armour, bad base64, stray text or too long is refused", async () => {
    const good = V.pkcs8Pem(V.pkcs8v2(edSeed, edPub));
    const body = good.split("\n").slice(1, -2).join("\n");
    for (const value of [
      good.replace(/PRIVATE KEY/g, "ED25519 PRIVATE KEY"),
      good.replace("BEGIN PRIVATE KEY", "BEGIN OPENSSH PRIVATE KEY"),
      body,
      good.replace("-----END PRIVATE KEY-----\n", ""),
      good.replace(body, body + "!"),
      good.replace(body, body.slice(0, -1)),
      `junk\n${good}`,
      `${good}junk\n`,
      good.replace("\n", "\n\n"),
      good.replace(body, `${body}\n${"A".repeat(1100)}`),
      "",
    ]) {
      expect(await refusal(parseSigningKey({ kind: "pkcs8-pem", value }))).toBe("malformed_entry");
    }
  });

  it("an attached public key or a public line that differs: key_mismatch", async () => {
    const flipped = edPub.slice();
    flipped[0]! ^= 1;
    expect(await refusal(parseSigningKey(pem(V.pkcs8v2(edSeed, flipped))))).toBe("key_mismatch");
    expect(await refusal(parseSigningKey({ ...pem(V.pkcs8v2(edSeed, edPub)), publicLine: lineOf(otherEdBlob) }))).toBe("key_mismatch");
    expect(await refusal(parseSigningKey({ ...pem(V.pkcs8v2(edSeed, edPub)), publicLine: mlPubLine }))).toBe("key_mismatch");
    // a line whose type word disagrees with its own blob
    expect(await refusal(parseSigningKey({ ...pem(V.pkcs8v2(edSeed, edPub)), publicLine: `ssh-mldsa44-ed25519 ${V.b64(edBlob)}` }))).toBe("key_mismatch");
  });
});

describe("sign/key-material: OpenSSH private key files (D9)", () => {
  it("OpenSSH's mldsa44-ed25519 and ed25519 files parse and derive their .pub blobs (ML-DSA-44 in the workers pool, D20 flag)", async () => {
    const e = await parseSigningKey(openssh(V.VECTORS.ed25519.key, edPubLine));
    expect(e.type).toBe("ssh-ed25519");
    expect(V.equalBytes(e.publicBlob, edBlob)).toBe(true);
    const m = await parseSigningKey(openssh(V.VECTORS.mldsa44.key, mlPubLine));
    expect(m.type).toBe("ssh-mldsa44-ed25519");
    expect(V.equalBytes(m.publicBlob, mlBlob)).toBe(true);
    expect(V.equalBytes((await parseSigningKey(openssh(V.VECTORS.mldsa44.key))).publicBlob, mlBlob)).toBe(true);
    // a public line with its trailing newline, or without a comment, reads the same
    expect(V.equalBytes((await parseSigningKey(openssh(V.VECTORS.mldsa44.key, V.VECTORS.mldsa44.pub))).publicBlob, mlBlob)).toBe(true);
    expect(V.equalBytes((await parseSigningKey(openssh(V.VECTORS.mldsa44.key, lineOf(mlBlob)))).publicBlob, mlBlob)).toBe(true);
  });

  it("CRLF line ends in the file are read the same", async () => {
    expect(V.equalBytes((await parseSigningKey(openssh(V.VECTORS.mldsa44.key.replace(/\n/g, "\r\n")))).publicBlob, mlBlob)).toBe(true);
  });

  it("encrypted, two keys, wrong check ints, bad padding, an unknown type, a truncated string: refused", async () => {
    const variants: V.OpensshParts[] = [
      { ...ml, cipher: "aes256-ctr", kdf: "bcrypt", kdfOptions: V.cat(V.str(new Uint8Array(16)), V.u32(16)) },
      { ...ml, kdf: "bcrypt" },
      { ...ml, cipher: "aes256-ctr" },
      { ...ml, kdfOptions: Uint8Array.of(0) },
      { ...ml, publicBlobs: [mlBlob, mlBlob] },
      { ...ml, publicBlobs: [] },
      { ...ml, check2: ml.check1 ^ 1 },
      { ...ml, padding: Uint8Array.of(1, 2, 3, 4, 6) },
      { ...ml, padding: Uint8Array.of(0, 0, 0, 0, 0) },
      { ...ml, padding: Uint8Array.of(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13) },
      { ...ml, padding: Uint8Array.of(1, 2, 3, 4) },
      { ...ml, type: "ssh-rsa" },
      { ...ml, type: "sk-ssh-ed25519@openssh.com" },
      { ...ml, type: "ssh-mldsa65-ed25519" },
      { ...ed, type: "ssh-mldsa44-ed25519" },
      { ...ml, type: "ssh-ed25519" },
      { ...ml, magic: V.cat(new TextEncoder().encode("openssh-key-v2"), Uint8Array.of(0)) },
      // a seed string of 63 bytes, a public string of 1343
      { ...ed, keyFields: V.cat(V.str(edPub), V.str(ed.seeds.slice(0, 63))) },
      { ...ml, keyFields: V.cat(V.str(ml.publicKey.slice(0, 1343)), V.str(ml.seeds)) },
      // a string whose length runs past the section
      { ...ml, keyFields: V.cat(V.str(ml.publicKey), V.u32(4096), ml.seeds) },
    ];
    for (const p of variants) expect(await refusal(parseSigningKey(openssh(V.opensshFile(p))))).toBe("malformed_entry");
  });

  it("a truncated file, trailing bytes, bad armour or base64, or too long a line is refused", async () => {
    const bin = V.armourBody(V.VECTORS.mldsa44.key);
    for (const cut of [1, 7, 100, 2000, bin.length - 1]) {
      expect(await refusal(parseSigningKey(openssh(V.opensshArmour(bin.slice(0, cut)))))).toBe("malformed_entry");
    }
    expect(await refusal(parseSigningKey(openssh(V.opensshArmour(V.cat(bin, Uint8Array.of(0))))))).toBe("malformed_entry");
    const text = V.VECTORS.mldsa44.key;
    for (const value of [
      V.d9Line(text.replace(/OPENSSH PRIVATE KEY/g, "PRIVATE KEY")),
      V.d9Line(text.replace("-----END OPENSSH PRIVATE KEY-----\n", "")),
      V.d9Line(`junk\n${text}`),
      V.d9Line(text.replace("\n", "\n!")),
      V.d9Line(text) + "\n",
      V.d9Line(text).slice(0, -2),
      ` ${V.d9Line(text)}`,
      V.d9Line(text).replace(/=*$/, "") + "A",
      V.d9Line(`${text}${"#".repeat(3000)}`),
      text,
      "",
    ]) {
      expect(await refusal(parseSigningKey({ kind: "openssh-base64", value }))).toBe("malformed_entry");
    }
  });

  it("a public blob, an embedded public key or a public line that differs from the seeds: key_mismatch", async () => {
    const flip = (b: Uint8Array, at: number): Uint8Array => {
      const c = b.slice();
      c[at]! ^= 1;
      return c;
    };
    // the file's own public blob names another key
    expect(await refusal(parseSigningKey(openssh(V.opensshFile({ ...ed, publicBlobs: [otherEdBlob] }))))).toBe("key_mismatch");
    // the public blob and the private section's public string agree with each other, but not with the seeds (ML-DSA half, Ed25519 half)
    for (const at of [0, 1311, 1312, 1343]) {
      const pub = flip(ml.publicKey, at);
      const blob = V.cat(V.str("ssh-mldsa44-ed25519"), V.str(pub));
      expect(await refusal(parseSigningKey(openssh(V.opensshFile({ ...ml, publicBlobs: [blob], keyFields: V.cat(V.str(pub), V.str(ml.seeds)) }))))).toBe("key_mismatch");
    }
    // the private section's public string differs from the public blob
    expect(await refusal(parseSigningKey(openssh(V.opensshFile({ ...ml, keyFields: V.cat(V.str(flip(ml.publicKey, 5)), V.str(ml.seeds)) }))))).toBe("key_mismatch");
    // ssh-ed25519's private string is seed ‖ public key: the copy differs
    expect(await refusal(parseSigningKey(openssh(V.opensshFile({ ...ed, keyFields: V.cat(V.str(edPub), V.str(V.cat(edSeed, flip(edPub, 0)))) }))))).toBe("key_mismatch");
    // the item's public line names another key
    expect(await refusal(parseSigningKey(openssh(V.VECTORS.mldsa44.key, edPubLine)))).toBe("key_mismatch");
    expect(await refusal(parseSigningKey(openssh(V.VECTORS.ed25519.key, lineOf(otherEdBlob, " other"))))).toBe("key_mismatch");
  });

  it("a public line that is not a .pub line is malformed_entry", async () => {
    for (const publicLine of ["ssh-ed25519", "ssh-ed25519 !!!!", `ssh-ed25519  ${V.b64(edBlob)}`, `ssh-ed25519 ${V.b64(edBlob)} a\u0000b`, `ssh-ed25519 ${V.b64(edBlob)}\n\n`, ` ${edPubLine}`, `ssh-ed25519\t${V.b64(edBlob)}`, `ssh-ed25519 ${V.b64(edBlob).slice(0, -1)}`]) {
      expect(await refusal(parseSigningKey(openssh(V.VECTORS.ed25519.key, publicLine)))).toBe("malformed_entry");
    }
  });
});

describe("sign/key-material: the key's life (invariant 7)", () => {
  it("seeds are zeroed after import (spy on the buffers)", async () => {
    const seen: { format: string; data: Uint8Array; atCall: Uint8Array }[] = [];
    const real = crypto.subtle.importKey.bind(crypto.subtle);
    vi.spyOn(crypto.subtle, "importKey").mockImplementation(((format: string, data: Uint8Array, ...rest: unknown[]) => {
      seen.push({ format, data, atCall: new Uint8Array(data).slice() });
      return (real as (...a: unknown[]) => Promise<CryptoKey>)(format, data, ...rest);
    }) as typeof crypto.subtle.importKey);
    await parseSigningKey(pem(V.pkcs8v2(edSeed, edPub)));
    await parseSigningKey(openssh(V.VECTORS.ed25519.key));
    await parseSigningKey(openssh(V.VECTORS.mldsa44.key));
    const secret = seen.filter((s) => s.format === "pkcs8" || s.format === "raw-seed");
    expect(secret.map((s) => s.format)).toEqual(["pkcs8", "pkcs8", "raw-seed", "pkcs8"]);
    for (const s of secret) {
      expect(s.atCall.some((x) => x !== 0)).toBe(true);
      expect(s.data.every((x) => x === 0)).toBe(true);
    }
    // the ML-DSA seed imported is the file's, the Ed25519 one is wrapped in v1
    expect([...secret[2]!.atCall]).toEqual([...ml.seeds.slice(0, 32)]);
    expect([...secret[3]!.atCall]).toEqual([...V.pkcs8v1(ml.seeds.slice(32))]);
  });

  it("the imported keys are not extractable", async () => {
    const keys: CryptoKey[] = [];
    const real = crypto.subtle.importKey.bind(crypto.subtle);
    vi.spyOn(crypto.subtle, "importKey").mockImplementation(((...a: unknown[]) =>
      (real as (...a: unknown[]) => Promise<CryptoKey>)(...a).then((k) => {
        keys.push(k);
        return k;
      })) as typeof crypto.subtle.importKey);
    await parseSigningKey(openssh(V.VECTORS.mldsa44.key));
    const privates = keys.filter((k) => k.type === "private");
    expect(privates.length).toBe(2);
    for (const k of privates) expect(k.extractable).toBe(false);
  });

  it("sign is one-shot: a second call is refused, and the parsed key holds nothing to read", async () => {
    const k = await parseSigningKey(openssh(V.VECTORS.mldsa44.key));
    expect(Object.isFrozen(k)).toBe(true);
    expect(Object.keys(k).sort()).toEqual(["drop", "publicBlob", "sign", "type"]);
    await k.sign(new Uint8Array(8));
    await expect(k.sign(new Uint8Array(8))).rejects.toThrow();
  });

  it("drop() lets go of the imported keys: sign then refuses with a fresh unavailable, and drop is idempotent (P7 review L3)", async () => {
    for (const material of [openssh(V.VECTORS.ed25519.key), openssh(V.VECTORS.mldsa44.key), pem(V.pkcs8v2(edSeed, edPub))]) {
      const k = await parseSigningKey(material);
      const signs = vi.spyOn(crypto.subtle, "sign");
      k.drop();
      k.drop();
      const e = await k.sign(new Uint8Array(8)).then(
        () => null,
        (x: unknown) => x,
      );
      expect(e).toBeInstanceOf(VaultError);
      expect((e as VaultError).code).toBe("unavailable");
      expect(signs).not.toHaveBeenCalled();
      signs.mockRestore();
    }
    // after a signature, drop is harmless
    const k = await parseSigningKey(openssh(V.VECTORS.ed25519.key));
    await k.sign(new Uint8Array(8));
    expect(() => k.drop()).not.toThrow();
  });

  it("the material is read once, as own data members: an accessor or inherited member is refused unread", async () => {
    let reads = 0;
    const accessor = { kind: "openssh-base64" } as Record<string, unknown>;
    Object.defineProperty(accessor, "value", { enumerable: true, get: () => (++reads, V.d9Line(V.VECTORS.ed25519.key)) });
    expect(await refusal(parseSigningKey(accessor as unknown as SigningKeyMaterial))).toBe("malformed_entry");
    expect(reads).toBe(0);
    const inherited = Object.create({ kind: "openssh-base64" }) as Record<string, unknown>;
    inherited.value = V.d9Line(V.VECTORS.ed25519.key);
    expect(await refusal(parseSigningKey(inherited as unknown as SigningKeyMaterial))).toBe("malformed_entry");
    for (const bad of [null, "x", { kind: "pem", value: "x" }, { kind: "openssh-base64", value: 1 }, { kind: "openssh-base64", value: V.d9Line(V.VECTORS.ed25519.key), publicLine: 7 }]) {
      expect(await refusal(parseSigningKey(bad as unknown as SigningKeyMaterial))).toBe("malformed_entry");
    }
  });

  it("no refusal carries key text", async () => {
    const value = V.d9Line(V.opensshFile({ ...ml, check2: 1 }));
    try {
      await parseSigningKey({ kind: "openssh-base64", value });
    } catch (e) {
      expect(`${String(e)} ${JSON.stringify(e)}`).not.toContain(value.slice(40, 80));
      expect((e as Error).message).toBe("papers-please vault: vault entry malformed");
    }
  });
});

describe("sign/key-material: freshSigningError", () => {
  it("keeps a real SignKeyError's own code and a VaultError's contract code; anything else is unavailable, without its text", () => {
    const a = freshSigningError(new SignKeyError("not_signing_key"));
    expect(a).toBeInstanceOf(SignKeyError);
    expect(a.code).toBe("not_signing_key");
    expect(freshSigningError(new SignKeyError("key_mismatch")).code).toBe("key_mismatch");
    expect(freshSigningError(new VaultError("expired")).code).toBe("expired");
    const forged = new SignKeyError("key_mismatch");
    Object.defineProperty(forged, "code", { value: "ssh-private-key-text" });
    expect(freshSigningError(forged)).toBeInstanceOf(VaultError);
    expect(freshSigningError(forged).code).toBe("unavailable");
    const getter = new SignKeyError("key_mismatch");
    Object.defineProperty(getter, "code", { get: () => "key_mismatch" });
    expect(freshSigningError(getter).code).toBe("unavailable");
    const leak = freshSigningError(new Error("secret-marker-text"));
    expect(leak.code).toBe("unavailable");
    expect(`${leak.message}${JSON.stringify(leak)}`).not.toContain("secret-marker-text");
    expect(freshSigningError(Object.create(SignKeyError.prototype)).code).toBe("unavailable");
  });
});

// Security review P4 F2: every buffer made during a parse that held a seed is zeroed, on success and on refusal.
describe("sign/key-material: no buffer made during a parse still holds a seed (invariant 7, review F2)", () => {
  const seeds = [ml.seeds.slice(0, 32), ml.seeds.slice(32), edSeed];
  const has = (hay: Uint8Array, needle: Uint8Array): boolean => {
    outer: for (let i = 0; i + needle.length <= hay.length; i++) {
      for (let j = 0; j < needle.length; j++) if (hay[i + j] !== needle[j]) continue outer;
      return true;
    }
    return false;
  };
  const section = (p: V.OpensshParts): Uint8Array => {
    const body = V.cat(V.u32(p.check1), V.u32(p.check2), V.str(p.type), p.keyFields, V.str(p.comment));
    return V.cat(body, p.padding ?? new Uint8Array(0));
  };
  const bin = (p: V.OpensshParts, tail: Uint8Array): Uint8Array =>
    V.cat(p.magic, V.str(p.cipher), V.str(p.kdf), V.str(p.kdfOptions), V.u32(p.publicBlobs.length), ...p.publicBlobs.map((b) => V.str(b)), V.str(section(p)), tail);

  /** Runs `parseSigningKey(m)` recording every Uint8Array constructed or sliced meanwhile; answers those that still hold a seed. */
  async function liveSeedBuffers(m: SigningKeyMaterial): Promise<{ outcome: string; live: number[] }> {
    const Real = globalThis.Uint8Array;
    const realSlice = Real.prototype.slice;
    const seen: Uint8Array[] = [];
    (globalThis as { Uint8Array: unknown }).Uint8Array = new Proxy(Real, {
      construct(t, a, nt) {
        const o = Reflect.construct(t, a, nt === (globalThis as { Uint8Array: unknown }).Uint8Array ? t : nt) as Uint8Array;
        seen.push(o);
        return o;
      },
    });
    Real.prototype.slice = function (this: Uint8Array, ...a: [number?, number?]) {
      const o = realSlice.apply(this, a);
      seen.push(o);
      return o;
    } as typeof realSlice;
    let outcome = "ok";
    try {
      await parseSigningKey(m);
    } catch (e) {
      outcome = (e as { code?: string }).code ?? "thrown";
    } finally {
      (globalThis as { Uint8Array: unknown }).Uint8Array = Real;
      Real.prototype.slice = realSlice;
    }
    return { outcome, live: seen.filter((b) => seeds.some((sd) => has(b, sd))).map((b) => b.length) };
  }

  it("on success, and on trailing bytes, bad padding, wrong check ints and key_mismatch, nothing made during the parse still holds a seed", async () => {
    const cases: [string, SigningKeyMaterial, string][] = [
      ["openssh mldsa44", openssh(V.VECTORS.mldsa44.key), "ok"],
      ["openssh ed25519", openssh(V.VECTORS.ed25519.key), "ok"],
      ["pkcs8", pem(V.pkcs8v2(edSeed, edPub)), "ok"],
      ["trailing bytes, mldsa44", openssh(V.opensshArmour(bin(ml, Uint8Array.of(0)))), "malformed_entry"],
      ["trailing bytes, ed25519", openssh(V.opensshArmour(bin(ed, Uint8Array.of(0)))), "malformed_entry"],
      ["bad padding", openssh(V.opensshFile({ ...ml, padding: Uint8Array.of(9, 9, 9, 9, 9) })), "malformed_entry"],
      ["wrong check ints", openssh(V.opensshFile({ ...ml, check2: 1 })), "malformed_entry"],
      ["key_mismatch, .pub line", openssh(V.VECTORS.mldsa44.key, edPubLine), "key_mismatch"],
      ["key_mismatch, attached key", pem(V.pkcs8v2(edSeed, new Uint8Array(32).fill(3))), "key_mismatch"],
      ["84-byte PKCS#8", pem(V.cat(V.pkcs8v2(edSeed, edPub), Uint8Array.of(0))), "malformed_entry"],
    ];
    for (const [name, m, want] of cases) {
      const r = await liveSeedBuffers(m);
      expect(r.outcome, name).toBe(want);
      expect(r.live, name).toEqual([]);
    }
  });
});

// Security review P4 F3: sign refuses only with a fresh, fixed-text VaultError("unavailable").
describe("sign/key-material: sign's refusals (review F3)", () => {
  it("oversize data, a second call and a WebCrypto throw are each a fresh VaultError unavailable with fixed text", async () => {
    const expectUnavailable = async (p: Promise<unknown>): Promise<void> => {
      const e = await p.then(
        () => undefined,
        (x: unknown) => x,
      );
      expect(e).toBeInstanceOf(VaultError);
      expect((e as VaultError).code).toBe("unavailable");
      expect((e as VaultError).message).toBe("papers-please vault: vault unavailable");
    };
    const a = await parseSigningKey(openssh(V.VECTORS.ed25519.key));
    await expectUnavailable(a.sign(new Uint8Array(65537)));
    await expectUnavailable(a.sign(new Uint8Array(4)));
    const b = await parseSigningKey(openssh(V.VECTORS.mldsa44.key));
    vi.spyOn(crypto.subtle, "sign").mockRejectedValue(new DOMException("platform text marker", "NotSupportedError"));
    const e = await b.sign(new Uint8Array(4)).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(VaultError);
    expect((e as VaultError).code).toBe("unavailable");
    expect(`${String(e)} ${JSON.stringify(e)}`).not.toContain("platform text marker");
  });
});
