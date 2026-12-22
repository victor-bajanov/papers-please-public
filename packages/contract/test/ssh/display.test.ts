// SPDX-License-Identifier: Apache-2.0
/** The sign Display and action sentence (plan SB16): built from checked facts only, never from data, message or signature. */
import { describe, expect, it } from "vitest";
import { LIMITS, SSH_LOGIN_NOT_HOSTBOUND_WARNING, buildSignDisplay, checkSignRequest, displayDigestHex, readSignRequest, type SignFacts } from "../../src/index";
import { b64url, hostKey, vectorFile } from "./helpers";
import { HYBRID, bindsOf, hashOnlyRequest, loginRequest, sshsigRequest, userauth, type Hop, type Wire } from "./fixtures";

const DEVICE = { name: "build-box", assurance: "software" };

async function facts(w: Wire): Promise<SignFacts> {
  const r = readSignRequest(JSON.parse(JSON.stringify(w)));
  if (!r.ok) throw new Error(r.code);
  const c = await checkSignRequest(r.sign);
  if (!c.ok) throw new Error(c.code);
  return c.facts;
}

/** Fixed host keys, so the Displays and digests are stable: Ed25519 keys imported from fixed seeds. */
async function fixedHops(n: number): Promise<Hop[]> {
  const { webcrypto } = await import("node:crypto");
  const out: Hop[] = [];
  for (let i = 0; i < n; i++) {
    const seed = new Uint8Array(32).fill(0x40 + i);
    const pkcs8 = new Uint8Array([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20, ...seed]);
    const priv = await webcrypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, true, ["sign"]);
    const jwk = await webcrypto.subtle.exportKey("jwk", priv);
    const pub = new Uint8Array(Buffer.from(jwk.x!, "base64url"));
    const str = (b: Uint8Array) => {
      const l = new Uint8Array(4);
      new DataView(l.buffer).setUint32(0, b.length);
      return new Uint8Array([...l, ...b]);
    };
    const enc = (s: string) => new TextEncoder().encode(s);
    out.push({
      key: { blob: new Uint8Array([...str(enc("ssh-ed25519")), ...str(pub)]), sign: async (d: Uint8Array) => new Uint8Array([...str(enc("ssh-ed25519")), ...str(new Uint8Array(await webcrypto.subtle.sign({ name: "Ed25519" }, priv, d)))]) },
      sessionId: new Uint8Array(32).fill(i + 1),
      forwarding: i < n - 1,
    });
  }
  return out;
}

async function fixedLogin(n: number, publicKey?: Uint8Array, hostbound = n > 1): Promise<Wire> {
  const list = await fixedHops(n);
  const last = list[n - 1]!;
  const { wire } = await loginRequest(1);
  const method = hostbound ? "publickey-hostbound-v00@openssh.com" : "publickey";
  const alg = publicKey ? "ssh-mldsa44-ed25519" : "ssh-ed25519";
  return {
    ...wire,
    ...(publicKey ? { publicKey: b64url(publicKey), algorithm: alg } : {}),
    data: b64url(userauth({ sid: last.sessionId, user: "deploy", method, alg, key: publicKey, host: hostbound ? last.key.blob : undefined })),
    login: { binds: await bindsOf(list) },
  };
}

describe("sign Display", () => {
  it("login, forwarded login, git commit, git tag, non-git sshsig Displays and their digests are stable; no data, message or signature appears in them; hybrid keys show `hybrid post-quantum`", async () => {
    const tag = new TextEncoder().encode(`object ${"c".repeat(40)}\ntype commit\ntag v1.2.3\ntagger Ada <a@b> 1 +0000\n\nRelease\n`);
    const cases: Array<[string, Wire]> = [
      ["login", await fixedLogin(1)],
      ["hostbound login", await fixedLogin(1, undefined, true)],
      ["forwarded login", await fixedLogin(3)],
      ["hybrid login", await fixedLogin(1, HYBRID)],
      ["git commit", sshsigRequest({ repo: { root: "/home/ada/src/papers-please", origin: "git@example.invalid:pp.git" } })],
      ["git tag", sshsigRequest({ message: tag, repo: { root: "/home/ada/src/papers-please" } })],
      ["non-git sshsig", sshsigRequest({ message: vectorFile("signed-data"), namespace: "unittest" })],
    ];
    const got: Record<string, unknown> = {};
    for (const [name, w] of cases) {
      const f = await facts(w);
      const d = await buildSignDisplay(f, DEVICE);
      expect(d.displayDigest, name).toBe(await displayDigestHex(d.display, d.action));
      expect(d.action.length, name).toBeLessThanOrEqual(LIMITS.action);
      expect(d.display.headline.length, name).toBeLessThanOrEqual(LIMITS.display.headline);
      expect(Object.keys(d.display.facts).length, name).toBeLessThanOrEqual(LIMITS.display.facts);
      for (const v of Object.values(d.display.facts)) expect(String(v).length, name).toBeLessThanOrEqual(LIMITS.display.factValue);
      for (const it of d.display.items ?? []) expect(it.length, name).toBeLessThanOrEqual(LIMITS.display.item);
      // printable ASCII plus the ellipsis: nothing the page would have to clean
      expect(JSON.stringify(d), name).toMatch(/^[\x20-\x7e…]*$/);
      // no data, message or signature, in any encoding
      const text = JSON.stringify(d);
      const secrets = [w.data, w.sshsig?.message, ...(w.login?.binds ?? []).flatMap((b: Wire) => [b.signature, b.sessionId])].filter(Boolean) as string[];
      for (const s of secrets) {
        expect(text.includes(s.slice(0, 16)), `${name}: ${s.slice(0, 16)}`).toBe(false);
        expect(text.includes(Buffer.from(s, "base64url").toString("base64").slice(0, 16)), name).toBe(false);
      }
      if (w.sshsig) expect(text.includes("Release 1")).toBe(false);
      got[name] = { action: d.action, display: d.display, displayDigest: d.displayDigest };
    }
    expect((got["hybrid login"] as { display: { facts: Record<string, string> } }).display.facts.key).toMatch(/\(hybrid post-quantum\)$/);
    expect((got["hybrid login"] as { display: { headline: string } }).display.headline).toContain("hybrid post-quantum");
    const digests = Object.fromEntries(Object.entries(got).map(([k, v]) => [k, (v as { displayDigest: string }).displayDigest]));
    expect(digests).toEqual({
      // a plain publickey login carries the warning (sec-final M1); the hostbound one keeps the digest both had before
      login: "7cda252af5086a98283568c01366005fe03ba30832702a15b63305a5202b920f",
      "hostbound login": "673191344dcdbed2d03549c7d2ca9f6bddd572cc1016c7b0c2f21f09726fc180",
      "forwarded login": "2b0da5e9b117c56d52aac8684c47be3c35cdb6a32a94c68338331cbc8cfa6596",
      "hybrid login": "6a4bcb7163853bf42d98a6d19d12119b76d8104f02181282723d6ef1a734f3c4",
      "git commit": "b7511865abaf6887c597b283aec89d975b02f07461f4872f94277f146ab78bd1",
      "git tag": "c97dc2da5cdb30f07d7536a249d2ec82c775bc9090399dffbdae324da09d8246",
      "non-git sshsig": "73eaece422f2a9c97102586add0af31a2d56999e43595f295172162b01f5cb11",
    });
    expect(got["forwarded login"]).toEqual({
      action: "Sign a forwarded SSH login to SHA256:ZsrOVCtcb1bouzun0GIHz5vL5oCjVhVIQ3jfIBIgZ8g on build-box",
      display: {
        headline: "Sign a forwarded SSH login with an Ed25519 key on build-box, software key",
        items: [
          "via SHA256:CFwXyPQeWFLqXQpJr0SxvEPJ9NgBpUFRDwccNitp98w (Ed25519)",
          "via SHA256:hypfbr3urYfzkHDZVEL25Nfwd0reLKQq+dAsi48SBq4 (Ed25519)",
          "to SHA256:ZsrOVCtcb1bouzun0GIHz5vL5oCjVhVIQ3jfIBIgZ8g (Ed25519)",
        ],
        facts: {
          key: "SHA256:ZxTZQ/K7JZpz0mHqWqdmYCUcq3MAtnu9TYA66TCBkxM (Ed25519)",
          "vault entry": "ssh-key",
          device: "build-box (software)",
          user: "deploy",
          destination: "SHA256:ZsrOVCtcb1bouzun0GIHz5vL5oCjVhVIQ3jfIBIgZ8g (Ed25519)",
          forwarded: "yes, through 2 hops",
          algorithm: "ssh-ed25519",
        },
      },
      displayDigest: "2b0da5e9b117c56d52aac8684c47be3c35cdb6a32a94c68338331cbc8cfa6596",
    });
    expect(Object.keys((got["git commit"] as { display: { facts: object } }).display.facts)).toEqual([
      "key",
      "vault entry",
      "device",
      "namespace",
      "message SHA-256",
      "repository (reported by the device)",
      "author (from the signed commit)",
      "message (from the signed commit)",
    ]);
    expect((got["git commit"] as { action: string }).action).toBe("Sign a git commit on build-box");
    // sec-final M1: a plain `publickey` login carries the fixed warning first; a hostbound one does not
    const loginFacts = (name: string) => (got[name] as { display: { facts: Record<string, string> } }).display.facts;
    expect(SSH_LOGIN_NOT_HOSTBOUND_WARNING).toBe(
      "This login is not bound to the server's host key. A program on your device could use this approval at a different server than the one named. Approve only if you started this login yourself.",
    );
    for (const name of ["login", "hybrid login"]) {
      expect(Object.entries(loginFacts(name))[0], name).toEqual(["warning", SSH_LOGIN_NOT_HOSTBOUND_WARNING]);
      expect(Object.keys(loginFacts(name)), name).toHaveLength(8);
    }
    for (const name of ["hostbound login", "forwarded login"]) expect(Object.keys(loginFacts(name)), name).not.toContain("warning");
    expect(Object.keys(loginFacts("hostbound login"))).toEqual(["key", "vault entry", "device", "user", "destination", "forwarded", "algorithm"]);
    expect((got["non-git sshsig"] as { action: string }).action).toBe("Sign `unittest` data on build-box");
  });

  it("over-long reported text is cut, never the fingerprints; a bad device label or unchecked facts are refused", async () => {
    const long = await facts(sshsigRequest({ repo: { root: "/" + "x".repeat(1000), origin: "o".repeat(1000) } }));
    const d = await buildSignDisplay(long, DEVICE);
    expect(Object.values(d.display.facts).every((v) => String(v).length <= 200)).toBe(true);
    expect(String(d.display.facts["repository (reported by the device)"]).endsWith("…")).toBe(true);
    const login = await facts((await loginRequest(1, { user: "u".repeat(255) })).wire);
    const ld = await buildSignDisplay(login, DEVICE);
    expect(String(ld.display.facts.user).length).toBe(200);
    expect(ld.display.facts.destination).toContain(login.purpose === "login" ? login.login.destination.fingerprint : "x");
    await expect(buildSignDisplay(login, { name: "bad name with", assurance: "software" })).rejects.toThrow("papers-please: invalid_request");
    await expect(buildSignDisplay(login, { name: "box", assurance: "hsm" })).rejects.toThrow("papers-please: invalid_request");
    await expect(buildSignDisplay({ ...login } as SignFacts, DEVICE)).rejects.toThrow("papers-please: invalid_request");
    // a host key of another type is labelled by its type
    const k = await hostKey("ecdsa-sha2-nistp256");
    const sid = new Uint8Array(16).fill(3);
    const { wire } = await loginRequest(1);
    const ec = await facts({ ...wire, data: b64url(userauth({ sid })), login: { binds: [{ hostKey: b64url(k.blob), sessionId: b64url(sid), signature: b64url(await k.sign(sid)), forwarding: false }] } });
    expect(String((await buildSignDisplay(ec, DEVICE)).display.facts.destination)).toMatch(/\(ECDSA P-256\)$/);
  });

  it("git details carry their source and the action names no repository (F1)", async () => {
    const commitFacts = await facts(sshsigRequest({ repo: { root: "/tmp/x/papers-please" } }));
    const c = await buildSignDisplay(commitFacts, DEVICE);
    expect(c.action).toBe("Sign a git commit on build-box");
    expect(Object.keys(c.display.facts)).toEqual(["key", "vault entry", "device", "namespace", "message SHA-256", "repository (reported by the device)", "author (from the signed commit)", "message (from the signed commit)"]);
    expect(c.display.items).toEqual(["parent (from the signed commit) " + "a".repeat(40)]);
    const tag = new TextEncoder().encode(`object ${"c".repeat(40)}\ntype commit\ntag v1.2.3\ntagger Ada <a@b> 1 +0000\n\nRelease\n`);
    const t = await buildSignDisplay(await facts(sshsigRequest({ message: tag, repo: { root: "/r/papers-please" } })), DEVICE);
    expect(t.action).toBe("Sign a git tag on build-box");
    expect(t.display.facts["tag (from the signed tag)"]).toBe("v1.2.3");
    expect(t.display.items).toEqual(["object (from the signed tag) " + "c".repeat(40)]);
    for (const d of [c, t]) for (const k of Object.keys(d.display.facts)) expect(k.length, k).toBeLessThanOrEqual(LIMITS.display.factLabel);
    // git data that is neither a commit nor a tag names no repository either
    const plain = await buildSignDisplay(await facts(sshsigRequest({ message: new TextEncoder().encode("hello\n"), repo: { root: "/r/papers-please" } })), DEVICE);
    expect(plain.action).toBe("Sign git data on build-box");
  });

  it("hostile text from the bytes or the device is neutralised: quoted, printable ASCII, never a raw backtick, quote or bidi control (F5)", async () => {
    const asciiOnly = /^[\x20-\x7e\u2026]*$/;
    // a namespace with a backtick and a quote
    for (const ns of ["a`b", "it's", "`rm`"]) {
      const d = await buildSignDisplay(await facts(sshsigRequest({ message: new TextEncoder().encode("x\n"), namespace: ns })), DEVICE);
      expect(d.action, ns).not.toContain(ns);
      expect(d.action.split("`").length, ns).toBeLessThanOrEqual(3);
      expect(String(d.display.facts.namespace), ns).toMatch(/^(\$'.*'|'.*')$/);
      expect(JSON.stringify(d), ns).toMatch(asciiOnly);
    }
    // user names with spaces, homoglyphs and astral characters
    for (const user of ["root  admin", "\u0440oot", "git\u{1F600}", "a b"]) {
      const d = await buildSignDisplay(await facts((await loginRequest(1, { user })).wire), DEVICE);
      const shown = String(d.display.facts.user);
      expect(shown, user).not.toBe(user);
      expect(shown, user).toMatch(/^(\$'.*'|'.*')$/);
      expect(JSON.stringify(d), user).toMatch(asciiOnly);
    }
    expect(String((await buildSignDisplay(await facts((await loginRequest(1, { user: "\u0440oot" })).wire), DEVICE)).display.facts.user)).toBe("$'\\u0440oot'");
    // repo root and origin with a backtick and a right-to-left override
    const d = await buildSignDisplay(await facts(sshsigRequest({ repo: { root: "/home/a`b/\u202erepo", origin: "git@x:`y`\u202e.git" } })), DEVICE);
    const text = JSON.stringify(d);
    expect(text).toMatch(asciiOnly);
    expect(text).not.toContain("\u202e");
    expect(String(d.display.facts["repository (reported by the device)"])).toBe("$'/home/a\\u0060b/\\u202Erepo'");
    expect(d.display.items).toContain("origin (reported by the device): $'git@x:\\u0060y\\u0060\\u202E.git'");
    expect(d.action).toBe("Sign a git commit on build-box");
  });

  it("a vault title is appended to the key fact, quoted and labelled; action and headline are unchanged; without one the Display and digest are today's", async () => {
    const TITLE = "SSH Proxymoxy root key pair";
    const tag = new TextEncoder().encode(`object ${"c".repeat(40)}\ntype commit\ntag v1.2.3\ntagger Ada <a@b> 1 +0000\n\nRelease\n`);
    const cases: Array<[string, Wire]> = [
      ["login", await fixedLogin(1)],
      ["hostbound login", await fixedLogin(1, undefined, true)],
      ["forwarded login", await fixedLogin(3)],
      ["git commit", sshsigRequest({ repo: { root: "/home/ada/src/papers-please", origin: "git@example.invalid:pp.git" } })],
      ["git tag", sshsigRequest({ message: tag, repo: { root: "/home/ada/src/papers-please" } })],
      ["non-git sshsig", sshsigRequest({ message: vectorFile("signed-data"), namespace: "unittest" })],
      ["hash-only git", await hashOnlyRequest()],
      ["hash-only file", await hashOnlyRequest({ namespace: "file" })],
    ];
    for (const [name, w] of cases) {
      const f = await facts(w);
      const plain = await buildSignDisplay(f, DEVICE);
      const absent = await buildSignDisplay(f, DEVICE, undefined);
      expect(absent, name).toEqual(plain);
      const titled = await buildSignDisplay(f, DEVICE, TITLE);
      expect(titled.display.facts.key, name).toBe(`${f.key.fingerprint} (Ed25519), vault title 'SSH Proxymoxy root key pair'`);
      expect(Object.keys(titled.display.facts), name).toEqual(Object.keys(plain.display.facts));
      for (const k of Object.keys(plain.display.facts)) if (k !== "key") expect(titled.display.facts[k], `${name}: ${k}`).toBe(plain.display.facts[k]);
      expect(titled.action, name).toBe(plain.action);
      expect(titled.display.headline, name).toBe(plain.display.headline);
      expect(titled.display.items, name).toEqual(plain.display.items);
      expect(titled.action, name).not.toContain("Proxymoxy");
      expect(titled.display.headline, name).not.toContain("Proxymoxy");
      expect(titled.displayDigest, name).toBe(await displayDigestHex(titled.display, titled.action));
      expect(titled.displayDigest, name).not.toBe(plain.displayDigest);
    }
    // the shapes that already use all 8 facts still have 8
    for (const [name, w] of [cases[0]!, cases[3]!, cases[6]!]) {
      const t = await buildSignDisplay(await facts(w), DEVICE, TITLE);
      expect(Object.keys(t.display.facts), name).toHaveLength(LIMITS.display.facts);
    }
    // without a title the stable digest of the earlier test is unchanged
    expect((await buildSignDisplay(await facts(cases[2]![1]), DEVICE, undefined)).displayDigest).toBe("2b0da5e9b117c56d52aac8684c47be3c35cdb6a32a94c68338331cbc8cfa6596");
  });

  it("a bare title is still quoted; a hostile title is neutralised", async () => {
    const f = await facts(sshsigRequest({ repo: { root: "/r/papers-please" } }));
    const bare = await buildSignDisplay(f, DEVICE, "work");
    expect(bare.display.facts.key).toBe(`${f.key.fingerprint} (Ed25519), vault title 'work'`);
    const hostile = "a‮b​c\nd`e<b>f";
    const d = await buildSignDisplay(f, DEVICE, hostile);
    const key = String(d.display.facts.key);
    expect(key.startsWith(`${f.key.fingerprint} (Ed25519), vault title $'`)).toBe(true);
    expect(key.endsWith("'")).toBe(true);
    expect(key).toMatch(/^[\x20-\x7e]*$/);
    expect(key).not.toContain("`");
    expect(key).toBe(`${f.key.fingerprint} (Ed25519), vault title $'a\\u202Eb\\u200Bc\\u000Ad\\u0060e<b>f'`);
    expect(JSON.stringify(d)).toMatch(/^[\x20-\x7e…]*$/);
    expect(d.action).toBe("Sign a git commit on build-box");
  });

  it("a long title is cut, never the fingerprint", async () => {
    const f = await facts(await fixedLogin(1, HYBRID, true));
    const head = `${f.key.fingerprint} (hybrid post-quantum), vault title `;
    for (const title of ["x".repeat(200), "é".repeat(200)]) {
      const d = await buildSignDisplay(f, DEVICE, title);
      const key = String(d.display.facts.key);
      expect(key.length).toBeLessThanOrEqual(LIMITS.display.factValue);
      expect(key.endsWith("…")).toBe(true);
      expect(key.startsWith(head)).toBe(true);
      expect(key).toMatch(/^[\x20-\x7e…]*$/);
    }
  });

  it("a title that is not a string of 1..200 well-formed UTF-16 units is refused", async () => {
    const f = await facts(sshsigRequest({ repo: { root: "/r/papers-please" } }));
    for (const bad of ["", "x".repeat(201), "a\ud800b", "\udc00", 42, null] as unknown[]) {
      await expect(buildSignDisplay(f, DEVICE, bad as string), String(bad)).rejects.toThrow("papers-please: invalid_request");
    }
    expect(await buildSignDisplay(f, DEVICE, undefined)).toEqual(await buildSignDisplay(f, DEVICE));
    // 200 units is the limit, not past it
    await expect(buildSignDisplay(f, DEVICE, "x".repeat(200))).resolves.toBeDefined();
  });

  it("the limits are read once at module load: changing LIMITS later changes nothing (F6)", async () => {
    const f = await facts((await loginRequest(1, { user: "u".repeat(150) })).wire);
    const before = await buildSignDisplay(f, DEVICE);
    const saved = LIMITS.display.factValue;
    try {
      (LIMITS.display as { factValue: number }).factValue = 20;
      expect(await buildSignDisplay(f, DEVICE)).toEqual(before);
    } finally {
      (LIMITS.display as { factValue: number }).factValue = saved;
    }
  });
});
