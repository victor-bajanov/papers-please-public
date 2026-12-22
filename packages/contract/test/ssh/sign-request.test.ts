// SPDX-License-Identifier: Apache-2.0
/**
 * The sign request (plan SB7-SB11, card "Signing contract (D17)"): its
 * strict reader, its checks and its `requestDigest` (PROTOCOL.md §6.4;
 * vectors: clients/pp/testdata/sign-request.json).
 */
import { readFileSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";

vi.mock("../../src/pp/bytes.js", async (importOriginal) => {
  const orig = await importOriginal<typeof import("../../src/pp/bytes.js")>();
  return { ...orig, b64urlDecode: vi.fn(orig.b64urlDecode) };
});

import * as bytes from "../../src/pp/bytes.js";
import {
  SIGN_LIMITS,
  SSH_SIGN_ALGORITHMS,
  buildSignDisplay,
  checkLoginRequest,
  checkSignRequest,
  hex,
  parsePublicKeyBlob,
  parseSshsigSignedData,
  parseUserauthRequest,
  readSignRequest,
  signRequestBytes,
  signRequestDigestHex,
  sshFingerprint,
  verifyBind,
} from "../../src/index";
import { b64url, cat, hostKey, sha, sshsigSignedData, str, vectorFile } from "./helpers";
import { COMMIT, DEVICE_ID, HYBRID, KEY, bindsOf, hops, loginRequest, sshsigRequest, userauth, type Wire } from "./fixtures";

const decode = vi.mocked(bytes.b64urlDecode);

const contractRoot = fileURLToPath(new URL("../..", import.meta.url));
const TESTDATA = resolve(realpathSync(join(contractRoot, "node_modules")), "../../../clients/pp/testdata");

function read(w: Wire) {
  const r = readSignRequest(JSON.parse(JSON.stringify(w)));
  if (!r.ok) throw new Error(`refused: ${r.code}`);
  return r.sign;
}
async function verdict(w: Wire, policy?: readonly string[]): Promise<string> {
  const r = readSignRequest(JSON.parse(JSON.stringify(w)));
  if (!r.ok) return r.code;
  const c = await checkSignRequest(r.sign, policy);
  return c.ok ? "ok" : c.code;
}
const clone = (w: Wire): Wire => JSON.parse(JSON.stringify(w));
const B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
/** The same bytes with a spare trailing bit set (32 bytes: 43 characters, 2 spare bits in the last). */
function nonCanonical(t: string): string {
  expect(t.length % 4).not.toBe(0);
  return t.slice(0, -1) + B64URL[B64URL.indexOf(t.at(-1)!) + 1];
}

describe("readSignRequest (strict)", () => {
  it("reads a login and an sshsig request into a fresh, deeply frozen value", async () => {
    const { wire } = await loginRequest(2);
    const sign = read(wire);
    expect(sign).toEqual(wire);
    expect(Object.isFrozen(sign)).toBe(true);
    expect(sign.purpose === "login" && Object.isFrozen(sign.login.binds[0])).toBe(true);
    const s = read(sshsigRequest({ repo: { root: "/home/ada/src/pp", origin: "git@example.invalid:pp.git" } }));
    expect(s.purpose === "sshsig" && Object.isFrozen(s.sshsig.repo)).toBe(true);
    expect(read({ ...wire, entryVersion: "v3" }).entryVersion).toBe("v3");
  });

  it("the strict reader refuses unknown members at every level, null optionals, non-canonical base64url, an over-cap text before decoding (spy on the decoder), login and sshsig both or neither, purpose mismatch", async () => {
    const { wire } = await loginRequest(1);
    const s = sshsigRequest({ repo: { root: "/r" } });
    const cases: Array<[string, unknown]> = [
      ["not an object", "x"],
      ["array", [wire]],
      ["unknown member", { ...wire, extra: 1 }],
      ["unknown member in login", { ...wire, login: { ...wire.login, extra: 1 } }],
      ["unknown member in a bind", { ...wire, login: { binds: [{ ...wire.login.binds[0], extra: 1 }] } }],
      ["unknown member in sshsig", { ...s, sshsig: { ...s.sshsig, extra: 1 } }],
      ["unknown member in repo", { ...s, sshsig: { ...s.sshsig, repo: { root: "/r", host: "x" } } }],
      ["null entryVersion", { ...wire, entryVersion: null }],
      ["null login", { ...s, login: null }],
      ["null sshsig", { ...wire, sshsig: null }],
      ["null repo", { ...s, sshsig: { ...s.sshsig, repo: null } }],
      ["null origin", { ...s, sshsig: { ...s.sshsig, repo: { root: "/r", origin: null } } }],
      ["missing entryRef", (({ entryRef, ...r }) => (void entryRef, r))(wire)],
      ["missing data", (({ data, ...r }) => (void data, r))(wire)],
      ["padded base64url", { ...wire, publicKey: wire.publicKey + "=" }],
      ["standard base64", { ...wire, publicKey: Buffer.from(KEY).toString("base64") }],
      ["non-canonical trailing bits", { ...wire, login: { binds: [{ ...wire.login.binds[0], sessionId: nonCanonical(wire.login.binds[0].sessionId) }] } }],
      ["forwarding not a boolean", { ...wire, login: { binds: [{ ...wire.login.binds[0], forwarding: 0 }] } }],
      ["empty session id", { ...wire, login: { binds: [{ ...wire.login.binds[0], sessionId: "" }] } }],
      ["login and sshsig both", { ...wire, sshsig: s.sshsig }],
      ["neither", (({ login, ...r }) => (void login, r))(wire)],
      ["purpose sshsig with login", { ...wire, purpose: "sshsig" }],
      ["purpose login with sshsig", { ...s, purpose: "login" }],
      ["unknown purpose", { ...wire, purpose: "release" }],
      ["entryRef outside the grammar", { ...wire, entryRef: "a/b" }],
      ["entryRef ..", { ...wire, entryRef: ".." }],
      ["entryVersion outside the grammar", { ...wire, entryVersion: "v 1" }],
      ["algorithm with a space", { ...wire, algorithm: "ssh ed25519" }],
      ["algorithm of 65", { ...wire, algorithm: "a".repeat(65) }],
      ["repo root relative", { ...s, sshsig: { ...s.sshsig, repo: { root: "r" } } }],
      ["repo root with a control character", { ...s, sshsig: { ...s.sshsig, repo: { root: "/r\u0085" } } }],
      ["repo root with a lone surrogate", { ...s, sshsig: { ...s.sshsig, repo: { root: "/r\ud800" } } }],
      ["repo root of 1025 bytes", { ...s, sshsig: { ...s.sshsig, repo: { root: "/" + "é".repeat(512) } } }],
      ["repo origin empty", { ...s, sshsig: { ...s.sshsig, repo: { root: "/r", origin: "" } } }],
      ["binds not an array", { ...wire, login: { binds: {} } }],
      ["inherited member only", Object.assign(Object.create({ extra: 1 }), wire)],
    ];
    for (const [name, raw] of cases) {
      const r = readSignRequest(raw);
      expect(r, name).toEqual({ ok: false, code: "invalid_request" });
    }
    // an own `entryVersion: undefined` is refused, not read as absent
    expect(readSignRequest({ ...wire, entryVersion: undefined })).toEqual({ ok: false, code: "invalid_request" });

    // caps before decoding: an over-cap text never reaches the decoder
    const over: Array<[string, Wire, number]> = [
      ["publicKey", { ...wire, publicKey: "A".repeat(Math.ceil((SIGN_LIMITS.publicKey * 4) / 3) + 1) }, 0],
      ["login data", { ...wire, data: "A".repeat(Math.ceil((SIGN_LIMITS.loginData * 4) / 3) + 1) }, 1],
      ["sshsig data", { ...s, data: "A".repeat(Math.ceil((SIGN_LIMITS.sshsigData * 4) / 3) + 1) }, 1],
      ["message", { ...s, sshsig: { message: "A".repeat(Math.ceil((SIGN_LIMITS.message * 4) / 3) + 1) } }, 2],
      ["hostKey", { ...wire, login: { binds: [{ ...wire.login.binds[0], hostKey: "A".repeat(Math.ceil((SIGN_LIMITS.hostKey * 4) / 3) + 1) }] } }, 2],
      ["sessionId", { ...wire, login: { binds: [{ ...wire.login.binds[0], sessionId: "A".repeat(Math.ceil((SIGN_LIMITS.sessionId * 4) / 3) + 1) }] } }, 3],
      ["bind signature", { ...wire, login: { binds: [{ ...wire.login.binds[0], signature: "A".repeat(Math.ceil((SIGN_LIMITS.bindSignature * 4) / 3) + 1) }] } }, 4],
    ];
    for (const [name, raw, maxCalls] of over) {
      decode.mockClear();
      const big = (() => {
        // the field whose text is over its cap
        const all = JSON.stringify(raw);
        return all.match(/"(A{100,})"/)![1]!;
      })();
      expect(readSignRequest(raw), name).toEqual({ ok: false, code: "invalid_request" });
      expect(decode.mock.calls.some(([t]) => t === big), `${name} decoded`).toBe(false);
      expect(decode.mock.calls.length, name).toBeLessThanOrEqual(maxCalls);
    }
    // the cap itself is accepted by the reader (a 1024-byte sshsig data is read, then fails its parse in the checks)
    const atCap = { ...s, data: b64url(new Uint8Array(SIGN_LIMITS.sshsigData)) };
    expect(readSignRequest(atCap).ok).toBe(true);
    expect(readSignRequest({ ...s, data: b64url(new Uint8Array(SIGN_LIMITS.sshsigData + 1)) })).toEqual({ ok: false, code: "invalid_request" });
    // own data members only: an accessor is refused and never called, at any level
    let reads = 0;
    const tricky = { ...wire };
    Object.defineProperty(tricky, "entryRef", { enumerable: true, get: () => (reads++ === 0 ? "ssh-key" : "../x") });
    expect(readSignRequest(tricky)).toEqual({ ok: false, code: "invalid_request" });
    const trickyBind = { ...wire.login.binds[0] };
    Object.defineProperty(trickyBind, "forwarding", { enumerable: true, get: () => (reads++, false) });
    expect(readSignRequest({ ...wire, login: { binds: [trickyBind] } })).toEqual({ ok: false, code: "invalid_request" });
    const trickyList = [wire.login.binds[0]];
    Object.defineProperty(trickyList, "0", { enumerable: true, get: () => (reads++, wire.login.binds[0]) });
    expect(readSignRequest({ ...wire, login: { binds: trickyList } })).toEqual({ ok: false, code: "invalid_request" });
    expect(reads).toBe(0);
    // a sparse array, an extra own member on the array, and a subclass are refused
    expect(readSignRequest({ ...wire, login: { binds: new Array(1) } })).toEqual({ ok: false, code: "invalid_request" });
    expect(readSignRequest({ ...wire, login: { binds: Object.assign([wire.login.binds[0]], { extra: 1 }) } })).toEqual({ ok: false, code: "invalid_request" });
    class Binds extends Array {}
    expect(readSignRequest({ ...wire, login: { binds: Binds.from([wire.login.binds[0]]) } })).toEqual({ ok: false, code: "invalid_request" });
  });

  it("a symbol-keyed or non-enumerable own member is refused at every level (every own key is counted, not only enumerable strings)", async () => {
    const { wire } = await loginRequest(1);
    const sym = <T extends object>(o: T): T => Object.assign(o, { [Symbol("planted")]: 1 });
    const hidden = <T extends object>(o: T): T => Object.defineProperty(o, "planted", { value: 1, enumerable: false });
    for (const plant of [sym, hidden]) {
      expect(readSignRequest(plant({ ...wire }))).toEqual({ ok: false, code: "invalid_request" });
      expect(readSignRequest({ ...wire, login: plant({ ...wire.login }) })).toEqual({ ok: false, code: "invalid_request" });
      expect(readSignRequest({ ...wire, login: { binds: [plant({ ...wire.login.binds[0] })] } })).toEqual({ ok: false, code: "invalid_request" });
      expect(readSignRequest({ ...wire, login: { binds: plant([wire.login.binds[0]]) } })).toEqual({ ok: false, code: "invalid_request" });
    }
    // the unplanted request is read
    expect(readSignRequest({ ...wire }).ok).toBe(true);
  });
});

describe("checkSignRequest", () => {
  it("valid direct and forwarded logins pass, with the hop chain, destination and user as facts", async () => {
    const direct = await loginRequest(1, { user: "deploy" });
    const c = await checkSignRequest(read(direct.wire));
    if (!c.ok || c.facts.purpose !== "login") throw new Error(JSON.stringify(c));
    expect(c.facts.login.user).toBe("deploy");
    expect(c.facts.login.forwarded).toBe(false);
    expect(c.facts.login.hops).toEqual([]);
    expect(c.facts.login.destination.type).toBe("ssh-ed25519");
    expect(c.facts.key.type).toBe("ssh-ed25519");
    expect(c.facts.key.fingerprint).toMatch(/^SHA256:[A-Za-z0-9+/]{43}$/);
    expect(Object.isFrozen(c.facts)).toBe(true);
    const fwd = await loginRequest(3);
    const f = await checkSignRequest(read(fwd.wire));
    if (!f.ok || f.facts.purpose !== "login") throw new Error(JSON.stringify(f));
    expect(f.facts.login.forwarded).toBe(true);
    expect(f.facts.login.hops.length).toBe(2);
    expect(f.facts.login.method).toBe("publickey-hostbound-v00@openssh.com");
    // hostbound with one bind is fine too
    expect(await verdict((await loginRequest(1, { method: "publickey-hostbound-v00@openssh.com" })).wire)).toBe("ok");
    // host keys of every SB12 type may appear in the chain
    for (const alg of ["ecdsa-sha2-nistp384", "rsa-sha2-512"] as const) {
      const k = await hostKey(alg);
      const sid = new Uint8Array(20).fill(9);
      const w = { ...direct.wire, data: b64url(userauth({ sid })), login: { binds: [{ hostKey: b64url(k.blob), sessionId: b64url(sid), signature: b64url(await k.sign(sid)), forwarding: false }] } };
      expect(await verdict(w), alg).toBe("ok");
    }
    // the hybrid key
    const h = await loginRequest(1);
    const last = h.hops[0]!;
    const hw = { ...h.wire, publicKey: b64url(HYBRID), algorithm: "ssh-mldsa44-ed25519", data: b64url(userauth({ sid: last.sessionId, alg: "ssh-mldsa44-ed25519", key: HYBRID })) };
    expect(await verdict(hw)).toBe("ok");
  });

  it("login: last bind forwarding, an earlier bind not forwarding, duplicate session ids, more than 8 binds, the userauth session id not the last bind's, a forwarded request whose userauth is not hostbound, a hostbound key other than the last bind's: each bad_data", async () => {
    const two = await loginRequest(2);
    const w = two.wire;
    const lastFwd = clone(w);
    lastFwd.login.binds[1].forwarding = true;
    const earlierNot = clone(w);
    earlierNot.login.binds[0].forwarding = false;
    // duplicate session ids: two hops with the same id (both signed correctly)
    const dupHops = await hops(2);
    dupHops[1]!.sessionId = dupHops[0]!.sessionId;
    const dup = { ...w, data: b64url(userauth({ sid: dupHops[1]!.sessionId, method: "publickey-hostbound-v00@openssh.com", host: dupHops[1]!.key.blob })), login: { binds: await bindsOf(dupHops) } };
    const nine = await hops(9);
    const many = { ...w, login: { binds: await bindsOf(nine) } };
    const otherSid = { ...w, data: b64url(userauth({ sid: two.hops[0]!.sessionId, method: "publickey-hostbound-v00@openssh.com", host: two.hops[1]!.key.blob })) };
    const notHostbound = { ...w, data: b64url(userauth({ sid: two.hops[1]!.sessionId })) };
    const otherHost = { ...w, data: b64url(userauth({ sid: two.hops[1]!.sessionId, method: "publickey-hostbound-v00@openssh.com", host: two.hops[0]!.key.blob })) };
    const badSig = clone(w);
    badSig.login.binds[0].signature = w.login.binds[1].signature;
    const wrongKey = { ...w, publicKey: b64url(HYBRID), algorithm: "ssh-mldsa44-ed25519" };
    const wrongUser = { ...w, data: b64url(cat(userauth({ sid: two.hops[1]!.sessionId, method: "publickey-hostbound-v00@openssh.com", host: two.hops[1]!.key.blob }), Uint8Array.of(0))) };
    const sshsigData = { ...w, data: b64url(sshsigSignedData("git", "sha512", sha("sha512", COMMIT))) };
    const cases: Array<[string, Wire]> = [
      ["last bind forwarding", lastFwd],
      ["earlier bind not forwarding", earlierNot],
      ["duplicate session ids", dup],
      ["9 binds", many],
      ["userauth session id is an earlier bind's", otherSid],
      ["forwarded, not hostbound", notHostbound],
      ["hostbound key not the last bind's", otherHost],
      ["a bind's host signature does not verify", badSig],
      ["publicKey not the userauth's key", wrongKey],
      ["trailing byte in userauth", wrongUser],
      ["login data is an SSHSIG blob", sshsigData],
    ];
    expect(await verdict(w)).toBe("ok");
    for (const [name, c] of cases) expect(await verdict(c), name).toBe("bad_data");
  });

  it("no binds: bad_data (D5)", async () => {
    const { wire } = await loginRequest(1);
    expect(await verdict({ ...wire, login: { binds: [] } })).toBe("bad_data");
  });

  it("sshsig: a URL-form origin (scheme, colon, one or more slashes, or scheme-relative //) with userinfo, a query or a fragment, or any other origin with a `:` before its first `@`, is bad_data; the scp form and plain URLs pass (SB29a)", async () => {
    const withOrigin = (origin: string) => sshsigRequest({ repo: { root: "/home/ada/src/pp", origin } });
    for (const origin of [
      "https://user:token-marker@example.invalid/pp.git",
      "https://token-marker@example.invalid/pp.git",
      "ssh://git@example.invalid/pp.git",
      "HTTPS://u@example.invalid/pp.git",
      "git+ssh://git@example.invalid:22/pp.git",
      "https://example.invalid/pp.git?token=marker",
      "https://example.invalid/pp.git#frag",
      "https://example.invalid?x",
      "https://example.invalid#x",
      "https://@example.invalid/pp.git",
      // any number of slashes after the scheme is URL form (review F5)
      "https:/u:t@h/x",
      "https:/token-marker@example.invalid",
      "https:///u@example.invalid/pp.git",
      "https:/example.invalid/pp.git?token=marker",
      // a scheme-relative origin is URL form too (final code review, item 3)
      "//u:token-marker@example.invalid/pp.git",
      "//token-marker@example.invalid/pp.git",
      "//example.invalid/pp.git?token=marker",
      // not URL form, but a `:` before the first `@`: a password-shaped userinfo, or a scheme with no slash
      "https:u:token-marker@example.invalid/pp.git",
      "HTTPS:token-marker@example.invalid/pp.git",
      "git:token-marker@example.invalid:pp.git",
    ]) {
      expect(await verdict(withOrigin(origin)), origin).toBe("bad_data");
    }
    for (const origin of [
      "git@example.invalid:pp.git",
      "git@example.invalid:pp.git?not-a-url",
      "https://example.invalid/pp.git",
      "ssh://example.invalid:2222/team/pp.git",
      "file:///srv/git/pp.git",
      "/srv/git/pp.git",
      "../pp.git",
      "https://example.invalid/a@b/pp.git",
      "file:/srv/git/pp.git",
      "https:/example.invalid/a@b/pp.git",
      "example.invalid:/srv/git/pp.git",
      "//example.invalid/pp.git",
      "//example.invalid/a@b/pp.git",
      "/srv/git/a@b/pp.git",
    ]) {
      expect(await verdict(withOrigin(origin)), origin).toBe("ok");
    }
  });

  it("sshsig: hash mismatch, namespace other than the blob's, a git namespace with repo whose message is not a commit or tag still passes and marks git details absent", async () => {
    const ok = await checkSignRequest(read(sshsigRequest({ repo: { root: "/home/ada/src/pp", origin: "git@example.invalid:pp.git" } })));
    if (!ok.ok || ok.facts.purpose !== "sshsig" || ok.facts.sshsig.hashOnly === true) throw new Error("ok");
    expect(ok.facts.sshsig.namespace).toBe("git");
    expect(ok.facts.sshsig.hashAlgorithm).toBe("sha512");
    expect(ok.facts.sshsig.messageDigest).toBe(hex(sha("sha256", COMMIT)));
    expect(ok.facts.sshsig.git).toEqual({ kind: "commit", author: "Ada Example <ada@example.invalid>", firstLine: "Fix the parser", parents: ["a".repeat(40)] });
    expect(ok.facts.sshsig.repo).toEqual({ root: "/home/ada/src/pp", origin: "git@example.invalid:pp.git" });
    expect(await verdict(sshsigRequest({ hash: "sha256" }))).toBe("ok");
    // hash mismatch: the blob hashes another message
    const other = sshsigRequest();
    other.sshsig.message = b64url(new TextEncoder().encode("another message"));
    expect(await verdict(other)).toBe("bad_data");
    // a repo is the git namespace's only: a blob naming another namespace with a repo is refused
    expect(await verdict(sshsigRequest({ namespace: "file", repo: { root: "/r" } }))).toBe("bad_data");
    // not a commit or tag, in git with a repo: passes, git details absent
    const plain = await checkSignRequest(read(sshsigRequest({ message: new TextEncoder().encode("hello\n"), repo: { root: "/r" } })));
    expect(plain.ok && plain.facts.purpose === "sshsig" && plain.facts.sshsig.hashOnly !== true && plain.facts.sshsig.git).toBeNull();
    // OpenSSH's own vector message in its namespace
    expect(await verdict(sshsigRequest({ message: vectorFile("signed-data"), namespace: "unittest" }))).toBe("ok");
    // data that is not an SSHSIG blob, and the algorithm not the key's
    expect(await verdict({ ...sshsigRequest(), data: b64url(new Uint8Array(10)) })).toBe("bad_data");
    expect(await verdict({ ...sshsigRequest(), algorithm: "ssh-mldsa44-ed25519" })).toBe("bad_data");
  });

  it("an algorithm outside SSH_SIGN_ALGORITHMS or the given policy list: algorithm_not_allowed", async () => {
    expect([...SSH_SIGN_ALGORITHMS]).toEqual(["ssh-ed25519", "ssh-mldsa44-ed25519"]);
    expect(Object.isFrozen(SSH_SIGN_ALGORITHMS)).toBe(true);
    const { wire } = await loginRequest(1);
    expect(await verdict(wire, ["ssh-ed25519"])).toBe("ok");
    expect(await verdict(wire, ["ssh-mldsa44-ed25519"])).toBe("algorithm_not_allowed");
    expect(await verdict(wire, [])).toBe("algorithm_not_allowed");
    expect(await verdict({ ...wire, algorithm: "rsa-sha2-256" })).toBe("algorithm_not_allowed");
    expect(await verdict({ ...wire, algorithm: "ssh-mldsa87-p384" })).toBe("algorithm_not_allowed");
    // a policy list can only narrow: a name outside the contract list does not widen it
    expect(await verdict({ ...wire, algorithm: "rsa-sha2-256" }, ["rsa-sha2-256"])).toBe("algorithm_not_allowed");
    // a policy that is not a list of strings fails closed
    expect(await checkSignRequest(read(wire), "ssh-ed25519" as unknown as string[])).toEqual({ ok: false, code: "algorithm_not_allowed" });
  });

  it("checkLoginRequest runs the algorithm and key-type gate first: an RSA login and an sshsig request are refused (F3)", async () => {
    const rsa = await hostKey("rsa-sha2-512");
    const { wire, hops: list } = await loginRequest(1);
    const sid = list[0]!.sessionId;
    const rsaLogin = { ...wire, publicKey: b64url(rsa.blob), algorithm: "rsa-sha2-512", data: b64url(userauth({ sid, alg: "rsa-sha2-512", key: rsa.blob })) };
    expect(await checkLoginRequest(read(rsaLogin))).toEqual({ ok: false, code: "algorithm_not_allowed" });
    expect(await checkSignRequest(read(rsaLogin))).toEqual({ ok: false, code: "algorithm_not_allowed" });
    // a listed algorithm on a key of another type
    const mismatch = { ...wire, publicKey: b64url(HYBRID), algorithm: "ssh-ed25519", data: b64url(userauth({ sid, key: HYBRID })) };
    expect(await checkLoginRequest(read(mismatch))).toEqual({ ok: false, code: "bad_data" });
    expect(await checkLoginRequest(read(sshsigRequest()))).toEqual({ ok: false, code: "bad_data" });
    const good = await checkLoginRequest(read(wire));
    expect(good.ok).toBe(true);
  });

  it("a value readSignRequest did not return is refused with the fixed error, never checked", async () => {
    const { wire } = await loginRequest(1);
    await expect(checkSignRequest(wire as never)).rejects.toThrow("papers-please: invalid_request");
    expect(() => signRequestBytes(DEVICE_ID, wire as never)).toThrow("papers-please: invalid_request");
    expect(() => signRequestBytes("not-a-device", read(wire))).toThrow("papers-please: invalid_request");
  });
});

describe("requestDigest (PROTOCOL.md §6.4)", () => {
  it("is SHA-256 over the SB10 encoding; every field changes it", async () => {
    const { wire } = await loginRequest(2);
    const sign = read(wire);
    const b = signRequestBytes(DEVICE_ID, sign);
    expect(b.subarray(0, 4)).toEqual(Uint8Array.of(0, 0, 0, 32));
    expect(new TextDecoder().decode(b.subarray(4, 36))).toBe("papers-please-pp-sign-request-v1");
    expect(await signRequestDigestHex(DEVICE_ID, sign)).toBe(hex(sha("sha256", b)));
    const base = await signRequestDigestHex(DEVICE_ID, sign);
    const variants: Wire[] = [{ ...wire, entryVersion: "v1" }, { ...wire, entryRef: "other" }];
    const flip = clone(wire);
    flip.login.binds[0].forwarding = false;
    variants.push(flip);
    for (const v of variants) expect(await signRequestDigestHex(DEVICE_ID, read(v))).not.toBe(base);
    expect(await signRequestDigestHex("ppd_" + "B".repeat(42) + "A", sign)).not.toBe(base);
    const s1 = read(sshsigRequest({ repo: { root: "/r" } }));
    const s2 = read(sshsigRequest({ repo: { root: "/r", origin: "o" } }));
    const s3 = read(sshsigRequest());
    const d = await Promise.all([s1, s2, s3].map((s) => signRequestDigestHex(DEVICE_ID, s)));
    expect(new Set(d).size).toBe(3);
    // the sshsig tail: LP(message) ‖ U8(1) ‖ LP(root) ‖ OPT(origin)
    const bytes1 = signRequestBytes(DEVICE_ID, s1);
    expect(hex(bytes1.subarray(bytes1.length - (1 + 4 + 2 + 1)))).toBe(hex(cat(Uint8Array.of(1), str("/r"), Uint8Array.of(0))));
  });

  it("the digest of the vector requests equals sign-request.json", async () => {
    const v = JSON.parse(readFileSync(join(TESTDATA, "sign-request.json"), "utf8"));
    expect(v.spdx).toBe("Apache-2.0");
    expect(v.version).toBe(1);
    let ran = 0;
    let hashOnly = 0;
    for (const c of v.cases) {
      const r = readSignRequest(c.sign);
      if (!r.ok) throw new Error(`${c.name}: ${r.code}`);
      expect(hex(signRequestBytes(v.deviceId, r.sign)), c.name).toBe(c.canonicalHex);
      expect(await signRequestDigestHex(v.deviceId, r.sign), c.name).toBe(c.requestDigest);
      const checked = await checkSignRequest(r.sign);
      if (!checked.ok) throw new Error(`${c.name}: ${checked.code}`);
      const f = checked.facts;
      expect(f.purpose, c.name).toBe(c.sign.purpose);
      expect(f.key.fingerprint, c.name).toBe(c.expect.keyFingerprint);
      if (f.purpose === "login") {
        expect({ user: f.login.user, destination: f.login.destination.fingerprint, hops: f.login.hops.map((h) => h.fingerprint), forwarded: f.login.forwarded }, c.name).toEqual({
          user: c.expect.user,
          destination: c.expect.destination,
          hops: c.expect.hops,
          forwarded: c.expect.forwarded,
        });
      } else if (f.sshsig.hashOnly === true) {
        // hash-only (SB28a): the blob's hash in full, the binds' host keys as hops
        expect(c.sign.sshsig.message, c.name).toBeUndefined();
        expect({ hashOnly: true, namespace: f.sshsig.namespace, hashAlgorithm: f.sshsig.hashAlgorithm, hash: f.sshsig.hash, hops: f.sshsig.hops.map((h) => h.fingerprint), forwarded: f.sshsig.forwarded }, c.name).toEqual({
          hashOnly: c.expect.hashOnly,
          namespace: c.expect.namespace,
          hashAlgorithm: c.expect.hashAlgorithm,
          hash: c.expect.hash,
          hops: c.expect.hops,
          forwarded: c.expect.forwarded,
        });
        // the Display's `forwarded` fact, which `pp ssh-agent pending` words the same way (M3: no bind is
        // not a verified "local")
        const d = await buildSignDisplay(f, { name: "build-box", assurance: "software" });
        expect(d.display.facts.forwarded, c.name).toBe(c.expect.forwardedFact);
        hashOnly++;
      } else {
        expect({ namespace: f.sshsig.namespace, hashAlgorithm: f.sshsig.hashAlgorithm, messageDigest: f.sshsig.messageDigest }, c.name).toEqual({
          namespace: c.expect.namespace,
          hashAlgorithm: c.expect.hashAlgorithm,
          messageDigest: c.expect.messageDigest,
        });
      }
      ran++;
    }
    expect(ran).toBe(v.cases.length);
    expect(ran).toBe(7);
    expect(hashOnly).toBe(2);
  });

  it("ssh-agent.json: its binds verify, its userauth and SSHSIG data parse, its identities are the contract's key types", async () => {
    const v = JSON.parse(readFileSync(join(TESTDATA, "ssh-agent.json"), "utf8"));
    expect(v.spdx).toBe("Apache-2.0");
    const fromHex = (h: string) => new Uint8Array(Buffer.from(h, "hex"));
    const fromUrl = (t: string) => new Uint8Array(Buffer.from(t, "base64url"));
    let binds = 0;
    for (const m of v.messages) {
      const b = fromHex(m.hex);
      // framing: uint32 length of the rest
      expect(new DataView(b.buffer, b.byteOffset).getUint32(0), m.name).toBe(b.length - 4);
      if (m.fields.hostKey !== undefined) {
        expect(await verifyBind({ hostKey: fromUrl(m.fields.hostKey), sessionId: fromUrl(m.fields.sessionId), signature: fromUrl(m.fields.signature) }), m.name).toBe(true);
        expect(b[4], m.name).toBe(27);
        binds++;
      }
    }
    expect(binds).toBe(2);
    for (const k of v.keys.slice(0, 2)) expect(SSH_SIGN_ALGORITHMS as readonly string[]).toContain(parsePublicKeyBlob(fromUrl(k.publicKey))?.type);
    for (const k of v.keys) expect(await sshFingerprint(fromUrl(k.publicKey))).toBe(k.fingerprint);
    const [direct, hostbound, sshsig] = v.data;
    const ua = parseUserauthRequest(fromHex(direct.hex));
    expect(ua && { sessionId: b64url(ua.sessionId), user: ua.user, method: ua.method, algorithm: ua.algorithm, publicKey: b64url(ua.keyBlob) }).toEqual(direct.fields);
    const hb = parseUserauthRequest(fromHex(hostbound.hex));
    expect(hb?.hostKey && b64url(hb.hostKey)).toBe(hostbound.fields.hostKey);
    const sd = parseSshsigSignedData(fromHex(sshsig.hex));
    expect(sd && { namespace: sd.namespace, hashAlgorithm: sd.hashAlgorithm, hash: hex(sd.hash) }).toEqual(sshsig.fields);
  });
});
