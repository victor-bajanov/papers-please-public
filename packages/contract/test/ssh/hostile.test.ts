// SPDX-License-Identifier: Apache-2.0
/**
 * Attack suite, contract side: hostile sign requests against the SSH codecs
 * and the `pp` sign request checks (plan SB6-SB12, SB28a, P15; build plan
 * card P11).
 *
 * Attacker: a process that holds an enrolled device's key (or the agent
 * socket) and so can send any body it likes to `POST
 * /device/v1/approvals/sign` and `POST /device/v1/sign`. It also holds host
 * signatures it collected honestly (it can run its own SSH servers), so every
 * bind below is validly signed unless the probe says otherwise.
 *
 * Precondition: none beyond that. The approvals and vault Workers both call
 * exactly these functions on the bytes (D13), so a check that gives way here
 * gives way in both.
 *
 * Payloads: SSH strings whose length field lies (0xffffffff, a nested length
 * past the end, bytes after the last field); a login without binds; a bind
 * list reordered, a forwarding flag flipped, a hostbound host key swapped,
 * the userauth data swapped for another session's; a message other than the
 * one whose hash the SSHSIG blob claims; a hash-only body that also carries
 * a message, a repo or a login connection's bind; host signatures by key
 * types the flag-free runtime must not accept (ML-DSA hybrid, RSA with
 * SHA-1); byte fields far over their cap; JSON nested one level past the cap.
 *
 * Control: `readSignRequest` (shape, caps before decoding), `checkSignRequest`
 * (every fact re-derived), `signRequestDigestHex` (what an approval is bound
 * to), the bounded `SshReader`, and `parseStrictJson`'s depth scan.
 *
 * Each probe states the mutation of `src/` it was watched failing against
 * ("Red against: ..."). Before the control existed the same payload passed,
 * which is what the mutation restores. Each probe also runs its payload's
 * honest twin first, so a refusal is the control's and not a broken fixture.
 *
 * Public test data only: OpenSSH's published vector keys and host keys
 * generated in the test.
 */
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("../../src/pp/bytes.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../src/pp/bytes")>();
  return { ...real, b64urlDecode: vi.fn(real.b64urlDecode) };
});

import * as bytes from "../../src/pp/bytes";
import {
  SIGN_LIMITS,
  STRICT_JSON_MAX_DEPTH,
  SshReader,
  checkLoginRequest,
  checkSignRequest,
  parsePublicKeyBlob,
  parseSshsigSignedData,
  parseStrictJson,
  parseUserauthRequest,
  readSignRequest,
  readSshString,
  signRequestDigestHex,
  verifyBind,
} from "../../src/index";
import { b64url, cat, hostKey, sha, sshsigSignedData, str, u32 } from "./helpers";
import { COMMIT, DEVICE_ID, HYBRID, KEY, bindsOf, forwardedHops, hashOnlyRequest, hops, loginRequest, sshsigRequest, userauth, type Hop, type Wire } from "./fixtures";

const decode = vi.mocked(bytes.b64urlDecode);
const clone = (w: Wire): Wire => JSON.parse(JSON.stringify(w));
const fromUrl = (s: string): Uint8Array => new Uint8Array(Buffer.from(s, "base64url"));

/** `ok`, or the refusal code of the reader or of the checks. */
async function verdict(w: Wire, policy?: readonly string[]): Promise<string> {
  const r = readSignRequest(clone(w));
  if (!r.ok) return `read:${r.code}`;
  const c = await checkSignRequest(r.sign, policy);
  return c.ok ? "ok" : c.code;
}
function readVerdict(w: unknown): string {
  const r = readSignRequest(w);
  return r.ok ? "ok" : r.code;
}
async function digest(w: Wire, device = DEVICE_ID): Promise<string> {
  const r = readSignRequest(clone(w));
  if (!r.ok) throw new Error(`fixture refused: ${r.code}`);
  return signRequestDigestHex(device, r.sign);
}

/** A forwarded, hostbound login over `list` (the last hop is the destination). */
async function hostboundLogin(list: Hop[], over: { sid?: Uint8Array; host?: Uint8Array; user?: string } = {}): Promise<Wire> {
  const last = list[list.length - 1]!;
  const data = userauth({ sid: over.sid ?? last.sessionId, user: over.user ?? "git", method: "publickey-hostbound-v00@openssh.com", host: over.host ?? last.key.blob });
  return { entryRef: "ssh-key", publicKey: b64url(KEY), algorithm: "ssh-ed25519", purpose: "login", data: b64url(data), login: { binds: await bindsOf(list) } };
}

/** The offsets of the length fields of `blob`, laid out as `layout`: `s` an SSH string, `b` one byte. Test-only, trusting its input. */
function lengthFields(blob: Uint8Array, layout: string): number[] {
  const out: number[] = [];
  let at = 0;
  for (const c of layout) {
    if (c === "b") at += 1;
    else {
      out.push(at);
      at += 4 + new DataView(blob.buffer, blob.byteOffset, blob.byteLength).getUint32(at);
    }
  }
  if (at !== blob.length) throw new Error("layout does not cover the blob");
  return out;
}

afterEach(() => {
  vi.restoreAllMocks();
  decode.mockClear();
});

describe("hostile SSH strings", () => {
  // Red against: wire.ts `readSshString`, `if (n > max || n > end - start)` -> `if (n > max)`:
  // the read then answers a short value instead of null.
  it("REFUTED: a length of 0xffffffff, or one past the end of the buffer, is read as a string (no slice is taken, nothing throws)", () => {
    const slice = vi.spyOn(Uint8Array.prototype, "slice");
    const huge = cat(u32(0xffffffff), new Uint8Array(16));
    const pastEnd = cat(u32(17), new Uint8Array(16));
    const nested = str(cat(u32(64), new Uint8Array(8))); // the outer string is whole; the one inside it runs past its end
    for (const [name, b] of [
      ["0xffffffff", huge],
      ["one past the end", pastEnd],
    ] as const) {
      expect(readSshString(b, 0, Number.MAX_SAFE_INTEGER), name).toBeNull();
      const r = new SshReader(b);
      expect(r.string(Number.MAX_SAFE_INTEGER), name).toBeNull();
      // a failed read spends the reader: a parser cannot carry on past the fault
      expect(r.u8(), name).toBeNull();
      expect(r.done(), name).toBe(false);
    }
    expect(slice, "nothing was sliced for a refused length").not.toHaveBeenCalled();
    slice.mockRestore();
    // control: the same bytes with an honest length are read
    expect(readSshString(cat(u32(16), new Uint8Array(16)), 0, 16)?.value.length).toBe(16);
    const inner = readSshString(nested, 0, 1024);
    expect(inner?.value.length).toBe(12);
    expect(readSshString(inner!.value, 0, 1024)).toBeNull();
  });

  // Red against: wire.ts `SshReader.string`, `if (r === null) return this.#fail();` -> `if (r === null) return new Uint8Array(0);`
  // (a failed read answers an empty string and leaves the reader usable): the userauth request whose key
  // blob length runs past the end then parses, with an empty key. The length-field rows are each held
  // three times (the field's cap, the bytes that remain, and `done()`), so no single other line opens them.
  it("REFUTED: a key blob, a userauth request or an SSHSIG blob whose inner length lies parses", async () => {
    const [h] = await hops(1);
    const good = userauth({ sid: h!.sessionId });
    expect(parseUserauthRequest(good)).not.toBeNull();
    // the last field (the key blob) claims four more bytes than remain
    const lying = good.slice();
    const at = good.length - KEY.length - 4;
    lying.set(u32(KEY.length + 4), at);
    expect(parseUserauthRequest(lying)).toBeNull();
    // 0xffffffff in each length field of each blob, one at a time; and in every other window, never a throw
    const sig = sshsigSignedData("git", "sha512", sha("sha512", COMMIT));
    const blobs: Array<[string, Uint8Array, number[], (b: Uint8Array) => unknown]> = [
      ["key blob", KEY, lengthFields(KEY, "ss"), parsePublicKeyBlob],
      ["userauth", good, lengthFields(good, "sbsssbss"), (b) => parseUserauthRequest(b)],
      ["sshsig", sig, lengthFields(sig.subarray(6), "ssss").map((n) => n + 6), parseSshsigSignedData],
    ];
    for (const [name, blob, fields, parse] of blobs) {
      expect(parse(blob), name).not.toBeNull();
      expect(fields.length, name).toBeGreaterThanOrEqual(2);
      for (let i = 0; i + 4 <= blob.length; i++) {
        const b = blob.slice();
        b.set(u32(0xffffffff), i);
        expect(() => parse(b), `${name} @${i}`).not.toThrow();
        if (fields.includes(i)) expect(parse(b), `${name} length field @${i}`).toBeNull();
      }
      // every truncation
      for (let n = 0; n < blob.length; n++) expect(parse(blob.subarray(0, n)), `${name} cut at ${n}`).toBeNull();
    }
  });

  // Red against, one at a time:
  //   keys.ts `parse`: `return r.done() ? key : null` -> `return key`            (key blob row)
  //   userauth.ts `parse`: drop `if (!r.done()) return null`                     (userauth row)
  //   sshsig.ts `parse`: drop `if (!r.done()) return null`                       (sshsig row)
  //   session-bind.ts `verify`: drop `|| !r.done()` from the signature read      (bind signature row)
  it("REFUTED: extra trailing data after a key blob, a userauth request, an SSHSIG blob or a bind's signature passes", async () => {
    const [h] = await hops(1);
    const sid = h!.sessionId;
    const sig = await h!.key.sign(sid);
    const tail = Uint8Array.of(0);
    expect(parsePublicKeyBlob(KEY)).not.toBeNull();
    expect(parsePublicKeyBlob(cat(KEY, tail)), "key blob").toBeNull();
    expect(parseUserauthRequest(cat(userauth({ sid }), tail)), "userauth").toBeNull();
    expect(parseSshsigSignedData(cat(sshsigSignedData("git", "sha512", sha("sha512", COMMIT)), tail)), "sshsig").toBeNull();
    expect(await verifyBind({ hostKey: h!.key.blob, sessionId: sid, signature: sig })).toBe(true);
    expect(await verifyBind({ hostKey: h!.key.blob, sessionId: sid, signature: cat(sig, tail) }), "bind signature").toBe(false);
    expect(await verifyBind({ hostKey: cat(h!.key.blob, tail), sessionId: sid, signature: sig }), "bind host key").toBe(false);

    // and through the whole request: each is bad_data, never a pass and never a throw
    const { wire } = await loginRequest(1);
    expect(await verdict(wire)).toBe("ok");
    const withTail = (field: string): Wire => ({ ...wire, [field]: b64url(cat(fromUrl(wire[field]), tail)) });
    expect(await verdict(withTail("data"))).toBe("bad_data");
    expect(await verdict(withTail("publicKey"))).toBe("bad_data");
    const bindTail = clone(wire);
    bindTail.login.binds[0].signature = b64url(cat(fromUrl(wire.login.binds[0].signature), tail));
    expect(await verdict(bindTail)).toBe("bad_data");
    const s = sshsigRequest();
    expect(await verdict(s)).toBe("ok");
    expect(await verdict({ ...s, data: b64url(cat(fromUrl(s.data), tail)) })).toBe("bad_data");
  });
});

describe("logins: binds", () => {
  // Red against: sign-request.ts `readBinds`, `items(binds, SIGN_LIMITS.binds, "bad_data", 1)` -> `..., 0)`:
  // the reader then accepts the empty list. (`checkLogin` holds it again with `binds.length < 1`;
  // the last expectation is red against dropping that line as well as the reader's.)
  it("REFUTED: a login without binds is read (D5)", async () => {
    const { wire } = await loginRequest(1);
    expect(readVerdict(clone(wire))).toBe("ok");
    const none = clone(wire);
    none.login.binds = [];
    expect(readVerdict(none)).toBe("bad_data");
    const noMember = clone(wire);
    noMember.login = {};
    expect(readVerdict(noMember)).toBe("invalid_request");
    const noLogin = clone(wire);
    delete noLogin.login;
    expect(readVerdict(noLogin)).toBe("invalid_request");
    const nine = clone(wire);
    nine.login.binds = Array(9).fill(wire.login.binds[0]);
    expect(readVerdict(nine)).toBe("bad_data");
    expect(await verdict(none)).not.toBe("ok");
  });

  // Red against: sign-request.ts `checkLogin`, drop the line
  //   `for (...) if (binds[i]!.forwarding !== (i < binds.length - 1)) return bad();`
  it("REFUTED: a bind's forwarding flag flipped, or the bind list reordered, passes the checks", async () => {
    const list = await hops(3);
    const good = await hostboundLogin(list);
    expect(await verdict(good)).toBe("ok");
    for (let i = 0; i < 3; i++) {
      const flipped = clone(good);
      flipped.login.binds[i].forwarding = !flipped.login.binds[i].forwarding;
      // flipping the last bind's flag to true describes a hop chain with no destination;
      // flipping an earlier one to false describes two destinations
      expect(await verdict(flipped), `bind ${i} flipped`).toBe("bad_data");
    }
    // the destination moved to the front, flags left as they were signed for
    const moved = clone(good);
    moved.login.binds = [good.login.binds[2], good.login.binds[0], good.login.binds[1]];
    expect(await verdict(moved)).toBe("bad_data");
    // a direct login whose one bind says "forwarding"
    const { wire: direct } = await loginRequest(1);
    const directFwd = clone(direct);
    directFwd.login.binds[0].forwarding = true;
    expect(await verdict(directFwd)).toBe("bad_data");
  });

  // Red against: sign-request.ts `checkLogin`, drop
  //   `if (!bytesEqual(ua.sessionId, last.sessionId)) return bad();`
  // (the reordered list with its flags made consistent again: the userauth data still names the
  // old destination's session, so the page would name one host and the signature serve another).
  it("REFUTED: a reordered bind list with consistent flags passes while the userauth data names another session", async () => {
    const list = await hops(3);
    const good = await hostboundLogin(list);
    expect(await verdict(good)).toBe("ok");
    // hops swapped: [1, 0, 2] keeps the destination, so it is a different but honest chain
    const swappedHops = await hostboundLogin([list[1]!, list[0]!, list[2]!].map((h, i) => ({ ...h, forwarding: i < 2 })));
    expect(await verdict(swappedHops)).toBe("ok");
    expect(await digest(swappedHops)).not.toBe(await digest(good));
    // destination swapped for a hop, flags consistent, the data (and its hostbound key) unchanged
    const reordered = [list[0]!, list[2]!, list[1]!].map((h, i) => ({ ...h, forwarding: i < 2 }));
    const moved: Wire = { ...good, login: { binds: await bindsOf(reordered) } };
    // the hostbound key in the data is list[2]'s too; give the probe the case where only the session id differs
    const sameKey = { ...list[1]!, key: list[2]!.key };
    const onlySession: Wire = { ...good, login: { binds: await bindsOf([list[0]!, { ...list[2]!, forwarding: true, sessionId: new Uint8Array(32).fill(9) }, { ...sameKey, forwarding: false }]) } };
    expect(await verdict(moved)).toBe("bad_data");
    expect(await verdict(onlySession)).toBe("bad_data");
    // a direct login whose data is another session's
    const { wire: a } = await loginRequest(1);
    const other = userauth({ sid: new Uint8Array(32).fill(7) });
    expect(await verdict({ ...a, data: b64url(other) })).toBe("bad_data");
  });

  // Red against: sign-request.ts `checkLogin`, drop
  //   `if (ua.hostKey !== undefined && !bytesEqual(ua.hostKey, last.hostKey)) return bad();`
  it("REFUTED: a hostbound login whose host key is not the last bind's passes", async () => {
    const list = await hops(2);
    expect(await verdict(await hostboundLogin(list))).toBe("ok");
    const stranger = await hostKey("ssh-ed25519");
    expect(await verdict(await hostboundLogin(list, { host: stranger.blob })), "a stranger's key").toBe("bad_data");
    expect(await verdict(await hostboundLogin(list, { host: list[0]!.key.blob })), "the hop's key").toBe("bad_data");
    // direct too
    const one = await hops(1);
    expect(await verdict(await hostboundLogin(one))).toBe("ok");
    expect(await verdict(await hostboundLogin(one, { host: stranger.blob }))).toBe("bad_data");
  });

  // Red against: sign-request.ts `checkLogin`, drop
  //   `if (binds.length > 1 && ua.method !== "publickey-hostbound-v00@openssh.com") return bad();`
  it("REFUTED: a forwarded login with plain publickey (no host key in the signed data) passes", async () => {
    const list = await hops(2);
    const last = list[1]!;
    const plain: Wire = { ...(await hostboundLogin(list)), data: b64url(userauth({ sid: last.sessionId, method: "publickey" })) };
    expect(await verdict(await hostboundLogin(list))).toBe("ok");
    expect(await verdict(plain)).toBe("bad_data");
  });

  // Red against: sign-request.ts `checkLogin`, drop `for (const b of binds) if (!(await verifyBind(b))) return bad();`
  it("REFUTED: a bind whose host signature is over another session id, or by another host, passes", async () => {
    const list = await hops(2);
    const good = await hostboundLogin(list);
    expect(await verdict(good)).toBe("ok");
    const crossed = clone(good);
    crossed.login.binds[0].signature = good.login.binds[1].signature;
    expect(await verdict(crossed)).toBe("bad_data");
    // the destination's key claimed without its signature: the attacker names a host it does not control
    const victim = await hostKey("ssh-ed25519");
    const mine = await hostKey("ssh-ed25519");
    const sid = new Uint8Array(32).fill(5);
    const claimed: Wire = {
      ...good,
      data: b64url(userauth({ sid, method: "publickey-hostbound-v00@openssh.com", host: victim.blob })),
      login: { binds: [{ hostKey: b64url(victim.blob), sessionId: b64url(sid), signature: b64url(await mine.sign(sid)), forwarding: false }] },
    };
    expect(await verdict(claimed)).toBe("bad_data");
  });

  // Red against: session-bind.ts `verify`,
  //   `const hash = alg === "rsa-sha2-256" ? "SHA-256" : alg === "rsa-sha2-512" ? "SHA-512" : null`
  //   -> `... : alg === "ssh-rsa" ? "SHA-1" : null`                                  (RSA SHA-1 rows)
  // and against `default: return false` -> `default: return true`                    (ML-DSA row)
  it("REFUTED: an RSA host signature made with SHA-1, or an ML-DSA hybrid host key, is accepted in a bind (SB12)", async () => {
    const sid = new Uint8Array(32).fill(3);
    const login = async (blob: Uint8Array, signature: Uint8Array): Promise<Wire> => ({
      entryRef: "ssh-key",
      publicKey: b64url(KEY),
      algorithm: "ssh-ed25519",
      purpose: "login",
      data: b64url(userauth({ sid, method: "publickey-hostbound-v00@openssh.com", host: blob })),
      login: { binds: [{ hostKey: b64url(blob), sessionId: b64url(sid), signature: b64url(signature), forwarding: false }] },
    });
    // control: the same shape with an RSA SHA-256 host signature is fine
    const rsa256 = await hostKey("rsa-sha2-256");
    expect(await verdict(await login(rsa256.blob, await rsa256.sign(sid)))).toBe("ok");
    // a real, valid SHA-1 signature by an RSA host key
    const rsa1 = await hostKey("ssh-rsa");
    const sha1Sig = await rsa1.sign(sid);
    expect(await verifyBind({ hostKey: rsa1.blob, sessionId: sid, signature: sha1Sig })).toBe(false);
    expect(await verdict(await login(rsa1.blob, sha1Sig))).toBe("bad_data");
    // the same SHA-1 signature relabelled as rsa-sha2-256
    const relabelled = cat(str("rsa-sha2-256"), sha1Sig.subarray(4 + "ssh-rsa".length));
    expect(await verdict(await login(rsa1.blob, relabelled))).toBe("bad_data");
    // an ML-DSA hybrid host key (a well-formed blob the key parser knows) with any signature
    expect(parsePublicKeyBlob(HYBRID)?.type).toBe("ssh-mldsa44-ed25519");
    for (const alg of ["ssh-mldsa44-ed25519", "ssh-ed25519"]) {
      const anySig = cat(str(alg), str(new Uint8Array(alg === "ssh-ed25519" ? 64 : 2484)));
      expect(await verifyBind({ hostKey: HYBRID, sessionId: sid, signature: anySig }), alg).toBe(false);
      expect(await verdict(await login(HYBRID, anySig)), alg).toBe("bad_data");
    }
  });
});

describe("what an approval is bound to", () => {
  // Red against: sign-request.ts `signRequestBytes`, login tail: drop `Uint8Array.of(b.forwarding ? 1 : 0)`
  // (the "forwarding flag" row); `lp(d.data)` -> `lp(new Uint8Array(0))` (the "data" row);
  // and sorting the binds by session id before pushing them (the "order" row).
  it("REFUTED: swapped data, a reordered bind list, a flipped forwarding flag or another device keeps the request digest", async () => {
    const list = await hops(3);
    const good = await hostboundLogin(list);
    const base = await digest(good);
    const seen = new Map<string, string>([[base, "the request"]]);
    const differs = async (name: string, w: Wire, device?: string): Promise<void> => {
      const d = await digest(w, device);
      expect(seen.get(d), `${name} has the digest of ${seen.get(d)}`).toBeUndefined();
      seen.set(d, name);
    };
    await differs("data swapped (another user)", await hostboundLogin(list, { user: "root" }));
    const flipped = clone(good);
    flipped.login.binds[2].forwarding = true;
    await differs("last forwarding flag flipped", flipped);
    const flipped0 = clone(good);
    flipped0.login.binds[0].forwarding = false;
    await differs("first forwarding flag flipped", flipped0);
    const reordered = clone(good);
    reordered.login.binds = [good.login.binds[1], good.login.binds[0], good.login.binds[2]];
    await differs("binds reordered", reordered);
    const dropped = clone(good);
    dropped.login.binds = good.login.binds.slice(1);
    await differs("a hop dropped", dropped);
    await differs("another entry", { ...good, entryRef: "ssh-key-2" });
    await differs("a version added", { ...good, entryVersion: "3" });
    await differs("another device", good, "ppd_" + "B".repeat(42) + "A");
    const sigSwapped = clone(good);
    sigSwapped.login.binds[0].signature = good.login.binds[1].signature;
    await differs("a bind signature swapped", sigSwapped);
  });

  // Red against: sign-request.ts `checkSshsig`, drop `if (!bytesEqual(digest, blob.hash)) return bad();`
  it("REFUTED: a message other than the one whose hash the SSHSIG blob carries passes (the page would show one commit, the signature cover another)", async () => {
    const shown = new TextEncoder().encode("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor A <a@example.invalid> 1 +0000\ncommitter A <a@example.invalid> 1 +0000\n\nHarmless typo fix\n");
    const good = sshsigRequest({ repo: { root: "/work/app" } });
    expect(await verdict(good)).toBe("ok");
    // data keeps the hash of COMMIT; the message is the harmless one
    const swapped: Wire = { ...good, sshsig: { ...good.sshsig, message: b64url(shown) } };
    expect(await verdict(swapped)).toBe("bad_data");
    // the right bytes hashed with the other algorithm than the blob names
    const wrongAlg: Wire = { ...good, data: b64url(sshsigSignedData("git", "sha512", cat(sha("sha256", COMMIT), sha("sha256", COMMIT)))) };
    expect(await verdict(wrongAlg)).toBe("bad_data");
    // and an honest swap (data and message both) is another request: another digest
    const honest = sshsigRequest({ message: shown, repo: { root: "/work/app" } });
    expect(await verdict(honest)).toBe("ok");
    expect(await digest(honest)).not.toBe(await digest(good));
  });
});

describe("hash-only sshsig (SB28a)", () => {
  // Red against, one at a time, sign-request.ts `readOrThrow`:
  //   drop `if ("binds" in s) return shape();` (the message + binds rows: the binds are then dropped silently and the body reads)
  //   drop `if ("repo" in s) return shape();`  (the repo rows)
  it("REFUTED: a hash-only body that also carries a message or a repo is read", async () => {
    const via = await forwardedHops(1);
    const good = await hashOnlyRequest({ via });
    expect(await verdict(good)).toBe("ok");
    expect(await verdict(await hashOnlyRequest())).toBe("ok");
    const message = b64url(COMMIT);
    const cases: Array<[string, Wire]> = [
      ["binds and the message", { ...good, sshsig: { ...good.sshsig, message } }],
      ["binds, the message and a repo", { ...good, sshsig: { ...good.sshsig, message, repo: { root: "/work/app" } } }],
      ["a repo and no message", { ...good, sshsig: { repo: { root: "/work/app" } } }],
      ["binds and a repo", { ...good, sshsig: { ...good.sshsig, repo: { root: "/work/app", origin: "https://git.example/app.git" } } }],
      ["a null message", { ...good, sshsig: { message: null } }],
      ["a login member beside it", { ...good, login: { binds: good.sshsig.binds } }],
      ["purpose login with an sshsig member", { ...good, purpose: "login" }],
      ["an unknown member", { ...good, sshsig: { hashOnly: true } }],
      ["an empty bind list", { ...good, sshsig: { binds: [] } }],
    ];
    for (const [name, w] of cases) expect(readVerdict(clone(w)), name).toMatch(/^(invalid_request|bad_data)$/);
    for (const [name, w] of cases.slice(0, 8)) expect(readVerdict(clone(w)), name).toBe("invalid_request");
  });

  // Red against: sign-request.ts `checkHashOnly`, drop `for (const b of binds) if (b.forwarding !== true) return bad();`
  it("REFUTED: a hash-only body with a non-forwarding bind (a login connection's) passes the checks", async () => {
    const via = await forwardedHops(2);
    const good = await hashOnlyRequest({ via });
    expect(await verdict(good)).toBe("ok");
    for (const i of [0, 1]) {
      const w = clone(good);
      w.sshsig.binds[i].forwarding = false;
      expect(await verdict(w), `bind ${i}`).toBe("bad_data");
    }
    expect(await verdict(await hashOnlyRequest({ via: await hops(1) })), "one login bind").toBe("bad_data");
    // a login's own bind list (hops forwarding, the destination not) moved under sshsig
    expect(await verdict(await hashOnlyRequest({ via: await hops(3) })), "a login's bind list").toBe("bad_data");
  });

  // Red against: sign-request.ts `checkHashOnly`, drop `for (const b of binds) if (!(await verifyBind(b))) return bad();`
  it("REFUTED: a hash-only body names a hop it holds no host signature for (the page's hop chain is then the requester's word)", async () => {
    const via = await forwardedHops(2);
    const good = await hashOnlyRequest({ via });
    const w = clone(good);
    w.sshsig.binds[0].signature = good.sshsig.binds[1].signature;
    expect(await verdict(good)).toBe("ok");
    expect(await verdict(w)).toBe("bad_data");
  });

  // Red against: sign-request.ts `signRequestBytes`, the hash-only tail
  //   `parts.push(lp(new Uint8Array(0)), Uint8Array.of(2), u32(binds.length))` -> `parts.push(lp(new Uint8Array(0)), Uint8Array.of(0))`
  // (with it a hash-only request and a message-bearing request over the empty message hash to the same digest).
  it("REFUTED: a hash-only request shares its digest with a message-bearing request or a login over the same data", async () => {
    const empty = new Uint8Array(0);
    const hashOnly = await hashOnlyRequest({ message: empty, namespace: "file" });
    const withMessage = sshsigRequest({ message: empty, namespace: "file" });
    expect(hashOnly.data).toBe(withMessage.data);
    expect(await verdict(hashOnly)).toBe("ok");
    expect(await verdict(withMessage)).toBe("ok");
    const a = await digest(hashOnly);
    expect(await digest(withMessage)).not.toBe(a);
    // the same bind list under login and under sshsig
    const via = await forwardedHops(1);
    const bound = await hashOnlyRequest({ message: empty, namespace: "file", via });
    const b = await digest(bound);
    expect(b).not.toBe(a);
    const asLogin: Wire = { entryRef: bound.entryRef, publicKey: bound.publicKey, algorithm: bound.algorithm, purpose: "login", data: bound.data, login: { binds: bound.sshsig.binds } };
    expect(readVerdict(clone(asLogin))).toBe("ok");
    expect(await digest(asLogin)).not.toBe(b);
    // the facts of a hash-only request say so, and carry no repo, git detail or message digest
    const r = readSignRequest(clone(hashOnly));
    if (!r.ok) throw new Error(r.code);
    const c = await checkSignRequest(r.sign);
    if (!c.ok || c.facts.purpose !== "sshsig") throw new Error("not sshsig");
    expect(c.facts.sshsig.hashOnly).toBe(true);
    expect(Object.keys(c.facts.sshsig).sort()).toEqual(["forwarded", "hash", "hashAlgorithm", "hashOnly", "hops", "namespace"]);
    // and a login check never answers for it
    expect(await checkLoginRequest(r.sign)).toEqual({ ok: false, code: "bad_data" });
  });
});

describe("caps before allocation", () => {
  // Red against: sign-request.ts `bytesField`, `if (typeof v !== "string" || v.length > maxChars(max)) return shape();`
  //   -> `if (typeof v !== "string") return shape();`
  // (each field is then decoded in full before its decoded length refuses it: the same answer, after the allocation).
  it("REFUTED: an oversized byte field is decoded before it is refused", async () => {
    const { wire } = await loginRequest(1);
    const sshsig = sshsigRequest();
    const over = (bytes: number): string => "A".repeat(Math.ceil(((bytes + 1) * 4) / 3));
    const withBind = (field: string, v: string): Wire => {
      const w = clone(wire);
      w.login.binds[0][field] = v;
      return w;
    };
    const cases: Array<[string, number, (v: string) => Wire]> = [
      ["publicKey", SIGN_LIMITS.publicKey, (v) => ({ ...wire, publicKey: v })],
      ["login data", SIGN_LIMITS.loginData, (v) => ({ ...wire, data: v })],
      ["sshsig data", SIGN_LIMITS.sshsigData, (v) => ({ ...sshsig, data: v })],
      ["message", SIGN_LIMITS.message, (v) => ({ ...sshsig, sshsig: { message: v } })],
      ["hostKey", SIGN_LIMITS.hostKey, (v) => withBind("hostKey", v)],
      ["sessionId", SIGN_LIMITS.sessionId, (v) => withBind("sessionId", v)],
      ["bind signature", SIGN_LIMITS.bindSignature, (v) => withBind("signature", v)],
    ];
    for (const [name, cap, build] of cases) {
      // one byte over the cap, and far over it
      for (const text of [over(cap), over(cap * 4)]) {
        decode.mockClear();
        expect(readVerdict(build(text)), name).toBe("invalid_request");
        expect(
          decode.mock.calls.some((c) => c[0] === text),
          `${name}: the oversized text was decoded`,
        ).toBe(false);
      }
    }
    // control: a field exactly at its cap is decoded and read
    decode.mockClear();
    const atCap: Wire = { ...sshsig, sshsig: { message: b64url(new Uint8Array(SIGN_LIMITS.message)) } };
    expect(readVerdict(clone(atCap))).toBe("ok");
    expect(decode.mock.calls.some((c) => (c[0] as string).length === Math.ceil((SIGN_LIMITS.message * 4) / 3))).toBe(true);
  });

  // Red against: sign-request.ts `items`, move `if (n < min || n > max) throw new Refused(overCode);` below the element loop
  // (written as: drop it there and re-check after the loop): every element is then read first.
  it("REFUTED: a bind list over the cap has its binds read (or decoded) before the count refuses it", async () => {
    const { wire } = await loginRequest(1);
    const many = clone(wire);
    let reads = 0;
    const list: unknown[] = [];
    for (let i = 0; i < 4096; i++) list.push({ ...wire.login.binds[0] });
    many.login.binds = new Proxy(list, {
      getOwnPropertyDescriptor(t, k) {
        if (k !== "length") reads++;
        return Reflect.getOwnPropertyDescriptor(t, k);
      },
    });
    decode.mockClear();
    // the list is an array to `Array.isArray` and has Array's prototype, so the reader's own count check answers
    const r = readVerdict(many);
    expect(r).toMatch(/^(bad_data|invalid_request)$/);
    expect(reads, "no bind was read").toBe(0);
    // only the two top-level byte fields were decoded, no bind's
    expect(decode.mock.calls.length).toBeLessThanOrEqual(2);
    // without the proxy: the plain oversized list is bad_data and no bind field is decoded
    const plain = clone(wire);
    plain.login.binds = list;
    decode.mockClear();
    expect(readVerdict(plain)).toBe("bad_data");
    expect(decode.mock.calls.length).toBeLessThanOrEqual(2);
  });
});

describe("strict JSON depth (P15)", () => {
  const nest = (n: number): string => '{"approvalId":"a","requestDigest":"d","sign":' + "[".repeat(n - 1) + "1" + "]".repeat(n - 1) + "}";

  // Red against: pp/json.ts `parseStrictJson`, drop `if (tooDeep(text)) return { ok: false };`
  // (`JSON.parse` then runs and the text is accepted).
  it("REFUTED: a body nested 33 deep reaches JSON.parse", () => {
    expect(STRICT_JSON_MAX_DEPTH).toBe(32);
    const parse = vi.spyOn(JSON, "parse");
    expect(parseStrictJson(nest(33))).toEqual({ ok: false });
    expect(parseStrictJson("[".repeat(33) + "]".repeat(33))).toEqual({ ok: false });
    expect(parseStrictJson('{"a":'.repeat(33) + "1" + "}".repeat(33))).toEqual({ ok: false });
    // unbalanced and enormous: one pass, nothing built
    expect(parseStrictJson("[".repeat(1_835_008))).toEqual({ ok: false });
    expect(parse, "JSON.parse never ran").not.toHaveBeenCalled();
    // control: depth 32 is parsed
    expect(parseStrictJson(nest(32)).ok).toBe(true);
    expect(parse).toHaveBeenCalled();
    parse.mockRestore();
  });

  // Red against: pp/json.ts `tooDeep`, drop the string-skipping branch's escape handling
  //   `i += text.charCodeAt(i) === 0x5c ? 2 : 1` -> `i += 1`
  // (an escaped quote then ends the string early and the closing brackets hidden after it are miscounted,
  // so the 33rd level goes unseen).
  it("REFUTED: brackets hidden behind an escaped quote make the scan lose count", () => {
    // the string holds an escaped quote followed by 40 closing brackets: a scan that ends the string at
    // the escaped quote counts those brackets and lets the real nesting through
    const hide = '"\\"' + "]".repeat(40) + '"';
    const deep = "[".repeat(20) + hide + "," + "[".repeat(13) + "]".repeat(13) + "]".repeat(20);
    expect(parseStrictJson(deep)).toEqual({ ok: false });
    const fine = "[".repeat(20) + hide + "," + "[".repeat(12) + "]".repeat(12) + "]".repeat(20);
    expect(parseStrictJson(fine).ok).toBe(true);
  });
});

describe("no hostile body throws out of a public checker", () => {
  // Red against: sign-request.ts `checkSignRequest`, replace the `catch { return { ok: false, code: "bad_data" }; }`
  // with `catch (e) { throw e; }` (a fault inside the checks then escapes instead of refusing).
  it("REFUTED: a mangled request makes a check throw instead of answering bad_data", async () => {
    const { wire } = await loginRequest(2);
    const sshsig = sshsigRequest({ repo: { root: "/work/app" } });
    const hashOnly = await hashOnlyRequest({ via: await forwardedHops(2) });
    let refused = 0;
    for (const w of [wire, sshsig, hashOnly]) {
      for (const field of ["data", "publicKey"]) {
        const raw = fromUrl(w[field]);
        // each 4-byte window overwritten with 0xffffffff, and each prefix: an answer, never a throw.
        // (A window inside a key's own bytes is another well-formed key, so "ok" is possible there;
        // the first window is always a length field, or the SSHSIG preamble.)
        for (let i = 0; i + 4 <= raw.length; i += 3) {
          const b = raw.slice();
          b.set(u32(0xffffffff), i);
          const v = await verdict({ ...w, [field]: b64url(b) });
          expect(v, `${w.purpose} ${field} @${i}`).toMatch(/^(ok|bad_data|read:invalid_request)$/);
          if (i === 0) expect(v, `${w.purpose} ${field} @0`).toBe("bad_data");
          if (v !== "ok") refused++;
        }
        for (let n = 0; n < raw.length; n += 5) {
          const v = await verdict({ ...w, [field]: b64url(raw.subarray(0, n)) });
          expect(v, `${w.purpose} ${field} cut at ${n}`).toMatch(/^(bad_data|read:invalid_request)$/);
          refused++;
        }
      }
    }
    expect(refused).toBeGreaterThan(100);
    // a value the reader did not return is the one fixed throw
    await expect(checkSignRequest(clone(wire) as never)).rejects.toThrow("papers-please: invalid_request");
  });
});
