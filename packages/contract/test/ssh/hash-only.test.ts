// SPDX-License-Identifier: Apache-2.0
/**
 * Hash-only SSHSIG over the agent socket (plan SB28a): an `sshsig` request
 * without `message`. The checks parse the SSHSIG blob only (namespace, hash
 * algorithm, hash), carry no repo, and check the agent connection's session
 * binds (`sshsig.binds`) for order and host signatures; the digest has its
 * own tail; the Display shows the full hash grouped and the fixed warning.
 */
import { describe, expect, it } from "vitest";
import {
  LIMITS,
  SSHSIG_HASH_ONLY_WARNING,
  buildSignDisplay,
  checkSignRequest,
  displayDigestHex,
  hex,
  readSignRequest,
  signRequestBytes,
  signRequestDigestHex,
  type SignFacts,
} from "../../src/index";
import { b64url, cat, sha, str, u32 } from "./helpers";
import { COMMIT, DEVICE_ID, bindsOf, forwardedHops, hashOnlyRequest, hops, sshsigRequest, type Wire } from "./fixtures";

const DEVICE = { name: "build-box", assurance: "software" };
const clone = (w: Wire): Wire => JSON.parse(JSON.stringify(w));

function read(w: Wire) {
  const r = readSignRequest(clone(w));
  if (!r.ok) throw new Error(`refused: ${r.code}`);
  return r.sign;
}
async function verdict(w: Wire): Promise<string> {
  const r = readSignRequest(clone(w));
  if (!r.ok) return r.code;
  const c = await checkSignRequest(r.sign);
  return c.ok ? "ok" : c.code;
}
async function facts(w: Wire): Promise<SignFacts> {
  const r = readSignRequest(clone(w));
  if (!r.ok) throw new Error(r.code);
  const c = await checkSignRequest(r.sign);
  if (!c.ok) throw new Error(c.code);
  return c.facts;
}

describe("hash-only sshsig: the strict reader", () => {
  it("reads an sshsig without message, with and without binds, into a deeply frozen value", async () => {
    const direct = await hashOnlyRequest();
    const s = read(direct);
    expect(s).toEqual(direct);
    expect(s.purpose === "sshsig" && "message" in s.sshsig).toBe(false);
    expect(Object.isFrozen(s)).toBe(true);
    const fwd = await hashOnlyRequest({ via: await forwardedHops(2) });
    const f = read(fwd);
    expect(f).toEqual(fwd);
    expect(f.purpose === "sshsig" && Object.isFrozen(f.sshsig.binds) && Object.isFrozen(f.sshsig.binds?.[0])).toBe(true);
  });

  it("refuses a repo without a message, binds with a message, and the bind shape faults as for logins", async () => {
    const h = await hashOnlyRequest({ via: await forwardedHops(1) });
    const bind = h.sshsig.binds[0];
    const m = sshsigRequest();
    const cases: Array<[string, unknown]> = [
      ["repo without message", { ...h, sshsig: { repo: { root: "/r" } } }],
      ["repo and binds without message", { ...h, sshsig: { ...h.sshsig, repo: { root: "/r" } } }],
      ["binds with a message", { ...m, sshsig: { ...m.sshsig, binds: h.sshsig.binds } }],
      ["null binds", { ...h, sshsig: { binds: null } }],
      ["binds not an array", { ...h, sshsig: { binds: {} } }],
      ["unknown member in a bind", { ...h, sshsig: { binds: [{ ...bind, extra: 1 }] } }],
      ["forwarding not a boolean", { ...h, sshsig: { binds: [{ ...bind, forwarding: 1 }] } }],
      ["empty session id", { ...h, sshsig: { binds: [{ ...bind, sessionId: "" }] } }],
      ["unknown member in sshsig", { ...h, sshsig: { ...h.sshsig, hash: "x" } }],
      ["purpose login with a hash-only sshsig", { ...h, purpose: "login" }],
    ];
    for (const [name, raw] of cases) expect(readSignRequest(raw), name).toEqual({ ok: false, code: "invalid_request" });
    // a bind count outside 1..8 is bad_data (D5's count rule, checked before any bind is read)
    const nine = await bindsOf(await forwardedHops(9));
    expect(readSignRequest({ ...h, sshsig: { binds: nine } })).toEqual({ ok: false, code: "bad_data" });
    expect(readSignRequest({ ...h, sshsig: { binds: [] } })).toEqual({ ok: false, code: "bad_data" });
  });
});

describe("hash-only sshsig: the checks", () => {
  it("a direct hash-only request passes: hashOnly, namespace, hash algorithm, the full hash, no hops, not forwarded", async () => {
    const f = await facts(await hashOnlyRequest());
    if (f.purpose !== "sshsig" || f.sshsig.hashOnly !== true) throw new Error("not hash-only");
    expect(f.sshsig).toEqual({ hashOnly: true, namespace: "git", hashAlgorithm: "sha512", hash: hex(sha("sha512", COMMIT)), hops: [], forwarded: false });
    expect(Object.isFrozen(f.sshsig)).toBe(true);
    expect(Object.isFrozen(f.sshsig.hops)).toBe(true);
    const s256 = await facts(await hashOnlyRequest({ namespace: "file", hash: "sha256", message: new TextEncoder().encode("hello\n") }));
    expect(s256.purpose === "sshsig" && s256.sshsig.hashOnly === true && s256.sshsig.hash).toBe(hex(sha("sha256", new TextEncoder().encode("hello\n"))));
    // a message-bearing request's facts carry no hashOnly member
    const full = await facts(sshsigRequest());
    expect(full.purpose === "sshsig" && "hashOnly" in full.sshsig).toBe(false);
  });

  it("a forwarded hash-only request: every bind forwarding, each host signature verified; hops are the binds' host keys in order", async () => {
    const via = await forwardedHops(3);
    const f = await facts(await hashOnlyRequest({ via }));
    if (f.purpose !== "sshsig" || f.sshsig.hashOnly !== true) throw new Error("not hash-only");
    expect(f.sshsig.forwarded).toBe(true);
    expect(f.sshsig.hops.map((h) => h.type)).toEqual(["ssh-ed25519", "ssh-ed25519", "ssh-ed25519"]);
    const { sshFingerprint } = await import("../../src/index");
    expect(f.sshsig.hops.map((h) => h.fingerprint)).toEqual(await Promise.all(via.map((h) => sshFingerprint(h.key.blob))));
  });

  it("bad_data: a bind not forwarding (the connection was a login's), a duplicate session id, a host signature that does not verify, data that is not an SSHSIG blob, a key of another type", async () => {
    const good = await hashOnlyRequest({ via: await forwardedHops(2) });
    expect(await verdict(good)).toBe("ok");
    const lastNot = clone(good);
    lastNot.sshsig.binds[1].forwarding = false;
    const firstNot = clone(good);
    firstNot.sshsig.binds[0].forwarding = false;
    // a login connection's single non-forwarding bind
    const direct = await hashOnlyRequest({ via: await hops(1) });
    const dupHops = await forwardedHops(2);
    dupHops[1]!.sessionId = dupHops[0]!.sessionId;
    const dup = await hashOnlyRequest({ via: dupHops });
    const badSig = clone(good);
    badSig.sshsig.binds[0].signature = good.sshsig.binds[1].signature;
    const notSshsig = { ...good, data: b64url(new Uint8Array(40)) };
    const trailing = { ...good, data: b64url(cat(Buffer.from(good.data, "base64url"), Uint8Array.of(0))) };
    const wrongKey = { ...good, algorithm: "ssh-mldsa44-ed25519" };
    const shortHash = { ...good, data: b64url(cat(new TextEncoder().encode("SSHSIG"), str("git"), str(""), str("sha512"), str(new Uint8Array(32)))) };
    const cases: Array<[string, Wire]> = [
      ["last bind not forwarding", lastNot],
      ["earlier bind not forwarding", firstNot],
      ["one non-forwarding bind", direct],
      ["duplicate session ids", dup],
      ["a host signature does not verify", badSig],
      ["data not an SSHSIG blob", notSshsig],
      ["trailing byte after the blob", trailing],
      ["publicKey not of the algorithm's type", wrongKey],
      ["a sha512 hash of 32 bytes", shortHash],
    ];
    for (const [name, w] of cases) expect(await verdict(w), name).toBe("bad_data");
  });
});

describe("hash-only sshsig: requestDigest", () => {
  it("its tail is LP(empty) ‖ U8(2) ‖ U32(n) ‖ (LP(hostKey) ‖ LP(sessionId) ‖ LP(signature) ‖ U8(forwarding))…, never a message-bearing request's", async () => {
    const h = await hashOnlyRequest();
    const b = signRequestBytes(DEVICE_ID, read(h));
    expect(hex(b.subarray(b.length - 9))).toBe(hex(cat(u32(0), Uint8Array.of(2), u32(0))));
    // the same data with an empty message, with and without repo: other tags, other digests
    const empty = { ...h, sshsig: { message: "" } };
    const emptyRepo = { ...h, sshsig: { message: "", repo: { root: "/r" } } };
    const digests = await Promise.all([h, empty, emptyRepo].map((w) => signRequestDigestHex(DEVICE_ID, read(w))));
    expect(new Set(digests).size).toBe(3);
    // the binds enter in received order
    const via = await forwardedHops(2);
    const f = await hashOnlyRequest({ via });
    const fb = signRequestBytes(DEVICE_ID, read(f));
    const w = f.sshsig.binds as Array<{ hostKey: string; sessionId: string; signature: string }>;
    const tail = cat(
      u32(0),
      Uint8Array.of(2),
      u32(2),
      ...w.flatMap((x) => [str(Buffer.from(x.hostKey, "base64url")), str(Buffer.from(x.sessionId, "base64url")), str(Buffer.from(x.signature, "base64url")), Uint8Array.of(1)]),
    );
    expect(hex(fb.subarray(fb.length - tail.length))).toBe(hex(tail));
    const swapped = { ...f, sshsig: { binds: [w[1], w[0]] } };
    expect(await signRequestDigestHex(DEVICE_ID, read(swapped))).not.toBe(await signRequestDigestHex(DEVICE_ID, read(f)));
    expect(await signRequestDigestHex(DEVICE_ID, read(f))).not.toBe(await signRequestDigestHex(DEVICE_ID, read(h)));
  });
});

describe("hash-only sshsig: the Display", () => {
  it("shows the namespace, hash algorithm, the full hash grouped, key, device, hops and the fixed warning; never the data", async () => {
    expect(SSHSIG_HASH_ONLY_WARNING).toBe("Only the hash of what will be signed is known. If you did not start this or do not recognise it, do not approve.");
    const w = await hashOnlyRequest({ via: await forwardedHops(2) });
    const f = await facts(w);
    if (f.purpose !== "sshsig" || f.sshsig.hashOnly !== true) throw new Error("not hash-only");
    const d = await buildSignDisplay(f, DEVICE);
    expect(d.displayDigest).toBe(await displayDigestHex(d.display, d.action));
    const full = hex(sha("sha512", COMMIT));
    const grouped = full.match(/.{8}/g)!.join(" ");
    expect(d.action).toBe("Sign forwarded git data, known only by its hash, on build-box");
    expect(d.display.headline).toBe("Sign forwarded git data, known only by its hash, with an Ed25519 key on build-box, software key");
    expect(d.display.facts).toEqual({
      warning: SSHSIG_HASH_ONLY_WARNING,
      key: `${f.key.fingerprint} (Ed25519)`,
      "vault entry": "ssh-key",
      device: "build-box (software)",
      namespace: "git",
      "hash algorithm": "sha512",
      hash: grouped,
      forwarded: "yes, through 2 hops",
    });
    expect(d.display.items).toEqual(f.sshsig.hops.map((h) => `via ${h.fingerprint} (Ed25519)`));
    // the whole hash is there, ungrouped it is the hash
    expect(String(d.display.facts.hash).replaceAll(" ", "")).toBe(full);
    expect(Object.keys(d.display.facts).length).toBeLessThanOrEqual(LIMITS.display.facts);
    for (const v of Object.values(d.display.facts)) expect(String(v).length).toBeLessThanOrEqual(LIMITS.display.factValue);
    expect(d.action.length).toBeLessThanOrEqual(LIMITS.action);
    const text = JSON.stringify(d);
    expect(text.includes(w.data.slice(0, 16))).toBe(false);
    for (const b of w.sshsig.binds) expect(text.includes(b.signature.slice(0, 16))).toBe(false);

    // direct, another namespace, sha256
    const g = await facts(await hashOnlyRequest({ namespace: "file", hash: "sha256", message: new TextEncoder().encode("x\n") }));
    const dd = await buildSignDisplay(g, DEVICE);
    // no session bind: what is known, never "local" or "not forwarded" (a client that does not bind
    // can forward the socket too)
    expect(dd.action).toBe("Sign `file` data, known only by its hash, no session bind, on build-box");
    expect(dd.display.headline).toBe("Sign `file` data, known only by its hash, no session bind, with an Ed25519 key on build-box, software key");
    expect(dd.display.facts.forwarded).toBe("no session bind (local, or forwarded by a client that does not bind)");
    expect(dd.display.facts.hash).toBe(hex(sha("sha256", new TextEncoder().encode("x\n"))).match(/.{8}/g)!.join(" "));
    expect(dd.display.items).toEqual([]);

    // the longest unbound action and headline fit: a 24-character namespace, a 64-character device name
    const long = await facts(await hashOnlyRequest({ namespace: "n".repeat(24) }));
    const ld = await buildSignDisplay(long, { name: "d".repeat(64), assurance: "software" });
    expect(ld.action).toBe(`Sign \`${"n".repeat(24)}\` data, known only by its hash, no session bind, on ${"d".repeat(64)}`);
    expect(ld.action.length).toBeLessThanOrEqual(LIMITS.action);
  });
});
