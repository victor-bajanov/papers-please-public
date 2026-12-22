// SPDX-License-Identifier: BUSL-1.1
/**
 * `POST /device/v1/sign` through the real vault entry (ssh-agent plan P7):
 * SELF.fetch → the vault Worker's default `fetch`, which dispatches by the
 * exact raw path → FakeVerifier's `checkDeviceRequest` and `verifyDeviceSign`
 * over the real `VERIFIER` binding (props `contract: 3`) → FakeConnect over
 * `CONNECT`, which holds the test keys as Connect returns them (an SSH Key
 * item for the Ed25519 key, a D9 item for OpenSSH's hybrid test key). Each
 * returned signature is checked independently (pp-client.ts). The pool
 * carries the vault's D20 flag, so the hybrid key signs here.
 *
 * Also D14's other half over the real path: the release route never returns
 * an SSH key, whatever the device's mapping names.
 */
import { SELF } from "cloudflare:test";
import { b64Encode, b64urlDecode, b64urlEncode, hex } from "@papers-please/contract";
import { describe, expect, it, vi } from "vitest";
import { fakeConnect, fakeVerifier } from "../harness/integration-entry";
import { TEST_APPROVER_REFS, TEST_DEVICE_HOST, TEST_NAMESPACES, VERIFIER_PROPS } from "../harness/pool";
import { fingerprintOf, H, hybridKey, loginSign, signBody, sshsigSign, userEd25519Key, verifySshSignature, type TestSigningKey } from "../harness/pp-client";
import { auditLines, captureConsole } from "./support";

const SIGN_URL = `https://${TEST_DEVICE_HOST}/device/v1/sign`;
const RELEASE_URL = `https://${TEST_DEVICE_HOST}/device/v1/release`;
const HEADERS = { "content-type": "application/json", "content-digest": "sha-256=:dGVzdA==:", "signature-input": 'pp=("@method" "@authority" "@path" "content-digest");created=1;keyid="k";nonce="n";alg="ecdsa-p256-sha256"', signature: "pp=:c2ln:" };

/** Connect item ids (26 lower-case letters and digits) in alice's vault. */
const ED_REF = "ppitemalicesshed2551900001";
const HYBRID_REF = "ppitemalicesshhybrid000001";
const D9_WITH_PASSWORD_REF = "ppitemalicesshd9password01";
const KEY_VERSION = 3;

const ED = await userEd25519Key();
const HYBRID = hybridKey();

async function seedKeys(): Promise<void> {
  const vaultId = TEST_NAMESPACES.alice;
  const d9 = HYBRID.item({ id: D9_WITH_PASSWORD_REF, vaultId, version: 1 });
  (await fakeConnect()).control.seedItems([
    ED.item({ id: ED_REF, vaultId, version: KEY_VERSION }),
    HYBRID.item({ id: HYBRID_REF, vaultId, version: 1 }),
    { ...d9, fields: [{ id: "password", type: "CONCEALED", purpose: "PASSWORD", label: "password", value: "d9-item-password-0001" }, ...d9.fields] },
  ]);
}

function okSign(sign: Record<string, unknown>, requestDigest: string, over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    ok: true,
    tenant: "acme",
    deviceId: H.deviceId,
    approvalId: H.approvalId,
    requestDigest,
    approverRef: TEST_APPROVER_REFS.alice,
    entryRef: sign.entryRef,
    ...(sign.entryVersion === undefined ? {} : { entryVersion: sign.entryVersion }),
    publicKey: sign.publicKey,
    algorithm: sign.algorithm,
    purpose: sign.purpose,
    ...over,
  };
}

function post(url: string, body: string): Promise<Response> {
  return SELF.fetch(url, { method: "POST", headers: { ...HEADERS, "cf-connecting-ip": "198.51.100.23" }, body });
}

/** Arranges the verifier to approve `sign` and posts it; returns the response and the body text sent. */
async function signThrough(sign: Record<string, unknown>, over: Record<string, unknown> = {}): Promise<{ res: Response; text: string }> {
  const b = await signBody(H.deviceId, H.approvalId, sign);
  fakeVerifier.setSignAnswer({ answer: okSign(sign, b.requestDigest, over) });
  return { res: await post(SIGN_URL, b.text), text: b.text };
}

/** Every text form a secret could leak in. */
function encodings(v: string): string[] {
  const bytes = new TextEncoder().encode(v);
  return [v, b64urlEncode(bytes), b64Encode(bytes), hex(bytes), JSON.stringify(v).slice(1, -1)];
}

/** The private key text each test key's item holds, and a long slice of it. */
function keyTexts(key: TestSigningKey): string[] {
  const v = key.material.value;
  const body = v.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  return [v, body.slice(0, 60), body.slice(-60)];
}

const out = captureConsole();

describe("POST /device/v1/sign through the vault Worker's fetch (P7)", () => {
  const cases: Array<[string, TestSigningKey, string]> = [
    ["ssh-ed25519 (SSH Key item)", ED, ED_REF],
    ["ssh-mldsa44-ed25519 (D9 item)", HYBRID, HYBRID_REF],
  ];
  for (const [name, key, ref] of cases) {
    it(`a login and a git sshsig sign with ${name}; the signature verifies over data`, async () => {
      await seedKeys();
      for (const sign of [await loginSign(key, { entryRef: ref, hops: 1 }), await sshsigSign(key, { entryRef: ref, repo: { root: "/home/ada/src/repo" } })]) {
        const { res, text } = await signThrough(sign);
        expect(res.status).toBe(200);
        expect([res.headers.get("content-type"), res.headers.get("cache-control")]).toEqual(["application/json", "no-store"]);
        const body = (await res.json()) as { ok: boolean; signature: string };
        expect(Object.keys(body)).toEqual(["ok", "signature"]);
        expect(await verifySshSignature(key, b64urlDecode(sign.data as string)!, b64urlDecode(body.signature)!), String(sign.purpose)).toBe(true);
        // the raw request reached verifyDeviceSign (and its pre-check) with rawPath /device/v1/sign and the vault's props
        const want = {
          props: { ...VERIFIER_PROPS },
          args: {
            host: TEST_DEVICE_HOST,
            method: "POST",
            rawPath: "/device/v1/sign",
            query: "",
            contentDigest: HEADERS["content-digest"],
            signatureInput: HEADERS["signature-input"],
            signature: HEADERS.signature,
            body: b64urlEncode(new TextEncoder().encode(text)),
            clientAddress: "198.51.100.23",
          },
        };
        expect(fakeVerifier.signCalls().at(-1)).toEqual(want);
        expect(fakeVerifier.checkCalls().at(-1)).toEqual(want);
      }
      expect(VERIFIER_PROPS.contract).toBe(3);
      // never the release verify; one Connect read per sign, alice's vault, the item named
      expect(fakeVerifier.deviceCalls()).toEqual([]);
      const reqs = (await fakeConnect()).control.requests();
      expect(reqs.map((q) => q.op)).toEqual(["read", "read"]);
      expect(reqs.every((q) => q.url.includes(TEST_NAMESPACES.alice) && q.url.endsWith(ref))).toBe(true);
      expect(auditLines(out.lines).map((l) => [l.event, l.code, l.purpose, l.algorithm])).toEqual([
        ["vault.device-sign", "ok", "login", key.type],
        ["vault.device-sign", "ok", "sshsig", key.type],
      ]);
    });
  }

  it("a signature through the real route notes the item's title to the verifier", async () => {
    await seedKeys();
    const sign = await loginSign(ED, { entryRef: ED_REF });
    const { res } = await signThrough(sign);
    expect(res.status).toBe(200);
    expect(((await res.json()) as { ok: boolean }).ok).toBe(true);
    // the note goes through waitUntil, after the answer: wait for it over the real binding
    // an earlier test's note may still land late (waitUntil): only this test's own titles are counted
    const mine = (label: string) => fakeVerifier.signNoteCalls().filter((c) => (c.args as { label: string }).label === label);
    await vi.waitFor(() => expect(mine("SSH key (test)")).toHaveLength(1), { timeout: 2000 });
    expect(mine("SSH key (test)")).toEqual([{ props: { ...VERIFIER_PROPS }, args: { tenant: "acme", deviceId: H.deviceId, approvalId: H.approvalId, label: "SSH key (test)" } }]);
    // the hybrid D9 item's title too, cleaned by the vault before it is sent
    const vaultId = TEST_NAMESPACES.alice;
    const TITLED_REF = "ppitemalicesshhybridtitle1";
    (await fakeConnect()).control.seedItems([HYBRID.item({ id: TITLED_REF, vaultId, version: 1, title: "Hybrid\u202e key\u200b\n(prod)" })]);
    const { res: r2 } = await signThrough(await sshsigSign(HYBRID, { entryRef: TITLED_REF }));
    expect(((await r2.json()) as { ok: boolean }).ok).toBe(true);
    await vi.waitFor(() => expect(mine("Hybrid key (prod)")).toHaveLength(1), { timeout: 2000 });
    // never the title in a log line; refusals note nothing
    expect(out.lines.join("\n")).not.toContain("SSH key (test)");
    expect(out.lines.join("\n")).not.toContain("Hybrid");
    const other = await userEd25519Key("papers-please vault TEST SSH OTHER USER KEY - never use");
    const before = mine("SSH key (test)").length;
    expect(await (await signThrough(await loginSign(other, { entryRef: ED_REF }))).res.json()).toEqual({ ok: false, code: "key_mismatch" });
    await new Promise((r) => setTimeout(r, 100));
    expect(mine("SSH key (test)").length).toBe(before);
    // an approvals build without the method, or one that refuses, throws or hangs, leaves the 200 unchanged
    for (const mode of ["missing", "refuse", "throw", "hang"] as const) {
      fakeVerifier.setSignNoteMode(mode);
      const again = await loginSign(ED, { entryRef: ED_REF });
      const started = Date.now();
      const { res: r } = await signThrough(again);
      expect(Date.now() - started, mode).toBeLessThan(1500);
      expect(r.status, mode).toBe(200);
      const b = (await r.json()) as { ok: boolean; signature: string };
      expect(Object.keys(b), mode).toEqual(["ok", "signature"]);
      expect(await verifySshSignature(ED, b64urlDecode(again.data as string)!, b64urlDecode(b.signature)!), mode).toBe(true);
    }
  });

  it("the version rule: the item's own version signs, another version is not_found (Connect keeps no old versions)", async () => {
    await seedKeys();
    const ok = await signThrough(await loginSign(ED, { entryRef: ED_REF, entryVersion: String(KEY_VERSION) }));
    expect(((await ok.res.json()) as { ok: boolean }).ok).toBe(true);
    const old = await signThrough(await loginSign(ED, { entryRef: ED_REF, entryVersion: "1" }));
    expect(await old.res.json()).toEqual({ ok: false, code: "not_found" });
  });

  it("verifyDeviceSign missing, throwing or refusing: answered without a Connect read", async () => {
    await seedKeys();
    const sign = await loginSign(ED, { entryRef: ED_REF });
    const b = await signBody(H.deviceId, H.approvalId, sign);
    fakeVerifier.setSignMissing(true);
    expect(await (await post(SIGN_URL, b.text)).json()).toEqual({ ok: false, code: "unavailable", retryAfterSeconds: 30 });
    fakeVerifier.setSignMissing(false);
    fakeVerifier.setSignAnswer("throw");
    expect(await (await post(SIGN_URL, b.text)).json()).toEqual({ ok: false, code: "unavailable", retryAfterSeconds: 30 });
    fakeVerifier.setSignAnswer({ answer: { ok: false, code: "no_grant" } });
    expect(await (await post(SIGN_URL, b.text)).json()).toEqual({ ok: false, code: "no_grant" });
    fakeVerifier.setCheckAnswer({ answer: { ok: false, http: 401, reason: "invalid_signature" } });
    const r401 = await post(SIGN_URL, b.text);
    expect([r401.status, await r401.json()]).toEqual([401, { error: "unauthorized", reason: "invalid_signature" }]);
    expect((await fakeConnect()).control.requests()).toEqual([]);
    expect(fakeVerifier.deviceCalls()).toEqual([]);
  });

  it("an entry that holds no key is not_signing_key; the entry holding another key is key_mismatch or algorithm_not_allowed", async () => {
    await seedKeys();
    const other = await userEd25519Key("papers-please vault TEST SSH OTHER USER KEY - never use");
    expect(await (await signThrough(await loginSign(ED, { entryRef: "ppitemalice000000000000001" }))).res.json()).toEqual({ ok: false, code: "not_signing_key" });
    expect(await (await signThrough(await loginSign(other, { entryRef: ED_REF }))).res.json()).toEqual({ ok: false, code: "key_mismatch" });
    expect(await (await signThrough(await loginSign(ED, { entryRef: HYBRID_REF }))).res.json()).toEqual({ ok: false, code: "algorithm_not_allowed" });
  });

  it("a 200 from Connect that is not an item (an HTML page) is unavailable as the release route answers it, and final once the grant is spent: no_grant, never not_signing_key", async () => {
    await seedKeys();
    const sign = await loginSign(ED, { entryRef: ED_REF });
    const b = await signBody(H.deviceId, H.approvalId, sign);
    fakeVerifier.setSignAnswer({ answer: okSign(sign, b.requestDigest) });
    (await fakeConnect()).control.failNext("malformed", "PP-CANARY-NOT-AN-ITEM");
    out.lines.length = 0;
    const res = await post(SIGN_URL, b.text);
    const text = await res.text();
    expect(JSON.parse(text)).toEqual({ ok: false, code: "no_grant" });
    expect(auditLines(out.lines).filter((l) => l.event === "vault.device-sign").map((l) => l.code)).toEqual(["unavailable"]);
    expect([...out.lines, text].join("\n")).not.toContain("PP-CANARY-NOT-AN-ITEM");
  });

  it("one audit line per answer with SB25's keys; no planted marker, key text or signature in any log or non-200 body", async () => {
    await seedKeys();
    const login = await loginSign(HYBRID, { entryRef: HYBRID_REF, user: "user-marker-JK42", hops: 2 });
    const sshsig = await sshsigSign(ED, { entryRef: ED_REF, message: "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\nmessage-marker-JK42\n", repo: { root: "/home/root-marker-JK42", origin: "https://origin-marker-JK42.example/r.git" } });
    const bodies: string[] = [];
    const sigs: string[] = [];
    for (const s of [login, sshsig]) {
      const { res } = await signThrough(s);
      sigs.push(((await res.json()) as { signature: string }).signature);
    }
    // refusals after the verify too
    for (const [s, over] of [
      [login, { entryRef: ED_REF }],
      [{ ...sshsig, entryRef: HYBRID_REF }, {}],
    ] as const) {
      const { res } = await signThrough(s as Record<string, unknown>, over);
      bodies.push(await res.text());
    }
    expect(bodies.map((b) => JSON.parse(b))).toEqual([{ ok: false, code: "no_grant" }, { ok: false, code: "algorithm_not_allowed" }]);
    const lines = auditLines(out.lines);
    expect(lines.map((l) => [l.event, l.code])).toEqual([
      ["vault.device-sign", "ok"],
      ["vault.device-sign", "ok"],
      ["vault.device-sign", "no_grant"],
      ["vault.device-sign", "algorithm_not_allowed"],
    ]);
    const hostKeys = (login.login as { binds: Array<{ hostKey: string }> }).binds;
    expect(lines[0]).toMatchObject({ purpose: "login", hops: 2, hostKeyRef: await fingerprintOf(b64urlDecode(hostKeys[2]!.hostKey)!), keyFingerprint: await fingerprintOf(HYBRID.blob) });
    expect(lines[1]).toMatchObject({ purpose: "sshsig", namespace: "git", keyFingerprint: await fingerprintOf(ED.blob) });
    expect(lines[1]!.repoRef).toMatch(/^[0-9a-f]{16}$/);
    const text = [...out.lines, ...bodies].join("\n");
    for (const s of ["JK42", ...sigs, ...sigs.map((x) => x.slice(10, 70)), login.data as string, sshsig.data as string, ...keyTexts(ED), ...keyTexts(HYBRID), ED_REF, HYBRID_REF, H.deviceId, H.approvalId]) {
      expect(text, s).not.toContain(s);
    }
  });

  it("the sign path's own refusals before the verifier, and a host DEVICE_RELEASE does not name, never call the verifier", async () => {
    const cases: Array<[string, RequestInit, number, string]> = [
      [SIGN_URL, { method: "GET" }, 405, '{"error":"method_not_allowed"}'],
      [`${SIGN_URL}?a=b`, { method: "POST", body: "{}" }, 400, '{"error":"invalid_request"}'],
      [SIGN_URL, { method: "POST", body: "x".repeat(1_835_009) }, 413, '{"error":"too_large"}'],
      [`https://${TEST_DEVICE_HOST}/device/v1/sign/`, { method: "POST", body: "{}" }, 404, '{"error":"not_found"}'],
      ["https://vault.example.test/device/v1/sign", { method: "POST", body: "{}" }, 404, ""],
      ["https://approve.beta.example/device/v1/sign", { method: "POST", body: "{}" }, 404, ""],
    ];
    for (const [url, init, status, text] of cases) {
      const res = await SELF.fetch(url, init);
      expect([res.status, await res.text()], `${init.method} ${url}`).toEqual([status, text]);
    }
    expect(fakeVerifier.signCalls()).toEqual([]);
    expect(fakeVerifier.checkCalls()).toEqual([]);
  });
});

describe("the release route never returns an SSH key (D14, D19)", () => {
  const RELEASE_BODY = JSON.stringify({ approvalId: H.approvalId, requestDigest: H.requestDigest, recipientKey: H.recipient.pkRBase64url });

  function okRelease(entries: unknown[]): Record<string, unknown> {
    return { ok: true, tenant: "acme", deviceId: H.deviceId, approvalId: H.approvalId, requestDigest: H.requestDigest, recipientKey: H.recipient.pkRBase64url, approverRef: TEST_APPROVER_REFS.alice, entries };
  }

  it("an SSH Key item and a D9 item named in a release are refused, never a value; the release path never reaches verifyDeviceSign", async () => {
    await seedKeys();
    const mappings: Array<[string, unknown[]]> = [
      ["the SSH Key item's private key field", [{ name: "K", ref: ED_REF, field: "private key" }]],
      ["the SSH Key item's private_key id", [{ name: "K", ref: ED_REF, field: "private_key" }]],
      ["the SSH Key item's public key", [{ name: "K", ref: ED_REF, field: "public key" }]],
      ["the D9 item's ssh-private-key field", [{ name: "K", ref: HYBRID_REF, field: "ssh-private-key" }]],
      ["the D9 item with a password, its ssh-private-key field", [{ name: "K", ref: D9_WITH_PASSWORD_REF, field: "ssh-private-key" }]],
      ["the D9 item with a password, both fields", [{ name: "A", ref: D9_WITH_PASSWORD_REF, field: "password" }, { name: "K", ref: D9_WITH_PASSWORD_REF, field: "ssh-private-key" }]],
    ];
    const bodies: string[] = [];
    for (const [name, entries] of mappings) {
      fakeVerifier.setDeviceAnswer({ answer: okRelease(entries) });
      const res = await post(RELEASE_URL, RELEASE_BODY);
      const text = await res.text();
      bodies.push(text);
      const body = JSON.parse(text) as { ok: boolean; code?: string };
      expect(body.ok, name).toBe(false);
      expect(["not_found", "unavailable"], `${name}: ${body.code}`).toContain(body.code);
    }
    expect(fakeVerifier.signCalls()).toEqual([]);
    expect(fakeVerifier.deviceCalls().every((c) => (c.args as { rawPath: string }).rawPath === "/device/v1/release")).toBe(true);
    const text = [...out.lines, ...bodies].join("\n");
    for (const s of [...keyTexts(ED), ...keyTexts(HYBRID), ...encodings(HYBRID.material.value)]) expect(text, s.slice(0, 20)).not.toContain(s);
  });
});
