// SPDX-License-Identifier: BUSL-1.1
/** VAPID configuration loading (Q20): a broken configuration never reaches a push service. */
import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { createNotifier, loadVapid, vapidKeyId } from "../../src/push/vapid";
import { b64url, b64urlDecode, hexOf } from "../../src/util/bytes";
import { TEST_SECRETS } from "../harness/test-secrets";
import { decryptJson, UA } from "../support/push-receiver";

const SUB = { endpoint: "https://fcm.googleapis.com/fcm/send/abc", keys: { p256dh: UA.publicKey, auth: UA.auth } };
const APPROVAL_ID = "AbCdEfGhIjKlMnOpQrStUv";
const HOST = "approve-acme.example.test";

type VapidEnv = { VAPID_PUBLIC_KEY: string; VAPID_PRIVATE_KEY: string; VAPID_SUBJECT: string };

const GOOD: VapidEnv = {
  VAPID_PUBLIC_KEY: TEST_SECRETS.VAPID_PUBLIC_KEY,
  VAPID_PRIVATE_KEY: TEST_SECRETS.VAPID_PRIVATE_KEY,
  VAPID_SUBJECT: env.VAPID_SUBJECT,
};

async function freshJwk(curve: "P-256" | "P-384" = "P-256") {
  const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: curve }, true, ["sign", "verify"])) as CryptoKeyPair;
  const j = (await crypto.subtle.exportKey("jwk", kp.privateKey)) as JsonWebKey;
  const pub = new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
  return { jwk: { kty: j.kty, crv: j.crv, x: j.x, y: j.y, d: j.d }, publicKey: b64url(pub) };
}

function spyFetch() {
  const sent: Request[] = [];
  return {
    sent,
    fetch: async (r: Request) => {
      sent.push(r);
      return new Response(null, { status: 201 });
    },
  };
}

describe("VAPID configuration (Q20)", () => {
  it("a JWK matching the public key imports", async () => {
    const v = await loadVapid(GOOD);
    expect(v).not.toBeNull();
    expect(v!.publicKey).toBe(TEST_SECRETS.VAPID_PUBLIC_KEY);
    expect(v!.subject).toBe(GOOD.VAPID_SUBJECT);
    expect(v!.keyId).toMatch(/^[0-9a-f]{16}$/);
    // and a notifier built on it reaches the push service with the fixed payload
    const s = spyFetch();
    const n = await createNotifier(GOOD, { host: HOST, payload: "approval", fetch: s.fetch });
    expect(await n.notify(SUB, { approvalId: APPROVAL_ID, ttlSeconds: 60 })).toEqual({ outcome: "ok", status: 201 });
    expect(s.sent).toHaveLength(1);
    expect(s.sent[0]!.headers.get("Authorization")).toContain(`k=${TEST_SECRETS.VAPID_PUBLIC_KEY}`);
    expect(await decryptJson(s.sent[0]!)).toStrictEqual({
      web_push: 8030,
      notification: { title: "Approval pending", body: "Open to review.", navigate: `https://${HOST}/r/${APPROVAL_ID}` },
    });
  });

  it("the import is cached per isolate for the same configuration", async () => {
    const a = await loadVapid(GOOD);
    const b = await loadVapid({ ...GOOD });
    expect(b).toBe(a);
    const other = await freshJwk();
    const c = await loadVapid({ ...GOOD, VAPID_PUBLIC_KEY: other.publicKey, VAPID_PRIVATE_KEY: JSON.stringify(other.jwk) });
    expect(c).not.toBeNull();
    expect(c).not.toBe(a);
    expect(c!.publicKey).toBe(other.publicKey);
  });

  it("x/y mismatch, placeholder or wrong curve → every notify is config and no fetch happens", async () => {
    const other = await freshJwk();
    const p384 = await freshJwk("P-384");
    const good = JSON.parse(TEST_SECRETS.VAPID_PRIVATE_KEY) as Record<string, string>;
    const broken: Array<[string, VapidEnv]> = [
      ["x/y of another key", { ...GOOD, VAPID_PRIVATE_KEY: JSON.stringify(other.jwk) }],
      ["public key of another key", { ...GOOD, VAPID_PUBLIC_KEY: other.publicKey }],
      ["d of another key", { ...GOOD, VAPID_PRIVATE_KEY: JSON.stringify({ ...good, d: other.jwk.d }) }],
      ["placeholder public key", { ...GOOD, VAPID_PUBLIC_KEY: "PASTE_VAPID_PUBLIC_KEY" }],
      ["placeholder private key", { ...GOOD, VAPID_PRIVATE_KEY: "PASTE_VAPID_PRIVATE_KEY" }],
      ["empty private key", { ...GOOD, VAPID_PRIVATE_KEY: "" }],
      ["P-384 key", { ...GOOD, VAPID_PRIVATE_KEY: JSON.stringify(p384.jwk), VAPID_PUBLIC_KEY: p384.publicKey }],
      ["crv relabelled", { ...GOOD, VAPID_PRIVATE_KEY: JSON.stringify({ ...good, crv: "P-384" }) }],
      ["subject not https or mailto", { ...GOOD, VAPID_SUBJECT: "http://approve-acme.example.test/" }],
      ["missing subject", { ...GOOD, VAPID_SUBJECT: undefined as unknown as string }],
    ];
    for (const [label, cfg] of broken) {
      expect(await loadVapid(cfg), label).toBeNull();
      for (const payload of ["approval", "recovery"] as const) {
        const s = spyFetch();
        const n = await createNotifier(cfg, { host: HOST, payload, fetch: s.fetch });
        expect(n.senderAuthenticated).toBe(true);
        const r = await n.notify(SUB, { approvalId: APPROVAL_ID, ttlSeconds: 60 });
        expect(r, label).toEqual({ outcome: "config", status: null });
        expect(s.sent, label).toHaveLength(0);
      }
    }
  });

  it("vapidKeyId is 16 hex of the public key hash", async () => {
    const raw = b64urlDecode(TEST_SECRETS.VAPID_PUBLIC_KEY);
    const expected = hexOf(new Uint8Array(await crypto.subtle.digest("SHA-256", raw))).slice(0, 16);
    expect(await vapidKeyId(raw)).toBe(expected);
    expect((await loadVapid(GOOD))!.keyId).toBe(expected);
    // a literal for the fixed 65-byte test point, so the id is pinned, not only recomputed
    expect(raw.length).toBe(65);
    expect(await vapidKeyId(raw)).toBe("f9160ea610949fe6");
  });
});
