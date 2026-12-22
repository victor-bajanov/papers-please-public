// SPDX-License-Identifier: BUSL-1.1
/**
 * Web Push sender tests (in workerd), lifted from spikes/webpush/test and
 * extended for phase 1 (P1-07, Q20, §5.6).
 * Vector: RFC 8291 Section 5 and Appendix A (https://www.rfc-editor.org/rfc/rfc8291.txt).
 */
import { describe, expect, it } from "vitest";
import {
  PUSH_TIMEOUT_MS,
  VAPID_TOKEN_CACHE_MAX,
  WebPushNotifier,
  buildPushRequest,
  classifyPushResponse,
  encryptPayload,
  importVapidJwk,
  pushPayload,
  vapidJwt,
  VapidTokenCache,
  type PushSubscriptionJSON,
} from "../../src/push/webpush";
import { b64url, b64urlDecode } from "../../src/util/bytes";
import { isRefusal } from "../../src/util/errors";
import { decrypt, decryptJson, ecPrivateJwk, UA } from "../support/push-receiver";

const b64urlEncode = b64url;
const strip = (s: string) => s.replace(/\s+/g, "");

// RFC 8291 Appendix A inputs (whitespace removed).
const V = {
  plaintext: "When I grow up, I want to be a watermelon",
  asPublic: strip(`BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIg
      Dll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8`),
  asPrivate: "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw",
  uaPublic: UA.publicKey,
  uaPrivate: UA.privateD,
  salt: "DGv6ra1nlYgDCS1FRnbzlw",
  authSecret: UA.auth,
  // Section 5: the complete aes128gcm body (86-octet header + ciphertext).
  body: strip(`DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml
   mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPT
   pK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN`),
};

async function expectRefusal(p: Promise<unknown>): Promise<void> {
  const e = await p.then(
    () => null,
    (err: unknown) => err,
  );
  expect(isRefusal(e, "invalid_request")).toBe(true);
}

describe("RFC 8291 aes128gcm encryption", () => {
  it("reproduces the RFC 8291 Section 5 / Appendix A body byte for byte", async () => {
    const asPublic = b64urlDecode(V.asPublic);
    const asPrivate = await crypto.subtle.importKey(
      "jwk",
      ecPrivateJwk(asPublic, V.asPrivate),
      { name: "ECDH", namedCurve: "P-256" },
      false,
      ["deriveBits"],
    );
    const body = await encryptPayload({
      plaintext: new TextEncoder().encode(V.plaintext),
      uaPublic: b64urlDecode(V.uaPublic),
      authSecret: b64urlDecode(V.authSecret),
      salt: b64urlDecode(V.salt),
      senderKeys: { publicRaw: asPublic, privateKey: asPrivate },
    });
    // RFC 8291 §5 prints Content-Length: 145, but its own body is 144 octets;
    // corrected by RFC Errata ID 5230 (reported by the author, 2018-01-07).
    expect(body.length).toBe(144);
    expect(b64urlEncode(body)).toBe(V.body);
  });

  it("with fresh salt and ephemeral keys, a receiver decrypts the plaintext", async () => {
    const pt = new TextEncoder().encode("hello from workerd");
    const a = await encryptPayload({ plaintext: pt, uaPublic: b64urlDecode(V.uaPublic), authSecret: b64urlDecode(V.authSecret) });
    const b = await encryptPayload({ plaintext: pt, uaPublic: b64urlDecode(V.uaPublic), authSecret: b64urlDecode(V.authSecret) });
    expect(b64urlEncode(a.slice(0, 16))).not.toBe(b64urlEncode(b.slice(0, 16))); // salt fresh
    expect(b64urlEncode(a.slice(21, 86))).not.toBe(b64urlEncode(b.slice(21, 86))); // ephemeral key fresh
    expect(new TextDecoder().decode(await decrypt(a, V.uaPublic, V.uaPrivate, V.authSecret))).toBe("hello from workerd");
  });

  it("pads to a fixed size when asked, and refuses a body over 4096 octets", async () => {
    const body = await encryptPayload({
      plaintext: new TextEncoder().encode("x"),
      uaPublic: b64urlDecode(V.uaPublic),
      authSecret: b64urlDecode(V.authSecret),
      padTo: 256,
    });
    expect(body.length).toBe(86 + 256 + 16);
    expect(new TextDecoder().decode(await decrypt(body, V.uaPublic, V.uaPrivate, V.authSecret))).toBe("x");
    await expectRefusal(
      encryptPayload({ plaintext: new Uint8Array(3994), uaPublic: b64urlDecode(V.uaPublic), authSecret: b64urlDecode(V.authSecret) }),
    );
  });
});

/** A fresh VAPID pair: the public key (b64url raw point) and the private key as the full JWK JSON (Q20). */
async function newVapid() {
  const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const pubRaw = new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
  const jwk = (await crypto.subtle.exportKey("jwk", kp.privateKey)) as JsonWebKey;
  const keys = await importVapidJwk(JSON.stringify({ kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, d: jwk.d }), b64urlEncode(pubRaw));
  return { publicKey: b64urlEncode(pubRaw), jwk, keys, verifyKey: kp.publicKey };
}

function decodeJwt(jwt: string) {
  const [h, c, s] = jwt.split(".");
  const dec = (x: string) => JSON.parse(new TextDecoder().decode(b64urlDecode(x)));
  return { header: dec(h!), claims: dec(c!), sig: b64urlDecode(s!), signingInput: `${h}.${c}` };
}

const SUBJECT = "https://approve-acme.example.test/";

describe("RFC 8292 VAPID", () => {
  it("signs an ES256 JWT with aud = push service origin, exp <= 24h, sub = https URL, raw r||s signature", async () => {
    const v = await newVapid();
    const now = 1_800_000_000;
    const jwt = await vapidJwt({ audience: "https://web.push.apple.com", subject: SUBJECT, privateKey: v.keys.privateKey, now });
    const { header, claims, sig, signingInput } = decodeJwt(jwt);
    expect(header).toEqual({ typ: "JWT", alg: "ES256" });
    expect(claims.aud).toBe("https://web.push.apple.com");
    expect(claims.sub).toBe(SUBJECT);
    expect(claims.exp).toBeGreaterThan(now);
    expect(claims.exp - now).toBeLessThanOrEqual(24 * 3600);
    expect(sig.length).toBe(64); // raw r||s, not DER
    const ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, v.verifyKey, sig, new TextEncoder().encode(signingInput));
    expect(ok).toBe(true);
  });

  it("refuses a non-https/mailto subject, a non-origin audience, or exp over 24h", async () => {
    const { privateKey } = (await newVapid()).keys;
    const now = 1_800_000_000;
    await expectRefusal(vapidJwt({ audience: "https://push.example", subject: "http://x", privateKey, now }));
    await expectRefusal(vapidJwt({ audience: "https://push.example/path", subject: SUBJECT, privateKey, now }));
    await expectRefusal(vapidJwt({ audience: "https://push.example", subject: SUBJECT, privateKey, now, ttlSeconds: 86401 }));
    await expect(vapidJwt({ audience: "https://push.example", subject: "mailto:ops@example.com", privateKey, now })).resolves.toBeTypeOf("string");
  });

  it("caches the token per audience and refreshes it no more than hourly", async () => {
    const { privateKey } = (await newVapid()).keys;
    const cache = new VapidTokenCache({ subject: SUBJECT, privateKey });
    const t0 = 1_800_000_000;
    const a = await cache.get("https://web.push.apple.com", t0);
    expect(await cache.get("https://web.push.apple.com", t0 + 3599)).toBe(a);
    expect(await cache.get("https://fcm.googleapis.com", t0)).not.toBe(a);
    expect(await cache.get("https://web.push.apple.com", t0 + 3600)).not.toBe(a);
  });

  it("the token cache is bounded: tokens older than an hour are dropped and the entry count is capped (N5)", async () => {
    const { privateKey } = (await newVapid()).keys;
    const cache = new VapidTokenCache({ subject: SUBJECT, privateKey });
    const t0 = 1_800_000_000;
    for (let i = 0; i < 3; i++) await cache.get(`https://a${i}.notify.windows.com`, t0);
    expect(cache.size).toBe(3);
    await cache.get("https://fcm.googleapis.com", t0 + 3600);
    expect(cache.size).toBe(1);
    for (let i = 0; i < VAPID_TOKEN_CACHE_MAX + 20; i++) await cache.get(`https://b${i}.notify.windows.com`, t0 + 3601);
    expect(cache.size).toBeLessThanOrEqual(VAPID_TOKEN_CACHE_MAX);
  });

  it("importVapidJwk refuses a JWK whose x/y differ from the public key, a placeholder, or a non-P-256 key", async () => {
    const a = await newVapid();
    const b = await newVapid();
    const full = (j: JsonWebKey) => JSON.stringify({ kty: j.kty, crv: j.crv, x: j.x, y: j.y, d: j.d });
    // matching pair imports and keeps the public key
    expect((await importVapidJwk(full(a.jwk), a.publicKey)).publicKey).toBe(a.publicKey);
    // x/y of another key
    await expectRefusal(importVapidJwk(full(b.jwk), a.publicKey));
    // a's x/y with b's d: x/y match the public key but the private scalar does not
    await expectRefusal(importVapidJwk(JSON.stringify({ ...JSON.parse(full(a.jwk)), d: b.jwk.d }), a.publicKey));
    // placeholders
    await expectRefusal(importVapidJwk(full(a.jwk), "PASTE_VAPID_PUBLIC_KEY"));
    await expectRefusal(importVapidJwk("PASTE_VAPID_PRIVATE_KEY", a.publicKey));
    // a bare d (the spike's format) is not a JWK
    await expectRefusal(importVapidJwk(a.jwk.d!, a.publicKey));
    // wrong curve
    const p384 = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, true, ["sign", "verify"])) as CryptoKeyPair;
    const j384 = (await crypto.subtle.exportKey("jwk", p384.privateKey)) as JsonWebKey;
    await expectRefusal(importVapidJwk(full(j384), a.publicKey));
    await expectRefusal(importVapidJwk(JSON.stringify({ ...JSON.parse(full(a.jwk)), crv: "P-384" }), a.publicKey));
    await expectRefusal(importVapidJwk(JSON.stringify({ ...JSON.parse(full(a.jwk)), kty: "RSA" }), a.publicKey));
  });
});

describe("push request", () => {
  const sub: PushSubscriptionJSON = {
    endpoint: "https://web.push.apple.com/QGuQyavXutnMhjGgQGQPZ4-aBcDeF",
    keys: { p256dh: V.uaPublic, auth: V.authSecret },
  };

  it("has aes128gcm, TTL, Urgency, vapid Authorization and a body within 4096", async () => {
    const v = await newVapid();
    const req = await buildPushRequest({
      subscription: sub,
      payload: JSON.stringify({ hello: "world" }),
      vapid: { publicKey: v.publicKey, privateKey: v.keys.privateKey, subject: SUBJECT },
      ttlSeconds: 600,
      urgency: "high",
      now: 1_800_000_000,
    });
    expect(req.method).toBe("POST");
    expect(req.url).toBe(sub.endpoint);
    expect(req.headers.get("Content-Encoding")).toBe("aes128gcm");
    expect(req.headers.get("Content-Type")).toBe("application/octet-stream");
    expect(req.headers.get("TTL")).toBe("600");
    expect(req.headers.get("Urgency")).toBe("high");
    expect(req.headers.get("Topic")).toBeNull();
    const m = /^vapid t=([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+), k=([A-Za-z0-9_-]+)$/.exec(req.headers.get("Authorization") ?? "");
    expect(m).not.toBeNull();
    expect(m![2]).toBe(v.publicKey);
    expect(decodeJwt(m![1]!).claims.aud).toBe("https://web.push.apple.com");
    const body = new Uint8Array(await req.arrayBuffer());
    expect(body.length).toBeLessThanOrEqual(4096);
    expect(req.headers.get("Content-Length")).toBe(String(body.length));
    expect(new TextDecoder().decode(await decrypt(body, V.uaPublic, V.uaPrivate, V.authSecret))).toBe('{"hello":"world"}');
  });

  it("refuses a missing or non-positive TTL (Apple rejects them)", async () => {
    const v = await newVapid();
    for (const ttlSeconds of [0, -1, 1.5, Number.NaN]) {
      await expectRefusal(
        buildPushRequest({
          subscription: sub,
          payload: "x",
          vapid: { publicKey: v.publicKey, privateKey: v.keys.privateKey, subject: SUBJECT },
          ttlSeconds,
          urgency: "high",
          now: 1_800_000_000,
        }),
      );
    }
  });

  it("classifies push service responses: 2xx ok, 404/410 gone, 400/403/413 config, anything else retry", () => {
    expect(classifyPushResponse(201)).toBe("ok");
    expect(classifyPushResponse(200)).toBe("ok");
    expect(classifyPushResponse(204)).toBe("ok");
    expect(classifyPushResponse(404)).toBe("gone");
    expect(classifyPushResponse(410)).toBe("gone");
    expect(classifyPushResponse(429)).toBe("retry");
    expect(classifyPushResponse(500)).toBe("retry");
    expect(classifyPushResponse(503)).toBe("retry");
    expect(classifyPushResponse(301)).toBe("retry");
    expect(classifyPushResponse(401)).toBe("retry");
  });

  it("400, 403 and 413 are config", () => {
    expect(classifyPushResponse(400)).toBe("config");
    expect(classifyPushResponse(403)).toBe("config");
    expect(classifyPushResponse(413)).toBe("config");
  });
});

// ---------------- WebPushNotifier (design §5.6, Q20) ----------------

const HOST = "approve-acme.example.test";
const APPROVAL_ID = "AbCdEfGhIjKlMnOpQrStUv"; // 22 base64url characters
const SUB: PushSubscriptionJSON = { endpoint: "https://fcm.googleapis.com/fcm/send/abc", keys: { p256dh: UA.publicKey, auth: UA.auth } };

type FetchFn = (r: Request) => Promise<Response>;

async function notifier(fetch: FetchFn, payload: "approval" | "recovery" = "approval", extra: { timeoutMs?: number } = {}) {
  const v = await newVapid();
  return new WebPushNotifier({
    vapid: { publicKey: v.publicKey, privateKey: v.keys.privateKey, subject: SUBJECT },
    host: HOST,
    payload,
    fetch,
    now: () => 1_800_000_000_000,
    ...extra,
  });
}

function capture(status: number, body: BodyInit | null = null, headers: HeadersInit = {}) {
  const sent: Request[] = [];
  const fetch: FetchFn = async (r) => {
    sent.push(r);
    return new Response(body, { status, headers });
  };
  return { sent, fetch };
}

describe("WebPushNotifier (design §5.6)", () => {
  it("the approval payload is exactly {web_push: 8030, notification: {title, body, navigate}} with navigate on the tenant origin (P6)", async () => {
    const c = capture(201);
    const n = await notifier(c.fetch);
    expect(n.senderAuthenticated).toBe(true);
    expect(n.id).toBe("webpush");
    const r = await n.notify(SUB, { approvalId: APPROVAL_ID, ttlSeconds: 900 });
    expect(r).toEqual({ outcome: "ok", status: 201 });
    expect(c.sent).toHaveLength(1);
    const req = c.sent[0]!;
    expect(req.url).toBe(SUB.endpoint);
    expect(req.headers.get("TTL")).toBe("900");
    expect(req.headers.get("Urgency")).toBe("high");
    expect(req.headers.get("Topic")).toBeNull();
    const pt = await decryptJson(req);
    expect(pt).toStrictEqual({
      web_push: 8030,
      notification: { title: "Approval pending", body: "Open to review.", navigate: `https://${HOST}/r/${APPROVAL_ID}` },
    });
    const navigate = new URL((pt as { notification: { navigate: string } }).notification.navigate);
    expect(navigate.origin).toBe(`https://${HOST}`);
  });

  it("the recovery payload has the fixed recovery text and /devices", async () => {
    const c = capture(201);
    const n = await notifier(c.fetch, "recovery");
    expect(await n.notify(SUB, { ttlSeconds: 3600 })).toEqual({ outcome: "ok", status: 201 });
    expect(await decryptJson(c.sent[0]!)).toStrictEqual({
      web_push: 8030,
      notification: { title: "Account recovery started", body: "Open to review.", navigate: `https://${HOST}/devices` },
    });
  });

  it("an approval id that is not an id is never sent (payload stays content-free)", async () => {
    const c = capture(201);
    const n = await notifier(c.fetch);
    for (const approvalId of ["../admin", "x".repeat(23), "a b", "", "AbCdEfGhIjKlMnOpQrStU?"]) {
      expect((await n.notify(SUB, { approvalId, ttlSeconds: 60 })).outcome).toBe("config");
    }
    expect((await n.notify(SUB, { ttlSeconds: 60 })).outcome).toBe("config");
    expect(c.sent).toHaveLength(0);
  });

  it("refuses a host that is not a bare hostname", async () => {
    const v = await newVapid();
    for (const host of ["evil.example/x", "user@evil.example", "h:8443", "", "HOST.example"]) {
      expect(
        () =>
          new WebPushNotifier({
            vapid: { publicKey: v.publicKey, privateKey: v.keys.privateKey, subject: SUBJECT },
            host,
            payload: "approval",
          }),
      ).toThrow();
    }
  });

  it("pads every payload to the same length so the push service cannot tell approval from recovery", async () => {
    const a = capture(201);
    const b = capture(201);
    await (await notifier(a.fetch)).notify(SUB, { approvalId: APPROVAL_ID, ttlSeconds: 60 });
    await (await notifier(b.fetch, "recovery")).notify(SUB, { ttlSeconds: 60 });
    expect(a.sent[0]!.headers.get("Content-Length")).toBe(b.sent[0]!.headers.get("Content-Length"));
  });

  it("maps 410 and 404 to gone, 403 to config and 503 to retry, with the status", async () => {
    for (const [status, outcome] of [
      [410, "gone"],
      [404, "gone"],
      [403, "config"],
      [503, "retry"],
    ] as const) {
      const n = await notifier(capture(status).fetch);
      expect(await n.notify(SUB, { approvalId: APPROVAL_ID, ttlSeconds: 60 })).toEqual({ outcome, status });
    }
  });

  it("Apple reason is captured, cleaned and cut", async () => {
    const plain = await notifier(capture(403, JSON.stringify({ reason: "VapidPkHashMismatch" }), { "Content-Type": "application/json" }).fetch);
    expect(await plain.notify(SUB, { approvalId: APPROVAL_ID, ttlSeconds: 60 })).toEqual({
      outcome: "config",
      status: 403,
      reason: "VapidPkHashMismatch",
    });
    const nasty = "Bad‮Ttl\nAUDIT {\u0000}" + "x".repeat(200);
    const dirty = await notifier(capture(400, JSON.stringify({ reason: nasty })).fetch);
    const r = await dirty.notify(SUB, { approvalId: APPROVAL_ID, ttlSeconds: 60 });
    expect(r.outcome).toBe("config");
    expect(r.reason).toBeDefined();
    expect([...r.reason!].length).toBeLessThanOrEqual(64);
    expect(r.reason).not.toMatch(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u);
    expect(r.reason!.startsWith("Bad Ttl AUDIT")).toBe(true);
    // no reason when the body is not JSON, has no string reason, or is too large to read
    for (const body of ["not json", JSON.stringify({ reason: 7 }), JSON.stringify(["reason"]), `{"reason":"${"y".repeat(10_000)}"}`]) {
      const n = await notifier(capture(400, body).fetch);
      const res = await n.notify(SUB, { approvalId: APPROVAL_ID, ttlSeconds: 60 });
      expect(res).toEqual({ outcome: "config", status: 400 });
    }
  });

  it("readReason: an error with a null, empty, over-long, failing or non-UTF-8 body gives no reason; a valid one still does (S5-b)", async () => {
    const ok = await notifier(capture(400, '{"reason":"BadDeviceToken"}').fetch);
    expect(await ok.notify(SUB, { approvalId: APPROVAL_ID, ttlSeconds: 60 })).toEqual({ outcome: "config", status: 400, reason: "BadDeviceToken" });
    const exact = `{"reason":"${"z".repeat(1024 - 13)}"}`;
    expect(exact.length).toBe(1024);
    const atCap = await (await notifier(capture(400, exact).fetch)).notify(SUB, { approvalId: APPROVAL_ID, ttlSeconds: 60 });
    expect(atCap.reason).toBe("z".repeat(64));
    const failing = () =>
      new ReadableStream<Uint8Array>({
        start(c) {
          c.enqueue(new TextEncoder().encode('{"reason":'));
        },
        pull(c) {
          c.error(new Error("mid-read"));
        },
      });
    const bodies: [string, () => BodyInit | null][] = [
      ["null body", () => null],
      ["empty body", () => ""],
      ["1025 bytes", () => `{"reason":"${"z".repeat(1025 - 13)}"}`],
      ["a stream that errors mid-read", failing],
      ["invalid UTF-8", () => new Uint8Array([...new TextEncoder().encode('{"reason":"ok'), 0xff, ...new TextEncoder().encode('"}')])],
    ];
    for (const [name, body] of bodies) {
      const fetch: FetchFn = async () => new Response(body(), { status: 400 });
      expect(await (await notifier(fetch)).notify(SUB, { approvalId: APPROVAL_ID, ttlSeconds: 60 }), name).toEqual({ outcome: "config", status: 400 });
    }
  });

  it("pushPayload: the two suspension kinds give their fixed documents; an unknown kind gives null (S1-c)", () => {
    expect(JSON.parse(pushPayload("suspended-owner" as never, HOST, APPROVAL_ID)!)).toStrictEqual({
      web_push: 8030,
      notification: { title: "A passkey was suspended", body: "Open to review.", navigate: `https://${HOST}/devices` },
    });
    expect(JSON.parse(pushPayload("suspended-admin" as never, HOST)!)).toStrictEqual({
      web_push: 8030,
      notification: { title: "A passkey in your tenant was suspended", body: "Open to review.", navigate: `https://${HOST}/admin/audit` },
    });
    expect(pushPayload("nope" as never, HOST, APPROVAL_ID)).toBeNull();
    expect(pushPayload("suspended-owner" as never, "not a host")).toBeNull();
  });

  it("the notifier accepts exactly the eight payload kinds (S1-c; Card H adds the two standing kinds, S3 the two review kinds)", async () => {
    const v = await newVapid();
    const make = (payload: string) =>
      new WebPushNotifier({ vapid: { publicKey: v.publicKey, privateKey: v.keys.privateKey, subject: SUBJECT }, host: HOST, payload: payload as never });
    for (const ok of ["approval", "recovery", "suspended-owner", "suspended-admin", "standing-use", "standing-digest", "review-fallback", "review-read"]) expect(() => make(ok), ok).not.toThrow();
    for (const bad of ["nope", "", "suspended-", "owner", "toString", "standing", "standing-", "standing-used"]) expect(() => make(bad), bad).toThrow("papers-please: invalid_request");
  });

  it("the review payloads are fixed text with only a checked id (script-review SR-D19)", async () => {
    expect(JSON.parse(pushPayload("review-fallback" as never, HOST, APPROVAL_ID)!)).toStrictEqual({
      web_push: 8030,
      notification: { title: "Approval needed: the review did not pass", body: "Open to review.", navigate: `https://${HOST}/r/${APPROVAL_ID}` },
    });
    const read = { web_push: 8030, notification: { title: "An admin read a review of your request", body: "Open to review.", navigate: `https://${HOST}/` } };
    expect(JSON.parse(pushPayload("review-read" as never, HOST)!)).toStrictEqual(read);
    expect(JSON.parse(pushPayload("review-read" as never, HOST, APPROVAL_ID)!)).toStrictEqual(read);
    for (const approvalId of [undefined, "../admin", "", "a b"]) expect(pushPayload("review-fallback" as never, HOST, approvalId), String(approvalId)).toBeNull();
    for (const kind of ["review-fallback", "review-read"]) expect(pushPayload(kind as never, "not a host", APPROVAL_ID)).toBeNull();
    const v = await newVapid();
    const fb = capture(201);
    const n = new WebPushNotifier({ vapid: { publicKey: v.publicKey, privateKey: v.keys.privateKey, subject: SUBJECT }, host: HOST, payload: "review-fallback" as never, fetch: fb.fetch, now: () => 1_800_000_000_000 });
    expect(await n.notify(SUB, { approvalId: APPROVAL_ID, ttlSeconds: 60 })).toEqual({ outcome: "ok", status: 201 });
    expect(((await decryptJson(fb.sent[0]!)) as { notification: { title: string } }).notification.title).toBe("Approval needed: the review did not pass");
  });

  it("the standing payloads are fixed text with only a checked id or path", async () => {
    // standing-use: fixed title and body, the only variable part the approval id, on the tenant origin (G8, SA-R6)
    expect(JSON.parse(pushPayload("standing-use" as never, HOST, APPROVAL_ID)!)).toStrictEqual({
      web_push: 8030,
      notification: { title: "Approved by a standing approval", body: "Open to review.", navigate: `https://${HOST}/r/${APPROVAL_ID}` },
    });
    // standing-digest: fixed title and body, link /grants (the counts are on the page); an id passed is ignored
    const digest = { web_push: 8030, notification: { title: "Standing approvals were used", body: "Open to review.", navigate: `https://${HOST}/grants` } };
    expect(JSON.parse(pushPayload("standing-digest" as never, HOST)!)).toStrictEqual(digest);
    expect(JSON.parse(pushPayload("standing-digest" as never, HOST, APPROVAL_ID)!)).toStrictEqual(digest);
    // a standing-use without a checked id is never built, so nothing else can ride in the link
    for (const approvalId of [undefined, "../admin", "x".repeat(23), "a b", "", "AbCdEfGhIjKlMnOpQrStU?", "AbCdEfGhIjKlMnOpQrStUv/../grants"]) {
      expect(pushPayload("standing-use" as never, HOST, approvalId), String(approvalId)).toBeNull();
    }
    for (const kind of ["standing-use", "standing-digest"]) expect(pushPayload(kind as never, "not a host", APPROVAL_ID)).toBeNull();
    // through the notifier: exactly the fixed documents, padded to the approval payload's length
    const v = await newVapid();
    const make = (payload: string, fetch: FetchFn) =>
      new WebPushNotifier({ vapid: { publicKey: v.publicKey, privateKey: v.keys.privateKey, subject: SUBJECT }, host: HOST, payload: payload as never, fetch, now: () => 1_800_000_000_000 });
    const use = capture(201);
    expect(await make("standing-use", use.fetch).notify(SUB, { approvalId: APPROVAL_ID, ttlSeconds: 60 })).toEqual({ outcome: "ok", status: 201 });
    expect(await decryptJson(use.sent[0]!)).toStrictEqual({
      web_push: 8030,
      notification: { title: "Approved by a standing approval", body: "Open to review.", navigate: `https://${HOST}/r/${APPROVAL_ID}` },
    });
    const dig = capture(201);
    expect(await make("standing-digest", dig.fetch).notify(SUB, { ttlSeconds: 60 })).toEqual({ outcome: "ok", status: 201 });
    expect(await decryptJson(dig.sent[0]!)).toStrictEqual(digest);
    const appr = capture(201);
    await (await notifier(appr.fetch)).notify(SUB, { approvalId: APPROVAL_ID, ttlSeconds: 60 });
    for (const c of [use, dig]) expect(c.sent[0]!.headers.get("Content-Length")).toBe(appr.sent[0]!.headers.get("Content-Length"));
    // a standing-use notifier without a good id sends nothing
    const bad = capture(201);
    expect((await make("standing-use", bad.fetch).notify(SUB, { approvalId: "../admin", ttlSeconds: 60 })).outcome).toBe("config");
    expect((await make("standing-use", bad.fetch).notify(SUB, { ttlSeconds: 60 })).outcome).toBe("config");
    expect(bad.sent).toHaveLength(0);
  });

  it("pushPayload refuses a non-string host even when it coerces to a valid name (S5-b, hardening)", () => {
    const arrayHost = ["a.b"] as unknown as string;
    expect(pushPayload("approval", HOST, APPROVAL_ID)).not.toBeNull();
    expect(pushPayload("approval", arrayHost, APPROVAL_ID)).toBeNull();
    expect(pushPayload("recovery", arrayHost)).toBeNull();
  });

  it("a timeout is retry", async () => {
    expect(PUSH_TIMEOUT_MS).toBe(1500);
    let signalled: AbortSignal | null = null;
    const hang: FetchFn = (r) => {
      signalled = r.signal;
      return new Promise((_, reject) => r.signal.addEventListener("abort", () => reject(r.signal.reason)));
    };
    const n = await notifier(hang, "approval", { timeoutMs: 30 });
    const r = await n.notify(SUB, { approvalId: APPROVAL_ID, ttlSeconds: 60 });
    expect(r).toEqual({ outcome: "retry", status: null });
    expect(signalled).not.toBeNull();
  });

  it("the default request carries an abort signal (1500 ms timeout)", async () => {
    const c = capture(201);
    const n = await notifier(c.fetch);
    await n.notify(SUB, { approvalId: APPROVAL_ID, ttlSeconds: 60 });
    expect(c.sent[0]!.signal).toBeInstanceOf(AbortSignal);
    expect(c.sent[0]!.signal.aborted).toBe(false);
  });

  it("a network error is retry, and notify never throws", async () => {
    const n = await notifier(async () => {
      throw new TypeError("network down");
    });
    expect(await n.notify(SUB, { approvalId: APPROVAL_ID, ttlSeconds: 60 })).toEqual({ outcome: "retry", status: null });
    // a stored subscription with broken keys cannot be encrypted to: config, nothing sent
    const c = capture(201);
    const m = await notifier(c.fetch);
    const broken = { endpoint: SUB.endpoint, keys: { p256dh: "AAAA", auth: UA.auth } };
    expect(await m.notify(broken, { approvalId: APPROVAL_ID, ttlSeconds: 60 })).toEqual({ outcome: "config", status: null });
    expect(c.sent).toHaveLength(0);
  });

  it("a stored endpoint off the push-service allow-list is never fetched (N1)", async () => {
    for (const endpoint of [
      "https://169.254.169.254/latest",
      "https://evil.example/fcm/send/abc",
      "http://fcm.googleapis.com/fcm/send/abc",
      "https://fcm.googleapis.com:8443/fcm/send/abc",
      "https://user:pw@fcm.googleapis.com/fcm/send/abc",
      "not a url",
    ]) {
      const c = capture(201);
      const n = await notifier(c.fetch);
      expect(await n.notify({ endpoint, keys: SUB.keys }, { approvalId: APPROVAL_ID, ttlSeconds: 60 }), endpoint).toEqual({ outcome: "config", status: null });
      expect(c.sent, endpoint).toHaveLength(0);
    }
  });

  it("a fractional TTL is floored; a TTL under one second is config and nothing is sent (N2)", async () => {
    const c = capture(201);
    const n = await notifier(c.fetch);
    expect(await n.notify(SUB, { approvalId: APPROVAL_ID, ttlSeconds: 59.5 })).toEqual({ outcome: "ok", status: 201 });
    expect(c.sent[0]!.headers.get("TTL")).toBe("59");
    for (const ttlSeconds of [0.5, 0, -3, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect((await n.notify(SUB, { approvalId: APPROVAL_ID, ttlSeconds })).outcome, String(ttlSeconds)).toBe("config");
    }
    expect(c.sent).toHaveLength(1);
  });

  it("an error body that never ends cannot hold notify past the deadline (N3)", async () => {
    const stalled: FetchFn = async () =>
      new Response(new ReadableStream({ start(ctl) { ctl.enqueue(new TextEncoder().encode('{"reason":')); } }), { status: 503 });
    const n = await notifier(stalled, "approval", { timeoutMs: 50 });
    const started = Date.now();
    const r = await n.notify(SUB, { approvalId: APPROVAL_ID, ttlSeconds: 60 });
    expect(r).toEqual({ outcome: "retry", status: 503 });
    expect(Date.now() - started).toBeLessThan(1000);
  });

  it("does not follow redirects from a push service", async () => {
    const c = capture(201);
    const n = await notifier(c.fetch);
    await n.notify(SUB, { approvalId: APPROVAL_ID, ttlSeconds: 60 });
    expect(c.sent[0]!.redirect).toBe("manual");
  });
});
