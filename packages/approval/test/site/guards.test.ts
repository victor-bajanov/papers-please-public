// SPDX-License-Identifier: BUSL-1.1
import type { TenantConfig } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import type { VerifiedIdentity } from "@papers-please/contract";
import { issueCsrf } from "../../src/site/csrf";
import { MAX_JSON_BODY, guardMutation, guardSignedIn, methodNotAllowed, readJsonBody, requireSameOrigin } from "../../src/site/guards";
import { TEST_SECRETS } from "../harness/test-secrets";

const ACME: TenantConfig = {
  tenant: "acme",
  host: "approve-acme.example.test",
  identity: { kind: "test" },
};

function post(headers: Record<string, string>, body: BodyInit | null = "{}"): Request {
  return new Request("https://approve-acme.example.test/r/x/decline", { method: "POST", headers, body });
}

const GOOD = { Origin: "https://approve-acme.example.test", "Sec-Fetch-Site": "same-origin" };

describe("requireSameOrigin", () => {
  it("same origin with both headers passes", () => {
    expect(requireSameOrigin(post(GOOD), ACME)).toBeNull();
  });

  it("missing Origin or Sec-Fetch-Site refused", () => {
    for (const h of [{ Origin: GOOD.Origin }, { "Sec-Fetch-Site": "same-origin" }, {}]) {
      const res = requireSameOrigin(post(h), ACME);
      expect(res?.status).toBe(403);
    }
  });

  it("cross-site or wrong host refused", () => {
    const cases: Record<string, string>[] = [
      { ...GOOD, "Sec-Fetch-Site": "cross-site" },
      { ...GOOD, "Sec-Fetch-Site": "same-site" },
      { ...GOOD, "Sec-Fetch-Site": "none" },
      { ...GOOD, Origin: "https://approve-beta.example.test" },
      { ...GOOD, Origin: "http://approve-acme.example.test" },
      { ...GOOD, Origin: "https://approve-acme.example.test:443" },
      { ...GOOD, Origin: "https://approve-acme.example.test/" },
      { ...GOOD, Origin: "https://APPROVE-ACME.example.test" },
      { ...GOOD, Origin: "https://approve-acme.example.test.evil.test" },
      { ...GOOD, Origin: "null" },
      { ...GOOD, Origin: "" },
      { ...GOOD, "Sec-Fetch-Site": "Same-Origin" },
    ];
    for (const h of cases) expect(requireSameOrigin(post(h), ACME)?.status).toBe(403);
  });

  it("the refusal is a page with the security headers", () => {
    const res = requireSameOrigin(post({}), ACME)!;
    expect(res.headers.get("Content-Security-Policy")).toContain("default-src 'none'");
  });
});

describe("readJsonBody", () => {
  const JSON_HEADERS = { "Content-Type": "application/json" };

  it("reads a JSON object", async () => {
    const r = await readJsonBody(post(JSON_HEADERS, JSON.stringify({ csrf: "t", n: 1 })));
    expect(r.ok).toBe(true);
    if (r.ok) expect({ ...r.value }).toEqual({ csrf: "t", n: 1 });
  });

  it("accepts a charset parameter", async () => {
    const r = await readJsonBody(post({ "Content-Type": "application/json; charset=utf-8" }, "{}"));
    expect(r.ok).toBe(true);
  });

  it("non-JSON refused", async () => {
    for (const ct of ["text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x", "application/jsonx", ""]) {
      const r = await readJsonBody(post(ct ? { "Content-Type": ct } : {}, "{}"));
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.response.status).toBe(415);
    }
  });

  it("malformed JSON, invalid UTF-8 and non-object JSON are refused with 400", async () => {
    const bodies: BodyInit[] = ["{", "", "[]", "null", "1", '"x"', new Uint8Array([0x7b, 0xff, 0x7d])];
    for (const b of bodies) {
      const r = await readJsonBody(post(JSON_HEADERS, b));
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.response.status).toBe(400);
    }
  });

  it("a body of exactly the limit is accepted", async () => {
    const pad = "x".repeat(MAX_JSON_BODY - '{"p":""}'.length);
    const r = await readJsonBody(post(JSON_HEADERS, `{"p":"${pad}"}`));
    expect(r.ok).toBe(true);
  });

  it("33 KiB body refused without reading it all", async () => {
    let pulls = 0;
    const total = 100;
    const stream = new ReadableStream<Uint8Array>(
      {
        pull(controller) {
          pulls++;
          if (pulls > total) controller.close();
          else controller.enqueue(new Uint8Array(1024).fill(0x20));
        },
      },
      { highWaterMark: 0 },
    );
    const r = await readJsonBody(post(JSON_HEADERS, stream));
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.response.status).toBe(413);
    expect(pulls).toBeLessThan(40);
  });

  it("a declared Content-Length over the limit is refused before reading", async () => {
    const req = new Request("https://approve-acme.example.test/x", {
      method: "POST",
      headers: { ...JSON_HEADERS, "Content-Length": String(33 * 1024) },
      body: "x".repeat(33 * 1024),
    });
    const r = await readJsonBody(req);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.response.status).toBe(413);
    expect(req.bodyUsed).toBe(false);
  });

  it("a smaller custom limit applies", async () => {
    const r = await readJsonBody(post(JSON_HEADERS, JSON.stringify({ a: "x".repeat(100) })), 64);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.response.status).toBe(413);
  });

  it("a missing body is refused", async () => {
    const r = await readJsonBody(post(JSON_HEADERS, null));
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.response.status).toBe(400);
  });
});

describe("methodNotAllowed", () => {
  it("is a 405 with Allow and the security headers", () => {
    const res = methodNotAllowed(["POST"]);
    expect(res.status).toBe(405);
    expect(res.headers.get("Allow")).toBe("POST");
    expect(res.headers.get("Content-Security-Policy")).toContain("default-src 'none'");
  });
});

describe("readJsonBody prototype keys", () => {
  it("top-level __proto__, constructor and prototype keys are refused with 400", async () => {
    for (const b of ['{"__proto__":{"x":1},"csrf":"a"}', '{"constructor":1}', '{"prototype":{}}']) {
      const r = await readJsonBody(post({ "Content-Type": "application/json" }, b));
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.response.status).toBe(400);
    }
  });

  it("the returned object has no prototype", async () => {
    const r = await readJsonBody(post({ "Content-Type": "application/json" }, '{"a":1}'));
    expect(r.ok).toBe(true);
    if (r.ok) expect(Object.getPrototypeOf(r.value)).toBeNull();
  });
});

describe("guardMutation", () => {
  const identity: VerifiedIdentity = { issuer: "https://issuer.example.test", subject: "sub-1", authTime: 1, sessionRef: "0123456789abcdef" };
  const NOW = Date.UTC(2026, 10, 23, 12, 0, 0);
  const env = { APPROVAL_STATE_KEY: TEST_SECRETS.APPROVAL_STATE_KEY };
  const ctx = { env, tenant: ACME, identity, now: () => NOW };
  const APPROVAL = "AAAAAAAAAAAAAAAAAAAAAA";
  const json = { ...GOOD, "Content-Type": "application/json" };

  it("passes with same origin, a JSON body and a valid token, returning the body", async () => {
    const csrf = await issueCsrf(env, "acme", identity, APPROVAL, "decide", NOW);
    const r = await guardMutation(post(json, JSON.stringify({ csrf, x: 1 })), ctx, "decide", APPROVAL);
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.body.x).toBe(1);
  });

  it("refuses a missing or wrong token with 403", async () => {
    const other = await issueCsrf(env, "acme", identity, APPROVAL, "devices", NOW);
    for (const body of [{}, { csrf: "x" }, { csrf: other }]) {
      const r = await guardMutation(post(json, JSON.stringify(body)), ctx, "decide", APPROVAL);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.response.status).toBe(403);
    }
  });

  it("checks Origin before reading the body", async () => {
    const req = post({ "Content-Type": "application/json", Origin: "https://evil.test", "Sec-Fetch-Site": "cross-site" }, "{}");
    const r = await guardMutation(req, ctx, "decide", APPROVAL);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.response.status).toBe(403);
    expect(req.bodyUsed).toBe(false);
  });

  it("refuses a bad body with its status", async () => {
    const r = await guardMutation(post({ ...GOOD, "Content-Type": "text/plain" }, "{}"), ctx, "decide", APPROVAL);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.response.status).toBe(415);
  });

  it("refuses anything but POST with 405", async () => {
    const req = new Request("https://approve-acme.example.test/x", { method: "PUT", headers: json, body: "{}" });
    const r = await guardMutation(req, ctx, "decide", APPROVAL);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.response.status).toBe(405);
  });
});

describe("guardSignedIn (S3-c reuse-4)", () => {
  const identity: VerifiedIdentity = { issuer: "https://issuer.example.test", subject: "sub-1", authTime: 1, sessionRef: "0123456789abcdef" };
  const NOW = Date.UTC(2026, 10, 23, 12, 0, 0);
  const env = { APPROVAL_STATE_KEY: TEST_SECRETS.APPROVAL_STATE_KEY };
  const json = { ...GOOD, "Content-Type": "application/json" };

  it("an unlinked identity is 403 before any origin, body or CSRF check", async () => {
    const ctx = { env, tenant: ACME, identity, now: () => NOW, userId: null };
    const req = post({ "Content-Type": "application/json", Origin: "https://evil.test", "Sec-Fetch-Site": "cross-site" }, "{}");
    const r = await guardSignedIn(req, ctx, "devices");
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.response.status).toBe(403);
      expect(r.response.headers.get("Content-Security-Policy")).toContain("default-src 'none'");
    }
    expect(req.bodyUsed).toBe(false);
  });

  it("an unlinked identity is 403 with the body unread even for a same-origin request with a valid token (M1-approval N1)", async () => {
    const ctx = { env, tenant: ACME, identity, now: () => NOW, userId: null };
    const csrf = await issueCsrf(env, "acme", identity, null, "devices", NOW);
    const req = post(json, JSON.stringify({ csrf }));
    const r = await guardSignedIn(req, ctx, "devices");
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.response.status).toBe(403);
      expect(r.response.headers.get("Content-Security-Policy")).toContain("default-src 'none'");
    }
    expect(req.bodyUsed).toBe(false);
  });

  it("a signed-in user's good request gives their userId and the body; a token for another purpose is 403", async () => {
    const ctx = { env, tenant: ACME, identity, now: () => NOW, userId: "u-1" };
    const csrf = await issueCsrf(env, "acme", identity, null, "devices", NOW);
    const r = await guardSignedIn(post(json, JSON.stringify({ csrf, x: 1 })), ctx, "devices");
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.userId).toBe("u-1");
      expect(r.body.x).toBe(1);
    }
    const wrong = await guardSignedIn(post(json, JSON.stringify({ csrf, x: 1 })), ctx, "link");
    expect(wrong.ok).toBe(false);
    if (!wrong.ok) expect(wrong.response.status).toBe(403);
    const cross = await guardSignedIn(post({ "Content-Type": "application/json", Origin: "https://evil.test", "Sec-Fetch-Site": "cross-site" }, JSON.stringify({ csrf })), ctx, "devices");
    expect(cross.ok).toBe(false);
    if (!cross.ok) expect(cross.response.status).toBe(403);
  });
});
