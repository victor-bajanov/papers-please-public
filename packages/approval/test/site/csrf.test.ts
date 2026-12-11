// SPDX-License-Identifier: BUSL-1.1
import type { VerifiedIdentity } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { checkCsrf, identityRefOf, issueCsrf, issueCsrfFor } from "../../src/site/csrf";
import { b64url, concatBytes, hexOf, utf8 } from "../../src/util/bytes";
import { lp } from "../../src/util/lp";
import { TEST_SECRETS } from "../harness/test-secrets";

const env = { APPROVAL_STATE_KEY: TEST_SECRETS.APPROVAL_STATE_KEY };
const ID: VerifiedIdentity = { issuer: "https://issuer.example.test", subject: "sub-1", authTime: 1, sessionRef: "0123456789abcdef" };
const APPROVAL = "AAAAAAAAAAAAAAAAAAAAAA";
const OTHER_APPROVAL = "BBBBBBBBBBBBBBBBBBBBBB";
const NOW = Date.UTC(2026, 10, 23, 12, 30, 0);
const HOUR = 3_600_000;

async function reference(id: VerifiedIdentity, approvalId: string | null, purpose: string, now: number, tenant = "acme"): Promise<string> {
  const identityRef = hexOf(new Uint8Array(await crypto.subtle.digest("SHA-256", concatBytes(lp(id.issuer), lp(id.subject)))));
  const raw = Uint8Array.from(atob(env.APPROVAL_STATE_KEY), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const msg = concatBytes(
    lp("papers-please-csrf-v1"),
    lp(identityRef),
    lp(tenant),
    lp(id.sessionRef),
    lp(approvalId ?? "-"),
    lp(purpose),
    lp(String(Math.floor(now / HOUR))),
  );
  return b64url(new Uint8Array(await crypto.subtle.sign("HMAC", key, msg)));
}

describe("CSRF tokens", () => {
  it("the token is the Q10 HMAC over identityRef, tenant, sessionRef, approvalId, purpose and hour", async () => {
    expect(await issueCsrf(env, "acme", ID, APPROVAL, "decide", NOW)).toBe(await reference(ID, APPROVAL, "decide", NOW));
    expect(await issueCsrf(env, "acme", ID, null, "devices", NOW)).toBe(await reference(ID, null, "devices", NOW));
  });

  it("token for (identity, session, approval, purpose, hour) verifies; any changed component fails", async () => {
    const token = await issueCsrf(env, "acme", ID, APPROVAL, "decide", NOW);
    expect(await checkCsrf(env, "acme", ID, APPROVAL, "decide", token, NOW)).toBe(true);
    expect(await checkCsrf(env, "acme", { ...ID, issuer: "https://other.example.test" }, APPROVAL, "decide", token, NOW)).toBe(false);
    expect(await checkCsrf(env, "acme", { ...ID, subject: "sub-2" }, APPROVAL, "decide", token, NOW)).toBe(false);
    expect(await checkCsrf(env, "acme", { ...ID, sessionRef: "fedcba9876543210" }, APPROVAL, "decide", token, NOW)).toBe(false);
    expect(await checkCsrf(env, "acme", ID, OTHER_APPROVAL, "decide", token, NOW)).toBe(false);
    expect(await checkCsrf(env, "acme", ID, null, "decide", token, NOW)).toBe(false);
    expect(await checkCsrf(env, "acme", ID, APPROVAL, "devices", token, NOW)).toBe(false);
    expect(await checkCsrf(env, "acme", ID, APPROVAL, "decide", token, NOW + 2 * HOUR)).toBe(false);
    const otherKey = { APPROVAL_STATE_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(7))) };
    expect(await checkCsrf(otherKey, "acme", ID, APPROVAL, "decide", token, NOW)).toBe(false);
  });

  it("issuer/subject boundaries are length-prefixed (no shifting)", async () => {
    const a = await issueCsrf(env, "acme", { ...ID, issuer: "ab", subject: "c" }, null, "devices", NOW);
    expect(await checkCsrf(env, "acme", { ...ID, issuer: "a", subject: "bc" }, null, "devices", a, NOW)).toBe(false);
  });

  it("previous hour accepted, two hours ago refused", async () => {
    const token = await issueCsrf(env, "acme", ID, APPROVAL, "decide", NOW);
    expect(await checkCsrf(env, "acme", ID, APPROVAL, "decide", token, NOW + HOUR)).toBe(true);
    expect(await checkCsrf(env, "acme", ID, APPROVAL, "decide", token, NOW + 2 * HOUR)).toBe(false);
    expect(await checkCsrf(env, "acme", ID, APPROVAL, "decide", token, NOW - HOUR)).toBe(false);
  });

  it("a token that is not a 43-character string is refused", async () => {
    const token = await issueCsrf(env, "acme", ID, APPROVAL, "decide", NOW);
    for (const t of [undefined, null, 1, {}, [token], "", token + "A", token.slice(1), token.slice(0, -1) + (token.endsWith("A") ? "B" : "A")]) {
      expect(await checkCsrf(env, "acme", ID, APPROVAL, "decide", t, NOW)).toBe(false);
    }
  });

  it("an invalid or short APPROVAL_STATE_KEY refuses every check and fails issuing", async () => {
    const token = await issueCsrf(env, "acme", ID, APPROVAL, "decide", NOW);
    for (const k of ["", "not base64!", btoa("short"), "PASTE_STATE_KEY"]) {
      expect(await checkCsrf({ APPROVAL_STATE_KEY: k }, "acme", ID, APPROVAL, "decide", token, NOW)).toBe(false);
      await expect(issueCsrf({ APPROVAL_STATE_KEY: k }, "acme", ID, APPROVAL, "decide", NOW)).rejects.toThrow("papers-please: unavailable");
    }
  });

  it("malformed approval ids and purposes are refused", async () => {
    await expect(issueCsrf(env, "acme", ID, "-", "decide", NOW)).rejects.toThrow("papers-please: invalid_request");
    await expect(issueCsrf(env, "acme", ID, APPROVAL, "Not A Purpose", NOW)).rejects.toThrow("papers-please: invalid_request");
    const token = await issueCsrf(env, "acme", ID, null, "devices", NOW);
    expect(await checkCsrf(env, "acme", ID, "-", "devices", token, NOW)).toBe(false);
    expect(await checkCsrf(env, "acme", ID, null, "Not A Purpose", token, NOW)).toBe(false);
  });

  it("a token for one tenant is refused on another tenant", async () => {
    const token = await issueCsrf(env, "acme", ID, null, "devices", NOW);
    expect(await checkCsrf(env, "acme", ID, null, "devices", token, NOW)).toBe(true);
    expect(await checkCsrf(env, "beta", ID, null, "devices", token, NOW)).toBe(false);
    await expect(issueCsrf(env, "Not A Slug", ID, null, "devices", NOW)).rejects.toThrow("papers-please: invalid_request");
    expect(await checkCsrf(env, "Not A Slug", ID, null, "devices", token, NOW)).toBe(false);
  });

  it("a non-finite now is refused", async () => {
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      await expect(issueCsrf(env, "acme", ID, null, "devices", bad)).rejects.toThrow("papers-please: invalid_request");
    }
    const key = Uint8Array.from(atob(env.APPROVAL_STATE_KEY), (c) => c.charCodeAt(0));
    const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const identityRef = await identityRefOf(ID);
    const nanToken = b64url(
      new Uint8Array(
        await crypto.subtle.sign(
          "HMAC",
          k,
          concatBytes(lp("papers-please-csrf-v1"), lp(identityRef), lp("acme"), lp(ID.sessionRef), lp("-"), lp("devices"), lp("NaN")),
        ),
      ),
    );
    expect(await checkCsrf(env, "acme", ID, null, "devices", nanToken, Number.NaN)).toBe(false);
  });

  it("identityRefOf is hex(SHA-256(LP(issuer) || LP(subject)))", async () => {
    const want = hexOf(new Uint8Array(await crypto.subtle.digest("SHA-256", concatBytes(lp(ID.issuer), lp(ID.subject)))));
    expect(await identityRefOf(ID)).toBe(want);
  });
});

describe("issueCsrfFor (S3-c reuse-5)", () => {
  it("is issueCsrf on the context's env, tenant slug, identity and one now(); the approval id defaults to null", async () => {
    let reads = 0;
    const ctx = { env, tenant: { tenant: "acme" } as never, identity: ID, now: () => (reads++, NOW) };
    expect(await issueCsrfFor(ctx, "decide", APPROVAL)).toBe(await issueCsrf(env, "acme", ID, APPROVAL, "decide", NOW));
    expect(reads).toBe(1);
    expect(await issueCsrfFor(ctx, "devices")).toBe(await issueCsrf(env, "acme", ID, null, "devices", NOW));
    expect(await issueCsrfFor(ctx, "devices", null)).toBe(await reference(ID, null, "devices", NOW));
    expect(reads).toBe(3);
    // a token for one approval does not check for another
    const t = await issueCsrfFor(ctx, "decide", APPROVAL);
    expect(await checkCsrf(env, "acme", ID, OTHER_APPROVAL, "decide", t, NOW)).toBe(false);
  });
});
