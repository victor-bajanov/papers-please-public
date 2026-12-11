// SPDX-License-Identifier: BUSL-1.1
/** One owner for the grant-life terms (simplify A1): grants, policy, create and retention all read `grant-terms.ts`. */
import { describe, expect, it } from "vitest";
import * as terms from "../../src/user/grant-terms";
import * as grants from "../../src/user/grants";
import * as policy from "../../src/tenant/policy";
import { MIN_RETENTION_DAYS } from "../../src/config/retention";

describe("grant-terms (one definition of the grant-life bounds)", () => {
  it("holds the bounds in seconds and milliseconds", () => {
    expect(terms.MAX_REUSE_SECONDS).toBe(86_400);
    expect([terms.ONCE_GRANT_DEFAULT_SECONDS, terms.ONCE_GRANT_MIN_SECONDS, terms.ONCE_GRANT_MAX_SECONDS]).toEqual([300, 60, 900]);
    expect([terms.RELEASE_WINDOW_MIN_SECONDS, terms.RELEASE_WINDOW_MAX_SECONDS]).toEqual([60, 900]);
    expect(terms.ONCE_GRANT_TTL_MS).toBe(terms.ONCE_GRANT_DEFAULT_SECONDS * 1000);
    expect(terms.ONCE_GRANT_MIN_MS).toBe(terms.ONCE_GRANT_MIN_SECONDS * 1000);
    expect(terms.ONCE_GRANT_MAX_MS).toBe(terms.ONCE_GRANT_MAX_SECONDS * 1000);
    expect(terms.RELEASE_WINDOW_MIN_MS).toBe(terms.RELEASE_WINDOW_MIN_SECONDS * 1000);
    expect(terms.RELEASE_WINDOW_MAX_MS).toBe(terms.RELEASE_WINDOW_MAX_SECONDS * 1000);
  });

  it("grants.ts and the tenant policy re-export the same values", () => {
    expect(grants.MAX_REUSE_SECONDS).toBe(terms.MAX_REUSE_SECONDS);
    expect(grants.ONCE_GRANT_TTL_MS).toBe(terms.ONCE_GRANT_TTL_MS);
    expect(grants.onceLifeMsOf).toBe(terms.onceLifeMsOf);
    expect(policy.MAX_REUSE_SECONDS).toBe(terms.MAX_REUSE_SECONDS);
    expect(policy.ONCE_GRANT_DEFAULT_SECONDS).toBe(terms.ONCE_GRANT_DEFAULT_SECONDS);
    expect(policy.ONCE_GRANT_MIN_SECONDS).toBe(terms.ONCE_GRANT_MIN_SECONDS);
    expect(policy.ONCE_GRANT_MAX_SECONDS).toBe(terms.ONCE_GRANT_MAX_SECONDS);
    expect(policy.RELEASE_WINDOW_MIN_SECONDS).toBe(terms.RELEASE_WINDOW_MIN_SECONDS);
    expect(policy.RELEASE_WINDOW_MAX_SECONDS).toBe(terms.RELEASE_WINDOW_MAX_SECONDS);
    expect(policy.DEFAULT_POLICY.onceGrantSeconds).toBe(terms.ONCE_GRANT_DEFAULT_SECONDS);
    expect(MIN_RETENTION_DAYS).toBe(Math.ceil((terms.MAX_REUSE_SECONDS * 1000 + 86_400_000) / 86_400_000));
  });

  it("onceLifeMsOf: the snapshot life, else the default cut to the release window, else NaN", () => {
    expect(terms.onceLifeMsOf(120)).toBe(120_000);
    expect(terms.onceLifeMsOf(undefined)).toBe(300_000);
    expect(terms.onceLifeMsOf(undefined, 120_000)).toBe(120_000);
    expect(terms.onceLifeMsOf(undefined, 600_000)).toBe(300_000);
    expect(terms.onceLifeMsOf("120")).toBeNaN();
  });
});

describe("isReleaseRow (simplify A4: one release-row check for writeGrant and insertApproval)", () => {
  const ref = "a".repeat(64);
  it("accepts a 64-hex releaseRef and a window within 60..900 s", () => {
    expect(terms.isReleaseRow({ releaseRef: ref, windowMs: 60_000 })).toBe(true);
    expect(terms.isReleaseRow({ releaseRef: ref, windowMs: 900_000 })).toBe(true);
    expect(terms.isReleaseDigest(ref)).toBe(true);
  });
  it("refuses anything else", () => {
    for (const bad of [
      null,
      undefined,
      "x",
      { releaseRef: ref.toUpperCase(), windowMs: 60_000 },
      { releaseRef: ref.slice(1), windowMs: 60_000 },
      { releaseRef: 1, windowMs: 60_000 },
      { releaseRef: ref, windowMs: 59_999 },
      { releaseRef: ref, windowMs: 900_001 },
      { releaseRef: ref, windowMs: 60_000.5 },
      { releaseRef: ref, windowMs: "60000" },
      { releaseRef: ref },
    ]) {
      expect(terms.isReleaseRow(bad), JSON.stringify(bad)).toBe(false);
    }
    expect(terms.isReleaseDigest(`${ref}\n`)).toBe(false);
  });
});
