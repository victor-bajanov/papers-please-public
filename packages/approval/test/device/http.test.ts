// SPDX-License-Identifier: BUSL-1.1
/**
 * P4B-10: the device API's answers (PROTOCOL §13.9; plan D15, D48). Every
 * HTTP-level error body is exactly §13.9's, built from constants, and every
 * answer is JSON that no cache stores.
 */
import { DEVICE_HTTP_ERRORS } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { deviceJson, hintSeconds, waitSeconds, httpError, rateLimited, rfc3339, SIGNATURE_HEADER_MAX, unauthorized, unavailable } from "../../src/device/http";

async function parts(res: Response): Promise<{ status: number; body: unknown; headers: Record<string, string> }> {
  return { status: res.status, body: await res.json(), headers: Object.fromEntries(res.headers) };
}

function expectDeviceHeaders(headers: Record<string, string>): void {
  expect(headers["content-type"]).toBe("application/json");
  expect(headers["cache-control"]).toBe("no-store");
  expect(headers["x-content-type-options"]).toBe("nosniff");
}

describe("device API answers (PROTOCOL 13.9)", () => {
  it("each plain HTTP error has its status and exactly the body { error }", async () => {
    const cases = [
      ["invalid_request", 400],
      ["revoked", 403],
      ["not_found", 404],
      ["method_not_allowed", 405],
      ["too_large", 413],
    ] as const;
    for (const [error, status] of cases) {
      const p = await parts(httpError(error));
      expect(p.status).toBe(status);
      expect(p.status).toBe(DEVICE_HTTP_ERRORS[error]);
      expect(p.body).toEqual({ error });
      expectDeviceHeaders(p.headers);
    }
  });

  it("a 405 names POST as the only allowed method", () => {
    expect(httpError("method_not_allowed").headers.get("allow")).toBe("POST");
    expect(httpError("not_found").headers.get("allow")).toBeNull();
  });

  it("a 401 carries exactly { error: unauthorized, reason } for each of the three reasons", async () => {
    for (const reason of ["unknown_device", "stale", "invalid_signature"] as const) {
      const p = await parts(unauthorized(reason));
      expect(p.status).toBe(401);
      expect(p.body).toEqual({ error: "unauthorized", reason });
      expectDeviceHeaders(p.headers);
    }
  });

  it("a 429 carries retryAfterSeconds 60 and a Retry-After header", async () => {
    const p = await parts(rateLimited());
    expect(p.status).toBe(429);
    expect(p.body).toEqual({ error: "rate_limited", retryAfterSeconds: 60 });
    expect(p.headers["retry-after"]).toBe("60");
    expectDeviceHeaders(p.headers);
  });

  it("unavailable is a 503 with an integer hint from 1 to 60", async () => {
    const p = await parts(unavailable());
    expect(p.status).toBe(503);
    expect(p.body).toEqual({ error: "unavailable", retryAfterSeconds: 30 });
    expectDeviceHeaders(p.headers);
    expect(await unavailable(600).json()).toEqual({ error: "unavailable", retryAfterSeconds: 60 });
  });

  it("a 200 answer is the payload as JSON with the same headers", async () => {
    const p = await parts(deviceJson({ status: "pending" }));
    expect(p.status).toBe(200);
    expect(p.body).toEqual({ status: "pending" });
    expectDeviceHeaders(p.headers);
  });

  it("hintSeconds gives an integer from 1 to 60, or null for anything that is not a finite number", () => {
    expect(hintSeconds(5)).toBe(5);
    expect(hintSeconds(0)).toBe(1);
    expect(hintSeconds(-3)).toBe(1);
    expect(hintSeconds(1.2)).toBe(2);
    expect(hintSeconds(300)).toBe(60);
    expect(hintSeconds(60)).toBe(60);
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, "5", null, undefined, {}]) expect(hintSeconds(bad)).toBeNull();
  });

  it("waitSeconds gives an integer from 1 to 86400 (a day), or null for anything that is not a finite number", () => {
    expect(waitSeconds(5)).toBe(5);
    expect(waitSeconds(0)).toBe(1);
    expect(waitSeconds(-3)).toBe(1);
    expect(waitSeconds(154.2)).toBe(155);
    expect(waitSeconds(600)).toBe(600);
    expect(waitSeconds(86_400)).toBe(86_400);
    expect(waitSeconds(200_000)).toBe(86_400);
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, "5", null, undefined, {}]) expect(waitSeconds(bad)).toBeNull();
  });

  it("rfc3339 writes milliseconds as an RFC 3339 UTC time, or null for a value that is not a time", () => {
    expect(rfc3339(Date.UTC(2026, 10, 24, 9, 10, 0))).toBe("2026-11-24T09:10:00.000Z");
    for (const bad of [Number.NaN, 1e300, "0", null, -1.5]) expect(rfc3339(bad)).toBeNull();
  });

  it("no builder accepts request text: every error body is one of the fixed bodies", async () => {
    const bodies = new Set<string>();
    for (const e of ["invalid_request", "revoked", "not_found", "method_not_allowed", "too_large"] as const) bodies.add(await httpError(e).text());
    for (const r of ["unknown_device", "stale", "invalid_signature"] as const) bodies.add(await unauthorized(r).text());
    bodies.add(await rateLimited().text());
    bodies.add(await unavailable().text());
    expect(bodies.size).toBe(10);
    for (const b of bodies) expect(b.length).toBeLessThan(80);
  });
});

describe("the D48 signature header cap (S13-c)", () => {
  it("has one owner in the approvals package: device/http's SIGNATURE_HEADER_MAX, 4096", () => {
    expect(SIGNATURE_HEADER_MAX).toBe(4096);
  });
});
