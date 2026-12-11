// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import {
  approvalRetentionMs,
  MAX_RETENTION_DAYS,
  MIN_RETENTION_DAYS,
  parseRetentionDays,
} from "../../src/config/retention";
import { MAX_REUSE_SECONDS } from "../../src/user/grants";

const DAY_MS = 86_400_000;
const REFUSED = "papers-please: registry_mismatch";

describe("config/retention", () => {
  it("a valid APPROVAL_RETENTION_DAYS gives that many days in milliseconds", () => {
    expect(approvalRetentionMs({ APPROVAL_RETENTION_DAYS: "90" })).toBe(90 * DAY_MS);
    expect(approvalRetentionMs({ APPROVAL_RETENTION_DAYS: "2" })).toBe(2 * DAY_MS);
    expect(approvalRetentionMs({ APPROVAL_RETENTION_DAYS: "3650" })).toBe(3650 * DAY_MS);
  });

  it("the floor is the longest reusable grant plus one day, i.e. 2 days; the ceiling is 3650 days", () => {
    expect(MIN_RETENTION_DAYS).toBe(Math.ceil((MAX_REUSE_SECONDS * 1000 + DAY_MS) / DAY_MS));
    expect(MIN_RETENTION_DAYS).toBe(2);
    expect(MAX_RETENTION_DAYS).toBe(3650);
  });

  it("a missing value refuses", () => {
    expect(() => approvalRetentionMs({} as { APPROVAL_RETENTION_DAYS: string })).toThrow(REFUSED);
    expect(() => approvalRetentionMs({ APPROVAL_RETENTION_DAYS: undefined as unknown as string })).toThrow(REFUSED);
  });

  it("a malformed value refuses (sign, spaces, exponent, fraction, hex, empty, non-ASCII digits, non-string)", () => {
    for (const v of ["", "+90", "-90", " 90", "90 ", "9 0", "9e1", "1e3", "90.0", "90.", "0x5a", "abc", "٩٠", "90\n", "NaN", "Infinity"]) {
      expect(() => approvalRetentionMs({ APPROVAL_RETENTION_DAYS: v }), JSON.stringify(v)).toThrow(REFUSED);
    }
    for (const v of [90, null, true, ["90"]]) {
      expect(() => approvalRetentionMs({ APPROVAL_RETENTION_DAYS: v as unknown as string }), String(v)).toThrow(REFUSED);
    }
  });

  it("a value below 2 days refuses", () => {
    for (const v of ["0", "1", "00", "01"]) {
      expect(() => approvalRetentionMs({ APPROVAL_RETENTION_DAYS: v }), v).toThrow(REFUSED);
    }
  });

  it("a value above 3650 days refuses, however many digits", () => {
    for (const v of ["3651", "99999", "9".repeat(400)]) {
      expect(() => approvalRetentionMs({ APPROVAL_RETENTION_DAYS: v }), v.slice(0, 10)).toThrow(REFUSED);
    }
  });

  it("leading zeros refuse, as in the pre-deploy config test", () => {
    for (const v of ["010", "0090", "090", "03650"]) {
      expect(() => approvalRetentionMs({ APPROVAL_RETENTION_DAYS: v }), v).toThrow(REFUSED);
      expect(parseRetentionDays(v), v).toBeNull();
    }
  });

  it("parseRetentionDays returns null for anything invalid and the day count otherwise", () => {
    expect(parseRetentionDays("30")).toBe(30);
    expect(parseRetentionDays("1")).toBeNull();
    expect(parseRetentionDays("x")).toBeNull();
    expect(parseRetentionDays(undefined)).toBeNull();
  });

  it("the result is memoised on the raw string, and a later env with another value is re-read", () => {
    const a = { APPROVAL_RETENTION_DAYS: "30" };
    expect(approvalRetentionMs(a)).toBe(30 * DAY_MS);
    expect(approvalRetentionMs({ APPROVAL_RETENTION_DAYS: "31" })).toBe(31 * DAY_MS);
    expect(() => approvalRetentionMs({ APPROVAL_RETENTION_DAYS: "1" })).toThrow(REFUSED);
    expect(approvalRetentionMs(a)).toBe(30 * DAY_MS);
  });
});
