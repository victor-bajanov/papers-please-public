// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { parseStoredSpec } from "../../src/standing/spec";
import { formatterCacheSize, isZoneName, localPartsAt, localToUtc, pickerBounds } from "../../src/standing/time";

const MIN = 60_000;
const DAY = 86_400_000;

describe("localToUtc", () => {
  it("converts an ordinary local time with the zone's offset", () => {
    expect(localToUtc("2026-12-09T01:00", "Australia/Sydney")).toEqual({ ok: true, ms: Date.parse("2026-12-08T14:00:00Z") });
    expect(localToUtc("2026-07-01T09:30", "America/New_York")).toEqual({ ok: true, ms: Date.parse("2026-07-01T13:30:00Z") });
    expect(localToUtc("2026-07-01T09:30:15", "UTC")).toEqual({ ok: true, ms: Date.parse("2026-07-01T09:30:15Z") });
    // either side of each change is an ordinary time
    expect(localToUtc("2026-03-08T01:59", "America/New_York")).toEqual({ ok: true, ms: Date.parse("2026-03-08T06:59:00Z") });
    expect(localToUtc("2026-03-08T03:00", "America/New_York")).toEqual({ ok: true, ms: Date.parse("2026-03-08T07:00:00Z") });
    expect(localToUtc("2026-11-01T02:00", "America/New_York")).toEqual({ ok: true, ms: Date.parse("2026-11-01T07:00:00Z") });
    expect(localToUtc("2026-04-05T03:00", "Australia/Sydney")).toEqual({ ok: true, ms: Date.parse("2026-04-04T17:00:00Z") });
  });

  it("a local time in the spring-forward gap is refused", () => {
    expect(localToUtc("2026-03-08T02:00", "America/New_York")).toEqual({ ok: false, reason: "gap" });
    expect(localToUtc("2026-03-08T02:30", "America/New_York")).toEqual({ ok: false, reason: "gap" });
    expect(localToUtc("2026-03-08T02:59", "America/New_York")).toEqual({ ok: false, reason: "gap" });
    expect(localToUtc("2026-10-04T02:00", "Australia/Sydney")).toEqual({ ok: false, reason: "gap" });
    expect(localToUtc("2026-10-04T02:45", "Australia/Sydney")).toEqual({ ok: false, reason: "gap" });
  });

  it("a local time in the repeated fall-back hour is refused", () => {
    expect(localToUtc("2026-11-01T01:00", "America/New_York")).toEqual({ ok: false, reason: "repeated" });
    expect(localToUtc("2026-11-01T01:30", "America/New_York")).toEqual({ ok: false, reason: "repeated" });
    expect(localToUtc("2026-11-01T01:59", "America/New_York")).toEqual({ ok: false, reason: "repeated" });
    expect(localToUtc("2026-04-05T02:00", "Australia/Sydney")).toEqual({ ok: false, reason: "repeated" });
    expect(localToUtc("2026-04-05T02:30", "Australia/Sydney")).toEqual({ ok: false, reason: "repeated" });
  });

  it("malformed local values are refused", () => {
    for (const v of [
      "",
      "2026-12-09",
      "2026-12-09 01:00",
      "2026-12-09T1:00",
      "2026-12-09T01:00Z",
      "2026-12-09T01:00+10:00",
      "2026-12-09T01:00:00.000",
      "2026-02-30T01:00",
      "2026-13-01T01:00",
      "2026-00-01T01:00",
      "2026-12-00T01:00",
      "2026-12-09T24:00",
      "2026-12-09T23:60",
      "2026-12-09T23:59:60",
      "1969-12-31T23:59",
      "+02026-12-09T01:00",
      "２０２６-12-09T01:00",
      " 2026-12-09T01:00",
      "2026-12-09T01:00\n",
      null,
      undefined,
      1765242000000,
      {},
      ["2026-12-09T01:00"],
    ]) {
      expect(localToUtc(v as unknown as string, "UTC"), String(v)).toEqual({ ok: false, reason: "malformed" });
    }
  });

  it("an unknown or non-IANA zone is refused", () => {
    for (const tz of ["Mars/Olympus", "", "+10", "-0330", "+10:00", "utc", "australia/sydney", "X".repeat(65), null, 10]) {
      expect(localToUtc("2026-12-09T01:00", tz as unknown as string), String(tz)).toEqual({ ok: false, reason: "zone" });
    }
  });

  it("keeps links and aliases as posted (SA-R24)", () => {
    expect(isZoneName("Asia/Calcutta")).toBe(true);
    expect(isZoneName("Europe/Kiev")).toBe(true);
    expect(isZoneName("UTC")).toBe(true);
    expect(isZoneName("Australia/Sydney")).toBe(true);
    expect(isZoneName("Etc/GMT+10")).toBe(true);
    expect(localToUtc("2026-07-01T12:00", "Asia/Calcutta")).toEqual({ ok: true, ms: Date.parse("2026-07-01T06:30:00Z") });
  });

  it("checks leap days", () => {
    expect(localToUtc("2028-02-29T12:00", "UTC")).toEqual({ ok: true, ms: Date.parse("2028-02-29T12:00:00Z") });
    expect(localToUtc("2026-02-29T12:00", "UTC")).toEqual({ ok: false, reason: "malformed" });
  });
});

describe("localPartsAt", () => {
  it("reuses one wall-clock formatter per zone across calls", () => {
    const Original = Intl.DateTimeFormat;
    let wallClock = 0;
    Intl.DateTimeFormat = new Proxy(Original, {
      construct(target, args: ConstructorParameters<typeof Intl.DateTimeFormat>) {
        if (args[1]?.hourCycle === "h23") wallClock++;
        return Reflect.construct(target, args) as object;
      },
    });
    try {
      const at = Date.parse("2026-07-01T00:00:00Z");
      const first = localPartsAt(at, "Pacific/Chatham");
      expect(first).not.toBeNull();
      for (let i = 1; i <= 3; i++) expect(localPartsAt(at + i * MIN, "Pacific/Chatham")).toEqual({ ...first, minute: first!.minute + i });
      expect(wallClock).toBeLessThanOrEqual(1);
    } finally {
      Intl.DateTimeFormat = Original;
    }
  });

  it("keeps at most 64 formatters however many spellings isZoneName accepts (Mythos review should-fix 1)", () => {
    // isZoneName accepts case variants of a link name (`us/pacific`, `uS/pAcIfIc`): each would be a separate key
    const letters = "uspacific";
    const spellings: string[] = [];
    for (let mask = 0; spellings.length < 100 && mask < 1 << letters.length; mask++) {
      const v = [...letters].map((c, i) => ((mask >> i) & 1 ? c.toUpperCase() : c)).join("");
      const tz = `${v.slice(0, 2)}/${v.slice(2)}`;
      if (isZoneName(tz)) spellings.push(tz);
    }
    expect(spellings.length).toBe(100);
    const at = Date.parse("2026-07-01T00:00:00Z");
    for (const tz of spellings) expect(localPartsAt(at, tz)).not.toBeNull();
    expect(formatterCacheSize()).toBeGreaterThan(0);
    expect(formatterCacheSize()).toBeLessThanOrEqual(64);
  });

  it("gives the wall clock and weekday in the zone", () => {
    expect(localPartsAt(Date.parse("2026-11-01T06:30:00Z"), "America/New_York")).toEqual({
      year: 2026,
      month: 11,
      day: 1,
      hour: 1,
      minute: 30,
      second: 0,
      weekday: "Sun",
    });
  });

  it("is null for an unknown zone or a bad instant", () => {
    expect(localPartsAt(0, "Mars/Olympus")).toBeNull();
    expect(localPartsAt(Number.NaN, "UTC")).toBeNull();
    expect(localPartsAt(Number.POSITIVE_INFINITY, "UTC")).toBeNull();
    expect(localPartsAt("0" as unknown as number, "UTC")).toBeNull();
  });
});

describe("pickerBounds", () => {
  it("pickerBounds come from now and maxDays", () => {
    const now = Date.parse("2026-12-08T10:00:30.500Z");
    const b = pickerBounds(now, 7, "Australia/Sydney");
    // min: now, to the minute, on the wall clock of the zone (AEDT, +11)
    expect(b).toEqual({
      min: "2026-12-08T21:00",
      max: "2026-12-15T20:59",
      minMs: Date.parse("2026-12-08T10:00:00Z"),
      maxMs: Date.parse("2026-12-15T09:59:00Z"),
    });
    // the max is the last whole minute strictly before now + maxDays
    expect(b!.maxMs).toBeLessThan(now + 7 * DAY);
    expect(b!.maxMs + MIN).toBeGreaterThanOrEqual(now + 7 * DAY - MIN);
    const u = pickerBounds(Date.parse("2026-12-08T10:00:00Z"), 1, "UTC");
    expect(u).toEqual({
      min: "2026-12-08T10:00",
      max: "2026-12-09T09:59",
      minMs: Date.parse("2026-12-08T10:00:00Z"),
      maxMs: Date.parse("2026-12-09T09:59:00Z"),
    });
  });

  it("each bound converts back through localToUtc, across a DST change", () => {
    // now in AEST; max after the October change, in AEDT
    const now = Date.parse("2026-09-30T00:00:00Z");
    const b = pickerBounds(now, 10, "Australia/Sydney")!;
    expect(b.min).toBe("2026-09-30T10:00");
    expect(b.max).toBe("2026-10-10T10:59");
    expect(localToUtc(b.min, "Australia/Sydney")).toEqual({ ok: true, ms: b.minMs });
    expect(localToUtc(b.max, "Australia/Sydney")).toEqual({ ok: true, ms: b.maxMs });
  });

  it("is null (fail closed) for bad input", () => {
    const now = Date.parse("2026-12-08T10:00:00Z");
    expect(pickerBounds(now, 0, "UTC")).toBeNull();
    expect(pickerBounds(now, 91, "UTC")).toBeNull();
    expect(pickerBounds(now, 1.5, "UTC")).toBeNull();
    expect(pickerBounds(now, Number.NaN, "UTC")).toBeNull();
    expect(pickerBounds(Number.NaN, 7, "UTC")).toBeNull();
    expect(pickerBounds(-1, 7, "UTC")).toBeNull();
    expect(pickerBounds(now, 7, "Mars/Olympus")).toBeNull();
    expect(pickerBounds(now, 7, "+10")).toBeNull();
  });
});

describe("fix round 1", () => {
  it("a year past 9998 is malformed (finding 6)", () => {
    expect(localToUtc("9999-12-31T23:59", "UTC")).toEqual({ ok: false, reason: "malformed" });
    expect(localToUtc("9999-01-01T00:00", "Australia/Sydney")).toEqual({ ok: false, reason: "malformed" });
    expect(localToUtc("9998-12-31T23:59", "UTC")).toEqual({ ok: true, ms: Date.UTC(9998, 11, 31, 23, 59) });
  });

  it("zones with 30- and 45-minute shifts: Australia/Lord_Howe and Pacific/Chatham (finding 9)", () => {
    // Lord Howe: 2026-10-04 02:00 +10:30 → 02:30 +11 (a 30-minute gap); 2026-04-05 02:00 +11 → 01:30 +10:30
    expect(localToUtc("2026-10-04T01:59", "Australia/Lord_Howe")).toEqual({ ok: true, ms: Date.parse("2026-10-03T15:29:00Z") });
    expect(localToUtc("2026-10-04T02:00", "Australia/Lord_Howe")).toEqual({ ok: false, reason: "gap" });
    expect(localToUtc("2026-10-04T02:29", "Australia/Lord_Howe")).toEqual({ ok: false, reason: "gap" });
    expect(localToUtc("2026-10-04T02:30", "Australia/Lord_Howe")).toEqual({ ok: true, ms: Date.parse("2026-10-03T15:30:00Z") });
    expect(localToUtc("2026-04-05T01:29", "Australia/Lord_Howe")).toEqual({ ok: true, ms: Date.parse("2026-04-04T14:29:00Z") });
    expect(localToUtc("2026-04-05T01:30", "Australia/Lord_Howe")).toEqual({ ok: false, reason: "repeated" });
    expect(localToUtc("2026-04-05T01:59", "Australia/Lord_Howe")).toEqual({ ok: false, reason: "repeated" });
    expect(localToUtc("2026-04-05T02:00", "Australia/Lord_Howe")).toEqual({ ok: true, ms: Date.parse("2026-04-04T15:30:00Z") });
    // Chatham: 2026-09-27 02:45 +12:45 → 03:45 +13:45; 2026-04-05 03:45 +13:45 → 02:45 +12:45
    expect(localToUtc("2026-09-27T02:44", "Pacific/Chatham")).toEqual({ ok: true, ms: Date.parse("2026-09-26T13:59:00Z") });
    expect(localToUtc("2026-09-27T02:45", "Pacific/Chatham")).toEqual({ ok: false, reason: "gap" });
    expect(localToUtc("2026-09-27T03:44", "Pacific/Chatham")).toEqual({ ok: false, reason: "gap" });
    expect(localToUtc("2026-09-27T03:45", "Pacific/Chatham")).toEqual({ ok: true, ms: Date.parse("2026-09-26T14:00:00Z") });
    expect(localToUtc("2026-04-05T02:45", "Pacific/Chatham")).toEqual({ ok: false, reason: "repeated" });
    expect(localToUtc("2026-04-05T03:44", "Pacific/Chatham")).toEqual({ ok: false, reason: "repeated" });
    expect(localToUtc("2026-04-05T03:45", "Pacific/Chatham")).toEqual({ ok: true, ms: Date.parse("2026-04-04T15:00:00Z") });
  });

  it("parseStoredSpec accepts a window tz exactly when isZoneName does (finding 8)", () => {
    const zones = [
      "UTC",
      "Etc/UTC",
      "Etc/GMT+10",
      "Australia/Sydney",
      "Australia/Lord_Howe",
      "Pacific/Chatham",
      "Pacific/Apia",
      "America/New_York",
      "America/Argentina/Buenos_Aires",
      "Asia/Calcutta",
      "Asia/Kolkata",
      "Europe/Kiev",
      "Europe/Kyiv",
      "utc",
      "australia/sydney",
      "AUSTRALIA/SYDNEY",
      "Mars/Olympus",
      "+10",
      "-0330",
      "+10:00",
      "GMT+10",
      "10",
      "",
      " UTC",
      "UTC ",
      "Australia/Sydney/",
      "X".repeat(65),
    ];
    const accepted = (tz: string): boolean => {
      try {
        parseStoredSpec({
          kind: "configured",
          matcher: {
            callerKind: "device",
            deviceId: "ppd_" + "A".repeat(43),
            cwd: { eq: "/r" },
            program: { eq: "/p" },
            requestLine: { eq: "p" },
            env: [{ name: "A_TOKEN", ref: "a", field: "password" }],
            passEnv: [],
            conditions: [],
          },
          life: { days: 1 },
          limits: { usesPerHour: 1, notify: "push", window: { start: "09:00", end: "17:00", tz } },
        });
        return true;
      } catch {
        return false;
      }
    };
    expect(accepted("UTC")).toBe(true);
    for (const tz of zones) expect(accepted(tz), tz).toBe(isZoneName(tz));
  });
});
