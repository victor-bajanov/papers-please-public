// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import type { StandingWindow } from "../../src/standing/spec";
import { inWindow } from "../../src/standing/window";

const at = (iso: string): number => Date.parse(iso);

function inside(w: StandingWindow, iso: string): boolean {
  return inWindow(w, at(iso)).inside;
}

describe("inWindow", () => {
  it("window: inside, outside, wrapping past midnight, `days` taken from the start day, both DST changes in `Australia/Sydney` and `America/New_York`, an unknown zone never matches", () => {
    // inside / outside, end exclusive, start inclusive
    const office: StandingWindow = { start: "09:00", end: "17:00", tz: "UTC" };
    expect(inside(office, "2026-12-08T08:59:59Z")).toBe(false);
    expect(inside(office, "2026-12-08T09:00:00Z")).toBe(true);
    expect(inside(office, "2026-12-08T16:59:59Z")).toBe(true);
    expect(inside(office, "2026-12-08T17:00:00Z")).toBe(false);

    // wrapping past midnight
    const night: StandingWindow = { start: "22:00", end: "02:00", tz: "UTC" };
    expect(inside(night, "2026-12-08T21:59:00Z")).toBe(false);
    expect(inside(night, "2026-12-08T22:00:00Z")).toBe(true);
    expect(inside(night, "2026-12-08T23:59:00Z")).toBe(true);
    expect(inside(night, "2026-12-09T00:00:00Z")).toBe(true);
    expect(inside(night, "2026-12-09T01:59:00Z")).toBe(true);
    expect(inside(night, "2026-12-09T02:00:00Z")).toBe(false);
    expect(inside(night, "2026-12-09T12:00:00Z")).toBe(false);

    // days are the start's days: a Friday 22:00–02:00 window runs into Saturday morning, and no other
    // (2026-12-11 is a Friday)
    const friNight: StandingWindow = { start: "22:00", end: "02:00", days: ["Fri"], tz: "UTC" };
    expect(inside(friNight, "2026-12-11T22:30:00Z")).toBe(true); // Fri evening
    expect(inside(friNight, "2026-12-12T01:30:00Z")).toBe(true); // Sat morning, started Fri
    expect(inside(friNight, "2026-12-12T22:30:00Z")).toBe(false); // Sat evening
    expect(inside(friNight, "2026-12-11T01:30:00Z")).toBe(false); // Fri morning, started Thu
    expect(inside(friNight, "2026-12-13T01:30:00Z")).toBe(false); // Sun morning, started Sat
    // the week wraps: a Sunday-night window runs into Monday
    const sunNight: StandingWindow = { start: "23:00", end: "01:00", days: ["Sun"], tz: "UTC" };
    expect(inside(sunNight, "2026-12-14T00:30:00Z")).toBe(true); // Mon 00:30
    expect(inside(sunNight, "2026-12-15T00:30:00Z")).toBe(false); // Tue 00:30
    // a non-wrapping window with days
    const weekdays: StandingWindow = { start: "09:00", end: "17:00", days: ["Mon", "Tue", "Wed", "Thu", "Fri"], tz: "UTC" };
    expect(inside(weekdays, "2026-12-11T10:00:00Z")).toBe(true); // Fri
    expect(inside(weekdays, "2026-12-12T10:00:00Z")).toBe(false); // Sat

    // days in the zone, not in UTC: 08:00 Mon in Sydney is Sunday 21:00 UTC
    const sydMon: StandingWindow = { start: "07:00", end: "09:00", days: ["Mon"], tz: "Australia/Sydney" };
    expect(inside(sydMon, "2026-12-13T21:00:00Z")).toBe(true);

    // America/New_York, spring forward (2026-03-08 02:00 EST → 03:00 EDT): wall-clock length
    const ny: StandingWindow = { start: "01:00", end: "04:00", tz: "America/New_York" };
    expect(inside(ny, "2026-03-08T05:59:00Z")).toBe(false); // 00:59 EST
    expect(inside(ny, "2026-03-08T06:00:00Z")).toBe(true); // 01:00 EST
    expect(inside(ny, "2026-03-08T07:30:00Z")).toBe(true); // 03:30 EDT
    expect(inside(ny, "2026-03-08T08:00:00Z")).toBe(false); // 04:00 EDT: two real hours after 01:00
    // a start in the gap opens at the first wall time after it
    const nyGap: StandingWindow = { start: "02:30", end: "05:00", tz: "America/New_York" };
    expect(inside(nyGap, "2026-03-08T06:59:00Z")).toBe(false); // 01:59 EST
    expect(inside(nyGap, "2026-03-08T07:00:00Z")).toBe(true); // 03:00 EDT
    // fall back (2026-11-01 02:00 EDT → 01:00 EST): four real hours
    expect(inside(ny, "2026-11-01T05:00:00Z")).toBe(true); // 01:00 EDT
    expect(inside(ny, "2026-11-01T06:30:00Z")).toBe(true); // 01:30 EST, the repeat
    expect(inside(ny, "2026-11-01T08:59:00Z")).toBe(true); // 03:59 EST
    expect(inside(ny, "2026-11-01T09:00:00Z")).toBe(false); // 04:00 EST

    // Australia/Sydney, fall back (2026-04-05 03:00 AEDT → 02:00 AEST), on a Sunday-only window
    const syd: StandingWindow = { start: "02:00", end: "04:00", days: ["Sun"], tz: "Australia/Sydney" };
    expect(inside(syd, "2026-04-04T14:59:00Z")).toBe(false); // 01:59 AEDT
    expect(inside(syd, "2026-04-04T15:30:00Z")).toBe(true); // 02:30 AEDT
    expect(inside(syd, "2026-04-04T16:30:00Z")).toBe(true); // 02:30 AEST, the repeat
    expect(inside(syd, "2026-04-04T17:59:00Z")).toBe(true); // 03:59 AEST
    expect(inside(syd, "2026-04-04T18:00:00Z")).toBe(false); // 04:00 AEST
    // spring forward (2026-10-04 02:00 AEST → 03:00 AEDT): 02:00–03:00 never happens
    expect(inside(syd, "2026-10-03T15:59:00Z")).toBe(false); // 01:59 AEST
    expect(inside(syd, "2026-10-03T16:00:00Z")).toBe(true); // 03:00 AEDT
    expect(inside(syd, "2026-10-03T16:59:00Z")).toBe(true); // 03:59 AEDT
    expect(inside(syd, "2026-10-03T17:00:00Z")).toBe(false); // 04:00 AEDT
    // the southern summer: an evening window across the zone's midnight, in AEDT
    const sydNight: StandingWindow = { start: "22:00", end: "06:00", days: ["Fri"], tz: "Australia/Sydney" };
    expect(inside(sydNight, "2026-12-11T12:00:00Z")).toBe(true); // Fri 23:00 AEDT
    expect(inside(sydNight, "2026-12-11T18:00:00Z")).toBe(true); // Sat 05:00 AEDT
    expect(inside(sydNight, "2026-12-11T19:00:00Z")).toBe(false); // Sat 06:00 AEDT

    // an unknown zone never matches, at any time
    for (const tz of ["Mars/Olympus", "+10", "utc", "", "X".repeat(65)]) {
      const w = { start: "00:00", end: "23:59", tz } as StandingWindow;
      expect(inWindow(w, at("2026-12-08T10:00:00Z"))).toEqual({ inside: false, local: null, weekday: null, tz: null });
    }
  });

  it("returns the local time and zone it evaluated (for the audit line)", () => {
    expect(inWindow({ start: "01:00", end: "04:00", tz: "America/New_York" }, at("2026-11-01T06:30:00Z"))).toEqual({
      inside: true,
      local: "2026-11-01T01:30",
      weekday: "Sun",
      tz: "America/New_York",
    });
    expect(inWindow({ start: "09:00", end: "17:00", days: ["Mon"], tz: "UTC" }, at("2026-12-08T10:00:00Z"))).toEqual({
      inside: false,
      local: "2026-12-08T10:00",
      weekday: "Tue",
      tz: "UTC",
    });
  });

  it("is false for a malformed window or clock (SA1)", () => {
    const now = at("2026-12-08T10:00:00Z");
    const bad: unknown[] = [
      null,
      undefined,
      "09:00-17:00",
      { start: "09:00", end: "09:00", tz: "UTC" },
      { start: "9:00", end: "17:00", tz: "UTC" },
      { start: "24:00", end: "17:00", tz: "UTC" },
      { start: "09:00", end: "17:60", tz: "UTC" },
      { start: 900, end: "17:00", tz: "UTC" },
      { start: "09:00", end: "17:00" },
      { start: "09:00", end: "17:00", tz: "UTC", days: [] },
      { start: "09:00", end: "17:00", tz: "UTC", days: ["Tue", "Tue"] },
      { start: "09:00", end: "17:00", tz: "UTC", days: ["tue"] },
      { start: "09:00", end: "17:00", tz: "UTC", days: "Tue" },
      { start: "09:00", end: "17:00", tz: "UTC", days: null },
    ];
    for (const w of bad) {
      expect(inWindow(w as StandingWindow, now).inside, JSON.stringify(w)).toBe(false);
    }
    const ok: StandingWindow = { start: "00:00", end: "23:59", tz: "UTC" };
    expect(inWindow(ok, now).inside).toBe(true);
    for (const n of [Number.NaN, Number.POSITIVE_INFINITY, -1, 1.5, "0"]) {
      expect(inWindow(ok, n as number).inside, String(n)).toBe(false);
    }
  });
});

describe("inWindow, fix round 1", () => {
  it("a wrapping window takes the start day from the previous local day, across a skipped day (Pacific/Apia, finding 5)", () => {
    // Precondition: the runtime knows Apia skipped Friday 2011-12-30 (Thu 23:59 -10 → Sat 00:00 +14).
    // If this fails, the runtime lacks the zone history and the assertions below prove nothing.
    expect(inWindow({ start: "00:00", end: "23:59", tz: "Pacific/Apia" }, at("2011-12-30T09:59:00Z")).local, "runtime lacks Apia 2011 history").toBe(
      "2011-12-29T23:59",
    );
    expect(inWindow({ start: "00:00", end: "23:59", tz: "Pacific/Apia" }, at("2011-12-30T10:00:00Z")).local, "runtime lacks Apia 2011 history").toBe(
      "2011-12-31T00:00",
    );
    const sat0100 = "2011-12-30T11:00:00Z"; // Sat 2011-12-31 01:00 +14
    // no Friday evening happened, so a Friday-night window is not open on Saturday morning
    expect(inside({ start: "22:00", end: "02:00", days: ["Fri"], tz: "Pacific/Apia" }, sat0100)).toBe(false);
    // Thursday evening was the previous local day: its window runs into Saturday morning
    expect(inside({ start: "22:00", end: "02:00", days: ["Thu"], tz: "Pacific/Apia" }, sat0100)).toBe(true);
    // and on Thursday evening itself
    expect(inside({ start: "22:00", end: "02:00", days: ["Thu"], tz: "Pacific/Apia" }, "2011-12-30T08:00:00Z")).toBe(true);
  });

  it("the previous local day is right across a fall-back night (start day kept)", () => {
    // New York 2026-11-01 (Sun) 01:30 EST, the repeat: the window started Saturday
    const satNight: StandingWindow = { start: "22:00", end: "03:00", days: ["Sat"], tz: "America/New_York" };
    expect(inside(satNight, "2026-11-01T06:30:00Z")).toBe(true);
    expect(inside(satNight, "2026-11-01T07:30:00Z")).toBe(true); // 02:30 EST
    const sunNight: StandingWindow = { start: "22:00", end: "03:00", days: ["Sun"], tz: "America/New_York" };
    expect(inside(sunNight, "2026-11-01T06:30:00Z")).toBe(false);
  });

  it("30- and 45-minute shifts: Australia/Lord_Howe and Pacific/Chatham (finding 9)", () => {
    // Lord Howe spring forward: 02:00 +10:30 → 02:30 +11; a window wholly in the gap never opens
    const gap: StandingWindow = { start: "02:00", end: "02:30", tz: "Australia/Lord_Howe" };
    expect(inside(gap, "2026-10-03T15:29:00Z")).toBe(false); // 01:59
    expect(inside(gap, "2026-10-03T15:30:00Z")).toBe(false); // 02:30
    const straddle: StandingWindow = { start: "02:15", end: "03:00", tz: "Australia/Lord_Howe" };
    expect(inside(straddle, "2026-10-03T15:30:00Z")).toBe(true); // 02:30 +11, first wall time after the start
    expect(inside(straddle, "2026-10-03T16:00:00Z")).toBe(false); // 03:00
    // Lord Howe fall back: 02:00 +11 → 01:30 +10:30; 01:30–02:00 happens twice
    const rep: StandingWindow = { start: "01:30", end: "02:00", tz: "Australia/Lord_Howe" };
    expect(inside(rep, "2026-04-04T14:30:00Z")).toBe(true); // 01:30 +11
    expect(inside(rep, "2026-04-04T15:00:00Z")).toBe(true); // 01:30 +10:30
    expect(inside(rep, "2026-04-04T15:30:00Z")).toBe(false); // 02:00 +10:30
    // Chatham spring forward: 02:45 +12:45 → 03:45 +13:45
    const ch: StandingWindow = { start: "03:00", end: "04:00", tz: "Pacific/Chatham" };
    expect(inside(ch, "2026-09-26T13:59:00Z")).toBe(false); // 02:44
    expect(inside(ch, "2026-09-26T14:00:00Z")).toBe(true); // 03:45
    expect(inside(ch, "2026-09-26T14:15:00Z")).toBe(false); // 04:00
    expect(inWindow(ch, at("2026-09-26T14:00:00Z"))).toEqual({ inside: true, local: "2026-09-27T03:45", weekday: "Sun", tz: "Pacific/Chatham" });
  });
});
