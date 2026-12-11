// SPDX-License-Identifier: BUSL-1.1
/**
 * The daily `window` control of a standing approval (plan §3.5, Card B2).
 *
 * `inWindow(window: StandingWindow, nowMs: number): WindowCheck`
 *
 * - In: a `StandingWindow` from a parsed spec (`start`/`end` `HH:MM`,
 *   `start` ≠ `end`, optional `days` in Mon..Sun, `tz` an IANA zone) and the
 *   server clock `nowMs` (never a time from the request).
 * - Out: `{ inside, local, weekday, tz }`: whether `nowMs` is inside, and the
 *   wall-clock time (`YYYY-MM-DDTHH:MM`), weekday and zone it evaluated (for
 *   the `standing.limited` line). For an unknown zone, a malformed window or
 *   a bad clock: `{ inside: false, local: null, weekday: null, tz: null }`
 *   (SA1). Never throws.
 *
 * Rules: compared on the wall clock of `tz` at minute resolution; `start`
 * inclusive, `end` exclusive. When `end` < `start` the window wraps past
 * midnight, and `days` are the days of the window's **start**: a Friday
 * 22:00–02:00 window is open Friday from 22:00 and Saturday until 02:00.
 * The start day is the previous **local** day, read from the zone (a day the
 * zone skipped, as Apia's 2011-12-30, never counts). On
 * a DST change night the window keeps its wall-clock bounds (so its real
 * length changes); a start inside the spring-forward gap opens at the first
 * wall time after it.
 */
import { HHMM, WEEKDAYS, type StandingWindow, type Weekday } from "./spec";
import { isZoneName, localPartsAt, localValue, type LocalParts } from "./time";

export interface WindowCheck {
  readonly inside: boolean;
  /** The wall-clock time evaluated, `YYYY-MM-DDTHH:MM` in `tz`; null when nothing was evaluated. */
  readonly local: string | null;
  readonly weekday: Weekday | null;
  readonly tz: string | null;
}

const NOTHING: WindowCheck = Object.freeze({ inside: false, local: null, weekday: null, tz: null });

function minutes(hhmm: unknown): number | null {
  if (typeof hhmm !== "string" || !HHMM.test(hhmm)) return null;
  return Number(hhmm.slice(0, 2)) * 60 + Number(hhmm.slice(3, 5));
}

/** The window's days as a set, or null when malformed; absent: every day. */
function daySet(v: unknown): ReadonlySet<Weekday> | null {
  if (v === undefined) return new Set(WEEKDAYS);
  if (!Array.isArray(v)) return null;
  const a = Array.from(v as unknown[]);
  if (a.length < 1 || a.length > WEEKDAYS.length) return null;
  const set = new Set<Weekday>();
  for (const d of a) {
    if (typeof d !== "string" || !(WEEKDAYS as readonly string[]).includes(d) || set.has(d as Weekday)) return null;
    set.add(d as Weekday);
  }
  return set;
}

/**
 * The weekday of the local day before the one `nowMs` falls in, read from the
 * zone (not weekday arithmetic: a zone may skip a whole day, as Pacific/Apia
 * skipped Friday 2011-12-30). Steps back from the local midnight until the
 * local date changes. Null when it cannot be read.
 */
function previousLocalWeekday(nowMs: number, p: LocalParts, tz: string): Weekday | null {
  let ms = nowMs - ((p.hour * 60 + p.minute) * 60 + p.second) * 1000 - 1000;
  for (let i = 0; i < 48 && ms >= 0; i++) {
    const q = localPartsAt(ms, tz);
    if (q === null) return null;
    if (q.year !== p.year || q.month !== p.month || q.day !== p.day) return q.weekday;
    ms -= 3_600_000;
  }
  return null;
}

/** Whether `nowMs` is inside `window` on the wall clock of its zone. Never throws; anything off is outside. */
export function inWindow(window: StandingWindow, nowMs: number): WindowCheck {
  try {
    if (window === null || typeof window !== "object") return NOTHING;
    const { start, end, days, tz } = window as { start: unknown; end: unknown; days?: unknown; tz: unknown };
    const s = minutes(start);
    const e = minutes(end);
    const set = daySet(days);
    if (s === null || e === null || s === e || set === null || !isZoneName(tz)) return NOTHING;
    const p = localPartsAt(nowMs, tz);
    if (p === null) return NOTHING;
    const t = p.hour * 60 + p.minute;
    const today = p.weekday;
    let inside: boolean;
    if (s < e) inside = set.has(today) && t >= s && t < e;
    else if (t >= s) inside = set.has(today);
    else if (t < e) {
      const yesterday = previousLocalWeekday(nowMs, p, tz);
      inside = yesterday !== null && set.has(yesterday);
    } else inside = false;
    return Object.freeze({ inside, local: localValue(p), weekday: today, tz });
  } catch {
    return NOTHING;
  }
}
