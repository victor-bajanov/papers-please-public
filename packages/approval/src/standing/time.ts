// SPDX-License-Identifier: BUSL-1.1
/**
 * Local wall-clock time in an IANA zone, for standing approvals (plan §3.5
 * "The three time controls", Card B2). Pure: every instant is an argument
 * (the server clock, `now`); nothing here reads a clock or a request.
 *
 * Exports (inputs → outputs):
 *
 * - `isZoneName(tz: unknown): boolean`: an IANA zone name as posted
 *   (SA-R24): a name `Intl.DateTimeFormat` resolves, spelt as the runtime
 *   spells it (case variants refused) or a link/alias it accepts; fixed
 *   offsets (`+10`, `-0330`) refused; at most 64 characters. `spec.ts`'s
 *   window validator uses this function. This module imports nothing (spec.ts
 *   imports it), so `MAX_DAYS` and `WEEKDAY_NAMES` stay local copies here.
 * - `localPartsAt(ms: number, tz: string): LocalParts | null`: the wall
 *   clock and weekday of instant `ms` in `tz`; `null` for an unknown zone
 *   or an instant that is not a safe integer ≥ 0.
 * - `localToUtc(local: string, tz: string): LocalToUtc`: the instant of a
 *   `<input type="datetime-local">` value (`YYYY-MM-DDTHH:MM`, optionally
 *   `:SS`) in `tz`, as `{ ok: true, ms }`, or `{ ok: false, reason }`:
 *   `malformed` (bad syntax or calendar date, year before 1970 or after 9998), `zone`
 *   (`isZoneName` false), `gap` (the time does not exist: the
 *   spring-forward gap) or `repeated` (it occurs twice: the fall-back
 *   hour). Never throws. Used server-side by F1 and G1 for `notBefore`.
 * - `pickerBounds(now: number, maxDays: number, tz: string): PickerBounds | null`:
 *   `min`/`max` for the `notBefore` picker, as `datetime-local` values in
 *   `tz` plus the instants they stand for: `min` is `now` to the minute
 *   (down), `max` is `min + maxDays` days less one minute. `null` (fail
 *   closed) for a bad `now`, a `maxDays` outside 1..90 or an unknown zone.
 *   The bounds are a convenience; the server validates the posted value
 *   again (`validateSpec`).
 */

/** The wall clock of one instant in one zone. */
export interface LocalParts {
  readonly year: number;
  /** 1..12 */
  readonly month: number;
  /** 1..31 */
  readonly day: number;
  /** 0..23 */
  readonly hour: number;
  readonly minute: number;
  readonly second: number;
  readonly weekday: "Mon" | "Tue" | "Wed" | "Thu" | "Fri" | "Sat" | "Sun";
}

export type LocalToUtc = { readonly ok: true; readonly ms: number } | { readonly ok: false; readonly reason: "malformed" | "zone" | "gap" | "repeated" };

export interface PickerBounds {
  /** `datetime-local` value (`YYYY-MM-DDTHH:MM`) in the zone. */
  readonly min: string;
  readonly max: string;
  /** The instants `min` and `max` stand for (ms since the epoch). */
  readonly minMs: number;
  readonly maxMs: number;
}

const MINUTE_MS = 60_000;
const HOUR_MS = 3_600_000;
const DAY_MS = 86_400_000;
const MAX_DAYS = 90;
const TZ_MAX = 64;
/** A zone name: never an offset (no leading `+`, `-` or digit). As spec.ts. */
const TZ_NAME = /^[A-Za-z_][A-Za-z0-9_+\-/]*$/;
const LOCAL = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2})(?::([0-9]{2}))?$/;
const WEEKDAY_NAMES = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"] as const;

/**
 * Wall-clock formatters by zone string (a formatter is immutable and holds no
 * user data). `isZoneName` accepts case variants of link names (`us/pacific`,
 * `uS/pAcIfIc`), so an owner can post many distinct keys, and each formatter
 * holds about 31 KB of ICU memory: the map is cleared at a small cap.
 */
const FORMATTERS = new Map<string, Intl.DateTimeFormat>();
const FORMATTERS_MAX = 64;

function formatter(tz: string): Intl.DateTimeFormat {
  let f = FORMATTERS.get(tz);
  if (f === undefined) {
    f = newFormatter(tz);
    if (FORMATTERS.size >= FORMATTERS_MAX) FORMATTERS.clear();
    FORMATTERS.set(tz, f);
  }
  return f;
}

function newFormatter(tz: string): Intl.DateTimeFormat {
  return new Intl.DateTimeFormat("en-US", {
    timeZone: tz,
    hourCycle: "h23",
    weekday: "short",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

/** SA-R24: an IANA zone name as posted. Never throws. */
export function isZoneName(tz: unknown): tz is string {
  if (typeof tz !== "string" || tz.length === 0 || tz.length > TZ_MAX || !TZ_NAME.test(tz)) return false;
  let resolved: unknown;
  try {
    resolved = new Intl.DateTimeFormat("en-US", { timeZone: tz }).resolvedOptions().timeZone;
  } catch {
    return false;
  }
  if (typeof resolved !== "string") return false;
  return resolved === tz || resolved.toLowerCase() !== tz.toLowerCase();
}

/** A non-negative safe integer: an instant (ms since the epoch) or a count. */
export function isTime(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}

function partsWith(f: Intl.DateTimeFormat, ms: number): LocalParts | null {
  const got: Record<string, string> = Object.create(null) as Record<string, string>;
  for (const p of f.formatToParts(ms)) got[p.type] = p.value;
  const num = (k: string): number => (/^[0-9]{1,4}$/.test(got[k] ?? "") ? Number(got[k]) : Number.NaN);
  const year = num("year");
  const month = num("month");
  const day = num("day");
  const hour = num("hour");
  const minute = num("minute");
  const second = num("second");
  const weekday = WEEKDAY_NAMES.find((w) => w === got.weekday);
  if (weekday === undefined || ![year, month, day, hour, minute, second].every(Number.isInteger)) return null;
  if (hour > 23 || minute > 59 || second > 59) return null;
  return { year, month, day, hour, minute, second, weekday };
}

/** The wall clock of `ms` in `tz`, or `null` (unknown zone, bad instant). Never throws. */
export function localPartsAt(ms: number, tz: string): LocalParts | null {
  if (!isTime(ms) || !isZoneName(tz)) return null;
  try {
    return partsWith(formatter(tz), ms);
  } catch {
    return null;
  }
}

/** The parts read as if they were UTC: the "wall instant". */
function wallMs(p: { year: number; month: number; day: number; hour: number; minute: number; second: number }): number {
  return Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second);
}

const pad = (n: number, w = 2): string => String(n).padStart(w, "0");

/** `YYYY-MM-DDTHH:MM` of the parts. */
export function localValue(p: LocalParts): string {
  return `${pad(p.year, 4)}-${pad(p.month)}-${pad(p.day)}T${pad(p.hour)}:${pad(p.minute)}`;
}

/** The instant of a `datetime-local` value in `tz`; refuses gap and repeated times. Never throws. */
export function localToUtc(local: string, tz: string): LocalToUtc {
  try {
    if (typeof local !== "string") return { ok: false, reason: "malformed" };
    const m = LOCAL.exec(local);
    if (m === null) return { ok: false, reason: "malformed" };
    const [year, month, day, hour, minute] = [m[1], m[2], m[3], m[4], m[5]].map(Number) as [number, number, number, number, number];
    const second = m[6] === undefined ? 0 : Number(m[6]);
    if (year < 1970 || year > 9998 || month < 1 || month > 12 || day < 1 || hour > 23 || minute > 59 || second > 59) return { ok: false, reason: "malformed" };
    const wall = Date.UTC(year, month - 1, day, hour, minute, second);
    const check = new Date(wall);
    if (check.getUTCFullYear() !== year || check.getUTCMonth() !== month - 1 || check.getUTCDate() !== day) return { ok: false, reason: "malformed" };
    if (!isZoneName(tz)) return { ok: false, reason: "zone" };

    // Every offset in force within ±15 h of the wall instant (offsets lie in -12..+14 h), sampled hourly:
    // each solution `wall - offset` lies inside that span, so every candidate offset is among the samples.
    const f = formatter(tz);
    const offsets = new Set<number>();
    for (let h = -15; h <= 15; h++) {
      const t = wall + h * HOUR_MS;
      if (t < 0) continue;
      const p = partsWith(f, t);
      if (p === null) return { ok: false, reason: "zone" };
      offsets.add(wallMs(p) - t);
    }
    const solutions = new Set<number>();
    for (const off of offsets) {
      const t = wall - off;
      if (t < 0) continue;
      const p = partsWith(f, t);
      if (p !== null && wallMs(p) === wall) solutions.add(t);
    }
    if (solutions.size === 0) return { ok: false, reason: "gap" };
    if (solutions.size > 1) return { ok: false, reason: "repeated" };
    const [ms] = solutions;
    return isTime(ms) ? { ok: true, ms } : { ok: false, reason: "malformed" };
  } catch {
    return { ok: false, reason: "malformed" };
  }
}

/** `min`/`max` for the `notBefore` picker, from the server clock and the current `maxDays`. `null`: fail closed. */
export function pickerBounds(now: number, maxDays: number, tz: string): PickerBounds | null {
  if (!isTime(now)) return null;
  if (typeof maxDays !== "number" || !Number.isSafeInteger(maxDays) || maxDays < 1 || maxDays > MAX_DAYS) return null;
  if (!isZoneName(tz)) return null;
  try {
    const f = formatter(tz);
    const minMs = Math.floor(now / MINUTE_MS) * MINUTE_MS;
    const maxMs = minMs + maxDays * DAY_MS - MINUTE_MS;
    const lo = partsWith(f, minMs);
    const hi = partsWith(f, maxMs);
    if (lo === null || hi === null) return null;
    return { min: localValue(lo), max: localValue(hi), minMs, maxMs };
  } catch {
    return null;
  }
}

/** For tests: how many wall-clock formatters are cached. */
export function formatterCacheSize(): number {
  return FORMATTERS.size;
}
