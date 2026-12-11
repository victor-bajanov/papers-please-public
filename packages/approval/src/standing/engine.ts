// SPDX-License-Identifier: BUSL-1.1
/**
 * The regex engine of standing approvals (plan S8, Card B1): RE2 syntax,
 * matched in linear time by `re2js` (a pure-JS RE2 port), never by a JS
 * `RegExp`. This is the only module that constructs a `re2js` object; every
 * stored or posted pattern goes through `compilePattern`.
 *
 * - **Anchoring.** A pattern always matches the whole string, by three
 *   things together: the bare pattern must compile on its own (flags 0), so
 *   it is one well-formed expression and cannot close a wrapping group early
 *   (`a)|(b`, or `[[:alpha:](]a)|(b[[:alpha:])]`, whose parentheses only the
 *   parser can see); it is then compiled as `\A(?:p)\z`; and it is run with
 *   the engine's whole-string match (`testExact`, anchored at both ends by the
 *   engine), so an alternative such as `x|y` or the pattern's own `^`/`$`
 *   can never match a prefix or a suffix. Each pattern is compiled twice
 *   (bare, then anchored); there is no cache.
 * - **No flags (S8).** The engine is called with no flags, and inline flag
 *   groups (`(?i)`, `(?s)`, `(?m)`, `(?U)`, `(?i:…)`, `(?-i)`, …) are refused,
 *   as is every other `(?` form except `(?:`, `(?P<name>` and `(?<name>`.
 *   Lookarounds and comments are refused by the same rule (re2js refuses
 *   them too without its LOOKBEHINDS flag).
 * - **Bounds.** At most `PATTERN_MAX_UNITS` UTF-16 code units, no lone
 *   surrogate, a compiled program of at most `PROGRAM_MAX_SIZE` instructions
 *   (SA-R22), and inputs of at most `INPUT_MAX_UNITS`: the match cost is
 *   linear in the input with a factor that grows with the program size, so
 *   both are bounded here, not left to callers.
 * - **Fail closed (SA1).** `fullMatch` never throws: anything off (a value
 *   not returned by `compilePattern`, an input that is not a well-formed
 *   string or is too long, an engine throw or an answer other than `true`)
 *   is no match.
 *
 * **Use (B2, E): compile, match, drop, one pattern at a time.** A handle that
 * has matched keeps its DFA cache (measured at about 6 MB for a wide
 * pattern), so never cache handles, and never keep them across requests.
 */
import { RE2JS } from "re2js";
import { refusal } from "../util/errors";

/** The longest pattern, in UTF-16 code units (S8). */
export const PATTERN_MAX_UNITS = 512;

/**
 * The largest compiled program, in RE2 instructions (`programSize()` of the
 * anchored form; SA-R22). The worst match cost grows roughly with the square
 * of the program size once the DFA cannot hold its states. Measured by the
 * B1 review on a 1024-unit input with a fresh engine (Node, this hardware):
 * about 2030 instructions, 212 ms worst (`(?:\pL?){1000}\pL{24}` took 120 to
 * 310 ms); about 1030, 25 ms; about 530, 9 ms; about 270, 3.7 ms; about
 * 150, 2.1 ms. At 256 the worst shapes (`(?:a?){84}a{84}`,
 * `(?:\pL?){84}\pL{84}`, `[\s\S]*a[\s\S]{249}`) take about 2 to 4 ms per
 * match. Repeats such as `.{1000}` are refused.
 */
export const PROGRAM_MAX_SIZE = 256;

/** The longest input `fullMatch` will match, in UTF-16 code units; longer is no match. Also the `eq` cap (spec.ts). */
export const INPUT_MAX_UNITS = 1024;

/** A compiled pattern: an opaque, frozen handle. Only `compilePattern` makes one. */
export interface CompiledPattern {
  /** The pattern as given (not the anchored form). */
  readonly pattern: string;
}

/** Why a pattern is refused, for a form to say which (never with the pattern text). */
export type PatternProblem = "ok" | "invalid" | "too_complex";

const LONE_SURROGATE = /\p{Cs}/u;

const ENGINES = new WeakMap<CompiledPattern, RE2JS>();

/**
 * Whether `p` is refused by its syntax before compiling: a `(?` group other
 * than `(?:…)`, `(?P<name>…)` or `(?<name>…)` (an inline flag group, a
 * lookaround, a comment, a bare `(?)`), or, as an extra refusal only,
 * parentheses that do not balance in this scan.
 *
 * The scan tracks escapes, `\Q…\E` quoting and character classes. For the
 * `(?` check it sees more of the pattern as syntax, never less: it ends a
 * class at its first unescaped `]` (after a leading `]` or `^]`), while the
 * parser may read further (`[:alpha:]`), so any `(?` the parser sees as a
 * group the scan sees too; a pattern it refuses and the parser would accept
 * is only a stricter refusal. The same over-reading means its parenthesis
 * count can be wrong in both directions (a `(` inside `[[:alpha:](]` is
 * counted), so the balance check is never the anchoring guard: compiling the
 * bare pattern is. An unterminated `\Q` quotes the rest of the pattern, so the
 * bare pattern compiles but the anchored form (whose `)` is then quoted)
 * always fails.
 */
function syntaxRefused(p: string): boolean {
  let i = 0;
  let inClass = false;
  let classFirst = -1;
  let depth = 0;
  while (i < p.length) {
    const c = p[i];
    if (c === "\\") {
      if (!inClass && p[i + 1] === "Q") {
        const end = p.indexOf("\\E", i + 2);
        if (end === -1) break; // the rest is literal; the anchored compile refuses it
        i = end + 2;
        continue;
      }
      i += 2;
      continue;
    }
    if (inClass) {
      if (c === "]" && i !== classFirst) inClass = false;
      i++;
      continue;
    }
    if (c === "[") {
      inClass = true;
      classFirst = p[i + 1] === "^" ? i + 2 : i + 1;
      i++;
      continue;
    }
    if (c === "(") {
      if (p[i + 1] === "?") {
        const a = p[i + 2];
        const b = p[i + 3];
        const named = (a === "P" && b === "<") || (a === "<" && b !== undefined && b !== "=" && b !== "!");
        if (a !== ":" && !named) return true;
      }
      depth++;
    } else if (c === ")") {
      if (--depth < 0) return true;
    }
    i++;
  }
  return depth !== 0;
}

/** `p` compiled (bare, then anchored), or the problem. Never throws. */
function compile(p: unknown): { engine: RE2JS } | { problem: Exclude<PatternProblem, "ok"> } {
  if (typeof p !== "string" || p.length === 0 || p.length > PATTERN_MAX_UNITS || LONE_SURROGATE.test(p)) {
    return { problem: "invalid" };
  }
  if (syntaxRefused(p)) return { problem: "invalid" };
  let engine: RE2JS;
  let size: unknown;
  try {
    // the anchoring guard: the bare pattern is one well-formed expression on its own
    RE2JS.compile(p, 0);
    engine = RE2JS.compile(`\\A(?:${p})\\z`, 0);
    size = engine.programSize();
  } catch {
    return { problem: "invalid" };
  }
  if (typeof size !== "number" || !Number.isFinite(size)) return { problem: "invalid" };
  if (size > PROGRAM_MAX_SIZE) return { problem: "too_complex" };
  return { engine };
}

/**
 * Whether `p` would compile (`"ok"`), and if not, whether it is too complex
 * (`"too_complex"`: over `PROGRAM_MAX_SIZE`) or otherwise refused
 * (`"invalid"`). For a form to say which; it carries no pattern text.
 */
export function patternProblem(p: unknown): PatternProblem {
  const r = compile(p);
  return "engine" in r ? "ok" : r.problem;
}

/**
 * The compiled matcher of `p`, or throws `invalid_request` (for every
 * problem `patternProblem` reports: the refusal carries no detail). The
 * pattern is compiled twice (bare, then anchored). Compile, match and drop: never keep the handle
 * past the request (see the module comment).
 */
export function compilePattern(p: unknown): CompiledPattern {
  const r = compile(p);
  if (!("engine" in r)) throw refusal("invalid_request");
  const handle: CompiledPattern = Object.freeze({ pattern: p as string });
  ENGINES.set(handle, r.engine);
  return handle;
}

/**
 * Whether `s` matches `compiled` as a whole string (S8). Never throws: an
 * unknown handle, an input that is not a well-formed string or is over
 * `INPUT_MAX_UNITS`, an engine throw or an answer other than `true` is
 * `false` (SA1). One pattern at a time; drop the handle afterwards.
 */
export function fullMatch(compiled: CompiledPattern, s: unknown): boolean {
  try {
    if (typeof s !== "string" || s.length > INPUT_MAX_UNITS || LONE_SURROGATE.test(s)) return false;
    const engine = ENGINES.get(compiled);
    if (engine === undefined) return false;
    return engine.testExact(s) === true;
  } catch {
    return false;
  }
}
