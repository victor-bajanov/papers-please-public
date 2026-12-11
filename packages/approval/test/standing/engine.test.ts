// SPDX-License-Identifier: BUSL-1.1
import { RE2JS } from "re2js";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  INPUT_MAX_UNITS,
  PATTERN_MAX_UNITS,
  PROGRAM_MAX_SIZE,
  compilePattern,
  fullMatch,
  patternProblem,
  type CompiledPattern,
} from "../../src/standing/engine";
import { isRefusal } from "../../src/util/errors";
import { sha256Sync } from "../../src/util/lp";

function refused(p: unknown): boolean {
  try {
    compilePattern(p);
  } catch (e) {
    return isRefusal(e, "invalid_request");
  }
  return false;
}

function matches(p: string, s: string): boolean {
  return fullMatch(compilePattern(p), s);
}

/**
 * The production engine's own form (`\A(?:p)\z`, flags 0, `testExact`), driven
 * directly, without `fullMatch`'s input cap: used only to show the engine's
 * linearity on inputs far beyond `INPUT_MAX_UNITS`.
 */
function anchoredExact(p: string): (s: string) => boolean {
  const re = RE2JS.compile(`\\A(?:${p})\\z`, 0);
  return (s) => re.testExact(s);
}

/** Headroom for the timing tests under machine load; their own assertion bounds are far tighter. */
const TIMING_TEST_TIMEOUT_MS = 30_000;

/**
 * Wall time of `fn`, in ms (plus about 1 ms of waiting). workerd may hold
 * the clock still during synchronous work (Spectre mitigation) and advance it
 * only at I/O, so the clock is read on each side of a `scheduler.wait`. The
 * linear-time test first checks that the clock moves across synchronous
 * work, so its bounds cannot pass on a frozen clock.
 */
async function timed(fn: () => void): Promise<number> {
  await scheduler.wait(1);
  const t0 = Date.now();
  fn();
  await scheduler.wait(1);
  return Date.now() - t0;
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("engine check (S8, SA-R17)", () => {
  it("re2js imports, compiles and matches in workerd", () => {
    // the library itself, as the Worker bundles it
    const re = RE2JS.compile("wran(gler)? deploy");
    expect(re.testExact("wrangler deploy")).toBe(true);
    expect(re.testExact("wrangler deploy --x")).toBe(false);
    expect(re.matches("wran deploy")).toBe(true);
    // and through the engine module
    expect(matches("wran(gler)? deploy", "wrangler deploy")).toBe(true);
    expect(matches("[a-z]+/[0-9]{2}", "abc/42")).toBe(true);
    expect(matches("\\p{Greek}+", "αβγ")).toBe(true);
  });
});

describe("compilePattern: refusals", () => {
  it("refuses a non-string, an empty pattern, and one over 512 UTF-16 units", () => {
    expect(PATTERN_MAX_UNITS).toBe(512);
    for (const p of [undefined, null, 1, {}, [], ["a"], ""]) expect(refused(p)).toBe(true);
    // a character class is one instruction however long, so these test the text cap alone
    expect(refused("[" + "a".repeat(510) + "]")).toBe(false);
    expect(refused("[" + "a".repeat(511) + "]")).toBe(true);
    // the cap is in UTF-16 units: 255 astral characters in a class are 512 units, 256 are 514
    expect(refused("[" + "😀".repeat(255) + "]")).toBe(false);
    expect(refused("[" + "😀".repeat(256) + "]")).toBe(true);
  });

  it("refuses a lone surrogate, high or low, anywhere in the pattern", () => {
    for (const p of ["\uD800", "a\uDC00", "\uDBFFb", "x\uDC00\uD800y", "😀\uD83D"]) expect(refused(p)).toBe(true);
    expect(refused("😀")).toBe(false);
  });

  it("refuses a pattern that does not compile", () => {
    for (const p of ["(", ")", "[a-", "a{2,1}", "*a", "a**", "\\", "(?P<n>a)(?P<n>b)", "\\8", "(a)\\1", "x{1001}"]) {
      expect(refused(p)).toBe(true);
    }
  });

  it("refuses a pattern whose compiled program is over PROGRAM_MAX_SIZE instructions", () => {
    expect(PROGRAM_MAX_SIZE).toBe(256);
    expect(refused("[\\s\\S]*a[\\s\\S]{249}")).toBe(false);
    expect(refused("[\\s\\S]*a[\\s\\S]{250}")).toBe(true);
    expect(refused("[\\s\\S]{1000}")).toBe(true);
    const wide = "(?:" + Array.from({ length: 25 }, () => "[\\s\\S]*a[\\s\\S]{999}").join("|") + ")";
    expect(refused(wide)).toBe(true);
  });

  it("patternProblem tells a too-complex pattern from an invalid one, without echoing the pattern", () => {
    expect(patternProblem("wran(gler)? deploy")).toBe("ok");
    expect(patternProblem("[\\s\\S]*a[\\s\\S]{249}")).toBe("ok");
    expect(patternProblem("[\\s\\S]*a[\\s\\S]{250}")).toBe("too_complex");
    expect(patternProblem("(?:a?){100}a{100}")).toBe("too_complex");
    for (const p of ["(", "a)|(b", "(?i)a", "", "a".repeat(513), "\uD800", 1, null, "x{1001}"]) {
      expect(patternProblem(p)).toBe("invalid");
    }
    // compilePattern refuses both kinds with the same bare code: no pattern text in the error
    for (const p of ["(", "[\\s\\S]*a[\\s\\S]{250}"]) {
      try {
        compilePattern(p);
        expect.unreachable();
      } catch (e) {
        expect((e as Error).message).toBe("papers-please: invalid_request");
      }
    }
  });

  it("the worst shapes at the program cap match a 1024-unit input quickly", async () => {
    // pinned at the largest n within PROGRAM_MAX_SIZE (256); n + 1 must be over it, so the pin
    // cannot drift silently if the cap or re2js changes
    const shapes: [(n: number) => string, number, string][] = [
      [(n) => `(?:a?){${n}}a{${n}}`, 84, "a".repeat(1024)],
      [(n) => `(?:\\pL?){${n}}\\pL{${n}}`, 84, "é".repeat(1024)],
      [(n) => `[\\s\\S]*a[\\s\\S]{${n}}`, 249, "ab".repeat(512)],
    ];
    for (const [shape, n, input] of shapes) {
      expect(patternProblem(shape(n))).toBe("ok");
      expect(patternProblem(shape(n + 1))).toBe("too_complex");
      expect(input.length).toBe(INPUT_MAX_UNITS);
      // a fresh handle each time (as a per-request compile gives), worst of three
      let worst = 0;
      for (let i = 0; i < 3; i++) {
        const c = compilePattern(shape(n));
        worst = Math.max(worst, await timed(() => fullMatch(c, input)));
      }
      // measured at about 2 to 3 ms in Node; the bound is generous against load
      expect(worst).toBeLessThan(250);
    }
  }, TIMING_TEST_TIMEOUT_MS);

  it("refuses a pattern that would close the anchoring group early: `)|(` and friends", () => {
    // each of these compiles only once something wraps it, so it must be refused on its own
    for (const p of ["a)|(b", "a)|(?:b", ".*)|(.*", "x)(y", ")(", "a)|.*|(b", "a)(?:b", "\\Qa\\E)|(b"]) expect(refused(p)).toBe(true);
    // a POSIX class inside a class hides a parenthesis from any simple scan (the parser reads
    // `[[:alpha:](]` as one class): only compiling the bare pattern catches these
    for (const p of [
      "[[:alpha:](]a)|(b[[:alpha:])]",
      "[[:alpha:](]a)(b[[:alpha:])]",
      "x[[:digit:](]y)|.*|(z[[:digit:])]",
      "[[:alpha:](]a)|(b", // the POSIX class in the first half only
      "a)|(b[[:alpha:])]", // in the second half only
      "(a)|(b[[:alpha:])]",
      "[[:alpha:](]a)|(b)",
    ]) {
      expect(patternProblem(p)).toBe("invalid");
      expect(refused(p)).toBe(true);
    }
    // an unterminated \Q quotes the wrapper's own `)`, so it is always refused
    for (const p of ["\\Qa)|(b", "a\\Q", "\\Q"]) expect(refused(p)).toBe(true);
    // escaped and in-class parentheses are literal and balance nothing
    expect(matches("\\(a\\)", "(a)")).toBe(true);
    expect(matches("[()]+", ")(")).toBe(true);
    expect(matches("\\Qa)|(b\\E", "a)|(b")).toBe(true);
  });

  it("refuses every inline flag group and lookaround (S8: no flags)", () => {
    for (const p of [
      "(?i)wrangler",
      "(?s).*",
      "(?m)^a$",
      "(?U)a+",
      "(?i:a)b",
      "(?-i)a",
      "(?im)a",
      "a(?i)b",
      "(?s:.)",
      "(?=a)",
      "(?!a)",
      "(?<=a)b",
      "(?<!a)b",
      "(?#comment)a",
      "(?",
      "(?)",
    ]) {
      expect(refused(p)).toBe(true);
    }
  });

  it("refuses an inline flag group hidden behind escapes, classes or quoting", () => {
    // the scanner never lets a flag group through by losing track of a class or an escape
    for (const p of ["\\\\(?i)a", "[a](?i)b", "[]](?i)a", "[^]](?i)a", "\\Qx\\E(?i)a", "[[:alpha:]](?s).", "[\\]](?i)a"]) {
      expect(refused(p)).toBe(true);
    }
  });

  it("accepts `(?:...)`, named groups, and flag-like text that is literal", () => {
    for (const p of [
      "(?:a|b)c",
      "(?P<name>a)b",
      "(?<name>a)b",
      "\\(\\?i\\)a", // an escaped `(?i)` is literal text
      "[(?i)]+", // inside a class: literal characters
      "\\Q(?i)\\E", // quoted: literal text
      "[[:alpha:]]+",
      "[]a]+",
      "[^]a]+",
      "[](?i)]+", // a leading `]` is literal, so the class runs on and `(?i)` is inside it
      "[^](?i)]+",
    ]) {
      expect(refused(p)).toBe(false);
    }
    expect(matches("[](?i)]+", "(?i)]")).toBe(true);
    expect(matches("[](?i)]+", "I")).toBe(false);
    expect(matches("[^](?i)]+", "x")).toBe(true);
    expect(matches("\\(\\?i\\)a", "(?i)a")).toBe(true);
    expect(matches("[(?i)]+", "(?i)")).toBe(true);
    expect(matches("\\Q(?i)\\E", "(?i)")).toBe(true);
    expect(matches("\\Q(?i)\\E", "")).toBe(false);
  });
});

describe("fullMatch: anchoring (S8)", () => {
  it("re is anchored: `wrangler deploy` does not match `wrangler deploy --x`", () => {
    expect(matches("wrangler deploy", "wrangler deploy")).toBe(true);
    expect(matches("wrangler deploy", "wrangler deploy --x")).toBe(false);
    expect(matches("wrangler deploy", "x wrangler deploy")).toBe(false);
    expect(matches("wrangler deploy", "wrangler deploy\n")).toBe(false);
    expect(matches("deploy", "wrangler deploy")).toBe(false);
  });

  it("every alternative is anchored at both ends, and the whole string must match", () => {
    expect(matches("a|ab", "ab")).toBe(true); // leftmost-first `a` must not end the match early
    expect(matches("a|ab", "a")).toBe(true);
    expect(matches("a|b", "ab")).toBe(false);
    expect(matches("wrangler deploy|x", "wrangler deploy --x")).toBe(false);
    expect(matches("x|wrangler deploy", "wrangler deploy --prod")).toBe(false);
  });

  it("the pattern's own `^` and `$` cannot widen it, and `$` never matches before a trailing newline", () => {
    expect(matches("$|^", "anything")).toBe(false);
    expect(matches("$|^", "")).toBe(true);
    expect(matches("a$", "a\n")).toBe(false);
    expect(matches("^a", "a\nb")).toBe(false);
    expect(matches("a.*", "a\nb")).toBe(false); // no (?s): `.` stops at a newline
    expect(matches("a[\\s\\S]*", "a\nb")).toBe(true);
  });

  it("is case-sensitive and compares code points exactly", () => {
    expect(matches("Wrangler", "wrangler")).toBe(false);
    expect(matches("é", "é")).toBe(false);
    expect(matches(".", "😀")).toBe(true); // one code point, not two units
  });

  it("an input of more than INPUT_MAX_UNITS (1024) units never matches, even for `[\\s\\S]*`", () => {
    expect(INPUT_MAX_UNITS).toBe(1024);
    const any = compilePattern("[\\s\\S]*");
    expect(fullMatch(any, "a".repeat(1024))).toBe(true);
    expect(fullMatch(any, "a".repeat(1025))).toBe(false);
    expect(fullMatch(any, "😀".repeat(512))).toBe(true);
    expect(fullMatch(any, "😀".repeat(512) + "a")).toBe(false);
    expect(fullMatch(compilePattern("a*"), "a".repeat(1_000_000))).toBe(false);
  });

  it("an input that is not a well-formed string never matches", () => {
    const c = compilePattern("[\\s\\S]*");
    for (const s of [undefined, null, 1, {}, ["a"], "\uD800", "a\uDC00b"]) expect(fullMatch(c, s)).toBe(false);
    expect(fullMatch(c, "")).toBe(true);
  });

  it("a forged compiled value never matches", () => {
    const forged = { pattern: "[\\s\\S]*" } as unknown as CompiledPattern;
    expect(fullMatch(forged, "x")).toBe(false);
    expect(fullMatch(null as unknown as CompiledPattern, "x")).toBe(false);
    expect(fullMatch(Object.create(compilePattern("x")) as CompiledPattern, "x")).toBe(false);
  });

  it("the compiled value is frozen and carries its source", () => {
    const c = compilePattern("a+");
    expect(Object.isFrozen(c)).toBe(true);
    expect(c.pattern).toBe("a+");
  });
});

describe("fullMatch: never throws (SA1)", () => {
  it("an engine throw is no match, never an exception", () => {
    const c = compilePattern("a+");
    vi.spyOn(RE2JS.prototype, "testExact").mockImplementation(() => {
      throw new Error("engine fault");
    });
    vi.spyOn(RE2JS.prototype, "matches").mockImplementation(() => {
      throw new Error("engine fault");
    });
    expect(() => fullMatch(c, "aaa")).not.toThrow();
    expect(fullMatch(c, "aaa")).toBe(false);
  });

  it("an engine answer that is not `true` is no match", () => {
    const c = compilePattern("a+");
    vi.spyOn(RE2JS.prototype, "testExact").mockImplementation(() => "yes" as unknown as boolean);
    expect(fullMatch(c, "aaa")).toBe(false);
  });

  it("a throw while compiling is a refusal, not an engine error", () => {
    vi.spyOn(RE2JS, "compile").mockImplementation(() => {
      throw new TypeError("engine fault");
    });
    expect(refused("a+")).toBe(true);
  });
});

describe("fullMatch: linear time (S8)", () => {
  it("a pathological pattern (`(a+)+$` on 10^5 `a`s plus `b`) matches in linear time", async () => {
    // fullMatch refuses inputs over INPUT_MAX_UNITS, so this drives the engine directly in the
    // production form (anchored, flags 0, testExact): it proves linearity far beyond the cap
    expect(patternProblem("(a+)+$")).toBe("ok");
    const exact = anchoredExact("(a+)+$");
    const short = "a".repeat(100_000) + "b";
    const long = "a".repeat(1_000_000) + "b";
    // the clock moves across synchronous work here (else every bound below would pass vacuously)
    const before = Date.now();
    expect(await timed(() => sha256Sync(new Uint8Array(8 << 20)))).toBeGreaterThan(2);
    expect(Date.now()).toBeGreaterThan(before);
    // warm up (JIT, DFA cache)
    expect(exact("a".repeat(1000) + "b")).toBe(false);
    expect(exact("a".repeat(1000))).toBe(true);

    let tShort = Infinity;
    let tLong = Infinity;
    for (let i = 0; i < 3; i++) {
      tShort = Math.min(tShort, await timed(() => expect(exact(short)).toBe(false)));
      tLong = Math.min(tLong, await timed(() => expect(exact(long)).toBe(false)));
    }
    // a backtracking engine would never finish 10^5; RE2 takes milliseconds
    expect(tShort).toBeLessThan(2_000);
    expect(tLong).toBeLessThan(10_000);
    // 10× the input costs about 10× the time; the slack (and the floor for a clock that ticks
    // coarsely) absorbs noise, while any super-linear engine would be orders of magnitude out
    expect(tLong).toBeLessThanOrEqual(30 * Math.max(tShort, 5));
  }, TIMING_TEST_TIMEOUT_MS);

  it("other classic ReDoS shapes stay fast on long adversarial input", async () => {
    const cases: [string, string][] = [
      ["(a|aa)+", "a".repeat(200_000) + "b"],
      ["(a|a)*c", "a".repeat(200_000)],
      ["(.*a){20}", "a".repeat(50_000)],
      ["(x+x+)+y", "x".repeat(200_000)],
      ["([a-z]+)*[0-9]", "abcdefghij".repeat(20_000)],
    ];
    for (const [p, s] of cases) {
      expect(patternProblem(p)).toBe("ok");
      const exact = anchoredExact(p);
      const t = await timed(() => exact(s));
      expect(t).toBeLessThan(5_000);
    }
  }, TIMING_TEST_TIMEOUT_MS);
});
