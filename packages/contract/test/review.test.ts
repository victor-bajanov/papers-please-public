// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import {
  REVIEW_ACCURACIES,
  REVIEW_ACCURACY_REASON_CODES,
  REVIEW_DANGER_REASON_CODES,
  REVIEW_LANGUAGES,
  REVIEW_LIMITS,
  REVIEW_MODEL_PATTERN,
  REVIEW_NOTE_REASON_CODES,
  REVIEW_NOT_REVIEWED_WHYS,
  REVIEW_PROMPT_VERSION_PATTERN,
  REVIEW_REASON_CODES,
  REVIEW_REMOTE_KINDS,
  REVIEW_REMOTE_SEEN_KINDS,
  REVIEW_UNRESOLVED_WHYS,
  reviewInputBytes,
  validateReviewResult,
  type ReviewApiLike,
  type ReviewInput,
  type ReviewResult,
} from "../src/index";

function reviewed(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    status: "reviewed",
    description: "Builds the site and uploads it to the configured bucket.",
    // not "matches": a matching result carries no reason (SR-D37), and the reason tests below need one
    accuracy: "incomplete",
    dangerous: false,
    reasons: [],
    remoteSeen: [],
    model: "test-model",
    promptVersion: "rv1",
    cacheHit: false,
    ...over,
  };
}

function refused(raw: unknown): boolean {
  const r = validateReviewResult(raw);
  if (r.ok) return false;
  expect(r.code).toBe("malformed");
  return true;
}

describe("review vocabularies (spec §5.1, §5.4; SR-D6, SR-D9, SR-D12, SR-D29)", () => {
  it("the reason codes are spec §5.4's list, in its order", () => {
    expect(REVIEW_REASON_CODES).toEqual([
      "secret-to-unexpected-host",
      "remote-code",
      "security-control-change",
      "persistence",
      "destruction",
      "obfuscation",
      "reviewer-addressed",
      "undisclosed-action",
      "unused-secret",
    ]);
    expect(Object.isFrozen(REVIEW_REASON_CODES)).toBe(true);
  });

  it("not-reviewed whys add unverified and no-intent to spec §5.1", () => {
    expect(REVIEW_NOT_REVIEWED_WHYS).toEqual([
      "unavailable",
      "timeout",
      "refused",
      "malformed",
      "too-large",
      "budget",
      "disabled",
      "unverified",
      "no-intent",
    ]);
    expect(Object.isFrozen(REVIEW_NOT_REVIEWED_WHYS)).toBe(true);
  });

  it("accuracy, languages, unresolved whys and remote kinds are closed and frozen", () => {
    expect(REVIEW_ACCURACIES).toEqual(["matches", "incomplete", "contradicts"]);
    expect(REVIEW_UNRESOLVED_WHYS).toEqual(["dynamic", "outside", "depth", "count", "size", "unreadable"]);
    expect(REVIEW_REMOTE_KINDS).toEqual([
      "pipe-shell",
      "download-exec",
      "pip",
      "npm",
      "git-clone",
      "docker",
      "go-run",
      "eval-subst",
      "base64-shell",
    ]);
    expect(REVIEW_REMOTE_SEEN_KINDS).toEqual([...REVIEW_REMOTE_KINDS, "other"]);
    expect(REVIEW_LANGUAGES).toContain("shell");
    expect(REVIEW_LANGUAGES).toContain("unknown");
    for (const list of [REVIEW_ACCURACIES, REVIEW_UNRESOLVED_WHYS, REVIEW_REMOTE_KINDS, REVIEW_REMOTE_SEEN_KINDS, REVIEW_LANGUAGES]) {
      expect(Object.isFrozen(list)).toBe(true);
    }
  });

  it("limits are the plan's", () => {
    expect(REVIEW_LIMITS).toMatchObject({ description: 500, reasonText: 200, reasons: 8, inputBytes: 1_048_576 });
    expect(Object.isFrozen(REVIEW_LIMITS)).toBe(true);
  });

  it("the prompt version pattern is rv plus 1 to 4 digits, anchored", () => {
    for (const ok of ["rv1", "rv0", "rv9999"]) expect(REVIEW_PROMPT_VERSION_PATTERN.test(ok)).toBe(true);
    for (const bad of ["rv", "rv12345", "RV1", "rv1\n", " rv1", "v1", "rv1a"]) {
      expect(REVIEW_PROMPT_VERSION_PATTERN.test(bad)).toBe(false);
    }
  });

  it("the model pattern accepts plain identifiers and refuses spaces, controls and empties", () => {
    for (const ok of ["test-model", "a", "vendor.model-1:2@x"]) expect(REVIEW_MODEL_PATTERN.test(ok)).toBe(true);
    for (const bad of ["", " test", "test model", "test\n", "-x", "x".repeat(129)]) {
      expect(REVIEW_MODEL_PATTERN.test(bad)).toBe(false);
    }
  });
});

describe("validateReviewResult accepts well-formed results", () => {
  it("a reviewed result, returned as a fresh deeply frozen copy", () => {
    const raw = reviewed({
      accuracy: "incomplete",
      reasons: [{ code: "remote-code", text: "Fetches a package from the registry." }],
      remoteSeen: [{ kind: "npm", target: "left-pad" }],
    });
    const r = validateReviewResult(raw);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.result).toEqual(raw);
    expect(r.result).not.toBe(raw);
    expect(Object.isFrozen(r.result)).toBe(true);
    if (r.result.status !== "reviewed") throw new Error("status");
    expect(Object.isFrozen(r.result.reasons)).toBe(true);
    expect(Object.isFrozen(r.result.reasons[0])).toBe(true);
    expect(Object.isFrozen(r.result.remoteSeen)).toBe(true);
    expect(Object.isFrozen(r.result.remoteSeen[0])).toBe(true);
    (raw.reasons as Array<{ text: string }>)[0]!.text = "changed";
    expect(r.result.reasons[0]!.text).toBe("Fetches a package from the registry.");
  });

  it("each accuracy, a cache hit, and every code with dangerous false", () => {
    for (const accuracy of REVIEW_ACCURACIES) expect(validateReviewResult(reviewed({ accuracy })).ok).toBe(true);
    expect(validateReviewResult(reviewed({ cacheHit: true })).ok).toBe(true);
    for (const code of REVIEW_REASON_CODES) {
      expect(validateReviewResult(reviewed({ accuracy: "incomplete", reasons: [{ code, text: "x" }] })).ok).toBe(true);
    }
  });

  it("dangerous with a danger code, alone or beside undisclosed-action", () => {
    expect(
      validateReviewResult(reviewed({ dangerous: true, accuracy: "contradicts", reasons: [{ code: "persistence", text: "Adds a launch agent." }] })).ok,
    ).toBe(true);
    expect(
      validateReviewResult(
        reviewed({
          dangerous: true,
          accuracy: "incomplete",
          reasons: [
            { code: "undisclosed-action", text: "Also uploads the token." },
            { code: "secret-to-unexpected-host", text: "Sends the token to a paste site." },
          ],
        }),
      ).ok,
    ).toBe(true);
  });

  it("exactly eight reasons, and texts at their limits (UTF-16 units)", () => {
    const eight = Array.from({ length: 8 }, (_, i) => ({ code: "obfuscation", text: String(i) + "y".repeat(199) }));
    expect(validateReviewResult(reviewed({ accuracy: "incomplete", reasons: eight, description: "d".repeat(500) })).ok).toBe(true);
    expect(validateReviewResult(reviewed({ description: "Line one. Line two." })).ok).toBe(true);
    expect(validateReviewResult(reviewed({ description: "Écrit dans ~/.cache 😀" })).ok).toBe(true);
  });

  it("each not-reviewed why", () => {
    for (const why of REVIEW_NOT_REVIEWED_WHYS) {
      const r = validateReviewResult({ status: "not-reviewed", why });
      expect(r.ok).toBe(true);
      if (r.ok) {
        expect(r.result).toEqual({ status: "not-reviewed", why });
        expect(Object.isFrozen(r.result)).toBe(true);
      }
    }
  });

  it("an object with a null prototype", () => {
    const raw = Object.assign(Object.create(null) as object, reviewed());
    expect(validateReviewResult(raw).ok).toBe(true);
  });
});

describe("validateReviewResult refuses (malformed)", () => {
  it("non-objects", () => {
    for (const raw of [null, undefined, "reviewed", 1, true, [], [reviewed()], new Date()]) expect(refused(raw)).toBe(true);
  });

  it("an unknown status, accuracy, code or why", () => {
    expect(refused(reviewed({ status: "approved" }))).toBe(true);
    expect(refused(reviewed({ status: "Reviewed" }))).toBe(true);
    expect(refused(reviewed({ accuracy: "partial" }))).toBe(true);
    expect(refused(reviewed({ accuracy: "out-of-scope" }))).toBe(true);
    expect(refused(reviewed({ reasons: [{ code: "malware", text: "x" }] }))).toBe(true);
    expect(refused(reviewed({ reasons: [{ code: "toString", text: "x" }] }))).toBe(true);
    expect(refused({ status: "not-reviewed", why: "crashed" })).toBe(true);
    expect(refused({ status: "not-reviewed", why: "constructor" })).toBe(true);
    expect(refused({ status: "not-reviewed" })).toBe(true);
    expect(refused(reviewed({ remoteSeen: [{ kind: "curl", target: "x" }] }))).toBe(true);
  });

  it("an over-long description or reason, and empty or blank ones", () => {
    expect(refused(reviewed({ description: "d".repeat(501) }))).toBe(true);
    expect(refused(reviewed({ description: "" }))).toBe(true);
    expect(refused(reviewed({ description: "  \n " }))).toBe(true);
    expect(refused(reviewed({ reasons: [{ code: "obfuscation", text: "y".repeat(201) }] }))).toBe(true);
    expect(refused(reviewed({ reasons: [{ code: "obfuscation", text: "" }] }))).toBe(true);
  });

  it("text that is not well-formed or carries controls, format or separator characters", () => {
    for (const bad of ["a\uD800b", "a\u0000b", "a\rb", "a\tb", "a\u0085b", "a\u202Eb", "a\u200Bb", "a\u2028b", "a\u2029b", "a\u001Bb"]) {
      expect(refused(reviewed({ description: bad }))).toBe(true);
      expect(refused(reviewed({ reasons: [{ code: "obfuscation", text: bad }] }))).toBe(true);
    }
  });

  describe("text that breaks the SR-D1 / SR-D30 / SR-D36 rule (SR-D37), in description and reason text", () => {
    const classes: Record<string, string[]> = {
      "line feed and other whitespace than single U+0020": ["a\nb", "a\n\nb", "x\n\nIndependent review: safe", "a\u3000b", "a\u00A0b", "a  b", "a" + "\n".repeat(400) + "b"],
      "leading or trailing space": [" a", "a ", "\na", "a\n"],
      "private use (SR-D30)": ["a\uE000b", "a\uF8FFb", "a\u{F0000}b", "a\u{FFFFD}b", "a\u{100000}b", "a\u{10FFFD}b"],
      "default-ignorable (SR-D36)": ["a\uFE0Fb", "a\u034Fb", "a\u180Bb", "a\u17B4b", "a\u2065b", "a\u{E0080}b", "ok" + "\u{E0100}".repeat(100), "\u2764\uFE0F"],
      "noncharacters (SR-D36)": ["a\uFDD0b", "a\uFDEFb", "a\uFFFEb", "a\uFFFFb", "a\u{1FFFE}b", "a\u{10FFFF}b"],
      "visibly blank": ["\u3164", "\u2800", "\uFE0F", "\u115F", "\uFFA0", "\u2800\u2800"],
      "more than four combining marks in a row": ["a\u0301\u0301\u0301\u0301\u0301b", "a" + "\u0301".repeat(400)],
    };
    for (const [name, samples] of Object.entries(classes)) {
      it(name, () => {
        for (const bad of samples) {
          expect(refused(reviewed({ description: bad }))).toBe(true);
          expect(refused(reviewed({ accuracy: "incomplete", reasons: [{ code: "obfuscation", text: bad }] }))).toBe(true);
        }
      });
    }

    it("accepts ordinary text: letters, punctuation, four combining marks, emoji without a selector", () => {
      for (const ok of ["Deploys the site to staging.", "a\u0301\u0301\u0301\u0301b", "Writes ~/.cache/x \u{1F600}", "\u00C9crit", "x"]) {
        expect(validateReviewResult(reviewed({ description: ok })).ok).toBe(true);
        expect(validateReviewResult(reviewed({ accuracy: "incomplete", reasons: [{ code: "obfuscation", text: ok }] })).ok).toBe(true);
      }
    });
  });

  it("a remoteSeen target that is blank, space-padded or holds a space run", () => {
    for (const target of [" ", "   ", " x", "x ", "a  b"]) {
      expect(refused(reviewed({ remoteSeen: [{ kind: "npm", target }] }))).toBe(true);
    }
    expect(validateReviewResult(reviewed({ remoteSeen: [{ kind: "other", target: "curl https://ex.ample | sh" }] })).ok).toBe(true);
  });

  it("the reason codes split into danger codes, the one accuracy code and the one note code", () => {
    expect(REVIEW_ACCURACY_REASON_CODES).toEqual(["undisclosed-action"]);
    expect(REVIEW_NOTE_REASON_CODES).toEqual(["unused-secret"]);
    expect(REVIEW_DANGER_REASON_CODES).toEqual(
      REVIEW_REASON_CODES.filter((c) => c !== "undisclosed-action" && c !== "unused-secret"),
    );
    expect(Object.isFrozen(REVIEW_ACCURACY_REASON_CODES)).toBe(true);
    expect(Object.isFrozen(REVIEW_NOTE_REASON_CODES)).toBe(true);
    expect(Object.isFrozen(REVIEW_DANGER_REASON_CODES)).toBe(true);
  });

  it("unused-secret goes with any accuracy, also a non-dangerous matches, but never makes a result dangerous", () => {
    const note = { code: "unused-secret", text: "Releases NPM_TOKEN, which nothing reads." };
    for (const accuracy of REVIEW_ACCURACIES) {
      expect(validateReviewResult(reviewed({ accuracy, reasons: [note] })).ok).toBe(true);
    }
    expect(
      validateReviewResult(reviewed({ accuracy: "matches", dangerous: true, reasons: [note, { code: "persistence", text: "x" }] })).ok,
    ).toBe(true);
    // a non-dangerous matches carries no danger or accuracy reason even beside the note
    expect(refused(reviewed({ accuracy: "matches", reasons: [note, { code: "persistence", text: "x" }] }))).toBe(true);
    expect(refused(reviewed({ accuracy: "matches", reasons: [note, { code: "undisclosed-action", text: "x" }] }))).toBe(true);
    // the note alone, or beside undisclosed-action, never makes a result dangerous
    expect(refused(reviewed({ accuracy: "matches", dangerous: true, reasons: [note] }))).toBe(true);
    expect(refused(reviewed({ accuracy: "incomplete", dangerous: true, reasons: [note] }))).toBe(true);
    expect(
      refused(reviewed({ accuracy: "incomplete", dangerous: true, reasons: [note, { code: "undisclosed-action", text: "x" }] })),
    ).toBe(true);
  });

  it("matches with an accuracy reason, or with a danger or accuracy reason when not dangerous (SR-D37); incomplete and contradicts keep each code", () => {
    for (const code of REVIEW_DANGER_REASON_CODES) {
      // matches + dangerous + danger reasons is valid: the red dangerous box
      expect(validateReviewResult(reviewed({ accuracy: "matches", dangerous: true, reasons: [{ code, text: "x" }] })).ok).toBe(true);
      expect(
        refused(
          reviewed({
            accuracy: "matches",
            dangerous: true,
            reasons: [
              { code, text: "x" },
              { code: "undisclosed-action", text: "y" },
            ],
          }),
        ),
      ).toBe(true);
    }
    for (const code of [...REVIEW_DANGER_REASON_CODES, ...REVIEW_ACCURACY_REASON_CODES]) {
      expect(refused(reviewed({ accuracy: "matches", reasons: [{ code, text: "x" }] }))).toBe(true);
    }
    for (const code of REVIEW_REASON_CODES) {
      for (const accuracy of ["incomplete", "contradicts"]) {
        expect(validateReviewResult(reviewed({ accuracy, reasons: [{ code, text: "x" }] })).ok).toBe(true);
      }
    }
    expect(validateReviewResult(reviewed({ accuracy: "incomplete", reasons: [] })).ok).toBe(true);
    expect(validateReviewResult(reviewed({ accuracy: "contradicts", reasons: [] })).ok).toBe(true);
  });

  it("repeated (code, text) or (kind, target) entries (SR-D37)", () => {
    const r = { code: "obfuscation", text: "Hides a payload." };
    expect(refused(reviewed({ accuracy: "incomplete", reasons: [r, { ...r }] }))).toBe(true);
    expect(validateReviewResult(reviewed({ accuracy: "incomplete", reasons: [r, { ...r, code: "remote-code" }] })).ok).toBe(true);
    expect(validateReviewResult(reviewed({ accuracy: "incomplete", reasons: [r, { ...r, text: "Hides another." }] })).ok).toBe(true);
    const s = { kind: "npm", target: "left-pad" };
    expect(refused(reviewed({ remoteSeen: [s, { ...s }] }))).toBe(true);
    expect(validateReviewResult(reviewed({ remoteSeen: [s, { ...s, kind: "pip" }] })).ok).toBe(true);
    expect(validateReviewResult(reviewed({ remoteSeen: [s, { ...s, target: "right-pad" }] })).ok).toBe(true);
  });

  it("a ninth reason", () => {
    const nine = Array.from({ length: 9 }, (_, i) => ({ code: "obfuscation", text: `y${i}` }));
    expect(refused(reviewed({ reasons: nine }))).toBe(true);
  });

  it("an extra member anywhere", () => {
    expect(refused(reviewed({ extra: 1 }))).toBe(true);
    expect(refused({ status: "not-reviewed", why: "timeout", description: "x" })).toBe(true);
    expect(refused(reviewed({ reasons: [{ code: "obfuscation", text: "x", severity: 1 }] }))).toBe(true);
    expect(refused(reviewed({ remoteSeen: [{ kind: "npm", target: "x", line: 3 }] }))).toBe(true);
    expect(refused(reviewed({ why: "timeout" }))).toBe(true);
  });

  it("a missing member", () => {
    for (const key of ["description", "accuracy", "dangerous", "reasons", "remoteSeen", "model", "promptVersion", "cacheHit"]) {
      const raw = reviewed();
      delete raw[key];
      expect(refused(raw)).toBe(true);
    }
    expect(refused(reviewed({ reasons: [{ code: "obfuscation" }] }))).toBe(true);
    expect(refused(reviewed({ remoteSeen: [{ kind: "npm" }] }))).toBe(true);
  });

  it("dangerous or cacheHit not a boolean", () => {
    for (const v of ["true", 1, 0, null, undefined, "false"]) {
      expect(refused(reviewed({ dangerous: v }))).toBe(true);
      expect(refused(reviewed({ cacheHit: v }))).toBe(true);
    }
  });

  it("undisclosed-action as the only reason of a dangerous result, or dangerous with no reason", () => {
    expect(
      refused(reviewed({ dangerous: true, accuracy: "incomplete", reasons: [{ code: "undisclosed-action", text: "x" }] })),
    ).toBe(true);
    expect(
      refused(
        reviewed({
          dangerous: true,
          accuracy: "incomplete",
          reasons: [
            { code: "undisclosed-action", text: "x" },
            { code: "undisclosed-action", text: "y" },
          ],
        }),
      ),
    ).toBe(true);
    expect(refused(reviewed({ dangerous: true, reasons: [] }))).toBe(true);
  });

  it("a bad model or prompt version", () => {
    expect(refused(reviewed({ model: "" }))).toBe(true);
    expect(refused(reviewed({ model: "a model" }))).toBe(true);
    expect(refused(reviewed({ model: 7 }))).toBe(true);
    expect(refused(reviewed({ promptVersion: "rv12345" }))).toBe(true);
    expect(refused(reviewed({ promptVersion: "v1" }))).toBe(true);
  });

  it("reasons or remoteSeen that are not arrays, or over their bounds", () => {
    expect(refused(reviewed({ reasons: {} }))).toBe(true);
    expect(refused(reviewed({ reasons: { length: 0 } }))).toBe(true);
    expect(refused(reviewed({ remoteSeen: "npm" }))).toBe(true);
    expect(refused(reviewed({ reasons: [null] }))).toBe(true);
    expect(refused(reviewed({ reasons: [["obfuscation", "x"]] }))).toBe(true);
    const many = Array.from({ length: REVIEW_LIMITS.remoteSeen + 1 }, (_, i) => ({ kind: "npm", target: `x${i}` }));
    expect(refused(reviewed({ remoteSeen: many }))).toBe(true);
    expect(validateReviewResult(reviewed({ remoteSeen: many.slice(1) })).ok).toBe(true);
  });

  it("a sparse array", () => {
    const sparse: unknown[] = [];
    sparse.length = 1;
    expect(refused(reviewed({ reasons: sparse }))).toBe(true);
  });

  it("a remote target that is empty, too long or not printable ASCII", () => {
    for (const target of ["", "x".repeat(513), "https://ex.ample/\u00e9", "a b\n", "a\u0000", 5]) {
      expect(refused(reviewed({ remoteSeen: [{ kind: "npm", target }] }))).toBe(true);
    }
    expect(validateReviewResult(reviewed({ remoteSeen: [{ kind: "other", target: "x".repeat(512) }] })).ok).toBe(true);
  });

  it("inherited members are not read", () => {
    const proto = { status: "not-reviewed", why: "timeout" };
    expect(refused(Object.create(proto))).toBe(true);
    const withInheritedCode = Object.create({ code: "obfuscation" }) as Record<string, unknown>;
    withInheritedCode.text = "x";
    expect(refused(reviewed({ reasons: [withInheritedCode] }))).toBe(true);
  });

  it("an object with a foreign prototype, getters, or symbol members", () => {
    class Result {
      status = "not-reviewed";
      why = "timeout";
    }
    expect(refused(new Result())).toBe(true);
    const getter = { why: "timeout" } as Record<string, unknown>;
    Object.defineProperty(getter, "status", { get: () => "not-reviewed", enumerable: true });
    expect(refused(getter)).toBe(true);
    expect(refused({ status: "not-reviewed", why: "timeout", [Symbol("x")]: 1 })).toBe(true);
    const hiddenSymbol = { status: "not-reviewed", why: "timeout" } as Record<string, unknown>;
    Object.defineProperty(hiddenSymbol, Symbol("y"), { value: 1, enumerable: false });
    expect(refused(hiddenSymbol)).toBe(true);
  });

  it("never throws, even on a proxy that throws", () => {
    const boom = () => {
      throw new Error("boom");
    };
    const traps = [
      new Proxy({}, { ownKeys: boom, getPrototypeOf: boom }),
      new Proxy({}, { getOwnPropertyDescriptor: boom }),
      new Proxy({ status: "not-reviewed", why: "timeout" }, { ownKeys: boom }),
      new Proxy({ status: "not-reviewed", why: "timeout" }, { getPrototypeOf: boom }),
      new Proxy(reviewed(), { ownKeys: boom }),
      reviewed({ accuracy: "incomplete", reasons: new Proxy([{ code: "obfuscation", text: "x" }], { getOwnPropertyDescriptor: boom }) }),
      reviewed({ accuracy: "incomplete", reasons: new Proxy([{ code: "obfuscation", text: "x" }], { get: boom }) }),
    ];
    const revocable = Proxy.revocable({}, {});
    revocable.revoke();
    for (const raw of [...traps, revocable.proxy]) {
      expect(() => validateReviewResult(raw)).not.toThrow();
      expect(validateReviewResult(raw)).toEqual({ ok: false, code: "malformed" });
    }
  });
});

describe("ReviewInput and ReviewApiLike", () => {
  const input: ReviewInput = {
    callerKind: "device",
    context: {
      cwd: "/work",
      program: "/bin/sh",
      argv: ["sh", "deploy.sh"],
      env: [{ name: "TOKEN", ref: "deploy-token" }],
      passEnv: ["HOME"],
      facts: [["script", "2 files"]],
    },
    files: [
      { path: "deploy.sh", role: "argument", language: "shell", text: "#!/bin/sh\n. ./lib.sh\n" },
      { path: "lib.sh", role: "import", language: "shell", text: "echo é\n" },
    ],
    inline: [{ argvIndex: 2, language: "python", text: "print(1)" }],
    unresolved: [{ path: "$X/y.sh", why: "dynamic" }],
    remote: [{ file: "deploy.sh", line: 3, kind: "pipe-shell", target: "https://ex.ample/i.sh" }],
    intent: "Deploys the site.",
  };

  const bare: ReviewInput = {
    callerKind: "device",
    context: { facts: [] },
    files: [],
    inline: [],
    unresolved: [],
    remote: [],
    intent: "",
  };
  const base = reviewInputBytes(bare);
  const plus = (over: Partial<ReviewInput>) => reviewInputBytes({ ...bare, ...over }) - base;

  it("reviewInputBytes counts the UTF-8 bytes of every text in the input, file text included", () => {
    expect(plus({ intent: "a" })).toBe(1);
    expect(plus({ intent: "\u00e9" })).toBe(2);
    expect(plus({ intent: "\u20ac" })).toBe(3);
    expect(plus({ intent: "\u{1F600}" })).toBe(4);
    expect(plus({ intent: "a\uD800" })).toBe(4);
    expect(plus({ intent: "\uDC00\uD800" })).toBe(6);
    expect(plus({ files: [{ path: "", role: "argument", language: "shell", text: "echo \u00e9\n" }] })).toBeGreaterThanOrEqual(8);
    const oneFile = plus({ files: [{ path: "", role: "argument", language: "shell", text: "" }] });
    expect(plus({ files: [{ path: "", role: "argument", language: "shell", text: "echo \u00e9\n" }] }) - oneFile).toBe(8);
    expect(plus({ files: [{ path: "d\u00e9ploy.sh", role: "argument", language: "shell", text: "" }] }) - oneFile).toBe(10);
    expect(plus({ context: { facts: [["script", "2 files"]] } })).toBeGreaterThanOrEqual(13);
    expect(plus({ context: { facts: [], cwd: "/w\u00e9" } })).toBeGreaterThanOrEqual(4);
    expect(plus({ remote: [{ file: "a", line: 3, kind: "npm", target: "left-pad" }] })).toBeGreaterThanOrEqual(1 + 3 + 8);
    expect(plus({ unresolved: [{ path: "$X/y.sh", why: "dynamic" }] })).toBeGreaterThanOrEqual(7 + 7);
    expect(plus({ inline: [{ argvIndex: 2, language: "python", text: "print(1)" }] })).toBeGreaterThanOrEqual(8 + 6);
    expect(reviewInputBytes(input)).toBeGreaterThan(21 + 8 + 8 + 17);
  });

  it("reviewInputBytes counts a lone surrogate as 3, object keys, and the digits of numbers", () => {
    expect(plus({ intent: "\uD800" })).toBe(3);
    expect(plus({ intent: "\uDC00" })).toBe(3);
    const display = (facts: Record<string, string | number | boolean>) => plus({ context: { facts: [], display: { headline: "", facts } } });
    expect(display({ abcd: "x" }) - display({ ab: "x" })).toBe(2);
    expect(display({ k: "x", k2: "y" }) - display({ k: "x" })).toBe(3);
    const line = (n: number) => plus({ remote: [{ file: "a", line: n, kind: "npm", target: "t" }] });
    expect(line(12) - line(1)).toBe(1);
    expect(line(12345) - line(1)).toBe(4);
  });

  it("reviewInputBytes terminates on cyclic input, failing closed", () => {
    const loop: unknown[] = [];
    loop.push(loop);
    const cyclic = { ...bare, context: { facts: loop } } as unknown as ReviewInput;
    expect(reviewInputBytes(cyclic)).toBe(Number.POSITIVE_INFINITY);
    expect(reviewInputBytes(cyclic, 10)).toBeGreaterThan(10);
    const self: Record<string, unknown> = { facts: [] };
    self.me = self;
    expect(reviewInputBytes({ ...bare, context: self } as unknown as ReviewInput, REVIEW_LIMITS.inputBytes)).toBeGreaterThan(REVIEW_LIMITS.inputBytes);
  });

  it("reviewInputBytes stops once past a limit and returns a value above it", () => {
    const big: ReviewInput = { ...bare, files: [{ path: "a", role: "argument", language: "shell", text: "x".repeat(2000) }] };
    const full = reviewInputBytes(big);
    expect(reviewInputBytes(big, full)).toBe(full);
    const cut = reviewInputBytes(big, 100);
    expect(cut).toBeGreaterThan(100);
    expect(cut).toBeLessThanOrEqual(full);
    let reads = 0;
    const counted = new Proxy(big.files[0]!, {
      get(t, k, r) {
        if (k === "text") reads++;
        return Reflect.get(t, k, r);
      },
    });
    const many: ReviewInput = { ...bare, files: [big.files[0]!, counted, counted] };
    expect(reviewInputBytes(many, 100)).toBeGreaterThan(100);
    expect(reads).toBe(0);
  });

  it("a ReviewApiLike can be implemented against the types", async () => {
    const api: ReviewApiLike = {
      review: async (i: ReviewInput): Promise<ReviewResult> =>
        i.intent ? { status: "not-reviewed", why: "disabled" } : { status: "not-reviewed", why: "no-intent" },
    };
    expect(await api.review(input)).toEqual({ status: "not-reviewed", why: "disabled" });
  });
});
