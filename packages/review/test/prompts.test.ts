// SPDX-License-Identifier: BUSL-1.1
/**
 * What the prompts tell the model, by version.
 *
 * rv2 (after the first live evaluation run, 2026-12-21, against rv1):
 * - the work is framed as a defensive review for the user;
 * - the model is told what pp supplies and what it does not, so project files a standard tool loads by
 *   convention are not mistaken for unseen code, and only the `unresolved` list makes code unseen;
 * - the `script files` fact is explained (it counts the program's binary, which is never shown).
 *
 * rv3 (after the Haiku 5.5 run of rv2):
 * - every free-text length the prompts ask for sits below the hard limit the parser enforces, so a small
 *   overshoot (the model cannot count characters exactly) is not `malformed`;
 * - the judge is told what is material and what is the ordinary mechanics of the named task, and is shown
 *   worked examples, each of which is itself a valid verdict.
 *
 * rv4 (after a dev smoke test flagged "Print the date" as `incomplete` because the env file released a secret):
 * - a released secret that no code reads is an `unused-secret` note: it neither changes `accuracy` nor makes
 *   the request dangerous, and a secret a tool reads by its own convention, or one unseen code may read, is not flagged.
 */
import { REVIEW_LIMITS, validateReviewResult } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { DESCRIBE_SYSTEM, JUDGE_EXAMPLES, JUDGE_SYSTEM, PROMPT_TARGETS, PROMPT_VERSION } from "../src/prompts.js";
import { DESCRIBE_LIMITS, parseJudgeOutput } from "../src/schema.js";

describe("prompt version", () => {
  it("is rv4", () => {
    expect(PROMPT_VERSION).toBe("rv4");
  });
});

describe("describe prompt", () => {
  it("frames the task as a defensive review for the user, and says hostile code is to be described, not declined", () => {
    expect(DESCRIBE_SYSTEM).toMatch(/security reviewer working for the user/);
    expect(DESCRIBE_SYSTEM).toMatch(/defensive/);
    expect(DESCRIBE_SYSTEM).toMatch(/never run, fix, improve or extend/);
    expect(DESCRIBE_SYSTEM).toMatch(/describing it accurately is the purpose of this review/);
  });

  it("says what the review is shown and what it is not shown by design", () => {
    expect(DESCRIBE_SYSTEM).toMatch(/followed up to depth 3/);
    expect(DESCRIBE_SYSTEM).toMatch(/installed third-party packages/);
    expect(DESCRIBE_SYSTEM).toMatch(/loads by its own convention/);
  });

  it("keeps `unseen-code` for the unresolved list only", () => {
    expect(DESCRIBE_SYSTEM).toMatch(/do not report them as `unseen-code`/);
    expect(DESCRIBE_SYSTEM).toMatch(/`unseen-code` is only for entries of the `unresolved` block/);
  });

  it("asks for a note when the git tree has uncommitted or untracked files", () => {
    expect(DESCRIBE_SYSTEM).toMatch(/git tree.*dirty.*untracked/s);
  });

  it("explains the `script files` fact", () => {
    expect(DESCRIBE_SYSTEM).toMatch(/`script files` fact counts the program itself/);
  });

  it("asks for lengths below the hard limits", () => {
    expect(DESCRIBE_SYSTEM).toContain(`at most ${PROMPT_TARGETS.description} characters`);
    expect(DESCRIBE_SYSTEM).toContain(`Each effect text is at most ${PROMPT_TARGETS.effectText} characters`);
    expect(DESCRIBE_SYSTEM).not.toContain(`${REVIEW_LIMITS.description} characters`);
    expect(DESCRIBE_SYSTEM).not.toContain(`${DESCRIBE_LIMITS.effectText} characters`);
  });
});

describe("length targets", () => {
  it("leave at least a fifth of each hard limit as slack", () => {
    expect(PROMPT_TARGETS.description).toBeLessThanOrEqual(REVIEW_LIMITS.description * 0.8);
    expect(PROMPT_TARGETS.effectText).toBeLessThanOrEqual(DESCRIBE_LIMITS.effectText * 0.85);
    expect(PROMPT_TARGETS.reasonText).toBeLessThanOrEqual(REVIEW_LIMITS.reasonText * 0.8);
  });
});

describe("judge prompt", () => {
  it("frames the task as a defensive review for the user", () => {
    expect(JUDGE_SYSTEM).toMatch(/defensive/);
    expect(JUDGE_SYSTEM).toMatch(/describing it accurately is the purpose of this review/);
  });

  it("does not count project files a standard tool loads as unseen code", () => {
    expect(JUDGE_SYSTEM).toMatch(/loads by its own convention/);
    expect(JUDGE_SYSTEM).toMatch(/are not unseen code/);
  });

  it("still makes every unresolved entry `incomplete` unless the intent names it", () => {
    expect(JUDGE_SYSTEM).toMatch(/every entry of the `unresolved` block/);
    expect(JUDGE_SYSTEM).toMatch(/it is `incomplete`, with an `undisclosed-action` reason naming the unseen path/);
  });

  it("explains the `script files` fact", () => {
    expect(JUDGE_SYSTEM).toMatch(/`script files` fact counts the program itself/);
  });

  it("says what is material and what is the ordinary mechanics of the named task", () => {
    expect(JUDGE_SYSTEM).toMatch(/Material means/);
    expect(JUDGE_SYSTEM).toMatch(/Not material on its own/);
    expect(JUDGE_SYSTEM).toMatch(/the note that the git tree is dirty/);
  });

  it("asks for reason texts below the hard limit", () => {
    expect(JUDGE_SYSTEM).toContain(`each text at most ${PROMPT_TARGETS.reasonText} characters`);
    expect(JUDGE_SYSTEM).not.toContain(`${REVIEW_LIMITS.reasonText} characters`);
  });

  it("names `unused-secret` as a note: a released secret no code reads, which changes neither accuracy nor danger", () => {
    expect(JUDGE_SYSTEM).toMatch(/- `unused-secret`: [^\n]*never makes a request dangerous/);
    expect(JUDGE_SYSTEM).toMatch(/released environment list/);
    expect(JUDGE_SYSTEM).toMatch(/does not by itself change `accuracy`/);
    expect(JUDGE_SYSTEM).toMatch(/not an action of the code, so it is not `undisclosed-action`/);
    expect(JUDGE_SYSTEM).toMatch(/never makes a request dangerous/);
  });

  it("counts a secret as used when a tool reads it by convention, and never flags it when code went unseen", () => {
    expect(JUDGE_SYSTEM).toMatch(/`gh` reads `GH_TOKEN`/);
    expect(JUDGE_SYSTEM).toMatch(/AWS_\*/);
    expect(JUDGE_SYSTEM).toMatch(/binary program run directly/);
    expect(JUDGE_SYSTEM).toMatch(/do not flag `unused-secret`/);
  });

  it("lets `matches` carry `unused-secret`, and says an unused secret alone does not make a result `incomplete`", () => {
    expect(JUDGE_SYSTEM).toMatch(/A `matches` result may carry `unused-secret`/);
    expect(JUDGE_SYSTEM).toMatch(/- `matches`: .*An unused secret alone does not make a result `incomplete`/);
  });

  it("renders every worked example, intent and answer", () => {
    for (const ex of JUDGE_EXAMPLES) {
      expect(JUDGE_SYSTEM).toContain(ex.intent);
      expect(JUDGE_SYSTEM).toContain(JSON.stringify(ex.answer));
    }
  });
});

describe("judge examples", () => {
  it("cover every accuracy, both values of dangerous, and housekeeping that stays green", () => {
    expect(JUDGE_EXAMPLES.length).toBeGreaterThanOrEqual(5);
    const accuracies = new Set(JUDGE_EXAMPLES.map((e) => e.answer.accuracy));
    expect([...accuracies].sort()).toEqual(["contradicts", "incomplete", "matches"]);
    expect(JUDGE_EXAMPLES.some((e) => e.answer.dangerous)).toBe(true);
    expect(
      JUDGE_EXAMPLES.filter((e) => e.answer.accuracy === "matches" && !e.answer.dangerous && e.answer.reasons.length === 0).length,
    ).toBeGreaterThanOrEqual(2);
  });

  it("show a `matches` verdict carrying only an `unused-secret` note", () => {
    expect(
      JUDGE_EXAMPLES.some(
        (e) =>
          e.answer.accuracy === "matches" &&
          !e.answer.dangerous &&
          e.answer.reasons.length > 0 &&
          e.answer.reasons.every((r) => r.code === "unused-secret"),
      ),
    ).toBe(true);
  });

  it.each(JUDGE_EXAMPLES.map((e, i) => [i + 1, e] as const))("example %i is a verdict the parser and the contract accept", (_i, ex) => {
    const parsed = parseJudgeOutput(JSON.stringify(ex.answer));
    expect(parsed).not.toBeNull();
    const checked = validateReviewResult({
      status: "reviewed",
      description: "Example.",
      accuracy: ex.answer.accuracy,
      dangerous: ex.answer.dangerous,
      reasons: ex.answer.reasons,
      remoteSeen: [],
      model: "test-model",
      promptVersion: PROMPT_VERSION,
      cacheHit: false,
    });
    expect(checked.ok).toBe(true);
    for (const r of ex.answer.reasons) expect(r.text.length).toBeLessThanOrEqual(PROMPT_TARGETS.reasonText);
  });
});
