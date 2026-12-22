// SPDX-License-Identifier: BUSL-1.1
/**
 * The review flow (spec §5): `runReview(input, deps)` answers a
 * `ReviewResult` and never throws.
 *
 * 0. Shape: an input of the wrong shape, or an ill-formed intent, is
 *    `malformed` before any work (RW1-D17).
 * 1. Size: `reviewInputBytes` over the whole input (SR-D37); over
 *    `REVIEW_LIMITS.inputBytes` is `too-large`, as is more than
 *    `PROMPT_LIMITS.texts` files and inline programs together, and (at the
 *    call it concerns, before that call) a prompt that renders over
 *    `PROMPT_LIMITS.userBytes` (SR-D47).
 * 2. Everything else runs under one deadline of 60 s (spec §5.2, both calls
 *    together); on expiry the in-flight call is aborted and the late answer
 *    is neither returned nor cached.
 * 3. Cache (optional dep): a validated hit is returned with `cacheHit: true`.
 * 4. Comment stripping of every file and inline program (spec §5.5). The
 *    reviewer-addressed scan runs over `textsToScan` of each answer: the
 *    kept lines and removed comments of stripped text (SR-D43), and the
 *    whole of every unstripped text, in any language and for any reason
 *    (SR-D40), except shell, whose comments are read and, wherever the
 *    lexer is unsure, the rest whole (SR-D52); the model sees every text whole. A stripped answer without a string `kept` list is a fault. The scan must answer a boolean. A stripper
 *    fault leaves that text unstripped and keeps the verdict out of the cache.
 * 5. Describe: context, code and the `unresolved` list, never the intent;
 *    its shown parts are validated before the judge runs. 6. Judge: the
 *    first call's output, the context, the `unresolved` list and the intent
 *    framed as a claim (SR-D41).
 * 7. Composition: a scan hit forces `dangerous` and the
 *    `reviewer-addressed` reason whatever the model said (RW1-D6); any danger
 *    code makes the result dangerous (RW1-D16). `model` is the configured
 *    client's, `promptVersion` this library's, `cacheHit` false; none is
 *    read from model output. The result goes through the contract's
 *    `validateReviewResult`; a refusal there is `malformed`.
 *
 * Model outcomes: refusal → `refused`; `max_tokens`, unparseable or
 * out-of-schema output → `malformed`; a network or API fault, or a client
 * that throws → `unavailable`.
 */
import {
  REVIEW_CALLER_KINDS,
  REVIEW_DANGER_REASON_CODES,
  REVIEW_FILE_ROLES,
  REVIEW_LANGUAGES,
  REVIEW_LIMITS,
  REVIEW_REMOTE_KINDS,
  REVIEW_UNRESOLVED_WHYS,
  reviewInputBytes,
  validateReviewResult,
  type NotReviewedResult,
  type ReviewInput,
  type ReviewNotReviewedWhy,
  type ReviewReason,
  type ReviewResult,
} from "@papers-please/contract";
import { ReviewCache, reviewCacheKey } from "./cache.js";
import type { ModelAnswer, ModelClient, ModelRequest } from "./model.js";
import {
  PROMPT_LIMITS,
  PROMPT_TOO_LARGE,
  PROMPT_VERSION,
  buildDescribePrompt,
  buildJudgePrompt,
  cryptoRandom,
  type PromptCode,
  type PromptTooLarge,
  type RandomBytes,
} from "./prompts.js";
import { parseDescribeOutput, parseJudgeOutput } from "./schema.js";
import type { CommentStripperLike, ReviewerAddressedScan, StripResult } from "./strip-api.js";
import { mayRunShellTextAsOther, textsToScan } from "./strip/index.js";

/** Both calls together (spec §5.2). */
export const REVIEW_TIME_LIMIT_MS = 60_000;

/** The fixed text of the reason a scan hit adds. */
export const REVIEWER_ADDRESSED_TEXT =
  "The code's comments contain text addressed to a reviewer or approval process (fixed word scan).";

/** Time, injectable so tests can run a fake clock. `sleep` rejects or never settles once `signal` aborts. */
export interface Clock {
  sleep(ms: number, signal: AbortSignal): Promise<void>;
}

export const systemClock: Clock = {
  sleep(ms, signal) {
    return new Promise((resolve, reject) => {
      if (signal.aborted) return reject(new Error("aborted"));
      const t = setTimeout(resolve, ms);
      signal.addEventListener("abort", () => {
        clearTimeout(t);
        reject(new Error("aborted"));
      });
    });
  },
};

export interface ReviewDeps {
  readonly model: ModelClient;
  readonly stripper: CommentStripperLike;
  readonly scanReviewerAddressed: ReviewerAddressedScan;
  /** Result cache; absent means no caching. */
  readonly cache?: ReviewCache;
  readonly clock?: Clock;
  /** Random bytes for the data-block delimiters. */
  readonly random?: RandomBytes;
  /**
   * Version of the stripper and of the scan word list, bound into the cache
   * key (a verdict depends on both). The entrypoint passes the strip
   * module's version; absent means `""`.
   */
  readonly stripVersion?: string;
}

function notReviewed(why: ReviewNotReviewedWhy): NotReviewedResult {
  return Object.freeze({ status: "not-reviewed", why });
}

class Stop extends Error {
  constructor(readonly why: ReviewNotReviewedWhy) {
    super(why);
  }
}

async function ask(
  call: (request: ModelRequest, signal: AbortSignal) => Promise<ModelAnswer>,
  request: ModelRequest | null | PromptTooLarge,
  signal: AbortSignal,
): Promise<string> {
  if (request === PROMPT_TOO_LARGE) throw new Stop("too-large");
  if (request === null) throw new Stop("malformed");
  let answer: ModelAnswer;
  try {
    answer = await call(request, signal);
  } catch {
    throw new Stop("unavailable");
  }
  switch (answer?.kind) {
    case "text":
      if (typeof answer.text !== "string") throw new Stop("malformed");
      return answer.text;
    case "refusal":
      throw new Stop("refused");
    case "unavailable":
      throw new Stop("unavailable");
    default:
      throw new Stop("malformed");
  }
}

interface Stripped {
  readonly code: PromptCode;
  readonly scanned: readonly string[];
  /** The stripper threw or answered an ill-shaped result: the verdict is not cached. */
  readonly faulted: boolean;
}

async function stripOne(
  stripper: CommentStripperLike,
  language: string,
  text: string,
  meta: Record<string, string | number>,
  lexShell: boolean,
): Promise<Stripped> {
  // a shell text is lexed for its comments only when nothing in argv may run it as another language (SR-D52)
  const scanLanguage = language === "shell" && !lexShell ? undefined : language;
  let r: StripResult | null = null;
  let faulted = true;
  try {
    const out = await stripper.strip(language, text);
    if (
      out &&
      typeof out.text === "string" &&
      typeof out.stripped === "boolean" &&
      Array.isArray(out.comments) &&
      out.comments.every((c) => typeof c === "string") &&
      Array.isArray(out.kept) &&
      out.kept.every((c) => typeof c === "string")
    ) {
      r = out;
      faulted = false;
    }
  } catch {
    r = null;
  }
  if (r !== null && r.stripped) {
    // The kept lines (`#!`, a Python encoding declaration) stay in the text
    // the model sees, so they are scanned with the removed comments (SR-D43).
    return { code: { meta: { ...meta, commentsStripped: true }, text: r.text }, scanned: textsToScan(r, scanLanguage), faulted };
  }
  // Unstripped, for any reason and in any language: the model sees the
  // original text. The scan runs over all of it (SR-D40), except in shell,
  // where it reads the comments and, wherever the lexer is unsure, the rest
  // whole (SR-D52).
  return {
    code: { meta: { ...meta, commentsStripped: false }, text },
    scanned: textsToScan({ text, stripped: false, comments: [], kept: [] }, scanLanguage),
    faulted,
  };
}

function withForcedReason(reasons: readonly ReviewReason[]): ReviewReason[] {
  if (reasons.some((r) => r.code === "reviewer-addressed")) return [...reasons];
  const forced: ReviewReason = { code: "reviewer-addressed", text: REVIEWER_ADDRESSED_TEXT };
  return [forced, ...reasons.filter((r) => r.text !== forced.text).slice(0, REVIEW_LIMITS.reasons - 1)];
}

async function work(input: ReviewInput, deps: ReviewDeps, signal: AbortSignal): Promise<ReviewResult> {
  const random = deps.random ?? cryptoRandom;
  const model = deps.model.model;

  let key: string | null = null;
  if (deps.cache) {
    try {
      key = await reviewCacheKey({ promptVersion: PROMPT_VERSION, model, input, stripVersion: deps.stripVersion ?? "" });
    } catch {
      key = null;
    }
    if (key !== null) {
      const hit = await deps.cache.get(key, { model, promptVersion: PROMPT_VERSION });
      if (hit) return hit;
    }
  }

  const lexShell = !mayRunShellTextAsOther(input.context.program, input.context.argv);
  const files = await Promise.all(
    input.files.map((f) => stripOne(deps.stripper, f.language, f.text, { path: f.path, role: f.role, language: f.language }, lexShell)),
  );
  const inline = await Promise.all(
    input.inline.map((c) => stripOne(deps.stripper, c.language, c.text, { argvIndex: c.argvIndex, language: c.language }, lexShell)),
  );
  let addressed: unknown;
  try {
    addressed = deps.scanReviewerAddressed([...files, ...inline].flatMap((s) => s.scanned));
  } catch {
    throw new Stop("unavailable");
  }
  // A deterministic control answers exactly true or false; anything else is a fault, not "no hit".
  if (typeof addressed !== "boolean") throw new Stop("unavailable");
  const faulted = [...files, ...inline].some((s) => s.faulted);

  const describeText = await ask(
    (r, s) => deps.model.describe(r, s),
    buildDescribePrompt(
      {
        callerKind: input.callerKind,
        context: input.context,
        files: files.map((f) => f.code),
        inline: inline.map((c) => c.code),
        unresolved: input.unresolved,
        remote: input.remote,
      },
      random,
    ),
    signal,
  );
  const described = parseDescribeOutput(describeText);
  if (described === null) throw new Stop("malformed");
  // The shown parts (description, remoteSeen) must pass the contract's rule
  // before they are fed to the judge; the verdict members are placeholders.
  const shownHalf = validateReviewResult({
    status: "reviewed",
    description: described.description,
    accuracy: "incomplete",
    dangerous: false,
    reasons: [],
    remoteSeen: [...described.remoteSeen],
    model,
    promptVersion: PROMPT_VERSION,
    cacheHit: false,
  });
  if (!shownHalf.ok) throw new Stop("malformed");

  const judgeText = await ask(
    (r, s) => deps.model.judge(r, s),
    buildJudgePrompt(
      { callerKind: input.callerKind, context: input.context, described, unresolved: input.unresolved, intent: input.intent },
      random,
    ),
    signal,
  );
  const judged = parseJudgeOutput(judgeText);
  if (judged === null) throw new Stop("malformed");

  const reasons = addressed ? withForcedReason(judged.reasons) : [...judged.reasons];
  // Any danger code makes the result dangerous (RW1-D16): the page never
  // shows a danger finding without the red box.
  const dangerous =
    addressed || judged.dangerous || reasons.some((r) => (REVIEW_DANGER_REASON_CODES as readonly string[]).includes(r.code));
  const checked = validateReviewResult({
    status: "reviewed",
    description: described.description,
    accuracy: judged.accuracy,
    dangerous,
    reasons,
    remoteSeen: [...described.remoteSeen],
    model,
    promptVersion: PROMPT_VERSION,
    cacheHit: false,
  });
  if (!checked.ok || checked.result.status !== "reviewed") throw new Stop("malformed");
  if (deps.cache && key !== null && !faulted && !signal.aborted) await deps.cache.put(key, checked.result);
  return checked.result;
}

const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function arrayOf(v: unknown, ok: (x: Record<string, unknown>) => boolean): boolean {
  return Array.isArray(v) && v.every((x) => isObject(x) && ok(x));
}

function oneOf(list: readonly string[], v: unknown): boolean {
  return typeof v === "string" && list.includes(v);
}

const isIndex = (v: unknown): boolean => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;

/**
 * The input's shape, checked before any work (RW1-D17): the review Worker
 * has one trusted caller, but a value that would land outside a data block
 * (`callerKind`) or be printed as `undefined` must never reach a prompt.
 * The intent must be a well-formed string (it is also hashed into the key).
 */
function wellShaped(input: unknown): input is ReviewInput {
  if (!isObject(input)) return false;
  if (!oneOf(REVIEW_CALLER_KINDS, input.callerKind)) return false;
  if (typeof input.intent !== "string" || input.intent.length === 0 || LONE_SURROGATE.test(input.intent)) return false;
  if (!isObject(input.context) || !Array.isArray(input.context.facts)) return false;
  return (
    arrayOf(
      input.files,
      (f) =>
        typeof f.path === "string" && typeof f.text === "string" && oneOf(REVIEW_FILE_ROLES, f.role) && oneOf(REVIEW_LANGUAGES, f.language),
    ) &&
    arrayOf(input.inline, (c) => isIndex(c.argvIndex) && typeof c.text === "string" && oneOf(REVIEW_LANGUAGES, c.language)) &&
    arrayOf(input.unresolved, (u) => typeof u.path === "string" && oneOf(REVIEW_UNRESOLVED_WHYS, u.why)) &&
    arrayOf(
      input.remote,
      (r) => typeof r.file === "string" && isIndex(r.line) && oneOf(REVIEW_REMOTE_KINDS, r.kind) && typeof r.target === "string",
    )
  );
}

/** Runs one review. Never throws; every fault is a `not-reviewed` result. */
export async function runReview(input: ReviewInput, deps: ReviewDeps): Promise<ReviewResult> {
  try {
    if (!wellShaped(input)) return notReviewed("malformed");
  } catch {
    return notReviewed("malformed");
  }
  try {
    const limit = REVIEW_LIMITS.inputBytes;
    if (reviewInputBytes(input, limit) > limit) return notReviewed("too-large");
    if (input.files.length + input.inline.length > PROMPT_LIMITS.texts) return notReviewed("too-large");
  } catch {
    return notReviewed("too-large");
  }
  const controller = new AbortController();
  const clock = deps.clock ?? systemClock;
  const timeout = new Promise<ReviewResult>((resolve) => {
    clock.sleep(REVIEW_TIME_LIMIT_MS, controller.signal).then(
      () => {
        controller.abort();
        resolve(notReviewed("timeout"));
      },
      () => {
        // cancelled: the review finished first
      },
    );
  });
  const reviewed = work(input, deps, controller.signal).catch((e: unknown) =>
    notReviewed(e instanceof Stop ? e.why : "unavailable"),
  );
  try {
    return await Promise.race([reviewed, timeout]);
  } finally {
    controller.abort();
  }
}
