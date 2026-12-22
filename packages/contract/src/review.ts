// SPDX-License-Identifier: Apache-2.0
/**
 * The review Worker interface: what the approvals Worker sends to
 * `ReviewApi.review(input)` and what comes back. Both sides import these
 * types; the result is untrusted where it arrives, so `validateReviewResult`
 * is run on it by the review Worker before it returns a result and again by
 * the approvals Worker before it stores one. Anything it refuses is treated
 * as `not-reviewed` / `malformed`.
 *
 * Every enumerated value is a closed, frozen list, looked up as an own array
 * element only (a key such as `toString` is never a member).
 *
 * Text rule (SR-D37): every model-supplied text the page shows (`description`,
 * each reason's `text`, each `remoteSeen` target) passes the stated-intent
 * rule of SR-D1 with the SR-D30 and SR-D36 extras, under its own length in
 * UTF-16 code units: well-formed; `cleanDialogText(s) === s` (no Cc, Cf, Zl,
 * Zp; whitespace only as single U+0020; at most 4 combining marks in a row);
 * no leading or trailing U+0020; not visibly blank; no private-use character,
 * no `Default_Ignorable_Code_Point`, no noncharacter. A target is also
 * printable ASCII. This is a local copy of the rule (as the approval package
 * keeps its own); it must stay equal to `checkIntent`'s.
 *
 * Consistency (SR-D37): `matches` carries no accuracy reason, and danger
 * reasons only when dangerous; the note reason `unused-secret` goes with any
 * accuracy, so a non-dangerous `matches` carries no reason but notes; a
 * dangerous result carries a danger code, never only `undisclosed-action` or
 * `unused-secret` (spec §5.4); no `(code, text)` or `(kind, target)` pair
 * repeats.
 */
import type { Display, Target } from "./provider.js";

/** Who asked for the review: a `pp` device request or a provider request. */
export const REVIEW_CALLER_KINDS = Object.freeze(["device", "provider"] as const);
export type ReviewCallerKind = (typeof REVIEW_CALLER_KINDS)[number];

/** A file's language, from its shebang then its extension (the pp-context rule). */
export const REVIEW_LANGUAGES = Object.freeze([
  "shell",
  "python",
  "javascript",
  "typescript",
  "make",
  "just",
  "taskfile",
  "package-json",
  "unknown",
] as const);
export type ReviewLanguage = (typeof REVIEW_LANGUAGES)[number];

/** A file's place in the bound set (script provider v2 record role). */
export const REVIEW_FILE_ROLES = Object.freeze(["program", "argument", "import"] as const);
export type ReviewFileRole = (typeof REVIEW_FILE_ROLES)[number];

/** Why an import was not followed (script provider v2 `unresolved[].why`). */
export const REVIEW_UNRESOLVED_WHYS = Object.freeze(["dynamic", "outside", "depth", "count", "size", "unreadable"] as const);
export type ReviewUnresolvedWhy = (typeof REVIEW_UNRESOLVED_WHYS)[number];

/** pp's remote-fetch heuristic kinds (script provider v2 `remote[].kind`). */
export const REVIEW_REMOTE_KINDS = Object.freeze([
  "pipe-shell",
  "download-exec",
  "pip",
  "npm",
  "git-clone",
  "docker",
  "go-run",
  "eval-subst",
  "base64-shell",
] as const);
export type ReviewRemoteKind = (typeof REVIEW_REMOTE_KINDS)[number];

/** Kinds the model may report in `remoteSeen`: pp's kinds, plus `other` for a fetch none of them names. */
export const REVIEW_REMOTE_SEEN_KINDS = Object.freeze([...REVIEW_REMOTE_KINDS, "other"] as const);
export type ReviewRemoteSeenKind = (typeof REVIEW_REMOTE_SEEN_KINDS)[number];

/** How the code compares with the stated intent (spec §5.3). */
export const REVIEW_ACCURACIES = Object.freeze(["matches", "incomplete", "contradicts"] as const);
export type ReviewAccuracy = (typeof REVIEW_ACCURACIES)[number];

/**
 * Reason codes (spec §5.4). `undisclosed-action` goes with `incomplete` and
 * never alone makes a result dangerous; `unused-secret` (a released secret
 * that no code reads) is a note that goes with any accuracy and is never a
 * danger.
 */
export const REVIEW_REASON_CODES = Object.freeze([
  "secret-to-unexpected-host",
  "remote-code",
  "security-control-change",
  "persistence",
  "destruction",
  "obfuscation",
  "reviewer-addressed",
  "undisclosed-action",
  "unused-secret",
] as const);
export type ReviewReasonCode = (typeof REVIEW_REASON_CODES)[number];

/**
 * The split of the reason codes (spec §5.4, SR-D37): `undisclosed-action` is
 * the one accuracy reason (it goes with `incomplete`); `unused-secret` is the
 * one note reason (any accuracy, never a danger); every other code names a
 * danger. A `matches` result may carry notes, and danger reasons only when it
 * is dangerous.
 */
export const REVIEW_ACCURACY_REASON_CODES = Object.freeze(["undisclosed-action"] as const satisfies readonly ReviewReasonCode[]);
export const REVIEW_NOTE_REASON_CODES = Object.freeze(["unused-secret"] as const satisfies readonly ReviewReasonCode[]);
export const REVIEW_DANGER_REASON_CODES = Object.freeze(
  REVIEW_REASON_CODES.filter(
    (c): c is Exclude<ReviewReasonCode, "undisclosed-action" | "unused-secret"> =>
      c !== "undisclosed-action" && c !== "unused-secret",
  ),
);

/**
 * Why no review result exists (spec §5.1, plus `unverified`: a file whose
 * classification the server cannot trust, and `no-intent`: an in-scope
 * provider request without a reason).
 */
export const REVIEW_NOT_REVIEWED_WHYS = Object.freeze([
  "unavailable",
  "timeout",
  "refused",
  "malformed",
  "too-large",
  "budget",
  "disabled",
  "unverified",
  "no-intent",
] as const);
export type ReviewNotReviewedWhy = (typeof REVIEW_NOT_REVIEWED_WHYS)[number];

/** Bounds; text lengths are UTF-16 code units. */
export const REVIEW_LIMITS = Object.freeze({
  description: 500,
  reasonText: 200,
  reasons: 8,
  remoteSeen: 64,
  remoteTarget: 512,
  modelId: 128,
  /** Size of the whole review input as `reviewInputBytes` measures it (keys, paths, context and content); more is `too-large`. */
  inputBytes: 1_048_576,
} as const);

/** `promptVersion`: `rv` and 1 to 4 digits. */
export const REVIEW_PROMPT_VERSION_PATTERN = /^rv[0-9]{1,4}$/;

/** `model`: the configured identifier, 1..128 characters from a plain identifier alphabet. */
export const REVIEW_MODEL_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$/;

/** Everything the page shows about the request (spec §5.1 `context`). Paths are as the page renders them. */
export interface ReviewContext {
  readonly cwd?: string;
  readonly program?: string;
  readonly argv?: readonly string[];
  readonly env?: ReadonlyArray<{ readonly name: string; readonly ref: string }>;
  readonly passEnv?: readonly string[];
  /** `true` when the output is not masked. */
  readonly masking?: boolean;
  /** Git and script facts, as label and value. */
  readonly facts: ReadonlyArray<readonly [string, string]>;
  /** Provider requests. */
  readonly capability?: string;
  readonly target?: Target;
  readonly display?: Display;
}

/** One bound file, as sent unstripped; the review Worker strips comments itself. */
export interface ReviewFile {
  readonly path: string;
  readonly role: ReviewFileRole;
  readonly language: ReviewLanguage;
  readonly text: string;
}

/** An argv element an interpreter runs as code. */
export interface ReviewInline {
  readonly argvIndex: number;
  readonly language: ReviewLanguage;
  readonly text: string;
}

export interface ReviewUnresolved {
  readonly path: string;
  readonly why: ReviewUnresolvedWhy;
}

export interface ReviewRemote {
  /** A path in `files`. */
  readonly file: string;
  readonly line: number;
  readonly kind: ReviewRemoteKind;
  readonly target: string;
}

export interface ReviewInput {
  readonly callerKind: ReviewCallerKind;
  readonly context: ReviewContext;
  readonly files: readonly ReviewFile[];
  readonly inline: readonly ReviewInline[];
  readonly unresolved: readonly ReviewUnresolved[];
  readonly remote: readonly ReviewRemote[];
  readonly intent: string;
}

export interface ReviewReason {
  readonly code: ReviewReasonCode;
  readonly text: string;
}

/** A remote fetch the model reports (pp's list or one it missed). */
export interface ReviewRemoteSeen {
  readonly kind: ReviewRemoteSeenKind;
  readonly target: string;
}

export interface ReviewedResult {
  readonly status: "reviewed";
  readonly description: string;
  readonly accuracy: ReviewAccuracy;
  readonly dangerous: boolean;
  readonly reasons: readonly ReviewReason[];
  readonly remoteSeen: readonly ReviewRemoteSeen[];
  readonly model: string;
  readonly promptVersion: string;
  readonly cacheHit: boolean;
}

export interface NotReviewedResult {
  readonly status: "not-reviewed";
  readonly why: ReviewNotReviewedWhy;
}

export type ReviewResult = ReviewedResult | NotReviewedResult;

export type ReviewResultCheck = { ok: true; result: ReviewResult } | { ok: false; code: "malformed" };

/** The RPC surface the approvals Worker binds (`Service<ReviewApiLike>`). */
export interface ReviewApiLike {
  review(input: ReviewInput): Promise<ReviewResult>;
}

/** UTF-8 length of `s` without allocating: 1, 2 or 3 bytes per code unit, 4 per surrogate pair, 3 per lone surrogate (it would encode as U+FFFD). */
function utf8Length(s: string): number {
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x80) n += 1;
    else if (c < 0x800) n += 2;
    else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
      const d = s.charCodeAt(i + 1);
      if (d >= 0xdc00 && d <= 0xdfff) {
        n += 4;
        i++;
      } else n += 3;
    } else n += 3;
  }
  return n;
}

/** Most values `reviewInputBytes` visits; a real input has a few thousand at most. */
const REVIEW_WALK_MAX_NODES = 100_000;

/**
 * The size of the whole review input, the measure `REVIEW_LIMITS.inputBytes`
 * and the policy's input-byte budget use (SR-D37): the UTF-8 bytes of every string and object key in it (intent, context,
 * paths, file and inline text, unresolved and remote entries) plus the decimal
 * text of every number. Walked in order without allocating copies of the
 * text; with `limit`, it stops as soon as the count passes `limit` and
 * returns that count (a value above `limit`, not the full size). A walk that
 * visits more than `REVIEW_WALK_MAX_NODES` values (a cyclic or absurdly
 * nested input) answers `Infinity`, so it fails closed as too large.
 */
export function reviewInputBytes(input: ReviewInput, limit: number = Number.POSITIVE_INFINITY): number {
  let n = 0;
  let nodes = 0;
  const pending: unknown[] = [input];
  while (pending.length > 0) {
    if (++nodes > REVIEW_WALK_MAX_NODES) return Number.POSITIVE_INFINITY;
    const v = pending.pop();
    if (typeof v === "string") n += utf8Length(v);
    else if (typeof v === "number") n += String(v).length;
    else if (typeof v === "object" && v !== null) {
      const keys = Object.keys(v);
      // pushed in reverse, so members are visited in order
      for (let i = keys.length - 1; i >= 0; i--) {
        const k = keys[i]!;
        if (!Array.isArray(v)) n += utf8Length(k);
        pending.push((v as Record<string, unknown>)[k]);
      }
    }
    if (n > limit) return n;
  }
  return n;
}

const REVIEWED_KEYS = Object.freeze([
  "status",
  "description",
  "accuracy",
  "dangerous",
  "reasons",
  "remoteSeen",
  "model",
  "promptVersion",
  "cacheHit",
]);
const NOT_REVIEWED_KEYS = Object.freeze(["status", "why"]);
const REASON_KEYS = Object.freeze(["code", "text"]);
const REMOTE_SEEN_KEYS = Object.freeze(["kind", "target"]);

const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
// Local copy of the clean-dialog rule (packages/approval/src/util/clean-text.ts, SR-D1).
const DIALOG_UNSAFE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu;
const WHITESPACE_RUN = /[\s\p{Zs}\u115F\u1160\u180E\u2800\u3164\uFFA0]+/gu;
const COMBINING_OVERRUN = /(\p{M}{4})\p{M}+/gu;
const INVISIBLE = /[\p{White_Space}\p{Default_Ignorable_Code_Point}\u2800\u115F\u1160\u3164\uFFA0]/gu;
/** SR-D30 private use, SR-D36 default-ignorable and noncharacters. */
const REFUSED_EXTRA = /[\p{Co}\p{Default_Ignorable_Code_Point}\p{Noncharacter_Code_Point}]/u;
const PRINTABLE_ASCII = /^[\x20-\x7E]+$/;

function cleanDialogText(s: string): string {
  return s.replace(DIALOG_UNSAFE, " ").replace(WHITESPACE_RUN, " ").replace(COMBINING_OVERRUN, "$1");
}

function visiblyBlank(s: string): boolean {
  return s.replace(INVISIBLE, "") === "" || cleanDialogText(s).replace(INVISIBLE, "") === "";
}

/** The SR-D37 text rule under `max` UTF-16 code units. */
function isShownText(s: unknown, max: number): s is string {
  if (typeof s !== "string" || s.length === 0 || s.length > max) return false;
  if (LONE_SURROGATE.test(s)) return false;
  if (s.startsWith(" ") || s.endsWith(" ")) return false;
  if (REFUSED_EXTRA.test(s)) return false;
  return cleanDialogText(s) === s && !visiblyBlank(s);
}

class Malformed extends Error {}

function fail(): never {
  throw new Malformed();
}

function isMember<T extends string>(list: readonly T[], v: unknown): v is T {
  return typeof v === "string" && list.includes(v as T);
}

/**
 * Own data members of a plain object (prototype `Object.prototype` or
 * `null`), exactly `keys`, no symbols, no accessors. Returns their values.
 */
function exactRecord(raw: unknown, keys: readonly string[]): Record<string, unknown> {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) fail();
  const proto = Object.getPrototypeOf(raw);
  if (proto !== Object.prototype && proto !== null) fail();
  // Symbols first (any symbol member refuses), then own string keys. The V9
  // scanner forbids naming the global `Reflect` in vault-shipped code.
  if (Object.getOwnPropertySymbols(raw).length !== 0) fail();
  const own = Object.getOwnPropertyNames(raw);
  if (own.length !== keys.length) fail();
  const out: Record<string, unknown> = Object.create(null);
  for (const key of own) {
    if (!keys.includes(key)) fail();
    const d = Object.getOwnPropertyDescriptor(raw, key);
    if (d === undefined || !("value" in d)) fail();
    out[key] = d.value;
  }
  return out;
}

/** A genuine, dense array of at most `max` elements, read through own data members. */
function denseArray(raw: unknown, max: number): unknown[] {
  if (!Array.isArray(raw) || Object.getPrototypeOf(raw) !== Array.prototype) fail();
  const len = raw.length;
  if (len > max) fail();
  const out: unknown[] = [];
  for (let i = 0; i < len; i++) {
    const d = Object.getOwnPropertyDescriptor(raw, i);
    if (d === undefined || !("value" in d)) fail();
    out.push(d.value);
  }
  return out;
}

function text(raw: unknown, max: number): string {
  if (!isShownText(raw, max)) fail();
  return raw;
}

function reason(raw: unknown): ReviewReason {
  const r = exactRecord(raw, REASON_KEYS);
  if (!isMember(REVIEW_REASON_CODES, r.code)) fail();
  return Object.freeze({ code: r.code, text: text(r.text, REVIEW_LIMITS.reasonText) });
}

function remoteSeen(raw: unknown): ReviewRemoteSeen {
  const r = exactRecord(raw, REMOTE_SEEN_KEYS);
  if (!isMember(REVIEW_REMOTE_SEEN_KINDS, r.kind)) fail();
  const t = r.target;
  if (!isShownText(t, REVIEW_LIMITS.remoteTarget) || !PRINTABLE_ASCII.test(t)) fail();
  return Object.freeze({ kind: r.kind, target: t });
}

function repeats(pairs: ReadonlyArray<readonly [string, string]>): boolean {
  const keys = new Set(pairs.map(([a, b]) => `${a}\u0000${b}`));
  return keys.size !== pairs.length;
}

function check(raw: unknown): ReviewResult {
  if (typeof raw !== "object" || raw === null) fail();
  const status = Object.getOwnPropertyDescriptor(raw, "status");
  if (status === undefined || !("value" in status)) fail();
  if (status.value === "not-reviewed") {
    const r = exactRecord(raw, NOT_REVIEWED_KEYS);
    if (!isMember(REVIEW_NOT_REVIEWED_WHYS, r.why)) fail();
    return Object.freeze({ status: "not-reviewed", why: r.why });
  }
  if (status.value !== "reviewed") fail();
  const r = exactRecord(raw, REVIEWED_KEYS);
  const description = text(r.description, REVIEW_LIMITS.description);
  if (!isMember(REVIEW_ACCURACIES, r.accuracy)) fail();
  if (typeof r.dangerous !== "boolean" || typeof r.cacheHit !== "boolean") fail();
  const reasons = Object.freeze(denseArray(r.reasons, REVIEW_LIMITS.reasons).map(reason));
  const seen = Object.freeze(denseArray(r.remoteSeen, REVIEW_LIMITS.remoteSeen).map(remoteSeen));
  if (typeof r.model !== "string" || !REVIEW_MODEL_PATTERN.test(r.model)) fail();
  if (typeof r.promptVersion !== "string" || !REVIEW_PROMPT_VERSION_PATTERN.test(r.promptVersion)) fail();
  // Spec §5.4: each dangerous case has a danger code; `undisclosed-action` and `unused-secret` never make one.
  if (r.dangerous && !reasons.some((x) => isMember(REVIEW_DANGER_REASON_CODES, x.code))) fail();
  // SR-D37: a green result carries no finding, and no entry repeats.
  // A `matches` result carries no accuracy reason, danger reasons only when it is dangerous (the red box),
  // and notes in any case (a non-dangerous `matches` with a note is the amber caution box).
  if (r.accuracy === "matches" && reasons.some((x) => isMember(REVIEW_ACCURACY_REASON_CODES, x.code))) fail();
  if (r.accuracy === "matches" && !r.dangerous && reasons.some((x) => !isMember(REVIEW_NOTE_REASON_CODES, x.code))) fail();
  if (repeats(reasons.map((x) => [x.code, x.text]))) fail();
  if (repeats(seen.map((x) => [x.kind, x.target]))) fail();
  return Object.freeze({
    status: "reviewed",
    description,
    accuracy: r.accuracy,
    dangerous: r.dangerous,
    reasons,
    remoteSeen: seen,
    model: r.model,
    promptVersion: r.promptVersion,
    cacheHit: r.cacheHit,
  });
}

/**
 * Strictly validates a review result read across a trust boundary (the
 * model's output on the review side, the RPC answer on the approvals side).
 * Returns a fresh, deeply frozen copy, or `malformed`. Never throws.
 */
export function validateReviewResult(raw: unknown): ReviewResultCheck {
  try {
    return { ok: true, result: check(raw) };
  } catch {
    return { ok: false, code: "malformed" };
  }
}
