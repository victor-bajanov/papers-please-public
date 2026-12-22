// SPDX-License-Identifier: BUSL-1.1
/**
 * Output schemas of the two calls (sent as `output_config.format`) and the
 * strict parsers the flow runs on what comes back.
 *
 * Structured outputs do not enforce string lengths or array sizes, so the
 * schemas name the shape only and the bounds are checked here and again by
 * the contract's `validateReviewResult` (spec §5.1 limits, SR-D37 text rule).
 *
 * Parsing is strict: `parseStrictJson` refuses a duplicate member at any
 * depth (with `JSON.parse` the last one would win, so a model could print a
 * verdict and then overwrite it) and a lone surrogate; every object must have
 * exactly the schema's members. `model`, `promptVersion` and `cacheHit` are
 * never read from model output: the flow sets them.
 *
 * Line breaks (RW1-D3): the prompts ask for single-line text, and
 * `singleLine` collapses runs of CR, LF, tab and space in each free-text
 * field to one space and trims the ends before the text rule runs, so an
 * honest paragraph break is not `malformed`. Nothing else is rewritten:
 * U+2028, bidi controls, variation selectors and the rest still refuse the
 * result. Remote targets are not rewritten at all.
 */
import {
  REVIEW_ACCURACIES,
  REVIEW_LIMITS,
  REVIEW_REASON_CODES,
  REVIEW_REMOTE_SEEN_KINDS,
  parseStrictJson,
  type ReviewAccuracy,
  type ReviewReason,
  type ReviewRemoteSeen,
} from "@papers-please/contract";
import type { JsonSchema } from "./model.js";

/** What the describe call may report as an effect (input to the judge only; never shown). */
export const EFFECT_KINDS = Object.freeze([
  "network",
  "file-write",
  "file-delete",
  "process",
  "credential",
  "persistence",
  "security-config",
  "remote-code",
  "obfuscation",
  "reviewer-text",
  "unseen-code",
  "other",
] as const);
export type EffectKind = (typeof EFFECT_KINDS)[number];

export const DESCRIBE_LIMITS = Object.freeze({ effects: 32, effectText: 300 });

export interface Effect {
  readonly kind: EffectKind;
  readonly text: string;
}

export interface DescribeOutput {
  readonly description: string;
  readonly effects: readonly Effect[];
  readonly remoteSeen: readonly ReviewRemoteSeen[];
}

export interface JudgeOutput {
  readonly accuracy: ReviewAccuracy;
  readonly dangerous: boolean;
  readonly reasons: readonly ReviewReason[];
}

function deepFreeze<T>(v: T): T {
  if (typeof v === "object" && v !== null) {
    for (const k of Object.keys(v)) deepFreeze((v as Record<string, unknown>)[k]);
    Object.freeze(v);
  }
  return v;
}

const str = { type: "string" };

export const DESCRIBE_SCHEMA: JsonSchema = deepFreeze({
  type: "object",
  additionalProperties: false,
  required: ["description", "effects", "remoteSeen"],
  properties: {
    description: str,
    effects: {
      type: "array",
      items: {
        type: "object",
        additionalProperties: false,
        required: ["kind", "text"],
        properties: { kind: { type: "string", enum: [...EFFECT_KINDS] }, text: str },
      },
    },
    remoteSeen: {
      type: "array",
      items: {
        type: "object",
        additionalProperties: false,
        required: ["kind", "target"],
        properties: { kind: { type: "string", enum: [...REVIEW_REMOTE_SEEN_KINDS] }, target: str },
      },
    },
  },
});

export const JUDGE_SCHEMA: JsonSchema = deepFreeze({
  type: "object",
  additionalProperties: false,
  required: ["accuracy", "dangerous", "reasons"],
  properties: {
    accuracy: { type: "string", enum: [...REVIEW_ACCURACIES] },
    dangerous: { type: "boolean" },
    reasons: {
      type: "array",
      items: {
        type: "object",
        additionalProperties: false,
        required: ["code", "text"],
        properties: { code: { type: "string", enum: [...REVIEW_REASON_CODES] }, text: str },
      },
    },
  },
});

class Bad extends Error {}
function bad(): never {
  throw new Bad();
}

/** Collapses CR, LF, tab and space runs to one space and trims the ends (RW1-D3). */
export function singleLine(s: string): string {
  return s.replace(/[\r\n\t ]+/g, " ").replace(/^ | $/g, "");
}

function record(raw: unknown, keys: readonly string[]): Record<string, unknown> {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) bad();
  const own = Object.keys(raw);
  if (own.length !== keys.length || Reflect.ownKeys(raw).length !== keys.length) bad();
  for (const k of own) if (!keys.includes(k)) bad();
  return raw as Record<string, unknown>;
}

function array(raw: unknown, max: number): unknown[] {
  if (!Array.isArray(raw) || raw.length > max) bad();
  return raw;
}

function member<T extends string>(list: readonly T[], v: unknown): T {
  if (typeof v !== "string" || !list.includes(v as T)) bad();
  return v as T;
}

function freeText(v: unknown, max: number): string {
  if (typeof v !== "string" || v.length > 4 * max) bad();
  const s = singleLine(v);
  if (s.length === 0 || s.length > max) bad();
  return s;
}

function parse<T>(text: string, read: (v: unknown) => T): T | null {
  const p = parseStrictJson(text);
  if (!p.ok) return null;
  try {
    return deepFreeze(read(p.value));
  } catch (e) {
    if (e instanceof Bad) return null;
    throw e;
  }
}

/** The describe call's output, or `null` when it is not exactly the schema within the bounds. */
export function parseDescribeOutput(text: string): DescribeOutput | null {
  return parse(text, (v) => {
    const r = record(v, ["description", "effects", "remoteSeen"]);
    return {
      description: freeText(r.description, REVIEW_LIMITS.description),
      effects: array(r.effects, DESCRIBE_LIMITS.effects).map((e) => {
        const x = record(e, ["kind", "text"]);
        return { kind: member(EFFECT_KINDS, x.kind), text: freeText(x.text, DESCRIBE_LIMITS.effectText) };
      }),
      remoteSeen: array(r.remoteSeen, REVIEW_LIMITS.remoteSeen).map((e) => {
        const x = record(e, ["kind", "target"]);
        if (typeof x.target !== "string") bad();
        return { kind: member(REVIEW_REMOTE_SEEN_KINDS, x.kind), target: x.target };
      }),
    };
  });
}

/** The judge call's output, or `null` when it is not exactly the schema within the bounds. */
export function parseJudgeOutput(text: string): JudgeOutput | null {
  return parse(text, (v) => {
    const r = record(v, ["accuracy", "dangerous", "reasons"]);
    if (typeof r.dangerous !== "boolean") bad();
    return {
      accuracy: member(REVIEW_ACCURACIES, r.accuracy),
      dangerous: r.dangerous,
      reasons: array(r.reasons, REVIEW_LIMITS.reasons).map((e) => {
        const x = record(e, ["code", "text"]);
        return { code: member(REVIEW_REASON_CODES, x.code), text: freeText(x.text, REVIEW_LIMITS.reasonText) };
      }),
    };
  });
}
