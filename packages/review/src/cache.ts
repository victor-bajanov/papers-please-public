// SPDX-License-Identifier: BUSL-1.1
/**
 * Review result cache in the review Worker's KV (spec §5.6): 30 days, keyed
 * by `SHA-256(domain ‖ promptVersion ‖ stripVersion ‖ model ‖ subject ‖
 * intent ‖ context digest)`, each part length-prefixed so no two different
 * part lists share a key. `stripVersion` names the comment stripper and the
 * reviewer-addressed word list, whose output the verdict depends on; a
 * change to either must change it. The intent reaching the key is
 * well-formed (the flow refuses a lone surrogate before this point), so
 * `TextEncoder` maps it one to one.
 *
 * Subject (RW1-D4): `ReviewInput` carries no `digestInput` or
 * `displayDigest`, so the subject is the SHA-256 of the canonical JSON of
 * what those digests stand for, as the Worker actually received it: the
 * caller kind, files (path, role, language, text), inline programs,
 * unresolved and remote lists. A provider request has no files, and its
 * Display, capability and target are in the context digest. Content that
 * differs in any byte gives another key, so a cached verdict can never be
 * served for code it was not given.
 *
 * Only `reviewed` results are stored (a timeout or refusal is retried next
 * time). A stored entry is re-read strictly and validated again; anything
 * that fails is a miss. `model` and `promptVersion` of a hit are the current
 * ones (both are in the key) and `cacheHit` is set here. A KV fault is a miss
 * on read and ignored on write.
 */
import {
  parseStrictJson,
  validateReviewResult,
  type ReviewInput,
  type ReviewedResult,
} from "@papers-please/contract";

/** The subset of a Workers KV namespace the cache uses. */
export interface KVLike {
  get(key: string, type: "text"): Promise<string | null>;
  put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void>;
}

export const CACHE_TTL_SECONDS = 30 * 24 * 60 * 60;
const KEY_DOMAIN = "papers-please-review-cache-v1";
const KEY_PREFIX = "rv:";
const STORED_KEYS = Object.freeze(["description", "accuracy", "dangerous", "reasons", "remoteSeen"]);

/**
 * Canonical JSON: object members sorted by key, `undefined` members left out.
 * Throws on a non-finite number and on any object that is not a plain object
 * or a plain array (a `Date` or `Map` would otherwise collapse to `{}` and
 * two different values would share a key); the flow then skips the cache.
 */
export function canonicalJson(v: unknown): string {
  if (v === null || typeof v === "boolean" || typeof v === "string") return JSON.stringify(v);
  if (typeof v === "number") {
    if (!Number.isFinite(v)) throw new TypeError("non-finite number");
    return JSON.stringify(v);
  }
  if (Array.isArray(v)) {
    if (Object.getPrototypeOf(v) !== Array.prototype) throw new TypeError("not a plain array");
    return `[${v.map(canonicalJson).join(",")}]`;
  }
  if (typeof v === "object") {
    const proto = Object.getPrototypeOf(v);
    if (proto !== Object.prototype && proto !== null) throw new TypeError("not a plain object");
    const keys = Object.keys(v)
      .filter((k) => (v as Record<string, unknown>)[k] !== undefined)
      .sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson((v as Record<string, unknown>)[k])}`).join(",")}}`;
  }
  throw new TypeError("not JSON");
}

const enc = new TextEncoder();

async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

function hex(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

/** `U32(len) ‖ bytes` for each part, concatenated. */
function lengthPrefixed(parts: readonly Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + 4 + p.length, 0);
  const out = new Uint8Array(total);
  const view = new DataView(out.buffer);
  let o = 0;
  for (const p of parts) {
    view.setUint32(o, p.length);
    out.set(p, o + 4);
    o += 4 + p.length;
  }
  return out;
}

/** The KV key for one review. Throws only on an input that is not JSON data (the flow then skips the cache). */
export async function reviewCacheKey(parts: {
  promptVersion: string;
  model: string;
  input: ReviewInput;
  /** The stripper and scan word-list version (MINOR-5); `""` when none is given. */
  stripVersion?: string;
}): Promise<string> {
  const { input } = parts;
  const subject = await sha256(
    enc.encode(
      canonicalJson({
        callerKind: input.callerKind,
        files: input.files,
        inline: input.inline,
        unresolved: input.unresolved,
        remote: input.remote,
      }),
    ),
  );
  const contextDigest = await sha256(enc.encode(canonicalJson(input.context)));
  const key = await sha256(
    lengthPrefixed([
      enc.encode(KEY_DOMAIN),
      enc.encode(parts.promptVersion),
      enc.encode(parts.stripVersion ?? ""),
      enc.encode(parts.model),
      subject,
      enc.encode(input.intent),
      contextDigest,
    ]),
  );
  return KEY_PREFIX + hex(key);
}

export class ReviewCache {
  constructor(private readonly kv: KVLike) {}

  /** A validated hit with `cacheHit: true`, or `null`. */
  async get(key: string, current: { model: string; promptVersion: string }): Promise<ReviewedResult | null> {
    let text: string | null;
    try {
      text = await this.kv.get(key, "text");
    } catch {
      return null;
    }
    if (typeof text !== "string") return null;
    const p = parseStrictJson(text);
    if (!p.ok || typeof p.value !== "object" || p.value === null || Array.isArray(p.value)) return null;
    const stored = p.value as Record<string, unknown>;
    const keys = Object.keys(stored);
    if (keys.length !== STORED_KEYS.length || !keys.every((k) => STORED_KEYS.includes(k))) return null;
    const checked = validateReviewResult({
      status: "reviewed",
      description: stored.description,
      accuracy: stored.accuracy,
      dangerous: stored.dangerous,
      reasons: stored.reasons,
      remoteSeen: stored.remoteSeen,
      model: current.model,
      promptVersion: current.promptVersion,
      cacheHit: true,
    });
    return checked.ok && checked.result.status === "reviewed" ? checked.result : null;
  }

  /** Stores the verdict part of a reviewed result for 30 days. Never throws. */
  async put(key: string, result: ReviewedResult): Promise<void> {
    const value = JSON.stringify({
      description: result.description,
      accuracy: result.accuracy,
      dangerous: result.dangerous,
      reasons: result.reasons,
      remoteSeen: result.remoteSeen,
    });
    try {
      await this.kv.put(key, value, { expirationTtl: CACHE_TTL_SECONDS });
    } catch {
      // a lost write costs one more review later
    }
  }
}
