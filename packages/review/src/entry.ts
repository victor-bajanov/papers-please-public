// SPDX-License-Identifier: BUSL-1.1
/**
 * The review Worker's entrypoint (spec §5, plan SR-D16, SR-D25): one named
 * entrypoint `ReviewApi` with one method, `review(input)`, which the
 * approvals Worker calls over a service binding. The default handler answers
 * 404 to every fetch; the Worker has no route and no workers.dev URL.
 *
 * `review` never throws across RPC: every fault is a `not-reviewed` result.
 * - Configuration (`REVIEW_MODEL`, the `ANTHROPIC_API_KEY` secret, the
 *   `REVIEW_CACHE` KV binding) is read per call; anything missing, a
 *   `PASTE_…` placeholder, or ill-formed is `not-reviewed` /
 *   `REVIEW_ENTRY_FAULT_WHY` (`unavailable`) with no model call.
 * - Any other fault in the entrypoint is the same fixed why.
 * - The flow (`runReview`) checks the input's shape (`malformed`) and never
 *   throws; its result is checked once more with `validateReviewResult`
 *   before it crosses RPC (a refusal there is `malformed`).
 *
 * Wiring: the Anthropic client (key only in `x-api-key`, SR-D41), the KV
 * cache with `STRIP_VERSION` bound into its key, the tree-sitter stripper and
 * `scanReviewerAddressed` (the flow scans `textsToScan` of each answer,
 * SR-D40, SR-D43).
 *
 * Grammars: workerd refuses to compile wasm at run time, so the deployable
 * Worker imports the runtime and grammar `.wasm` files as compiled modules
 * and passes them to `createReviewWorker`; the stripper loads them with
 * `Parser.init({ instantiateWasm })` and `Language.loadSync(module)`, and
 * keeps the emscripten glue off its Node path during init (see
 * `withoutNodeGlue` in `strip/tree-sitter.ts`).
 *
 * Stripper lifecycle (one per isolate):
 * - It is created on first use, from inside `runReview`, so its init counts
 *   against the review's 60 s limit and never runs for a malformed input or
 *   a cache hit. Each call waits at most `stripInitTimeoutMs` for it; past
 *   that, the call strips nothing.
 * - Only a stripper with a grammar for every strippable language is kept. A
 *   partial or failed load is disposed and retried on a later call, at most
 *   `STRIP_INIT_ATTEMPTS` times per isolate. Every failure writes one fixed
 *   line (`STRIP_LOG`), never request content.
 * - No modules, a failed load, or a timeout means that text is not stripped:
 *   it goes to the model whole and is scanned whole (SR-D17, fail closed);
 *   a shell text, never stripped, is scanned over its comments (SR-D52).
 *
 * Strip budget (one per review call): stripping is synchronous, so the 60 s
 * timer cannot interrupt it. At most `STRIP_BUDGET.maxTexts` texts and
 * `maxChars` UTF-16 units are stripped per review, and none once
 * `budgetMs` has passed on a clock that moves (workerd's clock stands still
 * during synchronous work, so the counts are the bound there). Texts past
 * the budget go unstripped. Texts in a language the stripper does not
 * handle, or over its size cap, are not attempted and cost nothing.
 */
import { WorkerEntrypoint } from "cloudflare:workers";
import {
  validateReviewResult,
  type ReviewInput,
  type ReviewNotReviewedWhy,
  type ReviewResult,
} from "@papers-please/contract";
import { AnthropicModelClient } from "./anthropic.js";
import { ReviewCache, type KVLike } from "./cache.js";
import { loadApiKey, loadReviewModel } from "./config.js";
import { runReview, type Clock } from "./review.js";
import type { RandomBytes } from "./prompts.js";
import type { CommentStripperLike, StripResult } from "./strip-api.js";
import {
  STRIP_LANGUAGES,
  STRIP_LIMITS,
  STRIP_VERSION,
  createTreeSitterStripper,
  scanReviewerAddressed,
  unstripped,
  type CommentStripper,
  type TreeSitterModules,
} from "./strip/index.js";

export { STRIP_VERSION };

/** The one why for a configuration fault or any fault in the entrypoint itself. */
export const REVIEW_ENTRY_FAULT_WHY = "unavailable" satisfies ReviewNotReviewedWhy;

/** The review Worker's bindings, as untrusted values: each is checked per call. */
export interface ReviewEnv {
  /** var: the pinned model identifier; the committed `PASTE_REVIEW_MODEL` is refused. */
  readonly REVIEW_MODEL?: unknown;
  /** secret: the Anthropic API key, sent only in `x-api-key`. */
  readonly ANTHROPIC_API_KEY?: unknown;
  /** KV: the 30-day result cache. */
  readonly REVIEW_CACHE?: unknown;
}

/** Per review call (see the module comment). */
export interface StripBudget {
  /** Texts stripped per review. */
  readonly maxTexts: number;
  /** UTF-16 units of text stripped per review. */
  readonly maxChars: number;
  /** Milliseconds of stripping per review, where the clock moves. */
  readonly budgetMs: number;
}
export const STRIP_BUDGET: StripBudget = Object.freeze({ maxTexts: 128, maxChars: 524_288, budgetMs: 5_000 });

/** Stripper creations tried per isolate before it gives up. */
export const STRIP_INIT_ATTEMPTS = 3;

/** How long one call waits for the stripper's creation. */
export const STRIP_INIT_TIMEOUT_MS = 5_000;

/** The fixed lines the entrypoint may log (`wrangler tail`); never request content. */
export const STRIP_LOG = Object.freeze({
  /** A creation failed or lacked a grammar; it will be retried. */
  initFailed: "review: strip-init-failed",
  /** A creation did not finish within the wait; this call strips nothing. Logged once per isolate. */
  initTimeout: "review: strip-init-timeout",
  /** Every attempt failed; this isolate strips nothing from now on. Logged once. */
  unavailable: "review: strip-unavailable",
});

export interface ReviewWorkerOptions {
  /** Compiled runtime and grammar modules (wasm imports); `null` strips nothing. */
  readonly modules: TreeSitterModules | null;
  /** Tests only: a fake `fetch` for the Anthropic client. */
  readonly fetch?: typeof fetch;
  /** Tests only. */
  readonly clock?: Clock;
  /** Tests only. */
  readonly random?: RandomBytes;
  /** Tests only: stands in for `createTreeSitterStripper`. */
  readonly createStripper?: (modules: TreeSitterModules) => Promise<CommentStripper>;
  /** Defaults to `STRIP_INIT_TIMEOUT_MS`. */
  readonly stripInitTimeoutMs?: number;
  /** Defaults to `STRIP_BUDGET`. */
  readonly stripBudget?: Partial<StripBudget>;
  /** Where the fixed lines go; defaults to `console.warn`. */
  readonly log?: (line: string) => void;
  /** Milliseconds, for the strip budget; defaults to `Date.now`. */
  readonly now?: () => number;
}

const FAULT: ReviewResult = Object.freeze({ status: "not-reviewed", why: REVIEW_ENTRY_FAULT_WHY });

function hasEveryGrammar(s: unknown): s is CommentStripper {
  if (typeof s !== "object" || s === null) return false;
  const c = s as Partial<CommentStripper>;
  return (
    typeof c.strip === "function" &&
    Array.isArray(c.languages) &&
    STRIP_LANGUAGES.every((l) => (c.languages as readonly string[]).includes(l))
  );
}

const TIMED_OUT = Symbol("timed out");

function isKV(v: unknown): v is KVLike {
  return (
    typeof v === "object" &&
    v !== null &&
    typeof (v as { get?: unknown }).get === "function" &&
    typeof (v as { put?: unknown }).put === "function"
  );
}

/** A plain copy of a checked result, so nothing but data crosses RPC. */
function plain(r: ReviewResult): ReviewResult {
  if (r.status === "not-reviewed") return { status: "not-reviewed", why: r.why };
  return {
    status: "reviewed",
    description: r.description,
    accuracy: r.accuracy,
    dangerous: r.dangerous,
    reasons: r.reasons.map((x) => ({ code: x.code, text: x.text })),
    remoteSeen: r.remoteSeen.map((x) => ({ kind: x.kind, target: x.target })),
    model: r.model,
    promptVersion: r.promptVersion,
    cacheHit: r.cacheHit,
  };
}

export function createReviewWorker(options: ReviewWorkerOptions) {
  const log = (line: string): void => {
    try {
      (options.log ?? ((l: string) => console.warn(l)))(line);
    } catch {
      // logging never decides anything
    }
  };
  const now = options.now ?? (() => Date.now());
  const budget = { ...STRIP_BUDGET, ...options.stripBudget };
  const create = options.createStripper ?? createTreeSitterStripper;
  const initTimeoutMs = options.stripInitTimeoutMs ?? STRIP_INIT_TIMEOUT_MS;

  // Isolate state: the kept stripper, the creation in flight, attempts made.
  let kept: CommentStripper | null = null;
  let inflight: Promise<CommentStripper | null> | null = null;
  let attempts = 0;
  let gaveUpLogged = false;
  let timeoutLogged = false;

  const attempt = (modules: TreeSitterModules): Promise<CommentStripper | null> => {
    attempts++;
    let created: Promise<unknown>;
    try {
      created = Promise.resolve(create(modules));
    } catch (e) {
      created = Promise.reject(e);
    }
    return created
      .then(
        (s) => {
          if (hasEveryGrammar(s)) {
            kept = s;
            return s;
          }
          try {
            (s as Partial<CommentStripper> | null)?.dispose?.();
          } catch {
            // nothing to free
          }
          log(STRIP_LOG.initFailed);
          return null;
        },
        () => {
          log(STRIP_LOG.initFailed);
          return null;
        },
      )
      .finally(() => {
        inflight = null;
      });
  };

  /** The isolate's stripper, or `null` (strip nothing) when there is none within the wait. Never rejects. */
  const isolateStripper = async (): Promise<CommentStripper | null> => {
    if (kept !== null) return kept;
    const modules = options.modules;
    if (modules === null) return null;
    if (inflight === null) {
      if (attempts >= STRIP_INIT_ATTEMPTS) {
        if (!gaveUpLogged) {
          gaveUpLogged = true;
          log(STRIP_LOG.unavailable);
        }
        return null;
      }
      inflight = attempt(modules);
    }
    let timer: ReturnType<typeof setTimeout> | undefined;
    const wait = new Promise<typeof TIMED_OUT>((resolve) => {
      timer = setTimeout(() => resolve(TIMED_OUT), initTimeoutMs);
    });
    try {
      const r = await Promise.race([inflight, wait]);
      if (r !== TIMED_OUT) return r;
      if (!timeoutLogged) {
        timeoutLogged = true;
        log(STRIP_LOG.initTimeout);
      }
      return null;
    } finally {
      clearTimeout(timer);
    }
  };

  /** One review call's stripper: waits for the isolate's lazily, and spends one budget. */
  const forOneReview = (): CommentStripperLike => {
    let ready: Promise<CommentStripper | null> | undefined;
    let texts = 0;
    let chars = 0;
    let start: number | undefined;
    return {
      async strip(language: string, text: string): Promise<StripResult> {
        ready ??= isolateStripper();
        const s = await ready;
        if (s === null || !s.languages.includes(language) || text.length > STRIP_LIMITS.maxChars) return unstripped(text);
        start ??= now();
        if (texts >= budget.maxTexts || chars + text.length > budget.maxChars || now() - start >= budget.budgetMs) {
          return unstripped(text);
        }
        texts++;
        chars += text.length;
        return s.strip(language, text);
      },
    };
  };

  async function review(env: ReviewEnv | undefined, input: ReviewInput): Promise<ReviewResult> {
    const model = loadReviewModel(env?.REVIEW_MODEL);
    const apiKey = loadApiKey(env?.ANTHROPIC_API_KEY);
    const kv = env?.REVIEW_CACHE;
    if (!model.ok || !apiKey.ok || !isKV(kv)) return FAULT;
    const result = await runReview(input, {
      model: new AnthropicModelClient({
        apiKey: apiKey.value,
        model: model.value,
        ...(options.fetch ? { fetch: options.fetch } : {}),
      }),
      stripper: forOneReview(),
      scanReviewerAddressed,
      cache: new ReviewCache(kv),
      stripVersion: STRIP_VERSION,
      ...(options.clock ? { clock: options.clock } : {}),
      ...(options.random ? { random: options.random } : {}),
    });
    const checked = validateReviewResult(result);
    if (!checked.ok) return { status: "not-reviewed", why: "malformed" };
    return plain(checked.result);
  }

  class ReviewApi extends WorkerEntrypoint<ReviewEnv> {
    /** One review (spec §5.1). Never throws: every fault is a `not-reviewed` result. */
    async review(input: ReviewInput): Promise<ReviewResult> {
      try {
        return await review(this.env, input);
      } catch {
        return plain(FAULT);
      }
    }
  }

  const handler = {
    /** No public surface: every fetch is 404. */
    fetch(_request: Request): Response {
      return new Response(null, { status: 404 });
    },
  } satisfies ExportedHandler<ReviewEnv>;

  return { ReviewApi, handler };
}
