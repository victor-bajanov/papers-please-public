// SPDX-License-Identifier: BUSL-1.1
/**
 * The script review runner (script-review plan SR-D12, SR-D14, SR-D15,
 * SR-D18, SR-D21, SR-D25, SR-D28, SR-D37, SR-D39, SR-D41; spec §4, §5.1,
 * §6, §7; card S3). It works in four steps, never awaiting a review inside
 * `approvals` or `requestApproval` (pp's 10 s read timeout, the provider
 * gate's 3 s guard):
 *
 * 1. **Prepare** (`prepareReview`, before the create transaction, may
 *    await): from the request alone, the review plan: whether the request is
 *    in scope (the device trigger's verdict, or the tenant's
 *    `review.providerCapabilities`), the `ReviewInput` the Worker would get
 *    (built from the checked material in this isolate: the bound files'
 *    text, inline argv words, the unresolved and remote lists, the request
 *    context and the intent), its size as `reviewInputBytes` counts it
 *    (SR-D37), and any reason known before the budget that the review cannot
 *    run (`unverified`, `no-intent`, `disabled`, `too-large`).
 * 2. **Write** (`writeReviewInTx`, inside the create transaction, no await):
 *    the budget (`budgetVerdict`), the `review` row and, when the reviewer
 *    will be called, `markReviewCalledInTx` (SR-D39), all with one `now`.
 *    A request the review cannot run for is completed at once as
 *    `not-reviewed` with its fixed `why`, with its `review.completed` event.
 *    A revision 3 device request out of scope gets an `out-of-scope` row
 *    (SR-D28); a revision 1/2 body never gets a row (it has no intent and
 *    nothing to review: under the gate it is `reviewMissing`, SR-D42).
 * 3. **Call** (`callReviewer`, after the commit, in `waitUntil`): the REVIEW
 *    binding, under a guard. Its answer is untrusted: C2's
 *    `validateReviewResult` checks it, and a `not-reviewed` answer with a
 *    `why` only the UserDO may give (`budget`, `disabled`, `unverified`,
 *    `no-intent`) is `malformed`. A throw is `unavailable`. Nothing the
 *    Worker says about `model` or `cacheHit` is trusted beyond being stored
 *    as reported.
 * 4. **Complete** (`completeReview`): stores the result (a second
 *    completion is ignored, `completeReviewInTx`), writes `review.completed`
 *    with the SR-D21 facts, and for an approval a standing row was held for
 *    (`standingHold`) and that is still pending, resolves the hold
 *    (`resolveHeldInTx`, create-service.ts): it decides only on `reviewed`,
 *    `matches`, not dangerous, and nothing unseen (SR-D41: an empty
 *    unresolved list and every text file's content sent); otherwise it
 *    writes `standing.excluded` with the SR-D14 state and sends one
 *    `review-fallback` push. The alarm completes every review past its
 *    deadline as `timeout` (`sweepDueReviews`), so an evicted object falls
 *    back to a person.
 *
 * Nothing here throws out of a transaction or the completion (invariant 4),
 * and nothing writes request content to a line, an event or an error
 * (invariant 5): events carry `reviewFactsOf` (fixed vocabularies, codes,
 * configured names, `intentDigest`), lines carry fixed fields.
 */
import {
  b64urlDecode,
  checkIntent,
  isUnmasked,
  REVIEW_LANGUAGES,
  REVIEW_LIMITS,
  REVIEW_REMOTE_KINDS,
  REVIEW_UNRESOLVED_WHYS,
  reviewInputBytes,
  validateReviewResult,
  type Binding,
  type ReviewFile,
  type ReviewInline,
  type ReviewInput,
  type ReviewLanguage,
  type ReviewRemote as WireRemote,
  type ReviewUnresolved as WireUnresolved,
} from "@papers-please/contract";
import type { ReviewAuditEntry, ReviewWhy } from "../audit/log-line";
import { budgetVerdict } from "../review/budget";
import type { DeviceReviewInput, DeviceReviewMaterial } from "../review/types";
import { DEFAULT_REVIEW_POLICY, reviewCapabilityMatches, validateReviewPolicy, type ReviewPolicy } from "../tenant/policy";
import { effects, publish, rowById, type Effects, type ServiceDeps, type StoredApproval } from "./approvals";
import { afterHold, resolveHeldInTx, type HeldResolution } from "./create-service";
import { recordEvent } from "./history";
import {
  completeReviewInTx,
  dueReviews,
  insertReviewInTx,
  intentDigestOf,
  markReviewCalledInTx,
  MAX_REVIEW_INPUT_BYTES,
  readReview,
  readReviewContent,
  reviewFactsOf,
  type NewReview,
  type ReviewOutcome,
  type ReviewPath,
  type ReviewRow,
} from "./review-store";
import type { UserState } from "./state";
import { isRecord } from "../util/record";

/** The standing decision's issuer (`standing.ts` `STANDING_ISSUER`). */
const STANDING_DECIDER = "papers-please:standing";

/** How long a review may run before the alarm completes it as `timeout` (SR-D15). */
export const REVIEW_DEADLINE_MS = 75_000;

/** How long before its approval expires a held review times out at the latest, so the person is still asked (sec-S3 MINOR-2). */
export const HOLD_EXPIRY_MARGIN_MS = 10_000;

/**
 * The deadline of a review that starts at `now`: `REVIEW_DEADLINE_MS` on,
 * but a held review's ends `HOLD_EXPIRY_MARGIN_MS` before its approval
 * expires when that is sooner (never before `now + 1 s`), so a short TTL
 * still falls back to a person in time.
 */
export function reviewDeadlineOf(now: number, expiresAt: number, held: boolean): number {
  const full = now + REVIEW_DEADLINE_MS;
  if (!held) return full;
  return Math.max(now + 1_000, Math.min(full, expiresAt - HOLD_EXPIRY_MARGIN_MS));
}

/** The `why`s a review Worker may answer (spec §5.1); any other is `malformed`. */
export const WORKER_WHYS: readonly ReviewWhy[] = Object.freeze(["unavailable", "timeout", "refused", "malformed", "too-large"]);

/** The SR-D14 gate states. */
export type GateState = "reviewMismatch" | "reviewDangerous" | "reviewUnavailable" | "reviewMissing";

/** The review section a create input carries, validated again; `fault` when it could not be read (fail closed). */
export interface ResolvedReviewPolicy {
  policy: ReviewPolicy;
  /** The section was given as null (the caller could not read it) or did not validate here. */
  fault: boolean;
}

/**
 * `input.reviewPolicy` validated again (plain data from the caller). Absent:
 * the defaults (off), for a caller that predates script review. Null or a
 * section that does not validate: a fault, which is review off and the gate
 * on (coordinator condition on SR-D25: no row decides unattended).
 */
export function resolvedReviewPolicyOf(v: unknown): ResolvedReviewPolicy {
  if (v === undefined) return { policy: DEFAULT_REVIEW_POLICY, fault: false };
  try {
    if (v === null) throw new Error("fault");
    return { policy: validateReviewPolicy(v), fault: false };
  } catch {
    return { policy: { ...DEFAULT_REVIEW_POLICY, enabled: false, standingGate: true }, fault: true };
  }
}

/** What `prepareReview` decides for one request. */
export interface ReviewPlan {
  kind: "device" | "provider";
  /** In scope by the trigger (device) or the capability list (provider): a review runs whatever the standing rows say. */
  triggered: boolean;
  /** A revision 1/2 device body (or one without review material): never reviewable, `reviewMissing` under the gate. */
  legacy: boolean;
  /** A reason known before the budget that the reviewer will not be called, or null. */
  early: ReviewWhy | null;
  /** What the Worker gets; null when the request has no material to review. */
  input: ReviewInput | null;
  /** `reviewInputBytes(input)`, capped at the store's bound (SR-D37). */
  inputBytes: number;
  /** The row's facts, without the fields the transaction fills. Null for a legacy body. */
  row: Omit<NewReview, "approvalId" | "state" | "standingHold" | "deadline" | "createdAt"> | null;
  policy: ReviewPolicy;
  /** The standing gate applies (`review.standingGate`, or a policy fault). */
  gateOn: boolean;
  /** The review section could not be read: no standing row decides (fail closed). */
  fault: boolean;
}

const LANGUAGES: ReadonlySet<string> = new Set(REVIEW_LANGUAGES);
const UNRESOLVED_WHYS: ReadonlySet<string> = new Set(REVIEW_UNRESOLVED_WHYS);
const REMOTE_KINDS: ReadonlySet<string> = new Set(REVIEW_REMOTE_KINDS);
const LENIENT = new TextDecoder("utf-8");
const FATAL = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });

/** The bytes of a base64url path as text for the reviewer (lossy for a path that is not UTF-8; the bound bytes are the record's). */
function pathText(b64: string): string {
  const bytes = b64urlDecode(b64);
  return bytes === null ? "" : LENIENT.decode(bytes);
}

/** The language of inline code, from the interpreter that runs it (`interpreters.ts` families, by basename). */
function inlineLanguage(program: string, argv: readonly string[]): ReviewLanguage {
  const words = [program, ...argv].map((w) => (w.split("/").pop() ?? w).toLowerCase());
  for (const w of words) {
    if (/^(?:sh|bash|zsh|dash|ksh|fish|busybox)$/.test(w)) return "shell";
    if (/^python[0-9.]*$/.test(w) || w === "pypy" || w === "pypy3") return "python";
    if (w === "node" || w === "nodejs" || w === "bun" || w === "deno") return "javascript";
  }
  return "unknown";
}

/** The Display's facts as `[label, value]` text pairs (the page's own rendering of them). */
function factsOf(display: unknown): [string, string][] {
  const facts = typeof display === "object" && display !== null ? (display as { facts?: unknown }).facts : undefined;
  if (typeof facts !== "object" || facts === null) return [];
  return Object.entries(facts as Record<string, unknown>)
    .filter(([, v]) => typeof v === "string" || typeof v === "number" || typeof v === "boolean")
    .map(([k, v]) => [k, String(v)]);
}

/** A device request's review input from the checked material (SR-D7, spec §5.1); `decoded` false when a sent text is not UTF-8. */
function deviceInputOf(binding: Binding, material: DeviceReviewMaterial, display: unknown, intent: string): { input: ReviewInput; decoded: boolean } {
  const byIdx = new Map(material.contents.map((c) => [c.idx, c.content]));
  let decoded = true;
  const files: ReviewFile[] = [];
  const unresolved: WireUnresolved[] = [];
  material.files.forEach((f, idx) => {
    if (f.kind !== "text") return;
    const path = pathText(f.path);
    const content = byIdx.get(idx);
    if (content === undefined) {
      // a text file the reviewer cannot see (over the content budget, or unreadable): named as not followed (SR-D41)
      unresolved.push({ path, why: f.binding === "unreadable" ? "unreadable" : "size" });
      return;
    }
    let text: string;
    try {
      text = FATAL.decode(content);
    } catch {
      decoded = false;
      text = LENIENT.decode(content);
    }
    files.push({ path, role: f.role, language: LANGUAGES.has(f.language) ? f.language : "unknown", text });
  });
  for (const u of material.unresolved) unresolved.push({ path: pathText(u.path), why: (UNRESOLVED_WHYS.has(u.why) ? u.why : "unreadable") as WireUnresolved["why"] });
  const remote: WireRemote[] = material.remote
    .filter((r) => REMOTE_KINDS.has(r.kind))
    .map((r) => ({ file: pathText(r.file), line: r.line, kind: r.kind as WireRemote["kind"], target: r.target }));
  const lang = inlineLanguage(binding.program, binding.argv);
  const inline: ReviewInline[] = material.inline.filter((i) => i >= 0 && i < binding.argv.length).map((i) => ({ argvIndex: i, language: lang, text: binding.argv[i]! }));
  const input: ReviewInput = {
    callerKind: "device",
    context: {
      cwd: binding.cwd,
      program: binding.program,
      argv: [...binding.argv],
      env: binding.env.map((e) => ({ name: e.name, ref: e.ref })),
      passEnv: [...binding.passEnv],
      masking: isUnmasked(binding),
      facts: factsOf(display),
    },
    files,
    inline,
    unresolved,
    remote,
    intent,
  };
  return { input, decoded };
}

function sizeOf(input: ReviewInput): number {
  const n = reviewInputBytes(input, REVIEW_LIMITS.inputBytes);
  return Number.isFinite(n) ? n : Number.POSITIVE_INFINITY;
}

/** Caps a measured size at the store's bound (a too-large input is completed at once, but its row still records a size). */
const stored = (n: number): number => (Number.isFinite(n) ? Math.min(n, MAX_REVIEW_INPUT_BYTES) : MAX_REVIEW_INPUT_BYTES);

/** The `early` reason shared by both kinds: off or unbound, then too large. */
function earlyOf(state: UserState, r: ResolvedReviewPolicy, bytes: number): ReviewWhy | null {
  if (!r.policy.enabled || state.env.REVIEW === undefined || state.env.REVIEW === null) return "disabled";
  if (bytes > REVIEW_LIMITS.inputBytes) return "too-large";
  return null;
}

/**
 * The review plan of a device request (`review` set by `createDeviceApproval`)
 * or a provider request; null for a request the review never concerns (a
 * signing request, or a provider request outside the list). Never throws:
 * a fault is a plan that is triggered and `unverified`.
 */
export async function prepareReview(
  state: UserState,
  args: { review: unknown; reviewPolicy: unknown; isDevice: boolean; isSign: boolean; binding: Binding | null; capability: string; reason: string | null; display: unknown; target: { kind: string; value: string }; deviceId: string | null },
): Promise<ReviewPlan | null> {
  if (args.isSign) return null;
  const r = resolvedReviewPolicyOf(args.reviewPolicy);
  const base = { policy: r.policy, gateOn: r.fault || r.policy.standingGate === true, fault: r.fault };
  try {
    if (args.isDevice) return await prepareDevice(state, args, r, base);
    return await prepareProvider(state, args, r, base);
  } catch {
    // fail closed: in scope, never called, unverified (invariant 4)
    return { kind: args.isDevice ? "device" : "provider", triggered: true, legacy: args.isDevice, early: "unverified", input: null, inputBytes: 0, row: null, ...base };
  }
}

async function prepareDevice(
  state: UserState,
  args: { review: unknown; binding: Binding | null; reason: string | null; display: unknown; deviceId: string | null },
  r: ResolvedReviewPolicy,
  base: Pick<ReviewPlan, "policy" | "gateOn" | "fault">,
): Promise<ReviewPlan> {
  const rv = args.review as DeviceReviewInput | undefined;
  const legacy = (triggered: boolean): ReviewPlan => ({ kind: "device", triggered, legacy: true, early: null, input: null, inputBytes: 0, row: null, ...base });
  // no material: fail closed as a revision 1/2 body that triggers (only createDeviceApproval builds device inputs)
  if (rv === undefined || rv === null || typeof rv !== "object" || args.binding === null) return legacy(true);
  const verdict = rv.verdict;
  const triggered = !(typeof verdict === "object" && verdict !== null && verdict.review === false);
  if (rv.revision !== 3) return legacy(triggered);
  const intent = args.reason;
  if (typeof intent !== "string" || !checkIntent(intent) || args.deviceId === null) return legacy(true);
  const m = rv.material;
  const { input, decoded } = deviceInputOf(args.binding, m, args.display, intent);
  const bytes = sizeOf(input);
  const unverified = verdict.unverified === true || !decoded;
  const early: ReviewWhy | null = unverified ? "unverified" : earlyOf(state, r, bytes);
  const inputBytes = stored(bytes);
  return {
    kind: "device",
    triggered,
    legacy: false,
    early,
    input,
    inputBytes,
    row: {
      kind: "device",
      intentDigest: await intentDigestOf(intent),
      files: m.files.map((f) => ({ path: f.path, real: f.real, role: f.role, size: f.size, x: f.x, kind: f.kind, binding: f.binding, ...(f.sha256 !== undefined ? { sha256: f.sha256 } : {}) })),
      inline: [...m.inline],
      unresolved: m.unresolved.map((u) => ({ path: u.path, why: u.why })),
      remote: m.remote.map((x) => ({ file: x.file, line: x.line, kind: x.kind, target: x.target })),
      contents: m.contents.map((c) => ({ idx: c.idx, content: c.content })),
      inputBytes,
      deviceId: args.deviceId,
    },
    ...base,
  };
}

async function prepareProvider(
  state: UserState,
  args: { capability: string; reason: string | null; display: unknown; target: { kind: string; value: string } },
  r: ResolvedReviewPolicy,
  base: Pick<ReviewPlan, "policy" | "gateOn" | "fault">,
): Promise<ReviewPlan | null> {
  // a fault cannot say which operations are in scope: treat every one as in scope (never decided unattended)
  let triggered = r.fault;
  if (!r.fault) {
    try {
      triggered = reviewCapabilityMatches(r.policy, args.capability);
    } catch {
      triggered = true;
    }
  }
  if (!triggered) return null;
  const intent = typeof args.reason === "string" && checkIntent(args.reason) ? args.reason : null;
  const row = { kind: "provider" as const, intentDigest: intent === null ? null : await intentDigestOf(intent), files: [], inline: [], unresolved: [], remote: [], contents: [], deviceId: null };
  if (intent === null) return { kind: "provider", triggered, legacy: false, early: "no-intent", input: null, inputBytes: 0, row: { ...row, inputBytes: 0 }, ...base };
  // spec §5.1, SR-D11: the Display, capability and target against the reason; no body is sent
  const input: ReviewInput = {
    callerKind: "provider",
    context: { facts: factsOf(args.display), capability: args.capability, target: { kind: args.target.kind, value: args.target.value }, display: structuredClone(args.display) as NonNullable<ReviewInput["context"]["display"]> },
    files: [],
    inline: [],
    unresolved: [],
    remote: [],
    intent,
  };
  const bytes = sizeOf(input);
  return { kind: "provider", triggered, legacy: false, early: earlyOf(state, r, bytes), input, inputBytes: stored(bytes), row: { ...row, inputBytes: stored(bytes) }, ...base };
}

/** Why the reviewer will not be called for `plan` at `now` (the early reason, then the budget), or null. In the caller's transaction. */
export function immediateWhyInTx(sql: SqlStorage, plan: ReviewPlan, now: number): ReviewWhy | null {
  if (plan.early !== null) return plan.early;
  if (plan.input === null || plan.row === null) return "unverified";
  const v = budgetVerdict(sql, plan.policy, plan.row.deviceId, now, plan.inputBytes);
  return v.ok ? null : "budget";
}

/** What the gate makes of a standing row that matched: decide now (no gate), hold for the review, or exclude now. */
export type GateDecision = { kind: "decide" } | { kind: "hold" } | { kind: "exclude"; state: GateState; why?: ReviewWhy };

/**
 * The gate at create time (SR-D14, SR-D15) for a request a row matched;
 * `reviewAlways` is the chosen row's own `review: "always"`. In the
 * caller's transaction; never throws (a fault excludes).
 */
export function gateAtCreateInTx(sql: SqlStorage, plan: ReviewPlan | null, reviewAlways: boolean, now: number): GateDecision {
  try {
    if (plan === null) return { kind: "decide" };
    if (plan.fault) return { kind: "exclude", state: "reviewUnavailable", why: "disabled" };
    if (!plan.gateOn || !needsReview(plan, reviewAlways)) return { kind: "decide" };
    if (plan.legacy) return { kind: "exclude", state: "reviewMissing" };
    const why = immediateWhyInTx(sql, plan, now);
    if (why !== null) return { kind: "exclude", state: "reviewUnavailable", why };
    return { kind: "hold" };
  } catch {
    return { kind: "exclude", state: "reviewUnavailable", why: "unavailable" };
  }
}

/** Whether the request is reviewed: in scope, or a device row that asks for it (`review: "always"`, spec §4.4). */
export function needsReview(plan: ReviewPlan | null, reviewAlways: boolean): boolean {
  return plan !== null && (plan.triggered || (reviewAlways && plan.kind === "device"));
}

/** A call the create transaction decided on: run after the commit. */
export interface PendingCall {
  approvalId: string;
  input: ReviewInput;
}

/**
 * The `review` row of `rec` (and its immediate completion, or the mark
 * that the reviewer is being called), in the caller's transaction. Returns
 * the call to make after the commit, or null. `path` is the chain path of an
 * immediate completion. Throws only what `insertReviewInTx` throws for a
 * malformed record (the caller's savepoint or transaction handles it).
 */
export function writeReviewInTx(
  state: UserState,
  fx: Effects,
  plan: ReviewPlan | null,
  rec: StoredApproval,
  reviewAlways: boolean,
  hold: string | null,
  now: number,
  path?: ReviewPath,
): PendingCall | null {
  if (plan === null || plan.row === null) return null;
  const sql = state.storage.sql;
  if (!needsReview(plan, reviewAlways)) {
    // SR-D28: a revision 3 device request out of scope is shown grey; a provider request out of the list has no plan
    if (plan.kind === "device") insertReviewInTx(sql, { ...plan.row, approvalId: rec.approvalId, state: "out-of-scope", standingHold: null, deadline: null, createdAt: now });
    return null;
  }
  // the budget is read before the row is inserted, with the same `now` and no await between (S2-D6)
  const why = immediateWhyInTx(sql, plan, now);
  const standingHold = why === null ? hold : null;
  insertReviewInTx(sql, { ...plan.row, approvalId: rec.approvalId, state: "reviewing", standingHold, deadline: reviewDeadlineOf(now, rec.expiresAt, standingHold !== null), createdAt: now });
  if (why !== null) {
    completeReviewInTx(sql, rec.approvalId, { status: "not-reviewed", why }, now);
    recordCompletedInTx(state, fx, rec, path);
    return null;
  }
  if (plan.input === null || !markReviewCalledInTx(sql, rec.approvalId)) return null;
  return { approvalId: rec.approvalId, input: plan.input };
}

/** `review.completed` for `rec` (history, outbox, its fixed `AUDIT` line), with the SR-D21 facts of its row. */
export function recordCompletedInTx(state: UserState, fx: Effects, rec: StoredApproval, path?: ReviewPath): void {
  const sql = state.storage.sql;
  const row = readReview(sql, rec.approvalId);
  if (row === null) return;
  const facts = reviewFactsOf(row, path);
  recordEvent(sql, {
    event: "review.completed",
    ts: row.completedAt ?? state.now(),
    approvalId: rec.approvalId,
    approvalRef: rec.approvalRef,
    deployment: rec.deployment,
    capability: rec.capability,
    targetKey: rec.targetKey,
    sessionRef: rec.sessionRef,
    tier: rec.tier,
    policyVersion: rec.policyVersion,
    state: facts.review.result,
    displaySnapshot: facts,
  });
  fx.recorded++;
  const line: ReviewAuditEntry = {
    event: "review.completed",
    tenant: state.who.tenant,
    userId: state.who.userId,
    approvalId: rec.approvalId,
    result: facts.review.result,
    dangerous: facts.review.dangerous,
    ...(row.why !== null ? { why: row.why } : {}),
    policyVersion: rec.policyVersion,
  };
  fx.lines.push(line);
}

/**
 * Whether `row`'s review saw everything it was bound to (SR-D41): no
 * unresolved entry, and every `text` file's content stored. A row whose
 * lists cannot be read counts as unseen.
 */
export function sawEverything(sql: SqlStorage, row: ReviewRow): boolean {
  if (row.unresolved === null || row.unresolved.length > 0) return false;
  if (row.kind === "provider") return true;
  // the stored list itself, not readReview's tolerant `[]` (sec-S3 MINOR-6): it must read back as an array of
  // file records; an empty one is a request with inline code only (nothing bound to see)
  let files: unknown;
  try {
    files = JSON.parse(sql.exec<{ filesJson: string }>("SELECT filesJson FROM review WHERE approvalId = ?", row.approvalId).one().filesJson);
  } catch {
    return false;
  }
  if (!Array.isArray(files) || files.length !== row.files.length) return false;
  if (!files.every((f) => isRecord(f) && typeof (f as { kind?: unknown }).kind === "string")) return false;
  const sent = new Set(readReviewContent(sql, row.approvalId).map((c) => c.idx));
  return (files as { kind: string }[]).every((f, idx) => f.kind !== "text" || sent.has(idx));
}

/**
 * The gate's answer to a completed review (SR-D14, SR-D41): `null` decides;
 * else the exclusion. A match that gets a secret it never uses (the amber
 * caution box) decides only through a row made from a caution page
 * (`allowUnusedSecrets`, the held row's own fact); otherwise a person does.
 */
export function gateAfterReview(sql: SqlStorage, row: ReviewRow, allowUnusedSecrets = false): { state: GateState; why?: ReviewWhy } | null {
  if (row.state !== "done" || row.status !== "reviewed") return { state: "reviewUnavailable", why: row.why ?? "malformed" };
  if (row.dangerous === true) return { state: "reviewDangerous" };
  if (row.accuracy !== "matches") return { state: "reviewMismatch" };
  if (row.reasonCodes.includes("unused-secret") && allowUnusedSecrets !== true) return { state: "reviewMismatch" };
  if (!sawEverything(sql, row)) return { state: "reviewMismatch" };
  return null;
}

/** The Worker's answer as a stored outcome (see the module comment). Never throws. */
export function workerOutcome(raw: unknown): ReviewOutcome {
  const check = validateReviewResult(raw);
  if (!check.ok) return { status: "not-reviewed", why: "malformed" };
  const r = check.result;
  if (r.status === "not-reviewed") return { status: "not-reviewed", why: WORKER_WHYS.includes(r.why) ? r.why : "malformed" };
  return r as unknown as ReviewOutcome;
}

/** Releases what an RPC result holds (`Symbol.dispose`, which the runtime adds to a returned object). Never throws. */
function disposeRpc(v: unknown): void {
  try {
    const d = typeof v === "object" && v !== null ? Object.getOwnPropertyDescriptor(v, Symbol.dispose) : undefined;
    if (d !== undefined && "value" in d && typeof d.value === "function") (d.value as () => void).call(v);
  } catch {
    // nothing held
  }
}

/**
 * A fresh copy of an RPC answer's data, for `validateReviewResult`: plain
 * objects (prototype `Object.prototype` or null) keep their own string-keyed
 * data members, arrays their own elements; symbol keys (the runtime's
 * disposer) are dropped. An accessor, another prototype, or more than 8
 * levels is passed through as it is, so the validator refuses it
 * (malformed). Never throws.
 */
export function rpcData(v: unknown, depth = 0): unknown {
  if (typeof v !== "object" || v === null) return v;
  if (depth > 8) return v;
  const proto = Object.getPrototypeOf(v);
  if (Array.isArray(v)) {
    if (proto !== Array.prototype) return v;
    const out: unknown[] = [];
    for (let i = 0; i < v.length; i++) {
      const d = Object.getOwnPropertyDescriptor(v, i);
      if (d === undefined || !("value" in d)) return v;
      out.push(rpcData(d.value, depth + 1));
    }
    return out;
  }
  if (proto !== Object.prototype && proto !== null) return v;
  const out: Record<string, unknown> = {};
  for (const k of Object.getOwnPropertyNames(v)) {
    const d = Object.getOwnPropertyDescriptor(v, k)!;
    if (!("value" in d)) return v;
    // defined, never assigned: an own `__proto__` key stays a key (and the validator refuses it)
    Object.defineProperty(out, k, { value: rpcData(d.value, depth + 1), enumerable: true, writable: true, configurable: true });
  }
  return out;
}

/** Calls REVIEW for `call` and completes the review with what came back. Never throws. */
export async function callReviewer(state: UserState, call: PendingCall, deps: ServiceDeps = {}): Promise<void> {
  let outcome: ReviewOutcome;
  try {
    const binding = state.env.REVIEW;
    if (binding === undefined || binding === null) throw new Error("unbound");
    const raw = await binding.review(call.input);
    // the RPC runtime adds its own disposer to a returned object; release it, then read only plain data (rpcData)
    disposeRpc(raw);
    outcome = workerOutcome(rpcData(raw));
  } catch {
    outcome = { status: "not-reviewed", why: "unavailable" };
  }
  await completeReview(state, call.approvalId, outcome, deps);
}

/** The in-memory key of a held approval's create context (lost on eviction: the alarm then falls back). */
export const holdKey = (approvalId: string): string => `review.hold:${approvalId}`;

/**
 * Completes `approvalId`'s review with `outcome` (see the module comment).
 * Answers whether this completion was stored (false: a second completion,
 * or no reviewing row). Never throws.
 */
export async function completeReview(state: UserState, approvalId: string, outcome: ReviewOutcome, deps: ServiceDeps = {}): Promise<boolean> {
  let fx = effects();
  let r: { done: boolean; held: HeldResolution };
  try {
    r = completionTx(state, fx, approvalId, outcome, () => state.memory.get(holdKey(approvalId)), null);
  } catch {
    // sec-S3 MINOR-3: the completion is lost, but a held approval is never left unpushed: complete the row as
    // `unavailable` and fall back (the hold context is not read again); if even that fails, the deadline sweep
    // completes the row as timeout
    fx = effects();
    try {
      r = completionTx(state, fx, approvalId, { status: "not-reviewed", why: "unavailable" }, () => undefined, { state: "reviewUnavailable", why: "unavailable" });
    } catch {
      return false;
    }
  } finally {
    state.memory.delete(holdKey(approvalId));
  }
  publish(state, fx, deps);
  if (r.done) await afterHold(state, approvalId, r.held, deps);
  return r.done;
}

/** The held standing row's `allowUnusedSecrets` fact (fixed at its creation); an unknown row or a read fault is false. */
function heldAllowsUnusedSecrets(sql: SqlStorage, standingId: string): boolean {
  try {
    return sql.exec<{ allow: number }>("SELECT allowUnusedSecrets AS allow FROM standing WHERE standingId = ?", standingId).toArray()[0]?.allow === 1;
  } catch {
    return false;
  }
}

/** One completion in its own transaction (see `completeReview`); `gate` replaces `gateAfterReview` when given. Throws on a fault. */
function completionTx(
  state: UserState,
  fx: Effects,
  approvalId: string,
  outcome: ReviewOutcome,
  ctxOf: () => unknown,
  gate: { state: GateState; why?: ReviewWhy } | null,
): { done: boolean; held: HeldResolution } {
  return state.storage.transactionSync(() => {
    let held: HeldResolution = { kind: "none" };
    const sql = state.storage.sql;
    const now = state.now();
    if (!completeReviewInTx(sql, approvalId, outcome, now)) return { done: false, held };
    const row = readReview(sql, approvalId);
    const rec = rowById(sql, approvalId);
    if (row === null || rec === null) return { done: true, held };
    if (row.standingHold !== null && rec.state === "pending") {
      held = resolveHeldInTx(state, fx, rec, row, ctxOf(), gate ?? gateAfterReview(sql, row, heldAllowsUnusedSecrets(sql, row.standingHold)), now);
    }
    // the decision path: the hold's outcome, or a standing decision made at create with the gate off (SR-D13)
    const byStanding = rowById(sql, approvalId)?.decidedBy?.issuer === STANDING_DECIDER;
    const path: ReviewPath | undefined = held.kind === "decided" || byStanding ? "standing-decided" : held.kind === "fell-back" ? "standing-fell-back" : undefined;
    recordCompletedInTx(state, fx, rec, path);
    return { done: true, held };
  });
}

/** The alarm's deadline sweep (SR-D15): every review still running past its deadline completes as `timeout`. Never throws. */
export async function sweepDueReviews(state: UserState, deps: ServiceDeps = {}): Promise<number> {
  let n = 0;
  let due: string[] = [];
  try {
    due = dueReviews(state.storage.sql, state.now());
  } catch {
    return 0;
  }
  for (const id of due) {
    if (await completeReview(state, id, { status: "not-reviewed", why: "timeout" }, deps)) n++;
  }
  return n;
}

/** The owner's view of an approval's review (the page, SR-D23): the stored row, text while retained, paths null once purged. */
export interface OwnerReviewView {
  state: ReviewRow["state"];
  /** The chain result (`reviewFactsOf`): the accuracy, `not-reviewed` (running included) or `out-of-scope`. */
  result: ReturnType<typeof reviewFactsOf>["review"]["result"];
  reviewing: boolean;
  why: ReviewRow["why"];
  dangerous: boolean;
  reasonCodes: ReviewRow["reasonCodes"];
  description: string | null;
  reasons: ReviewRow["reasons"];
  remoteSeen: ReviewRow["remoteSeen"];
  model: string | null;
  promptVersion: string | null;
  cacheHit: boolean | null;
  files: ReviewRow["files"];
  inline: number[];
  unresolved: ReviewRow["unresolved"];
  remote: ReviewRow["remote"];
  /** Each stored file content by its index in `files`; empty once purged. */
  contents: { idx: number; content: Uint8Array }[];
  /** SR-D41: the review saw every bound text and followed every import. */
  sawEverything: boolean;
  purged: boolean;
  /**
   * Present (true) only when the row could not be read (SR-D49): the page and
   * the routes treat it as red (the tick is asked, no standing offer), never as
   * "no review".
   */
  unreadable?: true;
}

/** The fail-closed view of a review whose row could not be read (SR-D49): no text, no files, marked. */
export function unreadableReviewView(): OwnerReviewView {
  return {
    state: "done",
    result: "not-reviewed",
    reviewing: false,
    why: null,
    dangerous: false,
    reasonCodes: [],
    description: null,
    reasons: null,
    remoteSeen: null,
    model: null,
    promptVersion: null,
    cacheHit: null,
    files: [],
    inline: [],
    unresolved: null,
    remote: null,
    contents: [],
    sawEverything: false,
    purged: false,
    unreadable: true,
  };
}

/** The owner's view of `approvalId`'s review, or null when it has none. Never throws: a read fault is the marked `unreadableReviewView` (SR-D49, fail closed). */
export function ownerReviewOf(sql: SqlStorage, approvalId: string): OwnerReviewView | null {
  try {
    const row = readReview(sql, approvalId);
    if (row === null) return null;
    const facts = reviewFactsOf(row).review;
    return {
      state: row.state,
      result: facts.result,
      reviewing: row.state === "reviewing",
      why: row.why,
      dangerous: facts.dangerous,
      reasonCodes: facts.reasonCodes,
      description: row.description,
      reasons: row.reasons,
      remoteSeen: row.remoteSeen,
      model: row.model,
      promptVersion: row.promptVersion,
      cacheHit: row.cacheHit,
      files: row.files,
      inline: row.inline,
      unresolved: row.unresolved,
      remote: row.remote,
      contents: readReviewContent(sql, approvalId),
      sawEverything: sawEverything(sql, row),
      purged: row.purgedAt !== null,
    };
  } catch {
    return unreadableReviewView();
  }
}
