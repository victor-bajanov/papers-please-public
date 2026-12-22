// SPDX-License-Identifier: BUSL-1.1
/**
 * The approvals ingest of a revision 3 `approvals` body (script-review plan
 * SR-D3, SR-D8, SR-D9, SR-D10, SR-D28; card S1).
 *
 * `ingestReview(binding, body)` is the body rule plus SR-D8, over a binding
 * `validateBinding` returned in this isolate: `review` and `binding.intent`
 * are both present (revision 3) or both absent (a revision 1/2 body, served
 * as before); the member is read with the contract's `validateReviewMember`
 * (exact members, bounds before decoding, every sent content's size and the
 * server's own `classifyContent` equal to its `kind`), then
 * `checkReviewAgainstBinding` (each content's SHA-256, inline indices below
 * argc, the program record, argument records among argv's paths, no import
 * at an argv path, and the v2 `digestInput` rebuilt equal to the binding's
 * `script` entry). Each refusal is one fixed word (`ReviewIngestRefusal`);
 * the wire answer is always `invalid_request`. It never throws.
 *
 * It runs twice: in the device handler before the owner's object is asked
 * (`screenApprovalsBody`, so a mismatched body costs the UserDO nothing and
 * writes one `device.request-refused` line naming the check), and again in
 * the UserDO's `createDeviceApproval` over the binding it validated itself
 * (the material it stores is the one it checked; a value crossing RPC is not
 * trusted). There the device's own row supplies the assurance for the
 * trigger (`reviewInputOf`).
 *
 * Nothing here logs; a refusal carries no path, intent or content (SR-D34).
 */
import {
  b64urlEncode,
  checkReviewAgainstBinding,
  intentOf,
  validateBinding,
  validateReviewMember,
  type Binding,
  type CheckedReviewFile,
  type ReviewMember,
  type ReviewMemberCheckFailure,
} from "@papers-please/contract";
import type { ReviewIngestRefusal } from "../audit/log-line";
import { isPlainRecord } from "../util/record";
import { deviceTrigger, type TriggerFile } from "./trigger";
import type { DeviceReviewInput, DeviceReviewMaterial, ReviewFileRecord } from "./types";

export type IngestResult =
  | { ok: true; revision: 2 }
  | { ok: true; revision: 3; member: ReviewMember; files: CheckedReviewFile[] }
  | { ok: false; refusal: ReviewIngestRefusal };

/** C1's fixed `why` words, each mapped to its audit word (a `Record` over the closed list: total by type). */
const WHY: Readonly<Record<ReviewMemberCheckFailure, ReviewIngestRefusal>> = Object.freeze({
  "not-validated": "review-not-validated",
  "content-hash": "review-content-hash",
  "inline-index": "review-inline-index",
  "program-record": "review-program-record",
  "argument-record": "review-argument-record",
  "no-script-entry": "review-no-script-entry",
  "digest-mismatch": "review-digest-mismatch",
  internal: "review-internal",
});

/** The audit word of a `checkReviewAgainstBinding` refusal; an unknown word is `review-internal`. */
export function refusalOfWhy(why: unknown): ReviewIngestRefusal {
  return typeof why === "string" && Object.hasOwn(WHY, why) ? WHY[why as ReviewMemberCheckFailure] : "review-internal";
}

const refuse = (refusal: ReviewIngestRefusal): IngestResult => ({ ok: false, refusal });

/** The body rule and SR-D8 (see the module comment). `body` is the strictly parsed `approvals` body. */
export async function ingestReview(binding: Binding, body: Record<string, unknown>): Promise<IngestResult> {
  try {
    const hasReview = isPlainRecord(body) && Object.hasOwn(body, "review");
    const hasIntent = intentOf(binding) !== undefined;
    if (hasReview !== hasIntent) return refuse("review-pairing");
    if (!hasReview) return { ok: true, revision: 2 };
    const m = validateReviewMember(body.review);
    if (!m.ok) return refuse("review-member");
    const c = await checkReviewAgainstBinding(m.member, binding);
    if (!c.ok) return refuse(refusalOfWhy(c.why));
    return { ok: true, revision: 3, member: m.member, files: c.files };
  } catch {
    return refuse("review-internal");
  }
}

/**
 * The device handler's screen (before the owner's object): null to pass the
 * body on, or the refusal. A body with neither `review` nor an own
 * `binding.intent` is not looked at (revision 1/2, unchanged); a binding that
 * does not validate is passed on too, so the UserDO answers it exactly as
 * before (its `pass_env` policy refusal included: the screen validates with
 * code-loading names allowed and leaves that rule to the UserDO).
 */
export async function screenApprovalsBody(body: Record<string, unknown>): Promise<ReviewIngestRefusal | null> {
  try {
    const raw = body.binding;
    if (!Object.hasOwn(body, "review") && !(isPlainRecord(raw) && Object.hasOwn(raw, "intent"))) return null;
    const v = validateBinding(raw, { allowCodeLoadingPassEnv: true });
    if (!v.ok) return null;
    const r = await ingestReview(v.binding, body);
    return r.ok ? null : r.refusal;
  } catch {
    return "review-internal";
  }
}

const SCRIPT_FILES = /^(?:1 file|([1-9][0-9]{0,8}) files), /;

/**
 * The file count of a revision 1/2 body's `script` fact (`scriptStateOf` has
 * already checked its grammar), or null without a collected `script` entry.
 */
export function legacyScriptFileCount(binding: Binding): number | null {
  const entry = binding.context.find((c) => c.name === "script");
  if (entry === undefined || entry.status !== "collected" || entry.facts.length !== 1) return null;
  const m = SCRIPT_FILES.exec(entry.facts[0]![1]);
  if (m === null) return null;
  return m[1] === undefined ? 1 : Number(m[1]);
}

/**
 * `CreateApprovalInput.review` for a device request whose ingest passed:
 * the trigger's verdict over the device row's own `assurance` and, for
 * revision 3, the checked material in plain, freshly copied data.
 */
export function reviewInputOf(binding: Binding, ingest: Extract<IngestResult, { ok: true }>, assurance: string): DeviceReviewInput {
  const base = { program: binding.program, argv: binding.argv, cwd: binding.cwd, assurance };
  if (ingest.revision === 2) {
    return { kind: "device", revision: 2, verdict: deviceTrigger({ ...base, legacyFileCount: legacyScriptFileCount(binding) }) };
  }
  const { member, files } = ingest;
  const triggerFiles: TriggerFile[] = files.map((f) => ({ role: f.role, kind: f.kind, hasContent: f.content !== undefined, path: f.path, real: f.real, binding: f.binding }));
  const verdict = deviceTrigger({ ...base, revision3: { files: triggerFiles, inline: member.inline, unresolved: member.unresolved.length } });
  const records: ReviewFileRecord[] = files.map((f) => ({
    path: b64urlEncode(f.path),
    real: b64urlEncode(f.real),
    role: f.role,
    size: f.size.toString(),
    x: f.executable,
    kind: f.kind,
    binding: f.binding,
    ...(f.sha256 !== undefined ? { sha256: f.sha256 } : {}),
    language: f.language,
  }));
  const contents: DeviceReviewMaterial["contents"] = [];
  files.forEach((f, idx) => {
    if (f.content !== undefined) contents.push({ idx, content: f.content.slice() });
  });
  const material: DeviceReviewMaterial = {
    files: records,
    contents,
    inline: [...member.inline],
    unresolved: member.unresolved.map((u) => ({ path: u.path, why: u.why })),
    remote: member.remote.map((r) => ({ file: r.file, line: r.line, kind: r.kind, target: r.target })),
  };
  return { kind: "device", revision: 3, verdict, material };
}
