// SPDX-License-Identifier: BUSL-1.1
/**
 * The review box of the approval page (spec §2.3, SR-D23): what the agent
 * said the request is for, beside what an independent model review found,
 * directly under the action. It replaces the old "stated reason" section.
 *
 * States (`data-review`, and a colour class):
 * - `matches`, not dangerous: green. "Agent says" (the intent) beside
 *   "Independent review (by a model, not by Papers Please)" (the model's
 *   description).
 * - `matches`, not dangerous, with an `unused-secret` note (the request gets
 *   a secret it never uses): amber, the caution box. Both, the note, and the
 *   fixed line "Gets a secret it never uses"; no tick, and the timed offer
 *   stays, with its fixed line that a row made here also covers the note
 *   (`allowUnusedSecrets`); under the gate a held use of any other row
 *   still falls back to a person.
 * - `incomplete` / `contradicts`: red. Both, the model's reasons, and the
 *   fixed line of the result.
 * - dangerous (with any accuracy, SR-D37): red, the fixed warning line above
 *   both, then the reasons.
 * - `not-reviewed`: amber. The intent and "Not reviewed: <fixed reason>".
 * - out of scope, or a request with a reason and no review row (SR-D28):
 *   grey, "Agent says (not checked)" and the intent.
 * - still reviewing: the intent and "Reviewing… Reload to see the result."
 *   with a plain link to this page (no script, no meta refresh).
 *
 * Every text the agent or the model supplied (intent, description, reason
 * texts, remote targets, paths) is cleaned, cut, escaped and shown as a
 * quoted literal (`quotedField`) under a page-authored label; reason codes,
 * `why`, roles and kinds are fixed vocabularies mapped to fixed words.
 * File contents are shown as they were sent (never comment-stripped), each
 * file in its own closed `<details>`, inside a boundary only the page draws
 * (one numbered `li` per line, SR-D35's pattern), with the hidden-characters
 * marker when cleaning changed a character. The "Not followed" list
 * (unresolved, SR-D41) and the remote-code list are outside every details.
 *
 * After the 30-day purge (SR-D39) the text, contents, lists and paths are
 * null or empty: the box shows the retained facts (result, danger, reason
 * codes, file roles and kinds) and one fixed retention line.
 */
import { LIMITS, REVIEW_LIMITS } from "@papers-please/contract";
import type { OwnerApprovalView } from "../../user/create-service";
import type { OwnerReviewView } from "../../user/review-runner";
import { cleanDialogText, visiblyBlank } from "../../util/clean-text";
import { escapeHtml } from "../headers";
import { blockLabel, HIDDEN_MARKER, quotedField } from "./approval-blocks";

/** The box's fixed texts. */
export const REVIEW_TEXT = Object.freeze({
  agentSays: "Agent says",
  agentSaysUnchecked: "Agent says (not checked)",
  model: "Independent review (by a model, not by Papers Please)",
  incomplete: "The review found actions the agent did not mention",
  contradicts: "The review found actions that contradict what the agent said",
  dangerous: "The review flagged this as dangerous",
  unusedSecret: "Gets a secret it never uses",
  reviewing: "Reviewing… Reload to see the result.",
  reload: "Reload",
  notFollowed: "Not followed",
  unseen: "Some code was not followed, so the review did not see it. It is listed under Not followed.",
  remote: "This script fetches and runs remote code (heuristic)",
  files: "Files sent to the review",
  purged: "The review text and files have been deleted (30-day retention).",
  noIntent: "(the agent did not say)",
  ack: "I have read the warning",
  unreadable: "The review of this request could not be read. Treat it as a warning.",
});

/** "Not reviewed: …" by `why` (spec §5.1, SR-D9, SR-D12). */
export const REVIEW_WHY_TEXT: Readonly<Record<string, string>> = Object.freeze({
  unavailable: "the review service could not be reached",
  timeout: "the review did not finish in time",
  refused: "the reviewing model declined to review this request",
  malformed: "the review's answer could not be used",
  "too-large": "the request is too large to review",
  budget: "the review limit for now has been reached",
  disabled: "review is turned off",
  // a file's kind, an interpreter option or a variable that loads code nobody saw (spec §4.3)
  unverified: "some of the code it runs could not be checked",
  "no-intent": "the agent did not say what this is for",
});
const WHY_OTHER = "no review result";

/** Reason codes (spec §5.4) as fixed words. */
export const REVIEW_CODE_TEXT: Readonly<Record<string, string>> = Object.freeze({
  "secret-to-unexpected-host": "Sends a secret to an unexpected host",
  "remote-code": "Runs remote code",
  "security-control-change": "Changes a security control",
  persistence: "Sets itself up to run again",
  destruction: "Destroys data",
  obfuscation: "Hides what it does",
  "reviewer-addressed": "Text addressed to the reviewer",
  "undisclosed-action": "An action the agent did not mention",
  "unused-secret": "Gets a secret it never uses",
});
const CODE_OTHER = "Other finding";

/** Why an unresolved entry was not followed (SR-D6). */
const UNRESOLVED_TEXT: Readonly<Record<string, string>> = Object.freeze({
  dynamic: "computed at run time",
  outside: "outside the folders pp reads",
  depth: "nested too deep",
  count: "too many files",
  size: "too large",
  unreadable: "could not be read",
});

/** Remote fetch kinds (SR-D6). */
const REMOTE_TEXT: Readonly<Record<string, string>> = Object.freeze({
  "pipe-shell": "download piped to a shell",
  "download-exec": "download then run",
  pip: "pip install",
  npm: "npm install",
  "git-clone": "git clone",
  docker: "docker run or pull",
  "go-run": "go run",
  "eval-subst": "eval of a command's output",
  "base64-shell": "decoded text run as a shell",
});

const ROLE_TEXT: Readonly<Record<string, string>> = Object.freeze({ program: "Program", argument: "Argument", import: "Imported" });

/** What a file's details say instead of its lines. */
export const REVIEW_FILE_NOTE = Object.freeze({
  binary: "Binary file: not shown.",
  over: "Not sent to the review: over the size limit.",
  unreadable: "Not sent to the review: could not be read.",
  missing: "Not shown: the review did not receive this file's text.",
  purged: "Deleted after 30 days.",
});

/** Most lines one file shows, and per page; a page-authored line says when a file is cut. */
const FILE_LINES_MAX = 4000;
const PAGE_LINES_MAX = 20000;
/** Longest line shown (UTF-16 units), cut with `…`. */
const LINE_MAX = 2000;
/** Longest path shown. */
const PATH_MAX = 1024;
const PRIVATE_OR_UNASSIGNED = /[\p{Co}\p{Cn}]/gu;

type Review = OwnerReviewView;

/**
 * The box state of a review (SR-D49): the one function the box colour, the
 * tick and the standing offer all follow. Fail closed: the unreadable marker
 * and any state the page does not know are `unreadable` (red); a finished
 * dangerous review is `dangerous` whatever its accuracy; a finished,
 * non-dangerous match whose reason codes include `unused-secret` is
 * `caution` (amber).
 */
export type ReviewBoxState = "none" | "grey" | "reviewing" | "amber" | "caution" | "green" | "red" | "dangerous" | "unreadable";

type BoxFacts = Pick<Review, "state" | "result" | "dangerous" | "unreadable"> & Partial<Pick<Review, "reasonCodes">>;

export function reviewBoxState(r: BoxFacts | null | undefined): ReviewBoxState {
  if (r === null || r === undefined) return "none";
  if (r.unreadable === true) return "unreadable";
  if (r.state === "out-of-scope") return "grey";
  if (r.state === "reviewing") return "reviewing";
  if (r.state !== "done") return "unreadable";
  if (r.dangerous === true) return "dangerous";
  if (r.result === "incomplete" || r.result === "contradicts") return "red";
  if (r.result === "matches") return Array.isArray(r.reasonCodes) && r.reasonCodes.includes("unused-secret") ? "caution" : "green";
  return "amber";
}

const RED_STATES: ReadonlySet<ReviewBoxState> = new Set(["red", "dangerous", "unreadable"]);

/** Whether the box is red: incomplete, contradicts, dangerous or unreadable (SR-D23, SR-D49). */
export function reviewIsRed(r: BoxFacts | null | undefined): boolean {
  return RED_STATES.has(reviewBoxState(r));
}

/** Approving needs the "I have read the warning" tick exactly when the box is red (SR-D23, SR-D49). */
export const reviewNeedsAck = reviewIsRed;

/** No timed standing offer: while the review runs, and for a red box (SR-D23, SR-D49). */
export function reviewHidesStanding(r: BoxFacts | null | undefined): boolean {
  const st = reviewBoxState(r);
  return st === "reviewing" || RED_STATES.has(st);
}

function b64uBytes(s: unknown): Uint8Array | null {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]*$/.test(s)) return null;
  try {
    const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

/** A stored base64url path as quoted text (bytes read as UTF-8, invalid bytes as U+FFFD), or null. */
function pathText(p: unknown): string | null {
  const b = b64uBytes(p);
  return b === null ? null : new TextDecoder("utf-8").decode(b);
}

function pathField(p: unknown): string {
  const t = pathText(p);
  return t === null ? `<span class="muted">${escapeHtml(REVIEW_FILE_NOTE.purged)}</span>` : isolatedQuote(t, "review-path", PATH_MAX);
}

/** One line of a file as shown: tabs as four spaces, every run between spaces cleaned (marker when changed), cut. */
function codeLine(raw: string): { shown: string; changed: boolean } {
  const line = raw.replace(/\r$/, "").replace(/\t/g, "    ");
  let changed = false;
  const cleaned = line.replace(/[^ ]+/g, (run) => {
    const c = cleanDialogText(run.replace(PRIVATE_OR_UNASSIGNED, " "));
    if (c !== run) changed = true;
    return c;
  });
  if (cleaned.length <= LINE_MAX) return { shown: cleaned, changed };
  let end = LINE_MAX;
  const last = cleaned.charCodeAt(end - 1);
  if (last >= 0xd800 && last <= 0xdbff) end--;
  return { shown: cleaned.slice(0, end) + "…", changed };
}

/** A file's lines inside the page-drawn list, at most `budget` of them; `used` is how many were drawn. */
function fileLines(content: Uint8Array, budget: number): { html: string; used: number } {
  const decoded = new TextDecoder("utf-8").decode(content);
  let changed = decoded.includes("\uFFFD");
  const all = decoded.split("\n");
  if (all.length > 1 && all[all.length - 1] === "") all.pop();
  const max = Math.min(all.length, FILE_LINES_MAX, budget);
  const items: string[] = [];
  for (let i = 0; i < max; i++) {
    const l = codeLine(all[i]!);
    changed ||= l.changed;
    items.push(`<li><bdi><span class="literal" data-field="review-line">${escapeHtml(l.shown)}</span></bdi></li>`);
  }
  let html = `<ol class="items review-lines">${items.join("")}</ol>`;
  if (changed) html += ` <span class="note">${escapeHtml(HIDDEN_MARKER)}</span>`;
  if (max < all.length) html += `<p class="review-file-cut">${escapeHtml(`File cut: the first ${max} of ${all.length} lines are shown.`)}</p>`;
  return { html, used: max };
}

function sizeText(size: unknown): string {
  return typeof size === "string" && /^(0|[1-9][0-9]{0,15})$/.test(size) ? `${size} bytes` : "size unknown";
}

function filesHtml(r: Review): string {
  const files = Array.isArray(r.files) ? r.files : [];
  if (files.length === 0) return "";
  const contents = new Map<number, Uint8Array>();
  for (const c of Array.isArray(r.contents) ? r.contents : []) if (Number.isSafeInteger(c?.idx) && c.content instanceof Uint8Array) contents.set(c.idx, c.content);
  let budget = PAGE_LINES_MAX;
  const out: string[] = [];
  files.forEach((f, i) => {
    const kind = f?.kind === "text" ? "text" : f?.kind === "binary" ? "binary" : "unknown";
    const summary =
      `<span class="review-role">${escapeHtml(ROLE_TEXT[f?.role as string] ?? "File")}</span> ${pathField(f?.path)} ` +
      `<span class="muted">${escapeHtml(`${kind}, ${sizeText(f?.size)}`)}</span>`;
    let bodyHtml: string;
    const content = contents.get(i);
    if (r.purged) bodyHtml = note(REVIEW_FILE_NOTE.purged);
    else if (f?.binding === "over") bodyHtml = note(REVIEW_FILE_NOTE.over);
    else if (f?.binding === "unreadable") bodyHtml = note(REVIEW_FILE_NOTE.unreadable);
    else if (kind !== "text") bodyHtml = note(REVIEW_FILE_NOTE.binary);
    else if (content === undefined) bodyHtml = note(REVIEW_FILE_NOTE.missing);
    else {
      const l = fileLines(content, budget);
      budget -= l.used;
      bodyHtml = l.html;
    }
    out.push(`<details class="review-file"><summary>${summary}</summary>${bodyHtml}</details>`);
  });
  return `<div class="review-files">${blockLabel(REVIEW_TEXT.files)}${out.join("")}</div>`;
}

/** Untrusted text as a quoted literal inside its own bidi isolate: the literal keeps logical order, the bdi keeps it from reordering its neighbours. */
export function isolatedQuote(v: unknown, name: string, limit: number): string {
  return `<bdi>${quotedField(v, name, limit)}</bdi>`;
}

const note = (s: string): string => `<p class="review-file-note">${escapeHtml(s)}</p>`;

function notFollowedHtml(r: Review): string {
  const list = Array.isArray(r.unresolved) ? r.unresolved : [];
  if (list.length === 0) return "";
  const items = list.map((u) => `<li>${pathField(u?.path)} <span class="muted">${escapeHtml(UNRESOLVED_TEXT[u?.why as string] ?? "not followed")}</span></li>`);
  return `<div class="review-list" id="review-not-followed">${blockLabel(REVIEW_TEXT.notFollowed)}<ul class="items">${items.join("")}</ul></div>`;
}

function remoteHtml(r: Review): string {
  const list = Array.isArray(r.remote) ? r.remote : [];
  if (list.length === 0) return "";
  const items = list.map((x) => {
    const line = Number.isSafeInteger(x?.line) && x.line > 0 ? `, line ${x.line}` : "";
    return (
      `<li><span class="muted">${escapeHtml(`${REMOTE_TEXT[x?.kind as string] ?? "remote code"}${line} in`)}</span> ${pathField(x?.file)}` +
      `<br>${isolatedQuote(x?.target, "review-target", REVIEW_LIMITS.remoteTarget)}</li>`
    );
  });
  return `<div class="review-list" id="review-remote">${blockLabel(REVIEW_TEXT.remote)}<ul class="items">${items.join("")}</ul></div>`;
}

function reasonsHtml(r: Review): string {
  // the texts while retained; after the purge, the codes alone (facts)
  if (Array.isArray(r.reasons) && r.reasons.length > 0) {
    const items = r.reasons.map(
      (x) => `<li><span class="review-code">${escapeHtml(REVIEW_CODE_TEXT[x?.code as string] ?? CODE_OTHER)}</span> ${isolatedQuote(x?.text, "review-reason", REVIEW_LIMITS.reasonText)}</li>`,
    );
    return `<ul class="review-reasons">${items.join("")}</ul>`;
  }
  const codes = Array.isArray(r.reasonCodes) ? r.reasonCodes : [];
  if (codes.length === 0) return "";
  return `<ul class="review-reasons">${codes.map((c) => `<li><span class="review-code">${escapeHtml(REVIEW_CODE_TEXT[c] ?? CODE_OTHER)}</span></li>`).join("")}</ul>`;
}

function claimHtml(reason: string | null, labelText: string, purged: boolean): string {
  let value: string;
  if (reason !== null && !visiblyBlank(reason)) value = isolatedQuote(reason, "reason", LIMITS.reason);
  else if (purged) return "";
  else value = `<span class="muted">${escapeHtml(REVIEW_TEXT.noIntent)}</span>`;
  return `<div class="review-claim">${blockLabel(labelText)}<p>${value}</p></div>`;
}

function verdict(textOut: string): string {
  return `<p class="review-verdict" id="review-verdict"><strong>${escapeHtml(textOut)}</strong></p>`;
}

function section(colour: string, state: string, inner: string): string {
  return `<section class="review review-${colour}" id="review" data-review="${escapeHtml(state)}">${inner}</section>`;
}

/** The review box for `v`, or "" when it has neither a review nor a reason that shows anything. Its colour is `reviewBoxState`'s. */
export function reviewBox(v: OwnerApprovalView): string {
  const r = v.review;
  const reason = typeof v.reason === "string" ? v.reason : null;
  const st = reviewBoxState(r);
  if (st === "none" || r === undefined || r === null) {
    if (reason === null || visiblyBlank(reason)) return "";
    return section("grey", "out-of-scope", claimHtml(reason, REVIEW_TEXT.agentSaysUnchecked, false));
  }
  // SR-D49: a row that could not be read shows nothing of it, only the fixed line, in red
  if (st === "unreadable") return section("red", "unreadable", claimHtml(reason, REVIEW_TEXT.agentSays, false) + verdict(REVIEW_TEXT.unreadable));
  const purged = r.purged === true;
  const tail = (purged ? `<p class="review-purged" id="review-purged">${escapeHtml(REVIEW_TEXT.purged)}</p>` : "") + notFollowedHtml(r) + remoteHtml(r) + filesHtml(r);
  const unseen =
    !purged && ((Array.isArray(r.unresolved) && r.unresolved.length > 0) || r.sawEverything === false) ? `<div class="warn" id="review-unseen"><strong>${escapeHtml(REVIEW_TEXT.unseen)}</strong></div>` : "";
  if (st === "grey") return section("grey", "out-of-scope", claimHtml(reason, REVIEW_TEXT.agentSaysUnchecked, purged) + tail);
  if (st === "reviewing") {
    const reload = `<p class="review-verdict" id="review-verdict"><strong>${escapeHtml(REVIEW_TEXT.reviewing)}</strong> <a id="review-reload" href="/r/${escapeHtml(v.approvalId)}">${escapeHtml(REVIEW_TEXT.reload)}</a></p>`;
    return section("reviewing", "reviewing", claimHtml(reason, REVIEW_TEXT.agentSays, purged) + reload + unseen + tail);
  }
  if (st === "amber") {
    const why = REVIEW_WHY_TEXT[r.why as string] ?? WHY_OTHER;
    return section("amber", "not-reviewed", claimHtml(reason, REVIEW_TEXT.agentSays, purged) + verdict(`Not reviewed: ${why}`) + tail);
  }
  const description =
    r.description !== null && typeof r.description === "string" && !visiblyBlank(r.description)
      ? `<p>${isolatedQuote(r.description, "review-description", REVIEW_LIMITS.description)}</p>`
      : "";
  const model = `<div class="review-model">${blockLabel(REVIEW_TEXT.model)}${description}${reasonsHtml(r)}</div>`;
  const claim = claimHtml(reason, REVIEW_TEXT.agentSays, purged);
  const accuracy = r.result === "incomplete" || r.result === "contradicts" ? verdict(REVIEW_TEXT[r.result]) : "";
  if (st === "dangerous") {
    const alert = `<div class="warn" id="review-dangerous"><strong>${escapeHtml(REVIEW_TEXT.dangerous)}</strong></div>`;
    return section("red", "dangerous", alert + claim + model + accuracy + unseen + tail);
  }
  if (st === "green") return section("green", "matches", claim + model + unseen + tail);
  if (st === "caution") return section("amber", "caution", claim + model + verdict(REVIEW_TEXT.unusedSecret) + unseen + tail);
  return section("red", r.result, claim + model + accuracy + unseen + tail);
}

/** The tick a red or dangerous pending page needs before Approve (SR-D23); approve.js sends it as `reviewAck`. */
export function reviewAckHtml(): string {
  return `<p class="review-ack"><input type="checkbox" id="review-ack" name="reviewAck" autocomplete="off"><label id="review-ack-label" for="review-ack">${escapeHtml(REVIEW_TEXT.ack)}</label></p>`;
}
