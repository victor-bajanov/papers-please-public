// SPDX-License-Identifier: BUSL-1.1
/**
 * The approval page (§5.3, G7; redesign plan 2026-12-02 §2.2, mockup v3),
 * rendered on the server from the stored record only. In this order:
 *
 * 1. the status line: the state and, while pending, the expiry as a
 *    `<time>` (UTC text; approve.js shows it in local time);
 * 2. the action as the heading (§4.8);
 * 3. who-chips: for a device approval the device and its key protection in
 *    plain words, otherwise the deployment; then the tenant;
 * 4. the "what" block of the request kind (`approval-blocks.ts`): the pp
 *    command tokenized with its program's full path, its repository state
 *    and the fixed lines, then the secrets by vault entry title (display-only)
 *    or entry id; Gmail per-sender cards; a Xero card (payment, email
 *    invoice, contact change, employee or pay run; plan 2026-12-03 §2.5);
 *    a site release set's site and every stored host (RS-09); a signing
 *    request's key, login or SSHSIG facts from the stored facts (plan P10);
 *    or headline, items, request line, query and facts;
 * 5. the warnings, each a `.warn` outside every `details`;
 * 6. "If you approve": what approving grants;
 * 7. (the review box, `review-box.ts`, sits under the who-chips: the
 *    agent's stated intent and, when reviewed, the independent review;
 *    a provider reason without a review is its grey state);
 * 8. "Request details", a closed `<details>` with the facts that matter only
 *    when the rest looks wrong, and the UTC times;
 * 9. Decline and Approve side by side while pending, or what was decided.
 *
 * Every string is cleaned with `cleanDialogText`, cut to its display limit
 * with a visible `…`, escaped, and isolated (`<bdi>`) or shown as a
 * `.literal` in logical order, so right-to-left letters cannot make the page
 * read in an order other than the hashed one (review N1). Nothing inline:
 * `<details>` needs no script, and the only script is the first-party
 * `/assets/approve.js`; the CSRF tokens and the approval id travel as
 * escaped `data-` attributes.
 */
import type { ApprovalState, GrantSpec } from "@papers-please/contract";
import { LIMITS } from "@papers-please/contract";
import type { ApprovalView } from "../../user/approvals";
import type { OwnerApprovalView } from "../../user/create-service";
import { escapeHtml, htmlResponse } from "../headers";
import {
  attachmentsHtml,
  BLANK_ACTION,
  visiblyBlank,
  warn,
  cutForDisplay,
  blockLabel,
  deviceChips,
  factRows,
  factsOf,
  field,
  genericWhat,
  gmailWhat,
  isolated,
  itemList,
  itemsOf,
  ITEMS_SHOWN,
  kindOf,
  type PageKind,
  literalText,
  placeholder,
  PP_PROMOTED,
  siteEntriesList,
  siteReleaseWhat,
  SIGN_PROMOTED,
  isHashOnlySign,
  sshSignFirstWarning,
  sshSignWarnings,
  sshSignWhat,
  ppWarnings,
  ppWhat,
  quotedField,
  standingBlock,
  standingCreatedLine,
  STANDING_DECISION_ISSUER,
  standingDecidedLine,
  type StandingBlockInput,
  text,
  timeEl,
  XERO_PROMOTED,
  xeroWhat,
} from "./approval-blocks";
import { renderLayout } from "./layout";
import { reviewAckHtml, reviewBox, reviewBoxState, reviewHidesStanding, reviewNeedsAck } from "./review-box";
import { CONTACT_CHANGE_PROMOTED, contactChangeWhat } from "./xero-contact-card";
import { EMAIL_INVOICE_PROMOTED, emailInvoiceWhat } from "./xero-email-card";
import { EMPLOYEE_PROMOTED, employeeWhat, PAY_RUN_PROMOTED, payRunWhat } from "./xero-payroll-card";

export {
  BLANK_ACTION,
  BLANK_HEADLINE,
  cutForDisplay,
  DEVICE_LINES,
  formatTime,
  isolated,
  literal,
  text,
  UNBOUND_CONTEXT_WARNING,
  unboundScriptWarning,
  UNKNOWN_SCRIPT_WARNING,
} from "./approval-blocks";

const D = LIMITS.display;

export interface ApprovalCsrf {
  begin: string;
  approve: string;
  decline: string;
}

export interface ApprovalPageInput {
  /** The tenant slug (from `TENANTS`). */
  tenantName: string;
  /**
   * The owner's view; its `onceGrantSeconds` is the life a once grant from it
   * gets (item 107). `device` is present only for a device approval (D47).
   */
  record: OwnerApprovalView;
  /** Present only while the approval is pending. */
  csrf: ApprovalCsrf | null;
  /**
   * The timed standing approval offer (Card F1), when the route found it
   * offered; rendered only on a pending T2 page with its buttons. Absent or
   * null: the page is exactly as before.
   */
  standing?: StandingBlockInput | null;
  /** Set by the route that just approved this approval when that also created a standing approval (Card F1). */
  standingCreated?: boolean;
}

export const STATE_LABEL: Readonly<Record<ApprovalState, string>> = Object.freeze({
  pending: "Waiting for your decision",
  approved: "Approved",
  denied: "Declined",
  expired: "Expired",
  cancelled: "Cancelled",
  failed: "Failed",
});

function spanText(seconds: number): string {
  if (seconds === 60) return "1 minute";
  return seconds % 60 === 0 ? `${seconds / 60} minutes` : `${seconds} seconds`;
}

function grantText(g: GrantSpec, onceGrantSeconds: number): string {
  if (g?.mode === "reusable" && Number.isSafeInteger(g.reuseSeconds) && g.reuseSeconds > 0) {
    return `Reusable for ${spanText(g.reuseSeconds)} for this target in this session.`;
  }
  return `One use of exactly this request, within ${spanText(onceGrantSeconds)} of approval.`;
}

/**
 * "What approving grants" for a release approval (Mythos final I1): the
 * entry released and to whom, the use limit, and (for a once grant) the
 * release window end. Plain text; the caller cleans and escapes it.
 */
function releaseGrantText(r: OwnerApprovalView, release: NonNullable<ApprovalView["release"]>): string {
  if (r.device !== undefined) {
    // A pp approval (dev-exit finding): its secrets are listed above, it goes to the device that
    // asked (not the `pp-device` caller name), and pp redeems and releases in one step, so only
    // the shorter of the once life and the release window matters.
    const n = r.device.entries.length;
    const secrets = n === 1 ? "the vault secret" : `the ${n} vault secrets`;
    const life = Math.min(r.onceGrantSeconds, release.windowSeconds);
    return `Approving lets pp run this command once, with ${secrets} listed above. If pp does not use this approval within ${spanText(life)}, it lapses.`;
  }
  const entry =
    release.ref === null ? "a vault entry (not named on this approval)" : `the vault entry ${release.ref}${release.version === null ? "" : `, version ${release.version},`}`;
  const what = `Approving releases ${entry} to ${r.deployment}.`;
  const use = grantText(r.grantSpec, r.onceGrantSeconds);
  if (r.grantSpec?.mode === "reusable") return `${what} ${use}`;
  return `${what} ${use} The release is allowed until ${spanText(release.windowSeconds)} after approval.`;
}

/**
 * "What approving grants" for a site release set (RS-09): the host count,
 * the caller, one use, and the release window. Plain text; the caller
 * cleans and escapes it.
 */
function siteReleaseGrantText(r: OwnerApprovalView, set: NonNullable<ApprovalView["siteRelease"]>): string {
  const n = set.entries.length;
  return `Approving releases the sign-in entries of the ${n} hosts above to ${r.deployment}. One use; every host above is released together, for up to ${spanText(set.windowSeconds)}.`;
}

/**
 * "What approving grants" for a signing approval (plan SB16): one signature
 * for exactly this request, and the once grant's life. Plain text.
 */
function signGrantText(r: OwnerApprovalView): string {
  return `Approving lets pp sign this one request with the key above. If pp does not use this approval within ${spanText(r.onceGrantSeconds)}, it lapses.`;
}

function tierText(tier: number): string {
  if (tier === 1) return "Signed in (tier 1)";
  if (tier === 2) return "Passkey (tier 2)";
  return `Tier ${tier}`;
}

function row(label: string, valueHtml: string): string {
  return `<dt>${escapeHtml(label)}</dt><dd>${valueHtml}</dd>`;
}

function statusLine(r: ApprovalView, pending: boolean): string {
  const state = `<span class="state${pending ? " pending" : ""}">${escapeHtml(STATE_LABEL[r.state] ?? "Decided")}</span>`;
  const expiry = pending ? `<span class="expiry">Expires ${timeEl(r.expiresAt, "expires")}<span id="expires-in"></span></span>` : "";
  return `<div class="p-status">${state}${expiry}</div>`;
}

function whoChips(r: OwnerApprovalView, tenantName: string): string {
  // a device or signing approval: the device and its key protection from the Display's `device` fact
  const service = r.device !== undefined || r.sign !== undefined ? deviceChips(r.display) : `<span class="chip">${isolated(r.deployment)}</span>`;
  return `<div class="p-who">${service}<span class="chip">${isolated(tenantName)}</span></div>`;
}

/** The facts each kind's what-block shows itself; Request details lists the rest under "Other facts" (null: the generic page shows them all). */
const PROMOTED: Readonly<Record<PageKind, ReadonlySet<string> | null>> = Object.freeze({
  pp: PP_PROMOTED,
  "gmail-delete": new Set<string>(),
  "xero-payment": XERO_PROMOTED,
  "xero-email-invoice": EMAIL_INVOICE_PROMOTED,
  "xero-contact-change": CONTACT_CHANGE_PROMOTED,
  "xero-employee": EMPLOYEE_PROMOTED,
  "xero-pay-run": PAY_RUN_PROMOTED,
  "site-release": new Set<string>(),
  "ssh-sign": SIGN_PROMOTED,
  generic: null,
});

/** Xero cards whose what-block does not show the Display's items (plan 2026-12-03 §2.5): Request details lists them. */
const XERO_ITEMS_IN_DETAILS: ReadonlySet<PageKind> = new Set(["xero-email-invoice", "xero-contact-change", "xero-employee", "xero-pay-run"]);

/** Request details: the facts to look at only when the rest of the request looks wrong. */
function requestDetails(r: OwnerApprovalView, kind: PageKind): string {
  const d = r.display;
  const xero = kind.startsWith("xero-");
  const rows: string[] = [];
  rows.push(row("Service", `${isolated(r.deployment)} (${isolated(r.provider)})`));
  // a Gmail delete without items already shows its headline in the what-block (review nit 5)
  const headlineShown = kind === "generic" || (kind === "gmail-delete" && itemsOf(d).length === 0);
  // untrusted text that shows nothing gets the muted placeholder, as in genericWhat and factRows (review finding 4)
  if (!headlineShown) rows.push(row("Headline", visiblyBlank(d.headline) ? placeholder("(empty)") : field(d.headline, "headline", D.headline)));
  if (kind === "gmail-delete" || xero || kind === "site-release") {
    if (typeof d.requestLine === "string") rows.push(row("Request", visiblyBlank(d.requestLine) ? placeholder("(empty)") : literalText(d.requestLine, "command", D.requestLine)));
  }
  // pp's vault refs, and the items of a Xero card whose what-block does not show them (review finding 3);
  // a Xero payment shows its items in the what-block; the what-block carries the visible #items-more past ITEMS_SHOWN
  if (kind === "pp" || XERO_ITEMS_IN_DETAILS.has(kind)) {
    const items = itemsOf(d);
    if (items.length > 0) rows.push(row(kind === "pp" ? "Vault references" : "Items", itemList(items.slice(0, ITEMS_SHOWN))));
  }
  if (kind === "site-release") rows.push(row("Vault entries", siteEntriesList(r)));
  if ((xero || kind === "site-release") && typeof d.query === "string") {
    rows.push(row("Query", visiblyBlank(d.query) ? placeholder("(empty)") : literalText(d.query, "query", D.factValue, "q")));
  }
  const promoted = PROMOTED[kind];
  if (promoted !== null) {
    const rest = factsOf(d).filter(([k]) => !promoted.has(k));
    if (rest.length > 0) rows.push(`<dt>Other facts</dt><dd><dl class="facts">${factRows(rest)}</dl></dd>`);
  }
  if (kind !== "generic") {
    const att = attachmentsHtml(d);
    if (att !== "") rows.push(`<dt>Attachments</dt><dd>${att}</dd>`);
  }
  rows.push(row("Target", `${isolated(r.targetKind)}: ${quotedField(r.targetValue, "target", LIMITS.targetValue)}`));
  rows.push(row("Session", `<span class="literal">${text(r.sessionRef)}</span>`));
  if (r.clientLabel !== null) rows.push(row("Client says it is", quotedField(r.clientLabel, "client-label", LIMITS.clientLabel)));
  rows.push(row("Created", timeEl(r.createdAt)));
  rows.push(row("Expires", timeEl(r.expiresAt)));
  if (r.decidedAt !== null) rows.push(row("Decided", timeEl(r.decidedAt)));
  rows.push(row("Confirmation", escapeHtml(tierText(r.tier))));
  return `<details class="more"><summary>Request details</summary><dl class="facts">${rows.join("")}</dl></details>`;
}

function stateBlock(r: ApprovalView, pending: boolean, standingCreated = false): string {
  if (pending) {
    const label = r.tier === 2 ? "Approve with passkey" : "Approve";
    return (
      '<div class="actions2">' +
      '<button class="danger" id="decline" type="button">Decline</button>' +
      `<button class="primary" id="approve" type="button">${escapeHtml(label)}</button>` +
      "</div>" +
      '<p class="status" id="status" role="status"></p>'
    );
  }
  const when = r.decidedAt !== null ? ` at ${timeEl(r.decidedAt)}` : "";
  const created = standingCreated && r.state === "approved" ? standingCreatedLine() : "";
  // SA-R45: decided by a standing approval (the decision's own issuer, never request text)
  const auto = r.state === "approved" && r.decidedBy?.issuer === STANDING_DECISION_ISSUER ? standingDecidedLine((r as OwnerApprovalView).standingDecision) : "";
  return `<p class="panel" id="decided"><strong>${escapeHtml(STATE_LABEL[r.state] ?? "Decided")}</strong>${when}.</p>${auto}${created}<p><a href="/">Back to your approvals</a></p>`;
}

/** `data-state`: the stored state, but "pending" only when the buttons render; a pending record shown without CSRF tokens is "view-only" (review nit 6). */
function stateAttr(r: ApprovalView, pending: boolean): string {
  if (r.state === "pending") return pending ? "pending" : "view-only";
  return r.state;
}

function body(r: OwnerApprovalView, tenantName: string, pending: boolean, extraAttrs: string, standing: StandingBlockInput | null, standingCreated: boolean): string {
  const kind = kindOf(r);
  let what = "";
  let warnings = "";
  // a warning that must come before every fact (a hash-only SSHSIG's, SB28a)
  let first = "";
  let groupCount = 0;
  if (kind === "pp") {
    what = ppWhat(r);
    warnings = ppWarnings(r.device!.contextState, r.device!.scriptState, r.device!.masking);
  } else if (kind === "gmail-delete") {
    const g = gmailWhat(r);
    what = g.html;
    groupCount = g.groupCount;
  } else if (kind === "site-release") {
    what = siteReleaseWhat(r);
  } else if (kind === "ssh-sign") {
    what = sshSignWhat(r);
    warnings = sshSignWarnings(r);
    first = sshSignFirstWarning(r);
  } else if (kind === "xero-payment") {
    what = xeroWhat(r);
  } else if (kind === "xero-email-invoice") {
    what = emailInvoiceWhat(r);
  } else if (kind === "xero-contact-change") {
    what = contactChangeWhat(r);
  } else if (kind === "xero-employee") {
    what = employeeWhat(r);
  } else if (kind === "xero-pay-run") {
    what = payRunWhat(r);
  } else {
    what = genericWhat(r);
  }
  const grants =
    r.siteRelease !== undefined
      ? siteReleaseGrantText(r, r.siteRelease)
      : kind === "ssh-sign"
        ? signGrantText(r)
        : r.release === undefined
        ? grantText(r.grantSpec, r.onceGrantSeconds)
        : releaseGrantText(r, r.release);
  // a site release set renders one row per stored entry, not per item
  const itemCount = r.siteRelease !== undefined ? r.siteRelease.entries.length : Math.min(itemsOf(r.display).length, ITEMS_SHOWN);
  let attrs = ` data-kind="${kind}" data-state="${escapeHtml(stateAttr(r, pending))}" data-item-count="${itemCount}" data-group-count="${groupCount}"`;
  if (r.device !== undefined) attrs += ` data-context-state="${escapeHtml(r.device.contextState)}" data-script-state="${escapeHtml(r.device.scriptState)}"`;
  // #77: only an unmasked request says so, so a masked page's bytes are unchanged
  if (r.device !== undefined && r.device.masking !== "on") attrs += ` data-masking="${escapeHtml(r.device.masking)}"`;
  let html = `<main data-page="approval"${attrs}${extraAttrs}>`;
  html += statusLine(r, pending);
  // an action that shows nothing gets a fixed placeholder, never the raw string, and a warning (I1)
  const blankAction = visiblyBlank(r.action);
  html += blankAction ? `<h1 class="blank">${escapeHtml(BLANK_ACTION)}</h1>` : `<h1>${field(r.action, "action", LIMITS.action)}</h1>`;
  html += whoChips(r, tenantName);
  if (blankAction) html += warn(escapeHtml(BLANK_ACTION), "blank-action");
  // the review box (spec §2.3, SR-D23): under the action, before the request; it replaces the stated-reason section
  html += first + reviewBox(r) + what + warnings;
  // the heading reads as a choice still open, so a decided page shows the grant line without it (final review N5)
  html += `<section class="block">${pending ? blockLabel("If you approve") : ""}<p class="grants">${text(grants)}</p></section>`;
  html += requestDetails(r, kind);
  // SA-R9: only a pending T2 approval with its buttons can create a standing approval
  // a signing offer only on a signing page, and a signing page only with a signing offer; never on a hash-only
  // SSHSIG page (SB28a: never standing) (fail closed)
  if (standing !== null && pending && r.tier === 2 && (standing.offer.callerKind === "sign") === (kind === "ssh-sign") && !isHashOnlySign(r) && !reviewHidesStanding(r.review)) html += standingBlock(standing, r.sign?.purpose, r.device?.masking, reviewBoxState(r.review) === "caution");
  // SR-D23: a red or dangerous review needs the tick before Approve (the server refuses without it)
  if (pending && reviewNeedsAck(r.review)) html += reviewAckHtml();
  html += stateBlock(r, pending, standingCreated);
  return html + "</main>";
}

export function renderApprovalPage(p: ApprovalPageInput): string {
  const r = p.record;
  const pending = r.state === "pending" && p.csrf !== null;
  const attrs = pending
    ? ` data-approval-id="${escapeHtml(r.approvalId)}" data-tier="${escapeHtml(String(r.tier))}"` +
      ` data-csrf-begin="${escapeHtml(p.csrf!.begin)}" data-csrf-approve="${escapeHtml(p.csrf!.approve)}" data-csrf-decline="${escapeHtml(p.csrf!.decline)}"`
    : "";
  return renderLayout({ title: "Approval", script: "approve", body: body(r, p.tenantName, pending, attrs, p.standing ?? null, p.standingCreated === true) });
}

export function approvalPageResponse(status: number, p: ApprovalPageInput): Response {
  return htmlResponse(status, renderApprovalPage(p));
}
