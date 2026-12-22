// SPDX-License-Identifier: BUSL-1.1
/**
 * The pending list `/` (§2.3, §2.6 path 2): the signed-in user's open
 * approvals, each headed by its plain action description (§4.8); their
 * device status (passkeys and push subscriptions, with links to
 * `/devices`); and their own recent history, which alone among the site's
 * pages shows the user's own display snapshots and reasons (Q16). A
 * reviewed approval's rows carry a fixed verdict chip from the chain facts,
 * and, while retained (30 days, SR-D20, SR-D39), the agent's intent and the
 * model's description once, quoted and labelled (card UI).
 * Everything is cleaned and escaped; no script.
 */
import type { ApprovalRecord } from "@papers-please/contract";
import type { CredentialView } from "../../user/credentials";
import type { GrantUseSummary, HistoryRow } from "../../user/history";
import type { SubscriptionSummary } from "../../user/subscriptions";
import { isId } from "../../util/ids";
import { escapeHtml, htmlResponse } from "../headers";
import { formatTime, isolated, text } from "./approval-page";
import { STANDING_DECISION_ISSUER } from "./approval-blocks";
import { isolatedQuote, REVIEW_TEXT } from "./review-box";
import { LIMITS, REVIEW_LIMITS } from "@papers-please/contract";
import { visiblyBlank } from "../../util/clean-text";
import { renderLayout } from "./layout";

export interface HomePageInput {
  tenantName: string;
  pending: Pick<ApprovalRecord, "approvalId" | "action" | "expiresAt" | "tier">[];
  credentials: CredentialView[];
  subscriptions: SubscriptionSummary[];
  /** Every event but grant uses, newest first. */
  history: HistoryRow[];
  /** Grant uses, one summary per grant (plan item 105, review M1). */
  grantUses: GrantUseSummary[];
}

const EVENT_LABEL: Readonly<Record<string, string>> = Object.freeze({
  "approval.created": "Requested",
  "approval.approved": "Approved",
  "approval.denied": "Declined",
  "approval.expired": "Expired",
  "approval.cancelled": "Cancelled",
  "approval.failed": "Failed",
  "approval.refused": "Refused",
  "subscription.removed": "Device notifications stopped",
  // fixed words only: the row carries refs and the review's fixed facts, never request content (SR-D53)
  "review.admin-read": "An admin read the review of this request",
});

function pendingList(p: HomePageInput["pending"]): string {
  if (p.length === 0) return '<p class="muted">Nothing is waiting for you.</p>';
  return (
    '<ul class="plain">' +
    p
      .filter((a) => isId(a.approvalId))
      .map(
        (a) =>
          `<li><a href="/r/${escapeHtml(a.approvalId)}">${isolated(a.action)}</a>` +
          `<br><span class="muted">Tier ${escapeHtml(String(a.tier))}, expires ${escapeHtml(formatTime(a.expiresAt))}</span></li>`,
      )
      .join("") +
    "</ul>"
  );
}

function devices(creds: CredentialView[], subs: SubscriptionSummary[]): string {
  const usable = creds.filter((c) => c.suspendedAt === null).length;
  let html = `<p>${escapeHtml(`${usable} usable passkey${usable === 1 ? "" : "s"}, ${subs.length} device${subs.length === 1 ? "" : "s"} receiving notifications.`)}</p>`;
  if (creds.length > 0) {
    html +=
      '<ul class="plain">' +
      creds.map((c) => `<li>${isolated(c.label)}${c.suspendedAt !== null ? ' <strong class="status error">suspended</strong>' : ""}</li>`).join("") +
      "</ul>";
  }
  if (subs.length > 0) html += '<ul class="plain">' + subs.map((s) => `<li>${isolated(s.userAgentLabel)}</li>`).join("") + "</ul>";
  if (usable === 0 || subs.length === 0) html += '<p class="status error">Approvals cannot reach you until you have a passkey and a device with notifications on.</p>';
  return html + '<p><a href="/devices">Manage devices</a></p>';
}

function snapshotAction(entry: HistoryRow["entry"]): string | null {
  const snap = (entry as { displaySnapshot?: unknown }).displaySnapshot;
  if (typeof snap !== "object" || snap === null) return null;
  const action = (snap as { action?: unknown }).action;
  return typeof action === "string" ? action : null;
}

/** The row's label; an auto-approval's (its stored actor's issuer is the standing issuer, SA-R45) says so. */
function labelOf(r: HistoryRow): string {
  if (r.event === "approval.approved" && (r.entry as { actor?: { issuer?: unknown } }).actor?.issuer === STANDING_DECISION_ISSUER) return "Approved by a standing approval";
  return EVENT_LABEL[r.event]!;
}

/** The verdict chip of a reviewed approval's row (fixed words from the chain facts only), or "". */
function verdictChip(r: HistoryRow): string {
  const f = r.review?.facts;
  if (f === undefined || f === null) return "";
  let chip: [string, string] | null = null;
  if (f.dangerous === true) chip = ["red", "Review: flagged as dangerous"];
  else if (f.result === "matches") {
    chip = Array.isArray(f.reasonCodes) && f.reasonCodes.includes("unused-secret") ? ["amber", "Review: unused secret"] : ["green", "Review: matches"];
  }
  else if (f.result === "incomplete") chip = ["red", "Review: incomplete"];
  else if (f.result === "contradicts") chip = ["red", "Review: contradicts"];
  else if (f.result === "not-reviewed") chip = ["amber", "Not reviewed"];
  else if (f.result === "out-of-scope") chip = ["grey", "Not in review scope"];
  return chip === null ? "" : ` <span class="verdict verdict-${chip[0]}">${escapeHtml(chip[1])}</span>`;
}

/** While retained (SR-D20): the intent and the model's description, quoted and labelled; nothing once purged (SR-D39). */
function reviewTexts(r: HistoryRow): string {
  const v = r.review;
  if (v === undefined || v === null) return "";
  let html = "";
  if (typeof v.intent === "string" && !visiblyBlank(v.intent)) html += `<br><span class="muted">${escapeHtml(REVIEW_TEXT.agentSays)}:</span> ${isolatedQuote(v.intent, "reason", LIMITS.reason)}`;
  if (typeof v.description === "string" && !visiblyBlank(v.description)) {
    html += `<br><span class="muted">${escapeHtml(REVIEW_TEXT.model)}:</span> ${isolatedQuote(v.description, "review-description", REVIEW_LIMITS.description)}`;
  }
  return html;
}

function historyList(rows: HistoryRow[]): string {
  const shown = rows.filter((r) => EVENT_LABEL[r.event] !== undefined);
  if (shown.length === 0) return '<p class="muted">No history yet.</p>';
  // a review's texts once per approval, on its newest row (the list is newest first)
  const texted = new Set<string>();
  return (
    '<ul class="plain">' +
    shown
      .map((r) => {
        const action = snapshotAction(r.entry);
        const reason = typeof r.entry.reason === "string" ? r.entry.reason : null;
        let li = `<strong>${escapeHtml(labelOf(r))}</strong> <span class="muted">${escapeHtml(formatTime(r.ts))}</span>${verdictChip(r)}`;
        if (action !== null) li += r.approvalId !== null && isId(r.approvalId) ? `<br><a href="/r/${escapeHtml(r.approvalId)}">${isolated(action)}</a>` : `<br>${isolated(action)}`;
        // an admin read carries no action (its snapshot is the review's facts): link the request with fixed text (SR-D53)
        else if (r.event === "review.admin-read" && r.approvalId !== null && isId(r.approvalId)) li += `<br><a href="/r/${escapeHtml(r.approvalId)}">Open this request</a>`;
        if (reason !== null) li += `<br><span class="muted">Stated reason (not verified): ${isolated(reason)}</span>`;
        if (r.approvalId !== null && !texted.has(r.approvalId)) {
          const t = reviewTexts(r);
          if (t !== "") {
            texted.add(r.approvalId);
            li += t;
          }
        }
        return `<li>${li}</li>`;
      })
      .join("") +
    "</ul>"
  );
}

const times = (n: number): string => `${n} time${n === 1 ? "" : "s"}`;

/** One line per grant: its capability, how often it was used (and released), and when last. */
function grantUseList(uses: GrantUseSummary[]): string {
  if (uses.length === 0) return '<p class="muted">No grant used yet.</p>';
  return (
    '<ul class="plain">' +
    uses
      .map((u) => {
        let detail = `Used ${times(u.uses)}`;
        if (u.releases > 0) detail += `, released ${times(u.releases)}`;
        detail += `, last ${formatTime(u.lastUsedAt)}`;
        const name = u.capability === null ? "" : `${isolated(u.capability)}<br>`;
        return `<li>${name}<span class="muted">${escapeHtml(detail)}</span></li>`;
      })
      .join("") +
    "</ul>"
  );
}

export function renderHomePage(p: HomePageInput): string {
  return renderLayout({
    title: "Approvals",
    body:
      '<main data-page="home">' +
      `<h1>Approvals</h1><p class="muted">${text(p.tenantName)}</p>` +
      `<h2>Waiting for you</h2>${pendingList(p.pending)}` +
      `<h2>Your devices</h2>${devices(p.credentials, p.subscriptions)}` +
      `<h2>Your recent history</h2>${historyList(p.history)}` +
      `<h2>Grant use</h2>${grantUseList(p.grantUses)}` +
      '<p><a href="/grants">Your grants</a></p>' +
      "</main>",
  });
}

export function homePageResponse(p: HomePageInput): Response {
  return htmlResponse(200, renderHomePage(p));
}
