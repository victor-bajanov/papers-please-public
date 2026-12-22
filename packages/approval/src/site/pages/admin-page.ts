// SPDX-License-Identifier: BUSL-1.1
/**
 * The admin pages (§2.3 `/admin/*`, §3.5, §3.6, §5.9, Q16):
 *
 *   /admin         directory: users with role, status, last seen, stale
 *                  flag, enrolment, passkey count, principal links and the
 *                  vault pin (`approverRef`, P3-14), and
 *                  the actions (create user, set role, tickets, links,
 *                  deprovision)
 *   /admin/grants  every live grant in the tenant (never a display)
 *   /admin/policy  the current policy and its history; replace
 *   /admin/audit   the tenant audit chain, paged, without the display
 *                  snapshot or the request's free text (Q16, I12); a
 *                  `review.completed` row links to /admin/review while the
 *                  policy lets admins read flagged reviews
 *   /admin/review  card ADM (SR-D22, SR-D48): the confirm page of a
 *                  flagged review's read; no review text. Its button runs
 *                  the `review-read` action, and admin.js writes the JSON
 *                  answer (intent, description, reasons) as text under
 *                  page-script labels.
 *
 * Every action goes through admin.js (begin → passkey → finish). Every value
 * is escaped (G7). Nothing here renders an approval's display.
 */
import type { AuditRow } from "../../tenant/audit-chain";
import type { DirectoryRow, UserLinks } from "../../tenant/directory";
import type { PolicyVersion, TenantPolicy } from "../../tenant/policy";
import type { GrantRow } from "../../user/grants";
import { escapeHtml, htmlResponse } from "../headers";
import { formatMinute } from "./devices-page";
import { grantFacts } from "./grants-page";
import { STANDING_ISSUER } from "../../user/standing";
import { ref12Sync } from "../../util/lp";
import { renderLayout } from "./layout";

const NAV =
  '<nav class="actions">' +
  '<a href="/admin">Directory</a> <a href="/admin/grants">Grants</a> <a href="/admin/policy">Policy</a> <a href="/admin/audit">Audit</a> <a href="/">Home</a>' +
  "</nav>";

/**
 * Every admin tab is `wide`, so the nav and heading sit in the same place on each: a table gets the full
 * width, and everything else keeps the reading column at the left of it.
 */
function page(title: string, csrf: string, view: string, body: string, status = 200): Response {
  return htmlResponse(
    status,
    renderLayout({
      title,
      script: "admin",
      body:
        `<main class="wide" data-page="admin" data-view="${escapeHtml(view)}" data-csrf="${escapeHtml(csrf)}">` +
        NAV +
        `<h1>${escapeHtml(title)}</h1>` +
        body +
        '<p id="result" class="result"></p>' +
        '<p id="status" class="status" role="status"></p>' +
        "</main>",
    }),
  );
}

/** A table that scrolls sideways inside its own focusable region, never the page. */
function scrollTable(label: string, table: string): string {
  return `<div class="table-scroll" role="region" aria-label="${escapeHtml(label)}" tabindex="0">${table}</div>`;
}

/** An identifier or email: monospace, broken anywhere, inside a cell wide enough that it breaks in long pieces. */
function idSpan(value: string): string {
  return `<span class="id">${escapeHtml(value)}</span>`;
}

/** An action button: admin.js signs `{ action, body }` and posts it. The body is JSON in an attribute (escaped). */
function actionButton(action: string, body: Record<string, unknown>, label: string, danger = false): string {
  return `<button type="button"${danger ? ' class="danger"' : ""} data-admin-action="${escapeHtml(action)}" data-body="${escapeHtml(JSON.stringify(body))}">${escapeHtml(label)}</button>`;
}

// ---------------------------------------------------------------------------
// Directory

export interface DirectoryEntry {
  user: DirectoryRow;
  stale: boolean;
  links: UserLinks;
  /** An active user's vault pin (P3-14): the operator copies it into the vault's scope entries for this user. */
  approverRef?: string;
}

export interface AdminHomeInput {
  csrf: string;
  self: string;
  entries: DirectoryEntry[];
  /** False when the stored policy does not validate (stale flags then use the default threshold). */
  policyOk: boolean;
  /** Registered deployments of this tenant, for the link form. */
  deployments: string[];
}

function userRow(e: DirectoryEntry, self: string): string {
  const u = e.user;
  const active = u.status === "active";
  const principals = e.links.principals
    .map(
      (p) =>
        `<li>${idSpan(p.deployment)}: ${idSpan(p.principal)} ` +
        actionButton("link-remove", { deployment: p.deployment, principal: p.principal }, "Unlink", true) +
        "</li>",
    )
    .join("");
  const actions = active
    ? [
        actionButton("user-role", { userId: u.userId, role: u.role === "tenant_admin" ? "user" : "tenant_admin" }, u.role === "tenant_admin" ? "Make user" : "Make admin"),
        u.enrolled ? "" : actionButton("ticket-enrol", { userId: u.userId }, "Enrolment link"),
        actionButton("ticket-recover", { userId: u.userId }, "Recovery link"),
        actionButton("standing-revoke-all", { userId: u.userId }, "Revoke standing approvals", true),
        actionButton("deprovision", { userId: u.userId }, u.userId === self ? "Deprovision (you)" : "Deprovision", true),
      ].join(" ")
    : "";
  return (
    `<tr data-user="${escapeHtml(u.userId)}" data-stale="${e.stale ? "true" : "false"}">` +
    `<td><div class="cell">${idSpan(u.email)}${u.userId === self ? " (you)" : ""}</div></td>` +
    `<td>${escapeHtml(u.role)}</td>` +
    `<td>${escapeHtml(u.status)}${e.stale ? ' <span class="status error">Stale</span>' : ""}</td>` +
    `<td class="nowrap">${escapeHtml(formatMinute(u.lastSeenAt))}</td>` +
    `<td>${u.enrolled ? "yes" : "no"}, ${escapeHtml(String(u.credentialCount))} passkey(s)</td>` +
    `<td><div class="cell">${principals === "" ? "" : `<ul class="plain">${principals}</ul>`}${e.approverRef === undefined ? "" : `<p>Vault pin: <code class="id" data-approver-ref>${escapeHtml(e.approverRef)}</code></p>`}</div></td>` +
    `<td>${actions === "" ? "" : `<div class="actions">${actions}</div>`}</td>` +
    "</tr>"
  );
}

export function adminHomeResponse(p: AdminHomeInput): Response {
  const active = p.entries.filter((e) => e.user.status === "active");
  const options = active.map((e) => `<option value="${escapeHtml(e.user.userId)}">${escapeHtml(e.user.email)}</option>`).join("");
  const deployments = p.deployments.map((d) => `<option value="${escapeHtml(d)}">${escapeHtml(d)}</option>`).join("");
  return page(
    "Admin: directory",
    p.csrf,
    "directory",
    (p.policyOk ? "" : '<p class="status error">The stored tenant policy does not validate; stale flags use the default threshold.</p>') +
      "<p>Users not seen at their sign-in for the policy's stale period are flagged Stale and get no pushes until they sign in again. " +
      "Offboarding also needs their removal from the sign-in policy.</p>" +
      "<p>A user's vault pin goes into the vault's scope entry for each of their linked accounts: the vault releases an entry only " +
      "when the account is linked to the user its entry pins, so after a relink nothing is released until the entry carries the new user's pin.</p>" +
      scrollTable(
        "Users",
        '<table class="directory"><thead><tr><th>Email</th><th>Role</th><th>Status</th><th>Last seen</th><th>Passkeys</th><th>Linked accounts</th><th>Actions</th></tr></thead><tbody>' +
          p.entries.map((e) => userRow(e, p.self)).join("") +
          "</tbody></table>",
      ) +
      "<h2>Add a user</h2>" +
      '<form data-admin-form="user-create">' +
      '<label>Email <input name="email" type="email" required autocomplete="off"></label> ' +
      '<label>Role <select name="role"><option value="user">user</option><option value="tenant_admin">tenant_admin</option></select></label> ' +
      '<button type="submit">Add</button></form>' +
      "<h2>Link an account</h2>" +
      '<form data-admin-form="link-add">' +
      `<label>User <select name="userId">${options}</select></label> ` +
      `<label>Deployment <select name="deployment">${deployments}</select></label> ` +
      '<label>Account <input name="principal" required autocomplete="off"></label> ' +
      '<button type="submit">Link</button></form>',
  );
}

// ---------------------------------------------------------------------------
// Grants

export interface TenantGrant {
  user: Pick<DirectoryRow, "userId" | "email">;
  grant: GrantRow;
}

export function adminGrantsResponse(p: { csrf: string; grants: TenantGrant[] }): Response {
  const items = p.grants
    .map(
      (g) =>
        "<li>" +
        `<strong>${escapeHtml(g.grant.capability)}</strong> for ${idSpan(g.user.email)}` +
        grantFacts(g.grant) +
        `<div class="actions">${actionButton("grant-revoke", { grantId: g.grant.grantId }, "Revoke", true)}</div>` +
        "</li>",
    )
    .join("");
  return page("Admin: grants", p.csrf, "grants", p.grants.length === 0 ? "<p>No live grants in this tenant.</p>" : `<ul class="list">${items}</ul>`);
}

// ---------------------------------------------------------------------------
// Policy

export function adminPolicyResponse(p: { csrf: string; policy: TenantPolicy | null; history: PolicyVersion[] | null }): Response {
  const current =
    p.policy === null
      ? '<p class="status error">The stored tenant policy does not validate, so sign-ins and requests are refused. Replace it with a valid document below.</p>'
      : `<p>Version ${escapeHtml(String(p.policy.version))}</p>`;
  const { version: _v, ...doc } = p.policy ?? ({} as Partial<TenantPolicy>);
  const history =
    p.history === null
      ? ""
      : "<h2>History</h2><ul>" +
        p.history.map((h) => `<li>Version ${escapeHtml(String(h.version))}, ${escapeHtml(formatMinute(h.createdAt))}</li>`).join("") +
        "</ul>";
  return page(
    "Admin: policy",
    p.csrf,
    "policy",
    current +
      '<form data-admin-form="policy-replace">' +
      `<label>Policy (JSON)<textarea name="policy" data-json="true" rows="24" cols="80" spellcheck="false">${escapeHtml(p.policy === null ? "" : JSON.stringify(doc, null, 2))}</textarea></label>` +
      '<button type="submit">Replace</button></form>' +
      history,
  );
}

// ---------------------------------------------------------------------------
// Audit

/**
 * The fields the admin view shows of a row (Q16): an allow-list, in a fixed
 * order with fixed labels, so a new stored column is never shown by accident.
 * The display snapshot and the reason are never among them; only the derived
 * `unmasked` flag is, as a fixed marker. `id` values are
 * identifiers (monospace, broken anywhere); the others are short plain text.
 */
function auditDetails(r: AuditRow): [label: string, value: string, id: boolean][] {
  // a standing approval decided it (S1): name the row by the ref12 of its id and its creating passkey, never as a sign-in (SA8: no matcher text)
  const standing = r.actor?.issuer === STANDING_ISSUER;
  const actor: [string, string | null | undefined, boolean][] = standing
    ? [
        ["Decided by", typeof r.actor?.subject === "string" ? `Standing approval ${ref12Sync(r.actor.subject)}` : "Standing approval", false],
        ["Created with passkey", r.actor?.credentialRef, true],
      ]
    : [
        ["Signed in via", r.actor?.issuer, true],
        ["Subject", r.actor?.subject, true],
        ["Passkey", r.actor?.credentialRef, true],
        ["Address", r.actor?.ip, true],
      ];
  const fields: [string, string | null | undefined, boolean][] = [
    ...actor,
    ["Approval", r.approvalRef, true],
    ["Deployment", r.deployment, true],
    ["Capability", r.capability, true],
    ["Target", r.targetKey?.slice(0, 12), true],
    ["Session", r.sessionRef, true],
    ["Tier", r.tier === null ? null : String(r.tier), false],
    ["Policy", r.policyVersion === null ? null : String(r.policyVersion), false],
    ["State", r.state, false],
    // the one fact the admin read derives from the snapshot (SEC L1): a fixed, server-authored marker
    ["Output", r.unmasked === true ? "unmasked" : null, false],
  ];
  return fields.filter((f): f is [string, string, boolean] => typeof f[1] === "string" && f[1] !== "");
}

function auditUser(r: AuditRow, emails: ReadonlyMap<string, string>): string {
  return r.userId === null ? "" : (emails.get(r.userId) ?? r.userId);
}

/** An audit row with its User and Details cells worked out once. */
type AuditCells = { r: AuditRow; user: string; details: ReturnType<typeof auditDetails> };

/** Which optional columns the page shows: each only when some row on the page has a value for it (an empty column is clutter). */
type AuditColumns = { user: boolean; details: boolean; source: boolean };

/** Seq, Time, Event and Chain always; User, Details and Source (who wrote the row: `tenant` or `user:<id>`) by `show`. */
/** The read link of a `review.completed` row with a user and a ref, unless its review was out of scope (nothing to read). */
function reviewLink(r: AuditRow): string {
  if (r.event !== "review.completed" || r.userId === null || r.approvalRef === null || r.state === "out-of-scope") return "";
  if (!/^[0-9a-f]{12}$/.test(r.approvalRef)) return "";
  return ` <a href="${escapeHtml(`/admin/review?user=${encodeURIComponent(r.userId)}&ref=${r.approvalRef}`)}">Read review</a>`;
}

function auditRow({ r, user, details }: AuditCells, show: AuditColumns, links: boolean): string {
  return (
    "<tr>" +
    `<td class="nowrap">${escapeHtml(String(r.seq))}</td>` +
    `<td class="nowrap">${escapeHtml(formatMinute(r.ts))}</td>` +
    `<td class="nowrap">${escapeHtml(r.event)}${links ? reviewLink(r) : ""}</td>` +
    (show.user ? (user === "" ? "<td></td>" : `<td><div class="cell">${idSpan(user)}</div></td>`) : "") +
    (show.details
      ? details.length === 0
        ? "<td></td>"
        : `<td><div class="cell details"><dl class="kv">${details.map(([k, v, id]) => `<dt>${escapeHtml(k)}</dt><dd>${id ? idSpan(v) : escapeHtml(v)}</dd>`).join("")}</dl></div></td>`
      : "") +
    (show.source ? `<td class="nowrap">${escapeHtml(r.source)}</td>` : "") +
    `<td class="nowrap">${escapeHtml(r.prevHash.slice(0, 12))}</td>` +
    "</tr>"
  );
}

export function adminAuditResponse(p: { csrf: string; rows: AuditRow[]; next: number | null; emails: ReadonlyMap<string, string>; reviewLinks?: boolean }): Response {
  const rows = p.rows.map((r): AuditCells => ({ r, user: auditUser(r, p.emails), details: auditDetails(r) }));
  const show: AuditColumns = { user: rows.some((c) => c.user !== ""), details: rows.some((c) => c.details.length > 0), source: rows.some((c) => c.r.source !== "") };
  const head = ["Seq", "Time", "Event", ...(show.user ? ["User"] : []), ...(show.details ? ["Details"] : []), ...(show.source ? ["Source"] : []), "Chain"];
  return page(
    "Admin: audit",
    p.csrf,
    "audit",
    scrollTable(
      "Audit events",
      `<table class="audit"><thead><tr>${head.map((h) => `<th>${h}</th>`).join("")}</tr></thead><tbody>` +
        rows.map((c) => auditRow(c, show, p.reviewLinks === true)).join("") +
        "</tbody></table>",
    ) + (p.next === null ? "" : `<p><a href="/admin/audit?after=${escapeHtml(String(p.next))}">Next page</a></p>`),
  );
}

// ---------------------------------------------------------------------------
// Review reading (card ADM, SR-D22, SR-D48)

/**
 * The confirm page for reading a flagged review. It holds no review text:
 * its button runs the `review-read` admin action (begin → passkey → finish)
 * and admin.js writes the answer into `#review-text` with `textContent`.
 */
export function adminReviewConfirmResponse(p: { csrf: string; email: string; userId: string; approvalRef: string }): Response {
  return page(
    "Admin: review",
    p.csrf,
    "review",
    `<p>User ${idSpan(p.email)}, approval ${idSpan(p.approvalRef)}</p>` +
      "<p>Reading this review shows the agent's stated intent and the reviewer's findings, never the files. " +
      "Each read needs your passkey and is recorded in the audit chain, and each read tries to send the user a notice.</p>" +
      `<div class="actions">${actionButton("review-read", { userId: p.userId, approvalRef: p.approvalRef }, "Read the review with your passkey")}</div>` +
      '<div id="review-text" class="review-text"></div>',
  );
}
