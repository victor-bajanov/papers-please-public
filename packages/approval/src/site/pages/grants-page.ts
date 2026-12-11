// SPDX-License-Identifier: BUSL-1.1
/**
 * `/grants` (§2.3, §4.5): the signed-in user's live grants, each with its
 * capability, deployment, principal, target, mode, expiry, session
 * reference and state, and a revoke button. The target is shown in plain
 * text from the approval it came from (falling back to its digest). Tenant admins get a link to
 * `/admin/grants`. Every value is escaped (G7); no display is ever shown.
 *
 * Standing approvals (plan 2026-12-08 §3.5, §4.3; Card G1): the section
 * lists each row (label, kind, device or deployment, matcher summary,
 * expiry, effective limits after the current policy or "Policy unavailable",
 * uses in the last hour, total uses, state, including "Not yet active"
 * before `notBefore`; a damaged row shows no spec and can still be revoked),
 * and the New form: each string field exact or regex, the narrowing
 * controls openly, native pickers only (`datetime-local` with `min`/`max`
 * from the server clock and `maxDays`, `time`, seven day checkboxes, a
 * `<select>` of IANA zones), and the fixed lines (R-S1, "any request body",
 * once grants, what is never auto-approved, regex semantics).
 *
 * Display safety (B1 nit 9): spec values, labels and prefilled values can
 * hold NUL, newlines, bidi controls and HTML. Shown values go only through
 * the approval page's helpers (`quotedField`, `isolated`: cleaned, cut,
 * escaped, isolated). A prefilled input value is set only when cleaning
 * would not change it (else left blank for the owner to type), and is
 * escaped. The page script (`admin.js` with `standing-form.js`) writes
 * text only.
 */
import type { StandingListItem } from "../../user/standing";
import type { DeviceSummary } from "../../user/devices";
import type { GrantRow } from "../../user/grants";
import type { StandingPolicy } from "../../tenant/policy";
import { FIELD_MAX_UNITS, NOTIFY_LEVELS, MAX_USES_MAX, MIN_INTERVAL_MAX_SECONDS, WEEKDAYS } from "../../standing/spec";
import { PATTERN_MAX_UNITS } from "../../standing/engine";
import { pickerBounds } from "../../standing/time";
import { cleanDialogText } from "../../util/clean-text";
import { escapeHtml, htmlResponse } from "../headers";
import { isolated, literal } from "./approval-page";
import { noSubscriptionPrompt, quotedField, runtimeZones, STANDING_RISK_LINE } from "./approval-blocks";
import { formatMinute } from "./devices-page";
import { renderLayout } from "./layout";

export interface StandingSectionInput {
  /** The current policy's `standing` section; null when it cannot be read. */
  section: StandingPolicy | null;
  rows: StandingListItem[];
  /** This user's active `pp` devices (the device a device spec may name). */
  devices: DeviceSummary[];
  /** `?from=` values (SA-R11), or null. */
  prefill: Record<string, string> | null;
  fromApprovalId: string | null;
  /** The server clock (ms). */
  now: number;
  /** IANA zone names for the zone picker. */
  zones: readonly string[];
  /** SA-R43: a standing notice could not be delivered in the last day (absent: no line, the page unchanged). */
  noticeUndelivered?: boolean;
  /** S16: the owner has no stored push subscription (absent: no prompt, the page unchanged). */
  noSubscription?: true;
}

export interface GrantsPageInput {
  csrf: string;
  grants: GrantRow[];
  isAdmin: boolean;
  standing?: StandingSectionInput;
}

// ---------------------------------------------------------------------------
// Fixed lines

/** §6 R-S1 (the approval page shows the same line). */
export const R_S1_LINE = STANDING_RISK_LINE;
/** §3.3: a provider spec without `release`. */
export const ANY_BODY_LINE = "Without a release entry, this approves any request body for this capability and target, not only one you have seen.";
/** SA-R31. */
export const ONCE_GRANT_LINE = "Each matching request is approved on its own with a one-time grant; nothing is reused across a session.";
/** SA-R30, SA-R32, S10. */
export const NEVER_LINE =
  "Never approved automatically, whatever matches: tier 3 requests, always-ask rules, never-auto-approve entries, devices below the assurance minimum, credential changes, and anything while your sign-in is stale.";
/** SA-R43: shown once when the owner's history holds an undelivered standing notice from the last day. */
export const NOTICE_UNDELIVERED_LINE = "Notices about uses of your standing approvals could not be delivered in the last day. Check that notifications are on for this device.";
/** B1 nit 11, SA-R22. */
export const REGEX_LINE =
  "Patterns are RE2 and must match the whole value. [^…] and \\s can match a newline. No flags and no lookarounds. A pattern that compiles too large is refused as too complex.";

// ---------------------------------------------------------------------------
// Grants

/** The grant's state in words. */
export function grantState(g: Pick<GrantRow, "mode" | "consumedAt" | "outcome">): string {
  if (g.mode === "once") return g.consumedAt === null ? "Not used yet" : `Used${g.outcome ? ` (${g.outcome})` : ""}`;
  return g.consumedAt === null ? "Reusable" : `Reusable, used${g.outcome ? ` (${g.outcome})` : ""}`;
}

/**
 * The target as the approval page shows it (`kind: "value"`, the kind in a
 * bidi isolate, the value a cleaned quoted literal), from the approval row
 * the grant joins to; the 12-hex target-key digest when that row is gone.
 */
export function grantTarget(g: Pick<GrantRow, "targetKey" | "targetKind" | "targetValue">): string {
  if (typeof g.targetKind === "string" && typeof g.targetValue === "string") {
    return `${isolated(g.targetKind)}: <span class="literal">${literal(g.targetValue)}</span>`;
  }
  return `<code>${escapeHtml(g.targetKey.slice(0, 12))}</code>`;
}

/** The facts every grant listing shows (own and admin), escaped. */
export function grantFacts(g: GrantRow): string {
  return (
    '<dl class="facts">' +
    `<dt>Deployment</dt><dd>${escapeHtml(g.deployment)}</dd>` +
    `<dt>Account</dt><dd>${escapeHtml(g.principal)}</dd>` +
    `<dt>Target</dt><dd>${grantTarget(g)}</dd>` +
    `<dt>Mode</dt><dd>${escapeHtml(g.mode === "once" ? "Once" : "Reusable")}</dd>` +
    `<dt>Expires</dt><dd>${escapeHtml(formatMinute(g.expiresAt))}</dd>` +
    `<dt>Session</dt><dd><code>${escapeHtml(g.sessionRef)}</code></dd>` +
    `<dt>State</dt><dd>${escapeHtml(grantState(g))}</dd>` +
    "</dl>"
  );
}

function grantItem(g: GrantRow): string {
  return (
    "<li>" +
    `<strong>${escapeHtml(g.capability)}</strong>` +
    grantFacts(g) +
    `<div class="actions"><button class="danger" type="button" data-revoke-grant="${escapeHtml(g.grantId)}">Revoke</button></div>` +
    "</li>"
  );
}

// ---------------------------------------------------------------------------
// Standing approvals: the list

/** The full matcher is shown (review finding 3): cuts equal to the spec caps, so nothing valid is ever cut. */
const SHOWN = FIELD_MAX_UNITS;
const PATTERN_SHOWN = PATTERN_MAX_UNITS;
const VERSION_SHOWN = 64;

const STATE_TEXT: Record<string, string> = {
  active: "Active",
  "not-yet-active": "Not yet active",
  exhausted: "Used up (maximum uses reached)",
  expired: "Expired",
  revoked: "Revoked",
  damaged: "Damaged: decides nothing",
};

/** The row's state in words; an unknown state or `revokedBy` is shown as its raw word (cleaned), never thrown on. */
export function standingState(r: Pick<StandingListItem, "state" | "revokedBy">): string {
  const base = STATE_TEXT[String(r.state)] ?? `Unknown (${cleanDialogText(String(r.state))})`;
  if (r.state === "revoked" && typeof r.revokedBy === "string") return `${base} (${cleanDialogText(r.revokedBy)})`;
  return base;
}

type M = { eq?: unknown; re?: unknown };

/** The fixed marker for a value the page shows cleaned (review finding 10): what is matched is not byte for byte what is shown. */
export const HIDDEN_MARKER = "(contains hidden characters)";

/** `quotedField`, plus the fixed marker when cleaning changed the value. */
function shown(v: unknown, name: string, limit: number): string {
  const marker = typeof v === "string" && cleanDialogText(v) !== v ? ` <span class="note">${escapeHtml(HIDDEN_MARKER)}</span>` : "";
  return quotedField(v, name, limit) + marker;
}

/** One string field: exact as a quoted literal, or a pattern. */
function fieldText(m: unknown, name: string): string {
  if (m === null || typeof m !== "object") return "-";
  const f = m as M;
  if (typeof f.eq === "string") return `exactly ${shown(f.eq, name, SHOWN)}`;
  if (typeof f.re === "string") return `matches pattern ${shown(f.re, name, PATTERN_SHOWN)}`;
  return "-";
}

function row(label: string, html: string): string {
  return `<dt>${escapeHtml(label)}</dt><dd>${html}</dd>`;
}

/** The matcher of a listed (parsed) spec, every value through the page helpers. */
function matcherSummary(spec: unknown): string {
  const m = (spec as { matcher?: Record<string, unknown> } | null)?.matcher;
  if (m === undefined || m === null || typeof m !== "object") return "";
  const out: string[] = [];
  if (m.callerKind === "device") {
    out.push(row("Directory", fieldText(m.cwd, "cwd")));
    out.push(row("Program", fieldText(m.program, "program")));
    out.push(row("Command", fieldText(m.requestLine, "requestLine")));
    const env = Array.isArray(m.env) ? (m.env as Record<string, unknown>[]) : [];
    const envText = env
      .map((e) => `${isolated(e.name)} from ${shown(e.ref, "ref", SHOWN)} ${shown(e.field, "field", SHOWN)}${typeof e.version === "string" ? ` version ${shown(e.version, "version", VERSION_SHOWN)}` : ""}`)
      .join("; ");
    out.push(row("Secrets", envText === "" ? "-" : envText));
    const pass = Array.isArray(m.passEnv) ? (m.passEnv as unknown[]) : [];
    out.push(row("Passed through", pass.length === 0 ? "none" : pass.map((n) => isolated(n)).join(", ")));
    const cond = Array.isArray(m.conditions) ? (m.conditions as Record<string, unknown>[]) : [];
    out.push(row("Conditions", cond.length === 0 ? "none" : cond.map((c) => `${isolated(c.label)} matches ${shown(c.re, "condition", PATTERN_SHOWN)}`).join("; ")));
  } else if (m.callerKind === "provider") {
    out.push(row("Account", shown(m.principal, "principal", SHOWN)));
    out.push(row("Capability", fieldText(m.capability, "capability")));
    if (typeof m.category === "string") out.push(row("Category", isolated(m.category)));
    out.push(row("Target", `${isolated(m.targetKind)}: ${fieldText(m.targetValue, "targetValue")}`));
    const rel = m.release as { ref?: unknown; version?: unknown } | undefined;
    out.push(
      row(
        "Release",
        rel === undefined
          ? escapeHtml("none: any request body")
          : `${fieldText(rel.ref, "releaseRef")}${typeof rel.version === "string" ? ` version ${shown(rel.version, "version", VERSION_SHOWN)}` : ", any version"}`,
      ),
    );
  }
  return out.join("");
}

/** The limits in force after the current policy (S6), or the fixed marker when the policy cannot be read. */
function limitsText(r: StandingListItem): string {
  if (r.policyUnavailable) return "Policy unavailable: decides nothing until the tenant policy can be read";
  const e = r.effective;
  if (e === null) return "-";
  const parts = [`at most ${e.usesPerHour} per hour`, e.maxUses === null ? "no total limit" : `at most ${e.maxUses} uses in all`, `notify: ${e.notify}`];
  if (e.minIntervalSeconds !== null) parts.push(`at least ${e.minIntervalSeconds} s apart`);
  return parts.join("; ");
}

function windowText(spec: unknown): string | null {
  const w = (spec as { limits?: { window?: Record<string, unknown> } } | null)?.limits?.window;
  if (w === undefined || w === null) return null;
  const days = Array.isArray(w.days) ? (w.days as unknown[]).map(String).join(", ") : "every day";
  return `${escapeHtml(String(w.start))} to ${escapeHtml(String(w.end))}, ${escapeHtml(days)}, ${isolated(w.tz)}`;
}

/** `formatMinute`, or "-" for a stored instant `Date` cannot format (a damaged column must never 500 the page, review finding 6). */
function safeMinute(ms: number | null): string {
  if (ms === null) return "-";
  try {
    return formatMinute(ms);
  } catch {
    return "-";
  }
}

function standingItem(r: StandingListItem): string {
  const facts: string[] = [];
  facts.push(row("Kind", escapeHtml(r.kind === "timed" ? "Timed (from an approval)" : r.kind === "configured" ? "Configured" : cleanDialogText(String(r.kind)))));
  if (r.deviceId !== null) facts.push(row("Device", `<code>${escapeHtml(r.deviceId.slice(0, 16))}</code>`));
  if (r.deployment !== null) facts.push(row("Deployment", isolated(r.deployment)));
  if (r.spec !== null) facts.push(matcherSummary(r.spec));
  else facts.push(row("Spec", escapeHtml("unreadable: this row decides nothing")));
  facts.push(row("Expires", escapeHtml(safeMinute(r.notAfter))));
  if (r.notBefore !== null) facts.push(row("Starts", escapeHtml(safeMinute(r.notBefore))));
  const w = windowText(r.spec);
  if (w !== null) facts.push(row("Window", w));
  facts.push(row("Limits", escapeHtml(limitsText(r))));
  facts.push(row("Uses in the last hour", escapeHtml(String(r.usesInLastHour))));
  facts.push(row("Total uses", escapeHtml(r.uses === null ? "-" : String(r.uses))));
  facts.push(row("State", escapeHtml(standingState(r))));
  const live = r.state !== "revoked" && r.state !== "expired";
  return (
    "<li>" +
    `<strong>${r.label === null ? escapeHtml("(no label)") : isolated(r.label)}</strong>` +
    `<dl class="facts">${facts.join("")}</dl>` +
    (live ? `<div class="actions"><button class="danger" type="button" data-revoke-standing="${escapeHtml(r.standingId)}">Revoke</button></div>` : "") +
    "</li>"
  );
}

// ---------------------------------------------------------------------------
// Standing approvals: the New form

/** The zone names the runtime knows (workerd ships the IANA data), UTC first. */
export function zoneNames(): string[] {
  return ["UTC", ...runtimeZones().filter((z) => z !== "UTC")];
}

/** A prefilled value, only when cleaning would not change it (B1 nit 9; the env set line by line); else "". */
function pre(p: Record<string, string> | null, k: string): string {
  const v = p?.[k];
  if (typeof v !== "string") return "";
  const clean = (x: string) => cleanDialogText(x) === x;
  return (k === "standingEnv" ? v.split("\n").every(clean) : clean(v)) ? v : "";
}

function input(name: string, label: string, attrs: string, value = ""): string {
  return `<label for="${name}">${escapeHtml(label)}</label><input id="${name}" name="${name}" ${attrs}${value !== "" ? ` value="${escapeHtml(value)}"` : ""}>`;
}

function modeSelect(name: string): string {
  return `<select id="${name}Mode" name="${name}Mode" aria-label="match mode"><option value="exact" selected>exact</option><option value="regex">pattern (regex)</option></select>`;
}

function textField(name: string, label: string, p: Record<string, string> | null, withMode: boolean): string {
  return `<div class="field">${input(name, label, 'type="text" autocomplete="off" spellcheck="false" maxlength="1024"', pre(p, name))}${withMode ? modeSelect(name) : ""}</div>`;
}

function controls(s: StandingPolicy, now: number, zones: readonly string[]): string {
  const b = pickerBounds(now, s.maxDays, "UTC");
  const notify = NOTIFY_LEVELS.slice(NOTIFY_LEVELS.indexOf(s.minNotify))
    .map((n) => `<option value="${n}"${n === s.minNotify ? " selected" : ""}>${n}</option>`)
    .join("");
  const days = WEEKDAYS.map((d) => `<label class="day"><input type="checkbox" id="standingWindowDays-${d}" name="standingWindowDays" value="${d}"> ${d}</label>`).join("");
  const zoneOptions = zones.map((z) => `<option value="${escapeHtml(z)}"${z === "UTC" ? " selected" : ""}>${escapeHtml(z)}</option>`).join("");
  return (
    '<fieldset class="limits"><legend>Limits</legend>' +
    `<div class="field">${input("standingLifeDays", `Life in days (1 to ${s.maxDays})`, `type="number" min="1" max="${s.maxDays}" step="1" required`, String(Math.min(7, s.maxDays)))}</div>` +
    `<div class="field">${input("standingUsesPerHour", `At most this many per hour (1 to ${s.usesPerHour})`, `type="number" min="1" max="${s.usesPerHour}" step="1" required`, String(s.usesPerHour))}</div>` +
    `<div class="field">${input("standingMaxUses", "At most this many uses in all (empty: no total limit)", `type="number" min="1" max="${MAX_USES_MAX}" step="1"`)}</div>` +
    `<div class="field"><label for="standingNotify">Notify me</label><select id="standingNotify" name="standingNotify">${notify}</select></div>` +
    `<div class="field"><label for="standingTz">Time zone</label><select id="standingTz" name="standingTz">${zoneOptions}</select><p id="standingTzNote" class="note" role="status"></p></div>` +
    `<div class="field">${input(
      "standingNotBefore",
      "Starts (empty: now)",
      `type="datetime-local" step="60"${b !== null ? ` min="${b.min}" max="${b.max}" data-min-ms="${b.minMs}" data-max-ms="${b.maxMs}"` : ""}`,
    )}</div>` +
    `<div class="field">${input("standingWindowStart", "Daily window from (empty: any time)", 'type="time" step="60"')}${input("standingWindowEnd", "to", 'type="time" step="60"')}</div>` +
    `<div class="field days" role="group" aria-label="Window days (none: every day)">${days}</div>` +
    `<div class="field">${input("standingMinInterval", "At least this many seconds apart (empty: no minimum)", `type="number" min="1" max="${MIN_INTERVAL_MAX_SECONDS}" step="1"`)}</div>` +
    "</fieldset>"
  );
}

function newForm(st: StandingSectionInput, s: StandingPolicy): string {
  const p = st.prefill;
  const kind = p?.standingCallerKind === "device" ? "device" : p?.standingCallerKind === "provider" ? "provider" : "";
  const deviceOptions = st.devices
    .map((d) => `<option value="${escapeHtml(d.deviceId)}"${p?.standingDeviceId === d.deviceId ? " selected" : ""}>${escapeHtml(cleanDialogText(d.name))} (${escapeHtml(d.fingerprint)})</option>`)
    .join("");
  const device =
    '<fieldset class="matcher" data-kind="device"><legend>A pp command on one of your devices</legend>' +
    `<div class="field"><label for="standingDeviceId">Device</label><select id="standingDeviceId" name="standingDeviceId">${deviceOptions}</select></div>` +
    textField("standingCwd", "Directory", p, true) +
    textField("standingProgram", "Program", p, true) +
    textField("standingRequestLine", "Command line (as shown on the approval page)", p, true) +
    `<div class="field"><label for="standingEnv">Secrets, one per line: NAME=ref#field (or NAME=ref@version#field)</label><textarea id="standingEnv" name="standingEnv" rows="3" spellcheck="false">${escapeHtml(pre(p, "standingEnv"))}</textarea></div>` +
    textField("standingPassEnv", "Variables passed through (names, space separated)", p, false) +
    '<div class="field"><label for="standingConditions">Conditions, one per line, as fact label: pattern (for example git tree: clean)</label><textarea id="standingConditions" name="standingConditions" rows="2" spellcheck="false"></textarea></div>' +
    '<div class="field"><label><input type="checkbox" id="standingGitClean" name="standingGitClean" value="on"> Only while the git tree is clean</label></div>' +
    `<p class="fixed-line" data-fixed="r-s1">${escapeHtml(R_S1_LINE)}</p>` +
    "</fieldset>";
  const provider =
    '<fieldset class="matcher" data-kind="provider"><legend>A request from a connected service</legend>' +
    textField("standingDeployment", "Deployment", p, false) +
    textField("standingPrincipal", "Account", p, false) +
    textField("standingCapability", "Capability", p, true) +
    textField("standingCategory", "Category (empty: any)", p, false) +
    textField("standingTargetKind", "Target kind", p, false) +
    textField("standingTargetValue", "Target", p, true) +
    textField("standingReleaseRef", "Release entry (empty: no release)", p, true) +
    textField("standingReleaseVersion", "Release version (empty: any)", p, false) +
    `<p class="fixed-line" data-fixed="any-body">${escapeHtml(ANY_BODY_LINE)}</p>` +
    `<p class="fixed-line" data-fixed="once-grant">${escapeHtml(ONCE_GRANT_LINE)}</p>` +
    "</fieldset>";
  const radio = (v: string, label: string) =>
    `<label><input type="radio" name="standingCallerKind" value="${v}"${kind === v ? " checked" : ""}> ${escapeHtml(label)}</label>`;
  return (
    '<form id="standing-form" class="standing-form" data-standing-form method="post" novalidate>' +
    "<h3>New standing approval</h3>" +
    (st.fromApprovalId !== null
      ? `<input type="hidden" name="standingFrom" id="standingFrom" value="${escapeHtml(st.fromApprovalId)}"><p>Prefilled from a past approval. Check every field.</p>`
      : "") +
    `<div class="field">${input("standingLabel", "Label (up to 60 characters)", 'type="text" maxlength="60" autocomplete="off"')}</div>` +
    `<div class="field kinds" role="radiogroup" aria-label="What it approves">${radio("device", "pp command")}${radio("provider", "Service request")}</div>` +
    device +
    provider +
    `<p class="fixed-line" data-fixed="regex">${escapeHtml(REGEX_LINE)}</p>` +
    `<p class="fixed-line" data-fixed="never">${escapeHtml(NEVER_LINE)}</p>` +
    controls(s, st.now, st.zones) +
    '<div class="actions"><button type="submit" id="standingReview">Review</button></div>' +
    '<div id="standingConfirmBox" class="confirm" hidden><p>Check the times before you confirm:</p><ul id="standingRestate" class="restate"></ul>' +
    '<div class="actions"><button type="button" id="standingConfirm">Create with passkey</button> <button type="button" id="standingBack">Change</button></div></div>' +
    "</form>"
  );
}

function standingSection(st: StandingSectionInput): string {
  const s = st.section;
  const list = st.rows.length === 0 ? "<p>No standing approvals.</p>" : `<ul class="list">${st.rows.map(standingItem).join("")}</ul>`;
  let form: string;
  if (s === null) form = "<p>The tenant policy cannot be read just now, so no standing approval can be created.</p>";
  else if (s.enabled !== true) form = "<p>Standing approvals are turned off for this tenant.</p>";
  else form = newForm(st, s);
  return (
    '<section id="standing" class="standing">' +
    "<h2>Standing approvals</h2>" +
    "<p>Requests that match one of these are approved without asking you, within its limits. Revoking stops it at once.</p>" +
    (st.noticeUndelivered === true ? `<p class="fixed-line" data-fixed="notice-undelivered">${escapeHtml(NOTICE_UNDELIVERED_LINE)}</p>` : "") +
    (st.noSubscription === true ? noSubscriptionPrompt('class="fixed-line" data-fixed="no-subscription"') : "") +
    list +
    form +
    "</section>"
  );
}

export function renderGrantsPage(p: GrantsPageInput): string {
  return renderLayout({
    title: "Your grants",
    script: "admin",
    body:
      `<main data-page="grants" data-csrf="${escapeHtml(p.csrf)}">` +
      "<h1>Your grants</h1>" +
      "<p>What you have approved and is still usable. Revoking stops it at once.</p>" +
      (p.grants.length === 0 ? "<p>No live grants.</p>" : `<ul class="list">${p.grants.map(grantItem).join("")}</ul>`) +
      (p.standing !== undefined ? standingSection(p.standing) : "") +
      (p.isAdmin ? '<p><a href="/admin/grants">Every grant in this tenant</a></p>' : "") +
      '<p><a href="/">Back</a></p>' +
      '<p id="status" class="status" role="status"></p>' +
      "</main>",
  });
}

export function grantsPageResponse(p: GrantsPageInput): Response {
  return htmlResponse(200, renderGrantsPage(p));
}
