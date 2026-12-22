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
 * Site release sets (#72, SR10): the provider fieldset holds a set editor
 * of 16 server-rendered rows (host, vault entry exact or pattern, version,
 * a Remove button) and an Add host button; the page script shows it only
 * for target kind `site` and then hides the single release fields (without
 * the script every row shows). A listed spec with `releases` shows one
 * "Release set" row, every entry in stored order. Ended rows (SR13:
 * revoked or expired) are listed after the live ones inside one closed
 * native `details.ended`, its summary counting them; no script is needed.
 *
 * Signing (plan P10, SB19): while signing is on the New form offers a
 * Signing kind (device, key entry and fingerprint, then a login's user,
 * destination host keys and hop chain, or git signing's repository); a
 * listed signing row shows its key, user, every destination and the path,
 * or its repository and origin.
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
import { RELEASE_SET_LIMITS, VAULT_LIMITS } from "@papers-please/contract";
import { FIELD_MAX_UNITS, NOTIFY_LEVELS, MAX_USES_MAX, MIN_INTERVAL_MAX_SECONDS, WEEKDAYS } from "../../standing/spec";
import { PATTERN_MAX_UNITS } from "../../standing/engine";
import { pickerBounds } from "../../standing/time";
import { cleanDialogText } from "../../util/clean-text";
import { escapeHtml, htmlResponse } from "../headers";
import { isolated, literal } from "./approval-page";
import { HIDDEN_MARKER, NO_MASKING_LINE, noSubscriptionPrompt, runtimeZones, shownValue, STANDING_RISK_LINE } from "./approval-blocks";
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
  /**
   * SB19: signing is on: the New form offers the Signing kind, under the
   * sign section's rate ceiling (SB20). Absent or null: no Signing kind.
   */
  sign?: { usesPerHour: number } | null;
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
/** SR10: the set editor's fixed line (target kind `site`). */
export const SET_LINE =
  "For target kind site, list every host of the set. Hosts must be listed in sorted (byte) order, as the request sends them. Later requests are approved only for exactly these hosts, each with the vault entry or pattern given.";
/** A row made from an approval page whose review box was caution (`allowUnusedSecrets`): the gate lets it decide that note too. */
export const UNUSED_SECRET_ROW_LINE = "Also covers runs that get a secret they never use";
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
export { HIDDEN_MARKER };

/** `quotedField`, plus the fixed marker when cleaning changed the value (the approval page's own helper). */
const shown = shownValue;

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
    // #77 NM9: absent is masked; anything else shows the fixed line (fail closed), never the stored value
    out.push(row("Output", escapeHtml(Object.hasOwn(m, "masking") ? NO_MASKING_LINE : "masked")));
  } else if (m.callerKind === "provider") {
    out.push(row("Account", shown(m.principal, "principal", SHOWN)));
    out.push(row("Capability", fieldText(m.capability, "capability")));
    if (typeof m.category === "string") out.push(row("Category", isolated(m.category)));
    out.push(row("Target", `${isolated(m.targetKind)}: ${fieldText(m.targetValue, "targetValue")}`));
    const versionText = (v: unknown) => (typeof v === "string" ? ` version ${shown(v, "version", VERSION_SHOWN)}` : ", any version");
    if (Array.isArray(m.releases)) {
      // SR10: a site release set, one row, every entry in stored order (never sorted here)
      const entries = (m.releases as unknown[]).map((e) => {
        const r = (e !== null && typeof e === "object" ? e : {}) as { host?: unknown; ref?: unknown; version?: unknown };
        return `${isolated(r.host)}: ${fieldText(r.ref, "releaseRef")}${versionText(r.version)}`;
      });
      out.push(row("Release set", entries.length === 0 ? "-" : entries.join("; ")));
    } else {
      const rel = m.release as { ref?: unknown; version?: unknown } | undefined;
      out.push(row("Release", rel === undefined ? escapeHtml("none: any request body") : `${fieldText(rel.ref, "releaseRef")}${versionText(rel.version)}`));
    }
  } else if (m.callerKind === "sign") {
    out.push(row("Vault entry", shown(m.entryRef, "signEntryRef", SHOWN)));
    out.push(row("Key", shown(m.keyFingerprint, "signKey", SHOWN)));
    const login = m.login as { user?: unknown; destinations?: unknown; hops?: unknown } | undefined;
    const sshsig = m.sshsig as { namespace?: unknown; repo?: { root?: unknown; origin?: unknown } } | undefined;
    if (m.purpose === "login" && login !== undefined) {
      out.push(row("Signs", escapeHtml("SSH logins")));
      out.push(row("SSH user", shown(login.user, "signUser", SHOWN)));
      const dests = Array.isArray(login.destinations) ? (login.destinations as unknown[]) : [];
      out.push(row("Destination host keys", dests.length === 0 ? "-" : dests.map((d) => shown(d, "signDestination", SHOWN)).join(", ")));
      const hops = Array.isArray(login.hops) ? (login.hops as unknown[]) : [];
      out.push(row("Path", hops.length === 0 ? escapeHtml("direct only") : `forwarded through ${hops.map((h) => shown(h, "signHop", SHOWN)).join(", then ")}`));
    } else if (m.purpose === "sshsig" && sshsig !== undefined) {
      out.push(row("Signs", escapeHtml("git commits and tags")));
      out.push(row("Namespace", shown(sshsig.namespace, "signNamespace", SHOWN)));
      out.push(row("Repository", shown(sshsig.repo?.root, "signRepoRoot", SHOWN)));
      out.push(row("Origin", sshsig.repo?.origin === undefined ? escapeHtml("none: only a repository without one") : shown(sshsig.repo.origin, "signRepoOrigin", SHOWN)));
    }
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

/** SR13: a row that has ended (revoked or expired); every other state is live. */
function isEnded(r: Pick<StandingListItem, "state">): boolean {
  return r.state === "revoked" || r.state === "expired";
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
  const live = !isEnded(r);
  return (
    "<li>" +
    `<strong>${r.label === null ? escapeHtml("(no label)") : isolated(r.label)}</strong>` +
    `<dl class="facts">${facts.join("")}</dl>` +
    (r.allowUnusedSecrets === true ? `<p class="fixed-line" data-fixed="unused-secret">${escapeHtml(UNUSED_SECRET_ROW_LINE)}</p>` : "") +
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

/** A labelled input; `name` differs from `id` only for the set editor's repeated fields. */
function input(id: string, label: string, attrs: string, value = "", name = id): string {
  return `<label for="${id}">${escapeHtml(label)}</label><input id="${id}" name="${name}" ${attrs}${value !== "" ? ` value="${escapeHtml(value)}"` : ""}>`;
}

function modeSelect(name: string): string {
  return `<select id="${name}Mode" name="${name}Mode" aria-label="match mode"><option value="exact" selected>exact</option><option value="regex">pattern (regex)</option></select>`;
}

function textField(name: string, label: string, p: Record<string, string> | null, withMode: boolean): string {
  return `<div class="field">${input(name, label, 'type="text" autocomplete="off" spellcheck="false" maxlength="1024"', pre(p, name))}${withMode ? modeSelect(name) : ""}</div>`;
}

/** SR10: the set editor's rows (`RELEASE_SET_LIMITS.maxEntries`), all rendered; the page script shows the first two and every filled one. */
export const SET_ROWS = RELEASE_SET_LIMITS.maxEntries;

/** A text input of the set editor: the `name` repeats per row, the id and the prefill key carry the row. */
function setInput(name: string, i: number, label: string, maxlength: number, p: Record<string, string> | null): string {
  return input(`${name}-${i}`, label, `type="text" autocomplete="off" spellcheck="false" maxlength="${maxlength}"`, pre(p, `${name}${i}`), name);
}

/**
 * SR10: the site release set editor: 16 rows of host, vault entry (exact or
 * pattern) and version, each with a Remove button, and one Add host button.
 * Every row is server-rendered (no script creates one); without the script
 * every row shows. Prefilled from `standingSetHost<i>`, `standingSetRef<i>`,
 * `standingSetVersion<i>`, each through `pre`.
 */
function setEditor(p: Record<string, string> | null): string {
  const rows: string[] = [];
  for (let i = 0; i < SET_ROWS; i++) {
    const n = i + 1;
    rows.push(
      `<div class="set-row" data-set-row="${i}">` +
        `<div class="field">${setInput("standingSetHost", i, `Host ${n}`, VAULT_LIMITS.host, p)}</div>` +
        `<div class="field">${setInput("standingSetRef", i, `Vault entry ${n}`, FIELD_MAX_UNITS, p)}` +
        `<select id="standingSetRefMode-${i}" name="standingSetRefMode" aria-label="match mode"><option value="exact" selected>exact</option><option value="regex">pattern (regex)</option></select></div>` +
        `<div class="field">${setInput("standingSetVersion", i, `Version ${n} (empty: any)`, VAULT_LIMITS.version, p)}</div>` +
        `<div class="actions"><button type="button" data-set-remove="${i}" aria-label="Remove host ${n}">Remove</button></div>` +
        "</div>",
    );
  }
  return (
    '<div class="set-rows" id="standingSet" data-set-editor>' +
    `<p class="fixed-line" data-fixed="set">${escapeHtml(SET_LINE)}</p>` +
    rows.join("") +
    '<div class="actions"><button type="button" data-set-add>Add host</button></div>' +
    "</div>"
  );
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
    `<div class="field" data-rate="standing">${input("standingUsesPerHour", `At most this many per hour (1 to ${s.usesPerHour})`, `type="number" min="1" max="${s.usesPerHour}" step="1" required`, String(s.usesPerHour))}</div>` +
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

/** SB17a, SB18: what a signing standing approval can and cannot cover, in fixed words. */
export const SIGN_SCOPE_LINE =
  "A login row matches only logins that bind the host key (OpenSSH 8.9 or later), as this user, to one of these host keys, by exactly this path. A git row matches only commits and tags signed in this repository.";
/** SB20, D16: a signing row's rate ceiling is the tenant's signing limit. */
export function signRateLine(usesPerHour: number): string {
  return `Signing rows allow at most ${usesPerHour} signatures in any hour (the tenant's signing limit).`;
}

/**
 * SB19: the Signing kind of the New form: device, key entry and
 * fingerprint, and the purpose (a login with a set of destination host keys
 * and a hop chain, or git signing in one repository). Every control is
 * server-rendered; both purposes' fields show without the script, and the
 * server reads only the chosen purpose's.
 */
function signFieldset(st: StandingSectionInput, usesPerHour: number): string {
  const p = st.prefill;
  const deviceOptions = st.devices.map((d) => `<option value="${escapeHtml(d.deviceId)}">${escapeHtml(cleanDialogText(d.name))} (${escapeHtml(d.fingerprint)})</option>`).join("");
  const area = (name: string, label: string) =>
    `<div class="field"><label for="${name}">${escapeHtml(label)}</label><textarea id="${name}" name="${name}" rows="3" spellcheck="false"></textarea></div>`;
  const purpose = (v: string, label: string) => `<label><input type="radio" name="standingSignPurpose" value="${v}"> ${escapeHtml(label)}</label>`;
  return (
    '<fieldset class="matcher" data-kind="sign"><legend>Signing with an SSH key on one of your devices</legend>' +
    `<div class="field"><label for="standingSignDeviceId">Device</label><select id="standingSignDeviceId" name="standingSignDeviceId">${deviceOptions}</select></div>` +
    textField("standingSignEntryRef", "Vault entry of the key", p, false) +
    textField("standingSignKeyFingerprint", "Key fingerprint (SHA256:…)", p, false) +
    `<div class="field kinds" role="radiogroup" aria-label="What it signs">${purpose("login", "SSH logins")}${purpose("sshsig", "Git commits and tags")}</div>` +
    '<div class="sign-purpose" data-sign-purpose="login">' +
    textField("standingSignUser", "SSH user", p, false) +
    area("standingSignDestinations", "Destination host keys, one fingerprint per line (1 to 16)") +
    area("standingSignHops", "Forwarding hops, one fingerprint per line, first hop first (empty: direct only)") +
    "</div>" +
    '<div class="sign-purpose" data-sign-purpose="sshsig">' +
    textField("standingSignRepoRoot", "Repository root, as your device reports it", p, false) +
    textField("standingSignRepoOrigin", "Origin (empty: only a repository without one)", p, false) +
    "</div>" +
    // D16: a signing row's rate box, bounded by and pre-filled with sign.usesPerHour (the Limits box is the other kinds')
    `<div class="field">${input("standingSignUsesPerHour", `At most this many signatures per hour (1 to ${usesPerHour})`, `type="number" min="1" max="${usesPerHour}" step="1" required`, String(usesPerHour))}</div>` +
    `<p class="fixed-line" data-fixed="sign-scope">${escapeHtml(SIGN_SCOPE_LINE)}</p>` +
    `<p class="fixed-line" data-fixed="sign-rate">${escapeHtml(signRateLine(usesPerHour))}</p>` +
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
    `<div class="field"><label><input type="checkbox" id="standingNoMasking" name="standingNoMasking" value="on"${p?.standingNoMasking === "on" ? " checked" : ""}> ${escapeHtml(NO_MASKING_LINE)}</label></div>` +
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
    '<div class="single-release" data-single-release>' +
    textField("standingReleaseRef", "Release entry (empty: no release)", p, true) +
    textField("standingReleaseVersion", "Release version (empty: any)", p, false) +
    `<p class="fixed-line" data-fixed="any-body">${escapeHtml(ANY_BODY_LINE)}</p>` +
    "</div>" +
    setEditor(p) +
    `<p class="fixed-line" data-fixed="once-grant">${escapeHtml(ONCE_GRANT_LINE)}</p>` +
    "</fieldset>";
  const sign = st.sign !== undefined && st.sign !== null ? signFieldset(st, st.sign.usesPerHour) : "";
  const radio = (v: string, label: string) =>
    `<label><input type="radio" name="standingCallerKind" value="${v}"${kind === v ? " checked" : ""}> ${escapeHtml(label)}</label>`;
  return (
    '<form id="standing-form" class="standing-form" data-standing-form method="post" novalidate>' +
    "<h3>New standing approval</h3>" +
    (st.fromApprovalId !== null
      ? `<input type="hidden" name="standingFrom" id="standingFrom" value="${escapeHtml(st.fromApprovalId)}"><p>Prefilled from a past approval. Check every field.</p>`
      : "") +
    `<div class="field">${input("standingLabel", "Label (up to 60 characters)", 'type="text" maxlength="60" autocomplete="off"')}</div>` +
    `<div class="field kinds" role="radiogroup" aria-label="What it approves">${radio("device", "pp command")}${radio("provider", "Service request")}${sign !== "" ? radio("sign", "Signing with an SSH key") : ""}</div>` +
    device +
    provider +
    sign +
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
  // SR13: ended rows (revoked, expired) in one closed native details after the live list; the live rows as before
  const live = st.rows.filter((r) => !isEnded(r));
  const ended = st.rows.filter(isEnded);
  const list =
    (live.length > 0 ? `<ul class="list">${live.map(standingItem).join("")}</ul>` : `<p>${ended.length > 0 ? "No live standing approvals." : "No standing approvals."}</p>`) +
    (ended.length > 0
      ? `<details class="ended"><summary>${escapeHtml(`Ended standing approvals (${ended.length})`)}</summary><ul class="list">${ended.map(standingItem).join("")}</ul></details>`
      : "");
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
