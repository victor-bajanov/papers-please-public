// SPDX-License-Identifier: BUSL-1.1
/**
 * The building blocks of the approval page (plan §2.2): escaping helpers,
 * the fixed texts, and the "what" block of each request kind (pp command,
 * Gmail delete, Xero batch payment, any other request).
 *
 * Rules every helper keeps (§1.2): each untrusted string is cleaned with
 * `cleanDialogText`, cut to its display limit with a visible `…`
 * (`cutForDisplay`), HTML-escaped, and placed in its own `<bdi>` isolate or
 * a `.literal` (logical order), carrying `data-field="<marker>"` so the
 * page-invariant battery can find it (its primitives under test/). Nothing here
 * writes a `style` attribute or inline script; page-authored text never
 * claims content was checked or is safe, and "contents signed" is written
 * only into `#repo-state`, only for the `bound` context state.
 */
import { LIMITS, VAULT_LIMITS, type Display } from "@papers-please/contract";
import type { ApprovalView } from "../../user/approvals";
import type { OwnerApprovalView } from "../../user/create-service";
import { isScriptState, scriptUnboundCount } from "../../device/states";
import { cleanDialogText, visiblyBlank } from "../../util/clean-text";
import { MAX_USES_MAX, MIN_INTERVAL_MAX_SECONDS, NOTIFY_LEVELS } from "../../standing/spec";
import { escapeHtml } from "../headers";
import { tokenizeCommand } from "./command-tokens";
import { groupItems, type ItemGroup } from "./item-groups-view";
// The card modules import their helpers from this file; the cycle is safe because neither side
// uses the other's bindings while the modules load, only inside functions.
import { CONTACT_CHANGE_CAPABILITIES, contactChangeReady } from "./xero-contact-card";
import { EMAIL_INVOICE_CAPABILITY, emailInvoiceReady } from "./xero-email-card";
import { parsePaymentItems, type PaymentAccount, type PaymentItemParts, type PaymentTargetKind } from "./xero-payment-items";
import { EMPLOYEE_CAPABILITIES, employeeReady, PAY_RUN_CAPABILITIES, payRunReady } from "./xero-payroll-card";

const D = LIMITS.display;
/** The contract's `ITEM_GROUP_KEY_MAX`. */
const GROUP_KEY_SHOWN = 80;
/** Items shown; the rest are counted in `#items-more`. */
export const ITEMS_SHOWN = D.items;

// ---------------------------------------------------------------------------
// Fixed texts

/** The fixed lines every device approval shows (§5.13). */
export const DEVICE_LINES: readonly string[] = Object.freeze([
  "Approving a command approves the code it runs.",
  "A command can be written to leak: read it in full.",
  "Policy checks for inline code are best effort; the command shown is what runs.",
]);

/** The warning for untracked contents pp did not bind (D32). */
export const UNBOUND_CONTEXT_WARNING = "Files in this repository can be changed after you approve without pp noticing.";

/**
 * The warning for script files pp bound by size only (D65, PROTOCOL §16):
 * the count comes from the `script files` fact, which says how many files,
 * not which, so the text names none and does not say what kind they are.
 * "<k> of the files" reads correctly for k = 1 and for k > 1.
 */
export function unboundScriptWarning(k: number): string {
  return `${k} of the files this command names can be changed after you approve without pp noticing.`;
}

/** The D65 warning when the stored script state is not one the page knows (fail closed: no count). */
export const UNKNOWN_SCRIPT_WARNING = "Files this command names can be changed after you approve without pp noticing.";

/** The fixed line of a Gmail delete page (page-authored, keyed on the server-side provider and capability). */
export const PERMANENT_DELETE_WARNING = "Permanent: these messages skip the bin and cannot be recovered.";

/** Context states that add no warning: bound, no git provider, or git unavailable (its Display fact says so). */
const QUIET_CONTEXT_STATES: ReadonlySet<string> = new Set(["bound", "none", "unavailable"]);

const GMAIL_DELETE = new Set(["gmail:gmail.users.messages.batchDelete", "gmail:gmail.users.messages.delete", "gmail:gmail.users.threads.delete"]);
const XERO_BATCH_PAYMENT = "xero:xero.accounting.createBatchPayment";

/** Shown instead of an action that is visibly blank (page invariant battery I1 finding; orchestrator ruling). */
export const BLANK_ACTION = "No action text: the request did not say what it is for.";
/** Shown instead of a headline that is visibly blank. */
export const BLANK_HEADLINE = "No summary text: the request did not include one.";

/** Whether nothing would show (src/util/clean-text.ts; re-exported for the page modules). */
export { visiblyBlank };

/** An untrusted headline in the what-block, or the fixed placeholder (and its warning) when it is visibly blank. */
export function headlineParts(h: unknown): { inline: string; warning: string } {
  if (visiblyBlank(h)) return { inline: escapeHtml(BLANK_HEADLINE), warning: warn(escapeHtml(BLANK_HEADLINE), "blank-headline") };
  return { inline: field(h, "headline", D.headline), warning: "" };
}

// ---------------------------------------------------------------------------
// Escaping helpers

/** Cleaned and escaped text. */
export function text(s: unknown): string {
  return escapeHtml(cleanDialogText(String(s ?? "")));
}

/** Cleaned, escaped free text in its own bidi isolate, so it cannot reorder its neighbours (`bdi` in app.css). */
export function isolated(s: unknown): string {
  return `<bdi>${text(s)}</bdi>`;
}

/** A fact value as a quoted literal (composeDialogMessage style). */
export function literal(v: unknown): string {
  if (typeof v === "number" || typeof v === "boolean") return escapeHtml(String(v));
  return escapeHtml(JSON.stringify(cleanDialogText(String(v ?? ""))));
}

/**
 * `cleanDialogText(s)` cut to at most `maxUnits` UTF-16 units, never splitting
 * a surrogate pair, with `…` appended when cut (so at most `maxUnits + 1`).
 */
export function cutForDisplay(s: unknown, maxUnits: number): string {
  const cleaned = cleanDialogText(String(s ?? ""));
  if (cleaned.length <= maxUnits) return cleaned;
  let end = maxUnits;
  const last = cleaned.charCodeAt(end - 1);
  if (last >= 0xd800 && last <= 0xdbff) end--;
  return cleaned.slice(0, end) + "…";
}

/** Untrusted free text, cut, in a marked isolate. */
export function field(s: unknown, name: string, limit: number, cls = ""): string {
  return `<bdi${cls ? ` class="${cls}"` : ""} data-field="${name}">${escapeHtml(cutForDisplay(s, limit))}</bdi>`;
}

/** Untrusted text shown as written (logical order, monospace), cut, marked. */
export function literalText(s: unknown, name: string, limit: number, cls = ""): string {
  return `<span class="literal${cls ? ` ${cls}` : ""}" data-field="${name}">${escapeHtml(cutForDisplay(s, limit))}</span>`;
}

/** A value as a quoted literal (numbers and booleans bare), the string cut, marked. */
export function quotedField(v: unknown, name: string, limit: number, tag = "span"): string {
  const shown = typeof v === "number" || typeof v === "boolean" ? String(v) : JSON.stringify(cutForDisplay(v, limit));
  return `<${tag} class="literal" data-field="${name}">${escapeHtml(shown)}</${tag}>`;
}

/** `2026-11-23 12:00:00 UTC`, or a dash for a missing time. */
export function formatTime(ms: number | null | undefined): string {
  if (typeof ms !== "number" || !Number.isFinite(ms)) return "-";
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return "-";
  return `${d.toISOString().slice(0, 19).replace("T", " ")} UTC`;
}

/** A `<time>` whose text is the UTC time and whose `datetime` matches it to the second; approve.js shows local time outside the details. */
export function timeEl(ms: number | null | undefined, rel = ""): string {
  const shown = formatTime(ms);
  if (shown === "-") return "-";
  const iso = new Date(ms as number).toISOString().slice(0, 19) + "Z";
  return `<time datetime="${iso}"${rel ? ` data-rel="${rel}"` : ""}>${escapeHtml(shown)}</time>`;
}

export function blockLabel(s: string): string {
  return `<h2 class="block-label">${escapeHtml(s)}</h2>`;
}

export function warn(textHtml: string, id = ""): string {
  return `<div class="warn"${id ? ` id="${id}"` : ""}><strong>${textHtml}</strong></div>`;
}

function row(labelText: string, valueHtml: string): string {
  return `<dt>${escapeHtml(labelText)}</dt><dd>${valueHtml}</dd>`;
}

// ---------------------------------------------------------------------------
// Kind

export type PageKind = "pp" | "gmail-delete" | "xero-payment" | "xero-email-invoice" | "xero-contact-change" | "xero-employee" | "xero-pay-run" | "generic";

/**
 * From server-side fields only: the device part (set from the stored device
 * marker, D47), the provider and the capability. A Xero card other than the
 * payment is chosen only when its module says the Display is `ready` (plan
 * 2026-12-03 §2.5); its checks read codemode-authored fact labels and types,
 * never a value, so untrusted text can at most fall back to `generic`.
 */
export function kindOf(r: OwnerApprovalView): PageKind {
  if (r.device !== undefined) return "pp";
  if (r.provider === "gmail" && GMAIL_DELETE.has(r.capability)) return "gmail-delete";
  if (r.provider === "xero") {
    const c = r.capability;
    const d = r.display;
    if (c === XERO_BATCH_PAYMENT) return "xero-payment";
    if (c === EMAIL_INVOICE_CAPABILITY && emailInvoiceReady(d)) return "xero-email-invoice";
    if (CONTACT_CHANGE_CAPABILITIES.has(c) && contactChangeReady(d)) return "xero-contact-change";
    if (EMPLOYEE_CAPABILITIES.has(c) && employeeReady(d)) return "xero-employee";
    if (PAY_RUN_CAPABILITIES.has(c) && payRunReady(d)) return "xero-pay-run";
  }
  return "generic";
}

export function factsOf(d: Display): [string, string | number | boolean][] {
  return d.facts !== null && typeof d.facts === "object" ? Object.entries(d.facts) : [];
}

export function itemsOf(d: Display): string[] {
  return Array.isArray(d.items) ? d.items.map((i) => String(i ?? "")) : [];
}

/** Raw facts as a definition list: label isolated, value a quoted literal. */
/** A page-authored placeholder for a slot whose untrusted text shows nothing (final review S2). */
export function placeholder(textOut: string, tag = "span"): string {
  return `<${tag} class="literal placeholder">${escapeHtml(textOut)}</${tag}>`;
}

/** A blank label is "(no label)" and a blank value "(empty)", so no value can read as the previous fact's (S2). */
export function factRows(facts: [string, unknown][]): string {
  return facts
    .map(([k, v]) => {
      const label = visiblyBlank(k) ? placeholder("(no label)") : field(k, "fact-label", D.factLabel);
      const value = typeof v === "string" && visiblyBlank(v) ? placeholder("(empty)", "dd") : quotedField(v, "fact-value", D.factValue, "dd");
      return `<dt>${label}</dt>${value}`;
    })
    .join("");
}

/** An untrusted item, or "(empty item)" when it shows nothing (S2). */
export function itemField(i: unknown, name = "item"): string {
  return visiblyBlank(i) ? placeholder("(empty item)") : field(i, name, D.item);
}

export function itemList(items: readonly string[]): string {
  return `<ol class="items">${items.map((i) => `<li>${itemField(i)}</li>`).join("")}</ol>`;
}

export function itemsMore(total: number): string {
  return total > ITEMS_SHOWN ? `<p class="muted" id="items-more">${total - ITEMS_SHOWN} more not shown</p>` : "";
}

/** A request line as `.cmd .line`: q tokens, or the whole line as one literal token. */
export function commandLine(line: unknown, withProgram: boolean): string {
  const shown = cutForDisplay(line, D.requestLine);
  const toks = shown.length <= D.requestLine ? tokenizeCommand(shown) : null;
  const list = toks ?? [shown];
  const spans = list.map((t, i) => `<span class="tok${withProgram && i === 0 ? " prog" : ""}">${escapeHtml(t)}</span>`).join(" ");
  return `<div class="line literal" data-field="command">${spans}</div>`;
}

// ---------------------------------------------------------------------------
// pp (device) approvals

const ASSURANCE_WORDS: Readonly<Record<string, { text: string; ok: boolean }>> = Object.freeze({
  "enclave-app-bound": { text: "Secure Enclave key", ok: true },
  tpm: { text: "TPM key", ok: true },
  software: { text: "Software key", ok: false },
});

/** The device and key-protection chips from the `device` fact (`<name> (<assurance>)`). */
export function deviceChips(d: Display): string {
  const fact = (d.facts as Record<string, unknown> | undefined)?.device;
  const m = typeof fact === "string" ? /^(.+) \(([^()]+)\)$/.exec(fact) : null;
  if (m === null) {
    return `<span class="chip">${field(fact ?? "unknown device", "fact-value", D.factValue)}</span><span class="chip">key protection not stated</span>`;
  }
  const words = ASSURANCE_WORDS[m[2]!];
  const key = words
    ? `<span class="chip${words.ok ? " ok" : ""}">${escapeHtml(words.text)}</span>`
    : `<span class="chip">${field(m[2], "fact-value", D.factValue)} key</span>`;
  return `<span class="chip">${field(m[1], "fact-value", D.factValue)}</span>${key}`;
}

/** Facts the pp block shows itself; the rest go to Request details. */
export const PP_PROMOTED = new Set(["directory", "program", "device", "git commit", "git tree", "git untracked"]);

const UNTRACKED_COUNT = /^(1 file|(0|[1-9][0-9]*) files)(?: \(contents not bound: .*\))?$/;

/** Why the untracked files' contents are unbound, page-authored from the context state (binding-state.ts grammar; review finding 5). */
const UNBOUND_REASON: Readonly<Record<string, string>> = { "unbound-size": "over 32 MiB", "unbound-special": "special or unreadable file" };

function repoState(contextState: string, untracked: unknown): string {
  const m = typeof untracked === "string" ? UNTRACKED_COUNT.exec(untracked) : null;
  const n = m === null ? null : m[2] === undefined ? 1 : Number(m[2]);
  const files = n === null ? "untracked files" : n === 1 ? "1 untracked file" : `${n} untracked files`;
  if (contextState === "bound") {
    const t = n === 0 ? "no untracked files" : `${files}, contents signed`;
    return `<span class="chip ok" id="repo-state">${escapeHtml(t)}</span>`;
  }
  const why = Object.hasOwn(UNBOUND_REASON, contextState) ? `: ${UNBOUND_REASON[contextState]}` : "";
  return `<span class="chip" id="repo-state">${escapeHtml(`${files}, contents not bound${why}`)}</span>`;
}

export function ppWhat(r: OwnerApprovalView): string {
  const d = r.display;
  const f = (d.facts ?? {}) as Record<string, unknown>;
  const device = r.device!;
  const shownLine = cutForDisplay(d.requestLine ?? "", D.requestLine);
  const toks = tokenizeCommand(shownLine);
  let gloss = row("Program", typeof f.program === "string" ? literalText(f.program, "fact-value", D.factValue, "program") : "not stated");
  if (toks !== null && toks.length > 1) {
    gloss += row("Arguments", toks.slice(1).map((t) => literalText(t, "command", D.requestLine, "arg")).join(" · "));
  }
  if (typeof f.directory === "string") gloss += row("Runs in", literalText(f.directory, "fact-value", D.factValue, "cwd"));
  if (device.contextState !== "none" && device.contextState !== "unavailable") {
    const tree = typeof f["git tree"] === "string" ? `, <span class="tree">working tree ${field(f["git tree"], "fact-value", D.factValue)}</span>` : "";
    gloss += row("Repository", `commit ${literalText(f["git commit"] ?? "not stated", "fact-value", D.factValue, "commit")}${tree} ${repoState(device.contextState, f["git untracked"])}`);
  }
  let html = `<section class="what block">${blockLabel("The command")}<div class="cmd">${commandLine(d.requestLine ?? "", true)}<dl class="gloss">${gloss}</dl></div>`;
  html += `<ul class="fixed" id="device-notes">${DEVICE_LINES.map((l) => `<li>${escapeHtml(l)}</li>`).join("")}</ul>`;
  html += itemsMore(itemsOf(d).length);
  html += "</section>";
  if (device.entries.length > 0) {
    html += `<section class="block secrets">${blockLabel(device.entries.length === 1 ? "Secret it gets" : "Secrets it gets")}`;
    for (const e of device.entries) {
      const from =
        typeof e.label === "string" && !visiblyBlank(e.label)
          ? `“${field(e.label, "vault-label", VAULT_LIMITS.label)}”`
          : `entry ${literalText(e.ref, "item", D.item, "ref")}`;
      html +=
        `<div class="secret">${literalText(e.name, "item", D.item, "name")}` +
        `<span class="from">${from}<span class="field">field ${literalText(e.field, "item", D.item)}</span></span></div>`;
    }
    html += "</section>";
  }
  return html;
}

/** The warnings of a device approval (each a `.warn`, outside any details). */
export function ppWarnings(contextState: string, scriptState: string): string {
  let html = "";
  if (!QUIET_CONTEXT_STATES.has(contextState)) html += warn(escapeHtml(UNBOUND_CONTEXT_WARNING), "context-warning");
  if (scriptState !== "bound" && scriptState !== "none") {
    const w = isScriptState(scriptState) ? unboundScriptWarning(scriptUnboundCount(scriptState)) : UNKNOWN_SCRIPT_WARNING;
    html += warn(escapeHtml(w), "script-warning");
  }
  return html;
}

// ---------------------------------------------------------------------------
// Gmail delete

function groupCard(g: ItemGroup): string {
  const sub =
    g.odd === "not-address" ? '<span class="sub">sender is not a plain address</span>' : g.odd === "single" ? '<span class="sub">only message from this sender</span>' : "";
  const lis = g.texts.map((t) => `<li>${itemTextField(t)}</li>`).join("");
  return (
    `<details class="group${g.odd !== null ? " odd" : ""}">` +
    `<summary><span class="who"><span class="count">${g.texts.length}</span> from ${groupKeyField(g.key)}</span>${sub}</summary>` +
    `<ol class="compact">${lis}</ol></details>`
  );
}

/** The what-block of a Gmail delete, and the group count for `data-group-count` (0 when not grouped). */
export function gmailWhat(r: OwnerApprovalView): { html: string; groupCount: number } {
  const all = itemsOf(r.display);
  const items = all.slice(0, ITEMS_SHOWN);
  const view = groupItems(items);
  let body: string;
  let label: string;
  let groupCount = 0;
  const n = items.length;
  const messages = n === 1 ? "1 message" : `${n} messages`;
  if (view.kind === "groups" && view.groups.length >= 2) {
    groupCount = view.groups.length;
    label = `${messages}, by sender`;
    body = `<div class="rows">${view.groups.map(groupCard).join("")}</div>`;
  } else if (view.kind === "groups") {
    groupCount = 1;
    label = n === 0 ? "Messages" : messages;
    const g = view.groups[0]!;
    // ruling N3: a key that is not a plain address is unusual even when it is the only sender (review S2)
    const unusual = g.odd === "not-address";
    body = (unusual ? '<p class="sub sender-note">sender is not a plain address</p>' : "") + `<div class="rows${unusual ? " unusual" : ""}">${g.texts.map((t) => `<div class="row">${itemTextField(t)}<span class="sub">${groupKeyField(g.key)}</span></div>`).join("")}</div>`;
  } else {
    label = n === 0 ? "Messages" : messages;
    body = n === 0 ? `<p class="headline">${headlineParts(r.display.headline).inline}</p>` : `<div class="rows">${items.map((i) => `<div class="row">${itemField(i)}</div>`).join("")}</div>`;
  }
  let html = `<section class="what block">${blockLabel(label)}${body}${itemsMore(all.length)}</section>`;
  if (n === 0) html += headlineParts(r.display.headline).warning;
  html += warn(escapeHtml(PERMANENT_DELETE_WARNING));
  if (typeof r.display.query === "string") html += queryBlock(r.display.query);
  return { html, groupCount };
}

function queryBlock(query: string): string {
  return `<section class="block">${blockLabel("Chosen by this search")}<div class="cmd">${literalText(query, "query", D.factValue, "q")}</div></section>`;
}

// ---------------------------------------------------------------------------
// Xero batch payment

export const XERO_PROMOTED: ReadonlySet<string> = new Set([
  "total",
  "currency",
  "payments",
  "payeesUnknown",
  "nonAudInvoices",
  "nonPositiveAmounts",
  "shape",
  "unexpectedKeys",
  "ambiguousKeys",
  "date",
  "reference",
  "accounts",
  "batches",
  "bankAccounts",
  "bankAccountsNotShown",
  "targets",
]);

/** The lead of the `unexpectedKeys` warning on every Xero card; the value follows, isolated. */
export const UNEXPECTED_KEYS_WARNING = "The request has keys this page does not show:";
/** The lead of the `ambiguousKeys` warning on every Xero card; the value follows, isolated. */
export const AMBIGUOUS_KEYS_WARNING = "The request has keys Xero could read more than one way:";

/** The `payeesUnknown` warning (plan 2026-12-03 §2.6); `other` leads a value that is not a number. */
export const PAYEE_UNKNOWN = Object.freeze({
  one: "The payee of 1 payment could not be read from Xero.",
  many: (n: number): string => `The payees of ${n} payments could not be read from Xero.`,
  other: "The payees of some payments could not be read from Xero:",
  /** The items are not in the payment grammar, so the page cannot tell which payees are known. */
  unparsed: "The payment rows could not be read; check each payee.",
});

/**
 * The `bankAccountsNotShown` warning (S1 review F1): with no payment rows,
 * the accounts the bankAccounts fact does not show in full (behind " (+N)" or
 * cut). `other` leads a value that is not a number.
 */
export const BANK_ACCOUNTS_NOT_SHOWN = Object.freeze({
  one: "1 bank account in this batch is not shown in full.",
  many: (n: number): string => `${n} bank accounts in this batch are not shown in full.`,
  other: "Some bank accounts in this batch are not shown in full:",
});

/** The `nonAudInvoices` warning; `other` leads a value that is not a number. */
export const NON_AUD = Object.freeze({
  one: "1 invoice in this batch is not in AUD.",
  many: (n: number): string => `${n} invoices in this batch are not in AUD.`,
  other: "Some invoices in this batch are not in AUD:",
});

/** The label before a payment row's bank account (finding S1). */
export const ACCOUNT_LABEL = "Bank account";

/**
 * A payment row's warning for each of codemode's account constants (finding
 * S1). Keyed on the parsed grammar form, never on text: an account QSTR that
 * reads "account too long" is shown as written, with no warning.
 */
export const ACCOUNT_WARNING: Readonly<Record<Exclude<PaymentAccount["kind"], "named">, string>> = Object.freeze({
  none: "This payment names no bank account.",
  unreadable: "This payment's bank account could not be read from the request.",
  tooLong: "This payment's bank account is too long to show in full.",
});

/** Page-authored words for a payment item's target kind. */
const TARGET_WORDS: Readonly<Record<PaymentTargetKind, string>> = Object.freeze({
  Invoice: "Invoice",
  CreditNote: "Credit note",
  Prepayment: "Prepayment",
  Overpayment: "Overpayment",
});

/** A finite total with two decimals and thousands grouping (no currency: the request does not say one), else the fixed "Total unknown" (S1). */
/**
 * The exact decimal of a finite number, never rounded: its shortest round-trip
 * digits (`String(n)`, exponent forms expanded digit for digit), en-US
 * grouping, at least 2 decimals; -0 is "0.00". Anything else is the fixed
 * "Total unknown" (S1; round 5 (a)).
 */
export function formatTotal(v: unknown): string {
  if (typeof v !== "number" || !Number.isFinite(v)) return "Total unknown";
  if (v === 0) return "0.00";
  let s = String(v);
  const neg = s.startsWith("-");
  if (neg) s = s.slice(1);
  let int: string;
  let frac: string;
  const e = s.indexOf("e");
  if (e >= 0) {
    const exp = Number(s.slice(e + 1));
    const [a, b = ""] = s.slice(0, e).split(".");
    const digits = a! + b;
    const point = a!.length + exp;
    if (point <= 0) {
      int = "0";
      frac = "0".repeat(-point) + digits;
    } else if (point >= digits.length) {
      int = digits + "0".repeat(point - digits.length);
      frac = "";
    } else {
      int = digits.slice(0, point);
      frac = digits.slice(point);
    }
  } else {
    [int, frac = ""] = s.split(".") as [string, string?];
  }
  frac = frac.replace(/0+$/, "");
  if (frac.length < 2) frac = frac.padEnd(2, "0");
  int = int.replace(/^0+(?=\d)/, "").replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  return `${neg ? "-" : ""}${int}.${frac}`;
}

/** A group key, or the muted placeholder "(no sender)" when it shows nothing (round 5 (c)). */
function groupKeyField(key: string): string {
  return visiblyBlank(key) ? placeholder("(no sender)") : field(key, "group-key", GROUP_KEY_SHOWN);
}

/** A grouped item's text, or "(empty)" when it shows nothing. */
function itemTextField(t: string): string {
  return visiblyBlank(t) ? placeholder("(empty)") : field(t, "item-text", D.item);
}

/** A number or boolean bare; a visibly blank string "(empty)"; any other value in a marked isolate. */
function plainValue(v: unknown): string {
  if (typeof v === "number" || typeof v === "boolean") return escapeHtml(String(v));
  return visiblyBlank(v) ? placeholder("(empty)") : field(v, "fact-value", D.factValue);
}

/** A value as written (monospace, logical order), or "(empty)". */
function literalValue(v: unknown): string {
  if (typeof v === "number" || typeof v === "boolean") return escapeHtml(String(v));
  return visiblyBlank(v) ? placeholder("(empty)") : literalText(v, "fact-value", D.factValue);
}

const mutedText = (s: string): string => `<span class="muted">${escapeHtml(s)}</span>`;

/**
 * A payment row's bank account (finding S1): a named account on its own line,
 * the fixed label then the account as written (a literal, marked
 * `item-text`; "(empty)" when it shows nothing); each of codemode's
 * constants a fixed warning on the row. Nothing for the legacy form.
 */
function accountLine(a: PaymentAccount | null): string {
  if (a === null) return "";
  if (a.kind !== "named") return warn(escapeHtml(ACCOUNT_WARNING[a.kind]));
  const shown = visiblyBlank(a.number) ? placeholder("(empty)") : literalText(a.number, "item-text", D.item);
  return `<span data-account="named">${mutedText(ACCOUNT_LABEL)} ${shown}</span>`;
}

/**
 * One parsed payment (plan 2026-12-03 §2.6): the payee isolated (or the
 * page's own "payee unknown"), then what it pays (the target kind in the
 * page's words, the invoice id or number as a literal) and the amount with
 * its currency, then the bank account it pays (finding S1). Every untrusted
 * part is cut and marked `item-text`.
 */
function paymentRow(p: PaymentItemParts): string {
  const payee = p.payee === null ? placeholder("payee unknown") : itemTextField(p.payee);
  const target =
    p.target === null
      ? mutedText("no invoice named")
      : `${escapeHtml(`${TARGET_WORDS[p.target.kind]} ${p.target.by}`)} ${visiblyBlank(p.target.ref) ? placeholder("(empty)") : literalText(p.target.ref, "item-text", D.item)}`;
  const amount = p.amount === null ? mutedText("amount unreadable") : escapeHtml(formatTotal(p.amount) + (p.currency === null ? "" : ` ${p.currency}`));
  return `<div class="row">${payee} <span class="sub">${target} ${escapeHtml("·")} ${amount}</span>${accountLine(p.account)}</div>`;
}

/**
 * A count warning keyed on a codemode count (R2): a positive integer gives
 * the fixed singular or plural text (the larger of it and `fallback`); a number at or below zero is no count
 * (codemode sends these facts only above zero), so `fallback` (a count the
 * page derived itself, 0 for none) decides; any other value gives the fixed
 * lead and the isolated value. An absent fact also uses `fallback`.
 */
function countWarning(v: unknown, texts: { one: string; many: (n: number) => string; other: string }, fallback = 0): string {
  const counted = (n: number): string => warn(escapeHtml(n === 1 ? texts.one : texts.many(n)));
  if (typeof v === "number" && Number.isInteger(v) && v > 0) return counted(Math.max(v, fallback));
  if (v === undefined || (typeof v === "number" && v <= 0)) return fallback > 0 ? counted(fallback) : "";
  return warn(`${escapeHtml(texts.other)} ${plainValue(v)}`);
}

/**
 * The Xero batch payment card (plan 2026-12-03 §2.6): the total, a gloss of
 * currency, date, reference and counts, then "Paid to" with one row per
 * payment item. The items are parsed all or nothing (§2.3); when any fails,
 * every item is a literal row. Every warning is keyed on a codemode-authored
 * fact label, never on a value; the one exception is the payee warning, which
 * also counts "payee unknown" in the parsed grammar form (never a text match).
 */
export function xeroWhat(r: OwnerApprovalView): string {
  const f = (r.display.facts ?? {}) as Record<string, unknown>;
  const all = itemsOf(r.display);
  const total = f.total;
  let html = `<section class="what block">${blockLabel("Payment")}<p class="money">${escapeHtml(formatTotal(total))}</p>`;
  // a total that is not a number is still shown, literally, on its own normal-size line (round 5 (b))
  if (total !== undefined && typeof total !== "number") {
    const sent = typeof total === "string" ? JSON.stringify(cutForDisplay(total, D.factValue)) : cutForDisplay(String(total), D.factValue);
    html += `<p class="total-sent">Total as sent: <bdi><span class="literal" data-field="fact-value">${escapeHtml(sent)}</span></bdi></p>`;
  }
  const rows: [string, string, (v: unknown) => string][] = [
    ["currency", "Currency", literalValue],
    ["date", "Payment date", plainValue],
    ["reference", "Reference", plainValue],
    ["payments", "Payments", plainValue],
    ["batches", "Batches", plainValue],
    ["accounts", "From account", plainValue],
    ["bankAccounts", "Bank accounts", plainValue],
  ];
  // the items name what each payment is against; without them the targets fact does
  if (all.length === 0) rows.push(["targets", "Paid against", plainValue]);
  const gloss = rows.filter(([k]) => f[k] !== undefined).map(([k, label, value]) => row(label, value(f[k])));
  if (gloss.length > 0) html += `<dl class="gloss">${gloss.join("")}</dl>`;
  // parsed all or nothing; null when there are no items or any fails
  const parsed = all.length > 0 ? parsePaymentItems(all) : null;
  if (all.length > 0) {
    const shown = all.slice(0, ITEMS_SHOWN);
    const body = parsed === null ? shown.map((i) => `<div class="row">${itemField(i)}</div>`) : parsed.slice(0, ITEMS_SHOWN).map(paymentRow);
    html += `${blockLabel("Paid to")}<div class="rows">${body.join("")}</div>`;
  }
  html += itemsMore(all.length);
  html += "</section>";
  if (typeof total !== "number" || !Number.isFinite(total)) html += warn(escapeHtml("The total could not be added up from this request."));
  // Every "payee unknown" row carries a warning, even when order (d) pushed the payeesUnknown fact out of
  // the 8-fact window (orchestrator ruling): counted from the parsed grammar form, where a payee is always a
  // quoted string and so cannot pose as one; never from a text match. Once, with the larger of the fact's count and the items'.
  let unknownPayees = parsed === null ? 0 : parsed.filter((p) => p.payee === null).length;
  // No items: codemode sends payeesUnknown = payments whenever it writes no items, and bankAccountsNotShown
  // (S1 review F1, written only without items) can push it 9th, out of the window; then every payment's payee
  // is unknown. Keyed on the fact labels and the payments fact's type, never on text; an older codemode's
  // Display (no bankAccountsNotShown) is unchanged.
  if (all.length === 0 && f.payeesUnknown === undefined && f.bankAccountsNotShown !== undefined && typeof f.payments === "number" && Number.isInteger(f.payments) && f.payments > 0) {
    unknownPayees = f.payments;
  }
  // items that are not in the grammar cannot say which payees are known: without a positive fact, say so (code-review A3; a count <= 0 is no count)
  const noPayeeCount = f.payeesUnknown === undefined || (typeof f.payeesUnknown === "number" && f.payeesUnknown <= 0);
  html += countWarning(f.bankAccountsNotShown, BANK_ACCOUNTS_NOT_SHOWN);
  if (parsed === null && all.length > 0 && noPayeeCount) html += warn(escapeHtml(PAYEE_UNKNOWN.unparsed));
  else html += countWarning(f.payeesUnknown, PAYEE_UNKNOWN, unknownPayees);
  html += countWarning(f.nonAudInvoices, NON_AUD);
  const np = f.nonPositiveAmounts;
  if (np !== undefined) {
    html += warn(typeof np === "number" ? escapeHtml(`${np} of the payments ${np === 1 ? "has" : "have"} a zero or negative amount.`) : `Some payments have a zero or negative amount: ${plainValue(np)}`);
  }
  if (f.shape !== undefined) html += warn(`Xero may read this request differently: ${plainValue(f.shape)}`);
  if (f.unexpectedKeys !== undefined) html += warn(`${escapeHtml(UNEXPECTED_KEYS_WARNING)} ${plainValue(f.unexpectedKeys)}`);
  if (f.ambiguousKeys !== undefined) html += warn(`${escapeHtml(AMBIGUOUS_KEYS_WARNING)} ${plainValue(f.ambiguousKeys)}`);
  return html;
}

// ---------------------------------------------------------------------------
// Any other request

export function genericWhat(r: ApprovalView): string {
  const d = r.display;
  const all = itemsOf(d);
  const headline = headlineParts(d.headline);
  let html = `<section class="what block"><p class="headline">${headline.inline}</p>`;
  if (all.length > 0) html += itemList(all.slice(0, ITEMS_SHOWN)) + itemsMore(all.length);
  // each box labelled, so a query cannot pass for a second command line (review S1)
  if (typeof d.requestLine === "string") {
    const line = visiblyBlank(d.requestLine) ? placeholder("(empty)", "p") : commandLine(d.requestLine, false);
    html += `<div class="cmd"><p class="cmd-label">Request</p>${line}</div>`;
  }
  if (typeof d.query === "string") {
    const q = visiblyBlank(d.query) ? placeholder("(empty)", "p") : literalText(d.query, "query", D.factValue, "q");
    html += `<div class="cmd"><p class="cmd-label">Query</p>${q}</div>`;
  }
  const facts = factsOf(d);
  if (facts.length > 0) html += `<dl class="facts">${factRows(facts)}</dl>`;
  html += attachmentsHtml(d);
  html += "</section>";
  return html + headline.warning;
}

export function attachmentsHtml(d: Display): string {
  const more: string[] = [];
  // isolated and cut at their own limits; no data-field marker, as the battery has none for these lengths
  if (typeof d.attachments === "string") more.push(row("Attachments", `<bdi>${escapeHtml(cutForDisplay(d.attachments, D.attachments))}</bdi>`));
  if (typeof d.opaqueBody === "string") more.push(row("Body not shown", `<bdi>${escapeHtml(cutForDisplay(d.opaqueBody, D.opaqueBody))}</bdi>`));
  return more.length > 0 ? `<dl class="facts">${more.join("")}</dl>` : "";
}

// ---------------------------------------------------------------------------
// The timed standing approval block (Card F1; plan 2026-12-08 §3.5, §4.2, §6 R-S1)
//
// Native controls only, so the markup works without the script: radios for
// the life, number inputs, a select, a checkbox, and inside "More limits"
// a `datetime-local` (min/max from B2's `pickerBounds`), two `time` inputs,
// seven day checkboxes and a select of IANA zones. The `usesPerHour`
// control is shown by an `approval-css.ts` rule (`:has`) only while a life
// above an hour is checked. The block shows no request text: every string
// in it is fixed or a server value (a preset, a ceiling, a zone name), so
// a matcher value holding NUL, a newline or a bidi control is never echoed
// here (B1 nit 9). The script (F2, approve.js) and G1's picker fragment bind
// to the `name`/`id` attributes listed in `STANDING_FIELDS` (approve-service.ts).

/** What the page needs to render the block (the route builds it; null or absent: no block). */
export interface StandingBlockInput {
  offer: {
    callerKind: "device" | "provider";
    ceilings: { maxDays: number; minNotify: "history" | "digest" | "push"; usesPerHour: number };
    presets: readonly number[];
    gitCollected: boolean;
    anyBody: boolean;
  };
  /** B2's `pickerBounds(now, maxDays, "UTC")`: the `notBefore` picker's bounds in the pre-selected zone. */
  picker: { min: string; max: string };
  /** The zones of the `standingTz` select (server-rendered); "UTC" is pre-selected. */
  zones: readonly string[];
  /** S16: the owner has no stored push subscription (absent: no prompt, the block unchanged). */
  noSubscription?: true;
}

/** The fixed R-S1 line (§6), shown only for a device (pp) offer (S17). */
export const STANDING_RISK_LINE = "Approving a command approves the code it runs, every time it runs.";
/**
 * S16: the fixed prompt shown on `/grants` and in this block whenever the
 * signed-in owner has no stored push subscription; the page scripts show the
 * same words on a `no_subscription` refusal. Push is set up on `/devices`.
 */
export const NO_SUBSCRIPTION_LINE = "Standing approvals need notifications. Set up notifications on at least one device first.";

/** The prompt's markup: the fixed line and a link to `/devices` (no request text). */
export function noSubscriptionPrompt(attrs = 'class="fixed" id="standing-no-subscription"'): string {
  return `<p ${attrs}>${escapeHtml(NO_SUBSCRIPTION_LINE)} <a href="/devices">Devices</a></p>`;
}

/** SA-R31: a standing decision always mints a once grant. */
export const STANDING_ONCE_LINE = "Each later matching request is approved on its own, for one use.";
/** §3.3: a provider request without a release matches any body. */
export const STANDING_ANY_BODY_LINE = "This also approves any request body for this action and target, not only the one shown above.";

const NOTIFY_TEXT: Readonly<Record<string, string>> = Object.freeze({
  history: "Only in my history",
  digest: "In a daily summary",
  push: "A notification each time",
});
const WEEKDAY_TEXT = Object.freeze([
  ["Mon", "Monday"],
  ["Tue", "Tuesday"],
  ["Wed", "Wednesday"],
  ["Thu", "Thursday"],
  ["Fri", "Friday"],
  ["Sat", "Saturday"],
  ["Sun", "Sunday"],
] as const);
const ZONE_NAME = /^[A-Za-z_][A-Za-z0-9_+\-/]{0,63}$/;

/** "15 minutes", "1 hour", "4 hours". */
export function lifeText(minutes: number): string {
  if (minutes < 60) return `${minutes} minutes`;
  const h = minutes / 60;
  return h === 1 ? "1 hour" : `${h} hours`;
}

/** The runtime's IANA zone names (workerd ships the data), or [] when it has none. */
export function runtimeZones(): string[] {
  try {
    const zones: unknown = (Intl as unknown as { supportedValuesOf(k: string): unknown }).supportedValuesOf("timeZone");
    return Array.isArray(zones) ? zones.filter((z): z is string => typeof z === "string") : [];
  } catch {
    return [];
  }
}

/** The zones for the `standingTz` select: the runtime's IANA list and "UTC", sorted, unique. */
export function standingZones(): string[] {
  const zones = runtimeZones().filter((z) => typeof z === "string" && ZONE_NAME.test(z));
  return [...new Set([...zones, "UTC"])].sort();
}

function attr(v: string | number): string {
  return escapeHtml(String(v));
}

/** The block, or "" when nothing can be offered (no preset). */
export function standingBlock(b: StandingBlockInput): string {
  const o = b.offer;
  const presets = o.presets.filter((m) => Number.isSafeInteger(m) && m > 0);
  if (presets.length === 0) return "";
  const c = o.ceilings;
  let h = '<section class="block standing" id="standing">';
  h += blockLabel("Also allow this again");
  if (b.noSubscription === true) h += noSubscriptionPrompt();
  h += '<fieldset class="standing-life"><legend>Also allow this again for</legend>';
  h += '<label><input type="radio" name="standingLife" id="standingLife-no" value="no" checked> No</label>';
  for (const m of presets) h += `<label><input type="radio" name="standingLife" id="standingLife-${m}" value="${m}"> ${escapeHtml(lifeText(m))}</label>`;
  h += "</fieldset>";
  if (presets.some((m) => m > 60)) {
    h +=
      '<p class="standing-uph"><label for="standingUsesPerHour">At most this many uses in any hour</label>' +
      `<input type="number" name="standingUsesPerHour" id="standingUsesPerHour" min="1" max="${attr(c.usesPerHour)}" step="1" value="${attr(c.usesPerHour)}"></p>`;
  }
  h +=
    '<p><label for="standingMaxUses">At most this many uses in all (empty: no limit)</label>' +
    `<input type="number" name="standingMaxUses" id="standingMaxUses" min="1" max="${MAX_USES_MAX}" step="1" value=""></p>`;
  const from = NOTIFY_LEVELS.indexOf(c.minNotify);
  h += '<p><label for="standingNotify">Tell me about each use</label><select name="standingNotify" id="standingNotify">';
  for (const n of NOTIFY_LEVELS.slice(from < 0 ? NOTIFY_LEVELS.length - 1 : from)) {
    h += `<option value="${n}"${n === c.minNotify ? " selected" : ""}>${escapeHtml(NOTIFY_TEXT[n]!)}</option>`;
  }
  h += "</select></p>";
  if (o.callerKind === "device" && o.gitCollected) {
    h += '<p><label><input type="checkbox" name="standingGitClean" id="standingGitClean" value="on"> Only while the git tree is clean</label></p>';
  }
  h += '<details class="standing-more" id="standing-more"><summary>More limits</summary>';
  h +=
    '<p><label for="standingNotBefore">Not before</label>' +
    `<input type="datetime-local" name="standingNotBefore" id="standingNotBefore" min="${attr(b.picker.min)}" max="${attr(b.picker.max)}" step="60" value=""></p>`;
  h +=
    '<p><label for="standingWindowStart">Only between</label><input type="time" name="standingWindowStart" id="standingWindowStart" value="">' +
    '<label for="standingWindowEnd">and</label><input type="time" name="standingWindowEnd" id="standingWindowEnd" value=""></p>';
  h += '<fieldset class="standing-days"><legend>On these days (none ticked: every day)</legend>';
  for (const [d, name] of WEEKDAY_TEXT) h += `<label><input type="checkbox" name="standingWindowDays" id="standingWindowDays-${d}" value="${d}"> ${name}</label>`;
  h += "</fieldset>";
  h += '<p><label for="standingTz">Time zone</label><select name="standingTz" id="standingTz">';
  for (const z of b.zones) if (ZONE_NAME.test(z)) h += `<option value="${attr(z)}"${z === "UTC" ? " selected" : ""}>${escapeHtml(z)}</option>`;
  h += "</select></p>";
  h +=
    '<p><label for="standingMinInterval">At least this many seconds between uses</label>' +
    `<input type="number" name="standingMinInterval" id="standingMinInterval" min="1" max="${MIN_INTERVAL_MAX_SECONDS}" step="1" value=""></p>`;
  h += "</details>";
  h += `<p class="fixed" id="standing-once">${escapeHtml(STANDING_ONCE_LINE)}</p>`;
  if (o.callerKind === "provider" && o.anyBody) h += `<p class="fixed" id="standing-any-body">${escapeHtml(STANDING_ANY_BODY_LINE)}</p>`;
  // S17: the code-runs line only for a device (pp) offer; a provider offer has no code that runs
  if (o.callerKind === "device") h += `<p class="warn" id="standing-risk">${escapeHtml(STANDING_RISK_LINE)}</p>`;
  return h + "</section>";
}

/** The decision issuer of an auto-approval (`STANDING_ISSUER`, user/standing.ts; restated here so pages need not import the store). */
export const STANDING_DECISION_ISSUER = "papers-please:standing";

/**
 * SA-R45: the decided page of an auto-approved approval. Fixed text, the
 * row's label (the owner's own) only through `isolated`, the use number as a
 * number, and the link to `/grants`.
 */
export function standingDecidedLine(d: { label: string | null; useNumber: number | null } | undefined): string {
  const label = d !== undefined && typeof d.label === "string" && d.label !== "" ? d.label : null;
  const n = d !== undefined && Number.isSafeInteger(d.useNumber) && (d.useNumber as number) > 0 ? (d.useNumber as number) : null;
  const which = label !== null ? `your standing approval ${isolated(label)}` : "one of your standing approvals";
  return `<p class="fixed" id="standing-decided">Approved automatically by ${which}${n !== null ? ` (use ${n})` : ""}. It is listed on <a href="/grants">Grants</a>, where you can revoke it.</p>`;
}

/** The approved page's fixed line after the approval also created a timed standing approval (no request text, no label, no id). */
export function standingCreatedLine(): string {
  return '<p class="fixed" id="standing-created">A standing approval was also created. It is listed on <a href="/grants">Grants</a>, where you can revoke it.</p>';
}
