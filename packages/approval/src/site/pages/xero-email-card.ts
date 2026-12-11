// SPDX-License-Identifier: BUSL-1.1
/**
 * The Xero email invoice card (plan 2026-12-03 §2.5, §2.6, card P-E).
 *
 * codemode's `emailInvoiceRenderer` (C3) sends the facts `invoiceId`, then at
 * most one of the warnings `invoiceNotRead` / `contactNotRead` /
 * `noEmailAddress`, then `invoiceNumber`, `total`, `currency`, `dueDate`,
 * `contact` and `emailTo`. The card is chosen and every warning raised from
 * the server-side capability and the codemode-authored fact labels and types
 * only, never from a value: a value can at most fail `emailInvoiceReady`
 * (the page then falls back to the generic card). Every value is cleaned,
 * cut at the fact-value limit and shown inside a `bdi` or `.literal` marked
 * `data-field="fact-value"`; a visibly blank one is the `(empty)` placeholder.
 */
import { LIMITS, type Display } from "@papers-please/contract";
import type { OwnerApprovalView } from "../../user/create-service";
import { escapeHtml } from "../headers";
import { blockLabel, field, formatTotal, literalText, placeholder, quotedField, visiblyBlank, warn } from "./approval-blocks";

const D = LIMITS.display;

export const EMAIL_INVOICE_CAPABILITY = "xero:xero.accounting.emailInvoice";

/** Facts this card shows itself; Request details lists the rest under "Other facts". */
export const EMAIL_INVOICE_PROMOTED: ReadonlySet<string> = new Set([
  "invoiceId",
  "invoiceNotRead",
  "contactNotRead",
  "noEmailAddress",
  "invoiceNumber",
  "total",
  "currency",
  "dueDate",
  "contact",
  "emailTo",
]);

/** The fixed sentence around the isolated `invoiceNotRead` value. */
export const INVOICE_NOT_READ = Object.freeze({
  before: "This invoice could not be read from Xero (",
  after: "): its number, total and recipients are not shown.",
});

/** The fixed sentence around the isolated `contactNotRead` value. */
export const CONTACT_NOT_READ = Object.freeze({
  before: "The contact's email addresses could not be read from Xero (",
  after: ").",
});

/** The fixed sentence for `noEmailAddress`. */
export const NO_EMAIL_ADDRESS = "Xero has no email address for this contact.";

function factsRecord(d: Display): Record<string, unknown> {
  return d.facts !== null && typeof d.facts === "object" ? (d.facts as Record<string, unknown>) : {};
}

const has = (f: Record<string, unknown>, k: string): boolean => Object.hasOwn(f, k) && f[k] !== undefined;

/** Ready when `invoiceId` is a string and `invoiceNumber` (a string) or `invoiceNotRead` is present (§2.5). */
export function emailInvoiceReady(d: Display): boolean {
  const f = factsRecord(d);
  return typeof f.invoiceId === "string" && (typeof f.invoiceNumber === "string" || has(f, "invoiceNotRead"));
}

/** A value as written (monospace, logical order), or `(empty)`. */
function lit(v: unknown): string {
  return typeof v === "string" && visiblyBlank(v) ? placeholder("(empty)") : literalText(v, "fact-value", D.factValue);
}

/** Free text in its own bidi isolate, or `(empty)`. */
function iso(v: unknown): string {
  return typeof v === "string" && visiblyBlank(v) ? placeholder("(empty)") : field(v, "fact-value", D.factValue);
}

function row(label: string, valueHtml: string): string {
  return `<dt>${escapeHtml(label)}</dt><dd>${valueHtml}</dd>`;
}

function totalHtml(f: Record<string, unknown>): string {
  const t = f.total;
  let out: string;
  // codemode sends `currency` without `total` when Total is not a finite number (§2.4): the currency still shows
  if (!has(f, "total")) out = "not stated";
  else if (typeof t === "number" && Number.isFinite(t)) out = escapeHtml(formatTotal(t));
  else if (typeof t === "string" && visiblyBlank(t)) out = `not stated ${placeholder("(empty)")}`;
  else out = `not stated ${quotedField(t, "fact-value", D.factValue)}`;
  if (has(f, "currency")) out += ` ${lit(f.currency)}`;
  return out;
}

/** The what-block of an email invoice approval and its warnings (each `.warn` after the section, outside any details). */
export function emailInvoiceWhat(r: OwnerApprovalView): string {
  const f = factsRecord(r.display);
  const rows: string[] = [];
  if (has(f, "invoiceNumber")) rows.push(row("Invoice", lit(f.invoiceNumber)));
  if (has(f, "total") || has(f, "currency")) rows.push(row("Total", totalHtml(f)));
  if (has(f, "dueDate")) rows.push(row("Due", lit(f.dueDate)));
  if (has(f, "contact")) rows.push(row("Contact", iso(f.contact)));
  if (has(f, "emailTo")) rows.push(row("Sent to", lit(f.emailTo)));
  // an older or odd Display with no recipients and no warning that explains why: say so rather than stay silent (code review A4)
  else if (!has(f, "invoiceNotRead") && !has(f, "contactNotRead") && !has(f, "noEmailAddress")) rows.push(row("Sent to", '<span class="muted">not stated</span>'));
  rows.push(row("Invoice id", lit(f.invoiceId)));
  let html = `<section class="what block">${blockLabel("Invoice email")}<dl class="gloss">${rows.join("")}</dl></section>`;
  if (has(f, "invoiceNotRead")) html += warn(`${escapeHtml(INVOICE_NOT_READ.before)}${iso(f.invoiceNotRead)}${escapeHtml(INVOICE_NOT_READ.after)}`);
  if (has(f, "contactNotRead")) html += warn(`${escapeHtml(CONTACT_NOT_READ.before)}${iso(f.contactNotRead)}${escapeHtml(CONTACT_NOT_READ.after)}`);
  if (has(f, "noEmailAddress")) {
    // the label raises the warning; a value other than `true` is shown isolated after the fixed sentence
    const v = f.noEmailAddress;
    html += warn(escapeHtml(NO_EMAIL_ADDRESS) + (v === true ? "" : ` ${iso(v)}`));
  }
  return html;
}
