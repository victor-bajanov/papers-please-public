// SPDX-License-Identifier: BUSL-1.1
/**
 * The Xero contact change card (plan 2026-12-03 §2.5, §2.6, card P-C), for
 * `createContacts` and `updateOrCreateContacts`. Its facts are codemode's
 * contact inspector summary, unchanged: `contactId`, `name`, then one
 * `old → new` fact per sensitive field, then `xeroNetworkKey`; an unread
 * stored contact gives `→ new`.
 *
 * Rows and warnings are keyed on the codemode-authored fact labels only,
 * never on a value. Each value is split on the inspector's `" → "`: exactly
 * two parts are a before and an after, each its own quoted literal, joined by
 * a page-authored arrow. An arrow inside a value either yields three or more
 * parts (shown whole, with a muted note) or, abutting the separator, only
 * shifts an arrow character between before and after; it can never make a
 * change read as unchanged (residual: plan §6 F5). An unread form (`→ new`)
 * whose rest holds another `" → "` is shown whole too, so the page never
 * writes a "not read" that may be false.
 *
 * A value ending in `…` was cut on the way here (codemode's contact inspector
 * counts code points, the Display cuts at 200 UTF-16 units, so astral text
 * can pass the inspector and still lose its arrow and new value). A cut value
 * is therefore never shown as unchanged or as a change pair: it is shown
 * whole with the cut note. A short value that merely ends in `…` over-reports
 * the same way, on purpose.
 */
import { LIMITS, type Display } from "@papers-please/contract";
import type { OwnerApprovalView } from "../../user/create-service";
import { escapeHtml } from "../headers";
import { AMBIGUOUS_KEYS_WARNING, blockLabel, factsOf, field, literalText, placeholder, quotedField, UNEXPECTED_KEYS_WARNING, visiblyBlank, warn } from "./approval-blocks";

const D = LIMITS.display;

export const CONTACT_CHANGE_CAPABILITIES: ReadonlySet<string> = new Set(["xero:xero.accounting.createContacts", "xero:xero.accounting.updateOrCreateContacts"]);

/** The change keys and their row labels; rows follow the facts' own order. */
const CHANGE_LABELS: Readonly<Record<string, string>> = Object.freeze({
  name: "Name",
  bankAccountDetails: "Bank details",
  batchPayments: "Batch payment details",
  emailAddress: "Email",
  contactStatus: "Status",
  taxNumber: "Tax number",
  contactPersons: "Contact persons",
  xeroNetworkKey: "Xero Network key",
});

/** Facts the card shows itself; the rest go to Request details. */
export const CONTACT_CHANGE_PROMOTED: ReadonlySet<string> = new Set(["contactId", ...Object.keys(CHANGE_LABELS), "unexpectedKeys", "ambiguousKeys"]);

export const BANK_DETAILS_WARNING = "This changes the bank details Xero pays this contact with.";
export const EMAIL_ADDRESSES_WARNING = "This changes the email addresses Xero sends this contact's invoices and remittances to.";
/** Shown after a value that does not split into one before and one after. */
export const UNSPLIT_NOTE = "(before and after could not be told apart)";
/** Shown after a value that was cut before it reached the page: it may hide a change. */
export const CUT_NOTE = "(shortened: it may hide a change)";
/** Shown as the before of an unread stored contact. */
export const NOT_READ = "not read";

const ARROW = " → ";
const UNREAD_PREFIX = "→ ";

export type SplitChange =
  | { kind: "change"; before: string; after: string }
  | { kind: "unread"; after: string }
  | { kind: "whole"; value: string }
  | { kind: "plain"; value: string };

/** A contact fact value as the inspector wrote it: before and after, an unread before, no arrow, or not separable. */
export function splitChange(v: string): SplitChange {
  if (v.startsWith(UNREAD_PREFIX)) {
    const rest = v.slice(UNREAD_PREFIX.length);
    return rest.includes(ARROW) ? { kind: "whole", value: v } : { kind: "unread", after: rest };
  }
  const parts = v.split(ARROW);
  if (parts.length === 1) return { kind: "plain", value: v };
  if (parts.length === 2) return { kind: "change", before: parts[0]!, after: parts[1]! };
  return { kind: "whole", value: v };
}

const has = (f: Record<string, unknown>, k: string): boolean => Object.hasOwn(f, k) && f[k] !== undefined;

/** §2.5: a string `contactId` and at least one change key. */
export function contactChangeReady(d: Display): boolean {
  const f = (d.facts ?? {}) as Record<string, unknown>;
  return typeof f.contactId === "string" && Object.keys(CHANGE_LABELS).some((k) => has(f, k));
}

/** One untrusted part as a quoted literal, or "(empty)" when it shows nothing. */
function part(v: unknown): string {
  return typeof v === "string" && visiblyBlank(v) ? placeholder("(empty)") : quotedField(v, "fact-value", D.factValue);
}

const muted = (s: string): string => `<span class="muted">${escapeHtml(s)}</span>`;
const arrow = (before: string, after: string): string => `${before} ${escapeHtml("→")} ${after}`;

function changeValue(key: string, v: unknown): string {
  if (typeof v !== "string") return part(v);
  // a cut value may have lost its arrow or its new value: never plain, never a pair (R1)
  if (v.endsWith("…")) return `${part(v)} ${muted(CUT_NOTE)}`;
  const s = splitChange(v);
  switch (s.kind) {
    case "change":
      return arrow(part(s.before), part(s.after));
    case "unread":
      return arrow(muted(NOT_READ), part(s.after));
    case "plain":
      // only the name may be unchanged; any other change key without an arrow is not one the page can read
      return key === "name" ? part(s.value) : `${part(s.value)} ${muted(UNSPLIT_NOTE)}`;
    case "whole":
      return `${part(s.value)} ${muted(UNSPLIT_NOTE)}`;
  }
}

/** A key-warning value: a number or boolean bare, blank text "(empty)", other text isolated. */
function keyValue(v: unknown): string {
  if (typeof v === "number" || typeof v === "boolean") return escapeHtml(String(v));
  return visiblyBlank(v) ? placeholder("(empty)") : field(v, "fact-value", D.factValue);
}

function row(label: string, valueHtml: string): string {
  return `<dt>${escapeHtml(label)}</dt><dd>${valueHtml}</dd>`;
}

/** The contact change what-block, then its warnings (each outside the block and any details). */
export function contactChangeWhat(r: OwnerApprovalView): string {
  const f = (r.display.facts ?? {}) as Record<string, unknown>;
  const id = f.contactId;
  const idHtml = typeof id === "string" && visiblyBlank(id) ? placeholder("(empty)") : literalText(id, "fact-value", D.factValue);
  let gloss = row("Contact", idHtml);
  for (const [k, v] of factsOf(r.display)) {
    if (Object.hasOwn(CHANGE_LABELS, k)) gloss += row(CHANGE_LABELS[k]!, changeValue(k, v));
  }
  let html = `<section class="what block">${blockLabel("Contact change")}<dl class="gloss">${gloss}</dl></section>`;
  if (has(f, "bankAccountDetails") || has(f, "batchPayments")) html += warn(escapeHtml(BANK_DETAILS_WARNING));
  if (has(f, "emailAddress") || has(f, "contactPersons")) html += warn(escapeHtml(EMAIL_ADDRESSES_WARNING));
  // unreachable with today's contact inspector (it denies such keys), shown if one ever arrives (code review A1)
  if (has(f, "unexpectedKeys")) html += warn(`${escapeHtml(UNEXPECTED_KEYS_WARNING)} ${keyValue(f.unexpectedKeys)}`);
  if (has(f, "ambiguousKeys")) html += warn(`${escapeHtml(AMBIGUOUS_KEYS_WARNING)} ${keyValue(f.ambiguousKeys)}`);
  return html;
}
