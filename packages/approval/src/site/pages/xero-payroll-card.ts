// SPDX-License-Identifier: BUSL-1.1
/**
 * The Xero payroll cards (plan §2.5, §2.6 "Employee" and "Pay run"; card
 * P-R): the what-blocks of `createEmployee` / `updateEmployee` and
 * `createPayRun` / `updatePayRun`, from codemode's `employeeChange` and
 * `payRunChange` facts (plan §2.4). No reads back these cards (§6 F2): the
 * employee rows are the fields written, and a pay run's employee count and
 * total are not in the request.
 *
 * Which card and which warning shows is keyed on the server-side capability
 * (the dispatch's) and on codemode-authored fact labels and types, never on a
 * value. Every value is cleaned, cut and shown in a marked `bdi` or
 * `.literal` (`data-field="fact-value"`); a visibly blank one shows
 * `(empty)`. Only existing CSS classes are used.
 */
import { LIMITS, type Display } from "@papers-please/contract";
import type { OwnerApprovalView } from "../../user/create-service";
import { escapeHtml } from "../headers";
// the two key warnings are the payment card's own texts (approval-blocks.ts `xeroWhat`), the value following isolated
import { AMBIGUOUS_KEYS_WARNING, blockLabel, field, literalText, placeholder, UNEXPECTED_KEYS_WARNING, visiblyBlank, warn } from "./approval-blocks";

const D = LIMITS.display;

export const EMPLOYEE_CAPABILITIES: ReadonlySet<string> = new Set(["xero:xero.payroll.au.createEmployee", "xero:xero.payroll.au.updateEmployee"]);
export const PAY_RUN_CAPABILITIES: ReadonlySet<string> = new Set(["xero:xero.payroll.au.createPayRun", "xero:xero.payroll.au.updatePayRun"]);

const CREATE_EMPLOYEE = "xero:xero.payroll.au.createEmployee";

/** Facts the employee card shows or warns on (the rest go to Request details). `FirstName`, `LastName`, `Email`: an older codemode's. */
export const EMPLOYEE_PROMOTED: ReadonlySet<string> = new Set([
  "employeeId",
  "employees",
  "sensitiveFields",
  "unexpectedKeys",
  "ambiguousKeys",
  "name",
  "email",
  "fields",
  "FirstName",
  "LastName",
  "Email",
]);

/** Facts the pay-run card shows or warns on. */
export const PAY_RUN_PROMOTED: ReadonlySet<string> = new Set(["payRunId", "payRuns", "unexpectedKeys", "ambiguousKeys", "status", "period", "paymentDate", "calendar"]);

// ---------------------------------------------------------------------------
// Fixed texts

/** Muted Name text when the request names nobody. */
export const NAME_NOT_IN_REQUEST = "not in the request";
/** The pay run's fixed muted line (§6 F2). */
export const PAY_RUN_NOT_IN_REQUEST = "Employee count and total are not in the request.";
/** Lead of the `sensitiveFields` warning; the value follows, isolated, then a full stop. */
export const SENSITIVE_FIELDS_WARNING = "This writes pay, tax or super details:";

/** A count of 0: codemode found no item it could read (any unreadable body shape, or an older codemode). */
export const NO_EMPLOYEE_READ = "This request names no employee the page could read; see Request details.";
export const NO_PAY_RUN_READ = "This request names no pay run the page could read; see Request details.";

export function manyEmployeesWarning(n: number): string {
  return `This request writes ${n} employees; only the first is described here.`;
}

export function manyPayRunsWarning(n: number): string {
  return `This request writes ${n} pay runs.`;
}

// ---------------------------------------------------------------------------
// Ready (§2.5): a card that is not ready falls back to the generic page

const factsRecord = (d: Display): Record<string, unknown> => (d.facts !== null && typeof d.facts === "object" ? (d.facts as Record<string, unknown>) : {});

export function employeeReady(d: Display): boolean {
  return typeof factsRecord(d).employees === "number";
}

export function payRunReady(d: Display): boolean {
  return typeof factsRecord(d).payRuns === "number";
}

// ---------------------------------------------------------------------------
// Values

function row(label: string, valueHtml: string): string {
  return `<dt>${escapeHtml(label)}</dt><dd>${valueHtml}</dd>`;
}

/** A number or boolean bare; a visibly blank string `(empty)`; any other value in a marked isolate or literal. */
function valueHtml(v: unknown, as: "bdi" | "literal"): string {
  if (typeof v === "number" || typeof v === "boolean") return escapeHtml(String(v));
  if (visiblyBlank(v)) return placeholder("(empty)");
  return as === "bdi" ? field(v, "fact-value", D.factValue) : literalText(v, "fact-value", D.factValue);
}

/** The key warnings shared with the payment card, in its order. */
function keyWarnings(f: Record<string, unknown>): string {
  let html = "";
  if (f.unexpectedKeys !== undefined) html += warn(`${escapeHtml(UNEXPECTED_KEYS_WARNING)} ${valueHtml(f.unexpectedKeys, "bdi")}`);
  if (f.ambiguousKeys !== undefined) html += warn(`${escapeHtml(AMBIGUOUS_KEYS_WARNING)} ${valueHtml(f.ambiguousKeys, "bdi")}`);
  return html;
}

/** Name: the `name` fact; else an older codemode's `FirstName` and `LastName`, space-joined; else the muted fixed text. */
function nameHtml(f: Record<string, unknown>): string {
  if (f.name !== undefined) return valueHtml(f.name, "bdi");
  const parts = [f.FirstName, f.LastName].filter((p) => p !== undefined).map((p) => String(p));
  if (parts.length > 0) return valueHtml(parts.join(" "), "bdi");
  return `<span class="muted">${escapeHtml(NAME_NOT_IN_REQUEST)}</span>`;
}

// ---------------------------------------------------------------------------
// Cards

export function employeeWhat(r: OwnerApprovalView): string {
  const f = factsRecord(r.display);
  const label = r.capability === CREATE_EMPLOYEE ? "New payroll employee" : "Payroll employee change";
  let gloss = row("Name", nameHtml(f));
  const email = f.email !== undefined ? f.email : f.Email;
  if (email !== undefined) gloss += row("Email", valueHtml(email, "literal"));
  if (f.employeeId !== undefined) gloss += row("Employee id", valueHtml(f.employeeId, "literal"));
  if (f.fields !== undefined) gloss += row("Fields written", valueHtml(f.fields, "literal"));
  if (f.employees !== undefined) gloss += row("Employees in request", valueHtml(f.employees, "literal"));
  let html = `<section class="what block">${blockLabel(label)}<dl class="gloss">${gloss}</dl></section>`;
  if (f.employees === 0) html += warn(escapeHtml(NO_EMPLOYEE_READ));
  if (f.sensitiveFields !== undefined) html += warn(`${escapeHtml(SENSITIVE_FIELDS_WARNING)} ${valueHtml(f.sensitiveFields, "bdi")}.`);
  if (typeof f.employees === "number" && f.employees > 1) html += warn(escapeHtml(manyEmployeesWarning(f.employees)));
  return html + keyWarnings(f);
}

export function payRunWhat(r: OwnerApprovalView): string {
  const f = factsRecord(r.display);
  const rows: [string, string][] = [
    ["period", "Period"],
    ["paymentDate", "Payment date"],
    ["status", "Status"],
    ["calendar", "Pay calendar"],
    ["payRunId", "Pay run id"],
    ["payRuns", "Pay runs in request"],
  ];
  const gloss = rows
    .filter(([k]) => f[k] !== undefined)
    .map(([k, l]) => row(l, valueHtml(f[k], "literal")))
    .join("");
  let html = `<section class="what block">${blockLabel("Pay run")}`;
  if (gloss !== "") html += `<dl class="gloss">${gloss}</dl>`;
  html += `<p class="muted">${escapeHtml(PAY_RUN_NOT_IN_REQUEST)}</p></section>`;
  if (f.payRuns === 0) html += warn(escapeHtml(NO_PAY_RUN_READ));
  if (typeof f.payRuns === "number" && f.payRuns > 1) html += warn(escapeHtml(manyPayRunsWarning(f.payRuns)));
  return html + keyWarnings(f);
}
