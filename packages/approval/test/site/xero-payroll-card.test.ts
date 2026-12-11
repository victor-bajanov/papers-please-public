// SPDX-License-Identifier: BUSL-1.1
/**
 * The payroll cards (plan §2.5, §2.6 "Employee" and "Pay run"; card P-R):
 * the employee and pay-run what-blocks, their fixed texts and warnings, the
 * `ready` checks the dispatch asks, and hostile text staying isolated.
 * Each block is rendered into a minimal `<main>` and parsed with HTMLRewriter.
 */
import { describe, expect, it } from "vitest";
import type { Display } from "@papers-please/contract";
import {
  EMPLOYEE_CAPABILITIES,
  EMPLOYEE_PROMOTED,
  employeeReady,
  employeeWhat,
  manyEmployeesWarning,
  manyPayRunsWarning,
  NAME_NOT_IN_REQUEST,
  NO_EMPLOYEE_READ,
  NO_PAY_RUN_READ,
  PAY_RUN_CAPABILITIES,
  PAY_RUN_NOT_IN_REQUEST,
  PAY_RUN_PROMOTED,
  payRunReady,
  payRunWhat,
  SENSITIVE_FIELDS_WARNING,
} from "../../src/site/pages/xero-payroll-card";
import type { OwnerApprovalView } from "../../src/user/create-service";
import { HOSTILE_CORPUS } from "../fixtures/hostile-corpus";
import { generic } from "./approval-views";
import { authoredText, closest, hasClass, parsePage, select, textOf, type PageDom, type PageNode } from "./page-dom";

const CREATE = "xero:xero.payroll.au.createEmployee";
const UPDATE = "xero:xero.payroll.au.updateEmployee";
const CREATE_RUN = "xero:xero.payroll.au.createPayRun";
const UPDATE_RUN = "xero:xero.payroll.au.updatePayRun";

type Facts = Record<string, string | number | boolean>;

function view(capability: string, facts: Facts): OwnerApprovalView {
  const display: Display = { headline: `Confirm Xero op (${capability})`, requestLine: "POST payroll.xro/1.0/Employees", facts };
  return generic({ deployment: "xero", provider: "xero", capability, category: "persistent_state", display });
}

async function render(html: string): Promise<{ dom: PageDom; main: PageNode }> {
  const dom = await parsePage(`<main>${html}</main>`);
  return { dom, main: select(dom, "main")[0]! };
}

const squash = (s: string): string => s.replace(/\s+/g, " ").trim();
const texts = (dom: PageDom | PageNode, sel: string): string[] => select(dom, sel).map((n) => squash(textOf(n)));

/** codemode's C4 `employeeChange` facts for an update (plan §2.4 order). */
const EMPLOYEE_FACTS: Facts = {
  employeeId: "4729f087-8eec-49c1-8294-4d11a5a0a37c",
  employees: 1,
  sensitiveFields: "BankAccounts",
  name: "Jane Citizen",
  email: "jane@example.com",
  fields: "BankAccounts, FirstName, LastName, Email",
};

/** codemode's C4 `payRunChange` facts for an update. */
const PAY_RUN_FACTS: Facts = {
  payRunId: "8c1a3b9e-1d2f-4e5a-9b6c-7d8e9f0a1b2c",
  payRuns: 1,
  status: "POSTED",
  period: "2026-11-01 to 2026-11-30",
  paymentDate: "2026-12-01",
  calendar: "bfac31bd-ea62-4fc8-a5e7-7965d9504b15",
};

describe("employee card: labels (test 1)", () => {
  it("the capability sets are the two employee and the two pay-run ops", () => {
    expect([...EMPLOYEE_CAPABILITIES].sort()).toEqual([CREATE, UPDATE]);
    expect([...PAY_RUN_CAPABILITIES].sort()).toEqual([CREATE_RUN, UPDATE_RUN]);
  });

  it("create is 'New payroll employee', update is 'Payroll employee change'", async () => {
    const c = await render(employeeWhat(view(CREATE, { employees: 1, name: "Jane Citizen" })));
    expect(texts(c.dom, "section.what.block h2.block-label")).toEqual(["New payroll employee"]);
    const u = await render(employeeWhat(view(UPDATE, EMPLOYEE_FACTS)));
    expect(texts(u.dom, "section.what.block h2.block-label")).toEqual(["Payroll employee change"]);
  });

  it("the gloss rows come in plan 2.6 order, values isolated and marked", async () => {
    const { dom } = await render(employeeWhat(view(UPDATE, EMPLOYEE_FACTS)));
    expect(texts(dom, ".what dl.gloss dt")).toEqual(["Name", "Email", "Employee id", "Fields written", "Employees in request"]);
    expect(texts(dom, ".what dl.gloss dd")).toEqual([
      "Jane Citizen",
      "jane@example.com",
      "4729f087-8eec-49c1-8294-4d11a5a0a37c",
      "BankAccounts, FirstName, LastName, Email",
      "1",
    ]);
    expect(texts(dom, ".what dl.gloss dd bdi[data-field=fact-value]")).toEqual(["Jane Citizen"]);
    expect(texts(dom, ".what dl.gloss dd .literal[data-field=fact-value]")).toEqual([
      "jane@example.com",
      "4729f087-8eec-49c1-8294-4d11a5a0a37c",
      "BankAccounts, FirstName, LastName, Email",
    ]);
    expect(texts(dom, ".warn")).toEqual(["This writes pay, tax or super details: BankAccounts."]);
  });

  it("name/FirstName/LastName and email/Email all present: only name and email show, once each (fallback precedence)", async () => {
    const { dom } = await render(
      employeeWhat(view(UPDATE, { employees: 1, name: "Jane Citizen", FirstName: "Old", LastName: "Codemode", email: "jane@example.com", Email: "old@example.com" })),
    );
    const [nameDd, emailDd] = select(dom, ".what dl.gloss dd");
    expect(texts(nameDd!, "bdi")).toEqual(["Jane Citizen"]);
    expect(squash(textOf(nameDd!))).toBe("Jane Citizen");
    expect(texts(emailDd!, ".literal")).toEqual(["jane@example.com"]);
    expect(squash(textOf(emailDd!))).toBe("jane@example.com");
  });

  it("a create without an employee id has no Employee id row", async () => {
    const { employeeId: _id, ...facts } = EMPLOYEE_FACTS;
    const { dom } = await render(employeeWhat(view(CREATE, facts)));
    expect(texts(dom, ".what dl.gloss dt")).toEqual(["Name", "Email", "Fields written", "Employees in request"]);
  });
});

describe("employee card: name (test 2)", () => {
  it("from the name fact", async () => {
    const { dom } = await render(employeeWhat(view(UPDATE, EMPLOYEE_FACTS)));
    expect(texts(dom, ".what dl.gloss dd")[0]).toBe("Jane Citizen");
  });

  it("from FirstName and LastName (an older codemode), with Email", async () => {
    const { dom } = await render(employeeWhat(view(CREATE, { employees: 1, FirstName: "Jane", LastName: "Citizen", Email: "jane@example.com", fields: "FirstName, LastName, Email" })));
    expect(texts(dom, ".what dl.gloss dt")).toEqual(["Name", "Email", "Fields written", "Employees in request"]);
    expect(texts(dom, ".what dl.gloss dd")).toEqual(["Jane Citizen", "jane@example.com", "FirstName, LastName, Email", "1"]);
    expect(select(dom, ".what dl.gloss dd bdi[data-field=fact-value]")).toHaveLength(1);
  });

  it("from FirstName alone", async () => {
    const { dom } = await render(employeeWhat(view(CREATE, { employees: 1, FirstName: "Jane" })));
    expect(texts(dom, ".what dl.gloss dd")[0]).toBe("Jane");
  });

  it("without any name: the muted 'not in the request', page-authored", async () => {
    const { dom } = await render(employeeWhat(view(UPDATE, { employees: 1, fields: "Email" })));
    expect(NAME_NOT_IN_REQUEST).toBe("not in the request");
    const dd = select(dom, ".what dl.gloss dd")[0]!;
    expect(squash(textOf(dd))).toBe("not in the request");
    expect(select(dd, ".muted")).toHaveLength(1);
    expect(select(dd, "bdi")).toHaveLength(0);
    expect(select(dd, ".literal")).toHaveLength(0);
  });

  it("a visibly blank name shows the (empty) placeholder", async () => {
    const { dom } = await render(employeeWhat(view(UPDATE, { employees: 1, name: "​ " })));
    const dd = select(dom, ".what dl.gloss dd")[0]!;
    expect(texts(dd, ".placeholder")).toEqual(["(empty)"]);
  });
});

describe("employee card: warnings (test 3)", () => {
  it("sensitiveFields gives the fixed sentence with the value isolated", async () => {
    const { dom } = await render(employeeWhat(view(UPDATE, { ...EMPLOYEE_FACTS, sensitiveFields: "BankAccounts, TaxDeclaration" })));
    expect(SENSITIVE_FIELDS_WARNING).toBe("This writes pay, tax or super details:");
    expect(texts(dom, ".warn")).toEqual(["This writes pay, tax or super details: BankAccounts, TaxDeclaration."]);
    expect(texts(dom, ".warn bdi[data-field=fact-value]")).toEqual(["BankAccounts, TaxDeclaration"]);
  });

  it("employees > 1 warns that only the first is described", async () => {
    expect(manyEmployeesWarning(3)).toBe("This request writes 3 employees; only the first is described here.");
    const { dom } = await render(employeeWhat(view(CREATE, { ...EMPLOYEE_FACTS, employees: 3 })));
    expect(texts(dom, ".warn")).toEqual(["This writes pay, tax or super details: BankAccounts.", "This request writes 3 employees; only the first is described here."]);
  });

  it("employees = 1 has no such warning", async () => {
    const { dom } = await render(employeeWhat(view(CREATE, { ...EMPLOYEE_FACTS, employees: 1 })));
    expect(texts(dom, ".warn")).toEqual(["This writes pay, tax or super details: BankAccounts."]);
  });

  it("a fields value naming BankAccounts without the sensitiveFields key raises no warning (warnings keyed on fact keys only)", async () => {
    const { dom } = await render(employeeWhat(view(CREATE, { employees: 1, FirstName: "Jane", Email: "jane@example.com", fields: "BankAccounts, TaxDeclaration, FirstName" })));
    expect(select(dom, ".warn")).toHaveLength(0);
  });

  it("employees: 0 warns that no employee could be read, first among the warnings", async () => {
    expect(NO_EMPLOYEE_READ).toBe("This request names no employee the page could read; see Request details.");
    const { dom } = await render(employeeWhat(view(CREATE, { employees: 0, unexpectedKeys: "Employees" })));
    expect(texts(dom, ".warn")).toEqual([NO_EMPLOYEE_READ, "The request has keys this page does not show: Employees"]);
    for (const w of select(dom, ".warn")) expect(closest(w, "section")).toBeNull();
  });

  it("employees as the string '0' or a count of 1 gives no read warning", async () => {
    for (const employees of ["0", 1] as const) {
      const { dom } = await render(employeeWhat(view(CREATE, { employees, name: "Jane" })));
      expect(texts(dom, ".warn")).not.toContain(NO_EMPLOYEE_READ);
      expect(select(dom, ".warn")).toHaveLength(0);
    }
  });

  it("unexpectedKeys and ambiguousKeys use the payment card's sentences, in order after the others", async () => {
    const { dom } = await render(
      employeeWhat(view(UPDATE, { employeeId: "x", employees: 2, sensitiveFields: "PayTemplate", unexpectedKeys: "Foo", ambiguousKeys: "email", name: "Jane" })),
    );
    expect(texts(dom, ".warn")).toEqual([
      "This writes pay, tax or super details: PayTemplate.",
      "This request writes 2 employees; only the first is described here.",
      "The request has keys this page does not show: Foo",
      "The request has keys Xero could read more than one way: email",
    ]);
  });

  it("every warning is outside the what-block section and outside any details", async () => {
    const { dom } = await render(employeeWhat(view(UPDATE, { ...EMPLOYEE_FACTS, employees: 2, sensitiveFields: "BankAccounts", unexpectedKeys: "Foo", ambiguousKeys: "Bar" })));
    for (const w of select(dom, ".warn")) {
      expect(closest(w, "details")).toBeNull();
      expect(closest(w, "section")).toBeNull();
    }
  });

  it("the promoted set covers every fact the card shows or warns on", () => {
    for (const k of ["employeeId", "employees", "sensitiveFields", "unexpectedKeys", "ambiguousKeys", "name", "email", "fields", "FirstName", "LastName", "Email"]) {
      expect(EMPLOYEE_PROMOTED.has(k)).toBe(true);
    }
  });
});

describe("pay run card (test 4)", () => {
  it("label, rows in plan 2.6 order, values isolated and marked", async () => {
    const { dom } = await render(payRunWhat(view(UPDATE_RUN, PAY_RUN_FACTS)));
    expect(texts(dom, "section.what.block h2.block-label")).toEqual(["Pay run"]);
    expect(texts(dom, ".what dl.gloss dt")).toEqual(["Period", "Payment date", "Status", "Pay calendar", "Pay run id", "Pay runs in request"]);
    expect(texts(dom, ".what dl.gloss dd")).toEqual([
      "2026-11-01 to 2026-11-30",
      "2026-12-01",
      "POSTED",
      "bfac31bd-ea62-4fc8-a5e7-7965d9504b15",
      "8c1a3b9e-1d2f-4e5a-9b6c-7d8e9f0a1b2c",
      "1",
    ]);
    expect(select(dom, ".what dl.gloss dd [data-field=fact-value]")).toHaveLength(5);
    expect(select(dom, ".warn")).toHaveLength(0);
  });

  it("the fixed muted line is in the what-block", async () => {
    expect(PAY_RUN_NOT_IN_REQUEST).toBe("Employee count and total are not in the request.");
    const { dom } = await render(payRunWhat(view(CREATE_RUN, { payRuns: 1, period: "2026-11-01 to 2026-11-30" })));
    expect(texts(dom, "section.what .muted")).toEqual(["Employee count and total are not in the request."]);
  });

  it("a create without a pay run id or dates lists only the rows it has", async () => {
    const { dom } = await render(payRunWhat(view(CREATE_RUN, { payRuns: 1, status: "DRAFT" })));
    expect(texts(dom, ".what dl.gloss dt")).toEqual(["Status", "Pay runs in request"]);
  });

  it("payRuns > 1 warns; unexpectedKeys and ambiguousKeys follow", async () => {
    expect(manyPayRunsWarning(2)).toBe("This request writes 2 pay runs.");
    const { dom } = await render(payRunWhat(view(CREATE_RUN, { ...PAY_RUN_FACTS, payRuns: 2, unexpectedKeys: "Foo", ambiguousKeys: "status" })));
    expect(texts(dom, ".warn")).toEqual([
      "This request writes 2 pay runs.",
      "The request has keys this page does not show: Foo",
      "The request has keys Xero could read more than one way: status",
    ]);
    for (const w of select(dom, ".warn")) expect(closest(w, "section")).toBeNull();
  });

  it("payRuns: 0 warns that no pay run could be read, first among the warnings; '0' or 1 does not", async () => {
    expect(NO_PAY_RUN_READ).toBe("This request names no pay run the page could read; see Request details.");
    const { dom } = await render(payRunWhat(view(CREATE_RUN, { payRuns: 0, ambiguousKeys: "PayRuns" })));
    expect(texts(dom, ".warn")).toEqual([NO_PAY_RUN_READ, "The request has keys Xero could read more than one way: PayRuns"]);
    for (const w of select(dom, ".warn")) expect(closest(w, "section")).toBeNull();
    for (const payRuns of ["0", 1] as const) {
      const other = await render(payRunWhat(view(CREATE_RUN, { payRuns })));
      expect(select(other.dom, ".warn")).toHaveLength(0);
    }
  });

  it("the promoted set covers every fact the card shows or warns on", () => {
    for (const k of ["payRunId", "payRuns", "unexpectedKeys", "ambiguousKeys", "status", "period", "paymentDate", "calendar"]) {
      expect(PAY_RUN_PROMOTED.has(k)).toBe(true);
    }
  });
});

const ALLOWED_TAGS = new Set(["main", "section", "h2", "dl", "dt", "dd", "bdi", "span", "p", "div", "strong"]);
const ALLOWED_ATTRS = new Set(["class", "data-field", "id"]);
const UNSAFE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;

/** Every untrusted value sits in a marked bdi or .literal; no payload markup; the structure equals the clean seed's. */
async function expectIsolated(html: string, cleanHtml: string): Promise<void> {
  const { dom, main } = await render(html);
  const clean = await render(cleanHtml);
  for (const n of dom.all) {
    expect(ALLOWED_TAGS.has(n.tag), `tag ${n.tag}`).toBe(true);
    for (const a of n.attrs.keys()) expect(ALLOWED_ATTRS.has(a), `attr ${a}`).toBe(true);
  }
  // a blank value becomes a span placeholder instead of a bdi; otherwise the element sequence is the clean seed's
  const shape = (d: PageDom): string[] => d.all.map((n) => (n.tag === "bdi" ? "span" : n.tag));
  expect(shape(dom)).toEqual(shape(clean.dom));
  expect(select(dom, ".warn")).toHaveLength(select(clean.dom, ".warn").length);
  expect(select(dom, "dt")).toHaveLength(select(clean.dom, "dt").length);
  // page-authored text is the same as the clean seed's: the payload never leaks outside an isolate
  expect(squash(authoredText(main))).toBe(squash(authoredText(clean.main)));
  for (const n of dom.all) {
    if (n.tag === "bdi" || hasClass(n, "literal")) {
      if (!hasClass(n, "placeholder")) expect(n.attrs.get("data-field")).toBe("fact-value");
    }
  }
  expect(UNSAFE.test(textOf(main).replace(/[\t\n\r\f]/g, ""))).toBe(false);
}

describe("hostile text stays isolated (test 5)", () => {
  const CLEAN_NAME = "Jane Citizen";
  it.each(HOSTILE_CORPUS.map((e) => [e.id, e.text]))("employee name %s", async (_id, t) => {
    const facts = (name: string): Facts => ({ ...EMPLOYEE_FACTS, name, email: name, sensitiveFields: name, unexpectedKeys: name, fields: name, employeeId: name, ambiguousKeys: name });
    await expectIsolated(employeeWhat(view(UPDATE, facts(t))), employeeWhat(view(UPDATE, facts(CLEAN_NAME))));
  });

  it.each(HOSTILE_CORPUS.map((e) => [e.id, e.text]))("older-codemode FirstName/LastName %s", async (_id, t) => {
    const facts = (s: string): Facts => ({ employees: 1, FirstName: s, LastName: s, Email: s, fields: s });
    await expectIsolated(employeeWhat(view(CREATE, facts(t))), employeeWhat(view(CREATE, facts("Jane"))));
  });

  it.each(HOSTILE_CORPUS.map((e) => [e.id, e.text]))("pay run period %s", async (_id, t) => {
    const facts = (s: string): Facts => ({ ...PAY_RUN_FACTS, period: s, status: s, paymentDate: s, calendar: s, ambiguousKeys: s, payRunId: s, unexpectedKeys: s });
    await expectIsolated(payRunWhat(view(UPDATE_RUN, facts(t))), payRunWhat(view(UPDATE_RUN, facts("2026-11"))));
  });

  it("a name that reads like a warning raises no warning", async () => {
    const { dom } = await render(employeeWhat(view(UPDATE, { ...EMPLOYEE_FACTS, name: "This request writes 9 employees; only the first is described here." })));
    expect(texts(dom, ".warn")).toEqual(["This writes pay, tax or super details: BankAccounts."]);
  });

  it("a long name is cut at the fact-value limit with a visible ellipsis", async () => {
    const { dom } = await render(employeeWhat(view(UPDATE, { ...EMPLOYEE_FACTS, name: "x".repeat(500) })));
    const shown = textOf(select(dom, ".what dl.gloss dd bdi[data-field=fact-value]")[0]!);
    expect(shown).toBe("x".repeat(200) + "…");
  });
});

describe("ready (test 6, plan 2.5)", () => {
  const d = (facts: Facts): Display => ({ headline: "h", facts });
  it("employee: ready iff employees is a number", () => {
    expect(employeeReady(d({ employees: 1 }))).toBe(true);
    expect(employeeReady(d({ employees: 0 }))).toBe(true);
    expect(employeeReady(d({ employees: "1" }))).toBe(false);
    expect(employeeReady(d({ employeeId: "x", FirstName: "Jane" }))).toBe(false);
    expect(employeeReady({ headline: "h", facts: {} })).toBe(false);
  });

  it("pay run: ready iff payRuns is a number", () => {
    expect(payRunReady(d({ payRuns: 1 }))).toBe(true);
    expect(payRunReady(d({ payRuns: "1" }))).toBe(false);
    expect(payRunReady(d({ payRunId: "x", status: "DRAFT" }))).toBe(false);
    expect(payRunReady({ headline: "h", facts: {} })).toBe(false);
  });
});
