// SPDX-License-Identifier: BUSL-1.1
/**
 * Card choice for Xero approvals (plan 2026-12-03 §2.5, card P-D test 2):
 * `kindOf` reads the server-side provider and capability, then asks the card
 * module's `ready(display)`. A card that is not ready falls back to the
 * generic page; another provider's capability named like Xero is generic.
 * Request details (test 4): no duplicate items list, and only the facts the
 * card does not promote under "Other facts".
 */
import { describe, expect, it } from "vitest";
import type { Display } from "@papers-please/contract";
import { AMBIGUOUS_KEYS_WARNING, kindOf, UNEXPECTED_KEYS_WARNING, XERO_PROMOTED, type PageKind } from "../../src/site/pages/approval-blocks";
import { renderApprovalPage } from "../../src/site/pages/approval-page";
import { CONTACT_CHANGE_PROMOTED } from "../../src/site/pages/xero-contact-card";
import { EMAIL_INVOICE_PROMOTED } from "../../src/site/pages/xero-email-card";
import { EMPLOYEE_PROMOTED, PAY_RUN_PROMOTED } from "../../src/site/pages/xero-payroll-card";
import type { OwnerApprovalView } from "../../src/user/create-service";
import { generic, xero, XERO_FACTS } from "./approval-views";
import { authoredText, closest, parsePage, select, textOf, type PageDom, type PageNode } from "./page-dom";

type Facts = NonNullable<Display["facts"]>;

function view(capability: string, facts: Facts, o: { provider?: string; items?: string[] } = {}): OwnerApprovalView {
  const display: Display = { headline: `Confirm Xero op (${capability})`, requestLine: "POST api.xro/2.0/Thing", query: "summarizeErrors=false", facts };
  if (o.items !== undefined) display.items = o.items;
  return generic({ deployment: "xero", provider: o.provider ?? "xero", capability, category: "financial_legal", display });
}

async function render(v: OwnerApprovalView): Promise<{ dom: PageDom; main: PageNode }> {
  const dom = await parsePage(renderApprovalPage({ tenantName: "acme", record: v, csrf: null }));
  return { dom, main: select(dom, "main")[0]! };
}

const EMAIL = "xero:xero.accounting.emailInvoice";
const CONTACTS = ["xero:xero.accounting.createContacts", "xero:xero.accounting.updateOrCreateContacts"];
const EMPLOYEE = ["xero:xero.payroll.au.createEmployee", "xero:xero.payroll.au.updateEmployee"];
const PAY_RUN = ["xero:xero.payroll.au.createPayRun", "xero:xero.payroll.au.updatePayRun"];
const PAYMENT = "xero:xero.accounting.createBatchPayment";

const EMAIL_READY: Facts = { invoiceId: "inv-1", invoiceNumber: "INV-0042", total: 100, currency: "AUD", contact: "Acme", emailTo: "a@acme.example", extra: "x" };
const CONTACT_READY: Facts = { contactId: "c-1", name: "Old → New", extra: "x" };
const EMPLOYEE_READY: Facts = { employees: 1, name: "Jane Citizen", fields: "FirstName", extra: "x" };
const PAY_RUN_READY: Facts = { payRuns: 1, status: "DRAFT", period: "2026-12-01 to 2026-12-07", extra: "x" };

/** capability, facts, expected kind */
const CASES: [string, Facts, PageKind][] = [
  [PAYMENT, XERO_FACTS!, "xero-payment"],
  [PAYMENT, {}, "xero-payment"],
  [EMAIL, EMAIL_READY, "xero-email-invoice"],
  [EMAIL, { invoiceId: "inv-1", invoiceNotRead: "not read" }, "xero-email-invoice"],
  [EMAIL, { invoiceId: "inv-1" }, "generic"],
  [EMAIL, { invoiceId: 7, invoiceNumber: "INV-1" }, "generic"],
  ...CONTACTS.flatMap((c): [string, Facts, PageKind][] => [
    [c, CONTACT_READY, "xero-contact-change"],
    [c, { contactId: "c-1" }, "generic"],
    [c, { name: "a → b" }, "generic"],
  ]),
  ...EMPLOYEE.flatMap((c): [string, Facts, PageKind][] => [
    [c, EMPLOYEE_READY, "xero-employee"],
    [c, { employees: "1", name: "x" }, "generic"],
    [c, { FirstName: "Jane" }, "generic"],
  ]),
  ...PAY_RUN.flatMap((c): [string, Facts, PageKind][] => [
    [c, PAY_RUN_READY, "xero-pay-run"],
    [c, { payRuns: "1" }, "generic"],
    [c, {}, "generic"],
  ]),
  ["xero:xero.accounting.updateContact", CONTACT_READY, "generic"],
  ["xero:xero.accounting.getInvoices", EMAIL_READY, "generic"],
];

describe("kindOf and main[data-kind] (plan 2.5)", () => {
  for (const [capability, facts, want] of CASES) {
    it(`${capability} with ${Object.keys(facts).join(",") || "no facts"} is ${want}`, async () => {
      const v = view(capability, facts);
      expect(kindOf(v)).toBe(want);
      const { main } = await render(v);
      expect(main.attrs.get("data-kind")).toBe(want);
    });
  }

  it("an older codemode's emailInvoice Display (only invoiceId) renders today's generic page", async () => {
    const { dom, main } = await render(view(EMAIL, { invoiceId: "inv-1" }));
    expect(main.attrs.get("data-kind")).toBe("generic");
    expect(textOf(select(dom, ".what .headline bdi[data-field=headline]")[0]!)).toBe(`Confirm Xero op (${EMAIL})`);
  });

  it("another provider's capability named like Xero is generic, ready facts or not", () => {
    const like: [string, Facts][] = [
      ["gmail:xero.accounting.emailInvoice", EMAIL_READY],
      [EMAIL, EMAIL_READY],
      [CONTACTS[0]!, CONTACT_READY],
      [EMPLOYEE[0]!, EMPLOYEE_READY],
      [PAY_RUN[0]!, PAY_RUN_READY],
      [PAYMENT, XERO_FACTS!],
    ];
    for (const [capability, facts] of like) {
      for (const provider of ["gmail", "example", "Xero", "xero "]) {
        expect(kindOf(view(capability, facts, { provider })), `${provider} ${capability}`).toBe("generic");
      }
    }
  });

  it("a device approval stays pp whatever its provider says", () => {
    const v = { ...view(EMAIL, EMAIL_READY), device: { contextState: "none" as const, scriptState: "none" as const, masking: "on" as const, entries: [] } };
    expect(kindOf(v)).toBe("pp");
  });

  it("a fact value can never choose a card: values that name another kind leave the choice alone", () => {
    const v = view(EMAIL, { invoiceId: "xero-payment", invoiceNumber: "xero:xero.accounting.createBatchPayment", contact: "generic" });
    expect(kindOf(v)).toBe("xero-email-invoice");
  });
});

describe("Request details per kind (plan 2.5, test 4)", () => {
  const ITEMS = ["item one", "item two"];
  const NEW_KINDS: [string, Facts, string, ReadonlySet<string>][] = [
    [EMAIL, EMAIL_READY, "xero-email-invoice", EMAIL_INVOICE_PROMOTED],
    [CONTACTS[1]!, CONTACT_READY, "xero-contact-change", CONTACT_CHANGE_PROMOTED],
    [EMPLOYEE[1]!, EMPLOYEE_READY, "xero-employee", EMPLOYEE_PROMOTED],
    [PAY_RUN[1]!, PAY_RUN_READY, "xero-pay-run", PAY_RUN_PROMOTED],
  ];

  for (const [capability, facts, kind, promoted] of NEW_KINDS) {
    it(`${kind}: headline, request, query, items once, only non-promoted facts`, async () => {
      const { dom, main } = await render(view(capability, facts, { items: ITEMS }));
      expect(main.attrs.get("data-kind")).toBe(kind);
      const more = select(dom, "details.more")[0]!;
      const top = select(more, "dl.facts")[0]!;
      const dts = top.children.filter((c): c is PageNode => typeof c !== "string" && c.tag === "dt").map((n) => textOf(n));
      expect(dts.slice(0, 5)).toEqual(["Service", "Headline", "Request", "Items", "Query"]);
      expect(dts).toContain("Other facts");
      // the items are listed exactly once on the page, in Request details (the card does not show them)
      expect(select(dom, "bdi[data-field=item]").map((n) => textOf(n))).toEqual(ITEMS);
      for (const n of select(dom, "bdi[data-field=item]")) expect(closest(n, "details")).not.toBeNull();
      const other = select(more, "dl.facts dl.facts dt bdi[data-field=fact-label]").map((n) => textOf(n));
      expect(other).toEqual(Object.keys(facts).filter((k) => !promoted.has(k)));
      expect(other).toEqual(["extra"]);
    });
  }

  it("xero-payment: items are in the what-block, not in Request details; only non-promoted facts there", async () => {
    const v = xero({ ...XERO_FACTS, currency: "AUD (from the invoices' currency)", payeesUnknown: 1, nonAudInvoices: 1, date: "2026-12-03", reference: "Dec bills", extra: "x" });
    v.display = { ...v.display, items: ['Invoice number "INV-1" · payee "Acme" · 10 AUD'], query: "summarizeErrors=false" };
    const { dom } = await render(v);
    const more = select(dom, "details.more")[0]!;
    expect(select(more, "[data-field=item]")).toHaveLength(0);
    expect(select(more, "[data-field=item-text]")).toHaveLength(0);
    expect(select(more, "ol.items")).toHaveLength(0);
    const other = select(more, "dl.facts dl.facts dt bdi[data-field=fact-label]").map((n) => textOf(n));
    expect(other).toEqual(["extra"]);
    for (const k of ["currency", "payeesUnknown", "nonAudInvoices", "date", "reference"]) expect(XERO_PROMOTED.has(k), k).toBe(true);
    expect(select(more, "[data-field=query]").map((n) => textOf(n))).toEqual(["summarizeErrors=false"]);
  });
});

describe("the key warnings are one text for every Xero card (R5)", () => {
  const leadOf = async (v: OwnerApprovalView): Promise<string[]> => {
    const { dom } = await render(v);
    return select(dom, ".warn").map((w) => authoredText(w).replace(/\s+/g, " ").trim());
  };
  const KEYS: Facts = { unexpectedKeys: "Reference", ambiguousKeys: "Amount" };

  it("the payment, contact and payroll cards write the same lead text for unexpectedKeys and ambiguousKeys", async () => {
    const want = [UNEXPECTED_KEYS_WARNING, AMBIGUOUS_KEYS_WARNING];
    expect(UNEXPECTED_KEYS_WARNING).toBe("The request has keys this page does not show:");
    expect(AMBIGUOUS_KEYS_WARNING).toBe("The request has keys Xero could read more than one way:");
    const payment = await leadOf(xero({ ...XERO_FACTS, ...KEYS }));
    const employee = await leadOf(view(EMPLOYEE[1]!, { employees: 1, ...KEYS }));
    const payRun = await leadOf(view(PAY_RUN[0]!, { payRuns: 1, ...KEYS }));
    const contact = await leadOf(view(CONTACTS[1]!, { ...CONTACT_READY, ...KEYS }));
    expect(kindOf(view(CONTACTS[1]!, { ...CONTACT_READY, ...KEYS }))).toBe("xero-contact-change");
    expect(payment).toEqual(want);
    expect(employee).toEqual(want);
    expect(payRun).toEqual(want);
    expect(contact).toEqual(want);
  });
});
