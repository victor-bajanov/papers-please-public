// SPDX-License-Identifier: BUSL-1.1
/**
 * The hostile corpus in every untrusted slot of the Xero cards (plan
 * 2026-12-03 §3 P-D test 5; the pattern of `approval-page-corpus.test.ts`):
 * payee, invoice number and bank account (inside a valid QSTR) of a payment item, the
 * payment reference, the email invoice's contact and recipients, a contact
 * change's before and after values and email, an employee name, and a pay
 * run's period. Each render is parsed with HTMLRewriter and checked for the
 * I8 allowlist, I7 (no Cc/Cf/Zl/Zp code point; untrusted text only in a
 * marked `bdi` or `.literal`), I12 (one closed Request details with its
 * fixed summary) and I13 (every marked field within its limit). And no
 * payload creates a `.warn`, a `.row`, a `dt` or a `data-kind` the clean
 * seed did not have: untrusted text can never forge a card, fact, warning or
 * row (§5).
 */
import { describe, expect, it } from "vitest";
import type { Display } from "@papers-please/contract";
import { renderApprovalPage } from "../../src/site/pages/approval-page";
import type { OwnerApprovalView } from "../../src/user/create-service";
import { cleanDialogText } from "../../src/util/clean-text";
import { composeHostile, corpusFor, FIELD_LIMITS, GENERATOR_SEEDS } from "../fixtures/hostile-corpus";
import { generic, XERO_PAYMENT_FACTS, XERO_PAYMENT_ITEMS, xeroPayment } from "./approval-views";
import { BRAND_HEADER } from "../../src/site/pages/layout";
import { authoredText, closest, hasClass, parsePage, select, textOf, type PageNode } from "./page-dom";

const CSRF = { begin: "b", approve: "a", decline: "d" };

const ALLOWED_TAGS = new Set([
  "html", "head", "meta", "title", "link", "script", "body", "main", "section", "div", "span", "p", "h1", "h2", "ul", "ol", "li", "dl", "dt", "dd",
  "details", "summary", "bdi", "strong", "time", "button", "a",
]);
const ALLOWED_ATTRS = new Set(["id", "class", "lang", "charset", "name", "content", "rel", "href", "src", "defer", "type", "datetime", "role"]);
const UNSAFE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;
const LAYOUT = /[\t\n\r\f]/g;

type Facts = NonNullable<Display["facts"]>;

function xeroView(capability: string, facts: Facts): OwnerApprovalView {
  return generic({ deployment: "xero", provider: "xero", capability, category: "financial_legal", display: { headline: "Confirm Xero op", requestLine: "POST api.xro/2.0/Thing", facts } });
}

const EMAIL = "xero:xero.accounting.emailInvoice";
const CONTACTS = "xero:xero.accounting.updateOrCreateContacts";
const EMPLOYEE = "xero:xero.payroll.au.updateEmployee";
const PAY_RUN = "xero:xero.payroll.au.createPayRun";

const EMAIL_FACTS: Facts = { invoiceId: "inv-1", invoiceNumber: "INV-0042", total: 100, currency: "AUD", dueDate: "2026-12-31", contact: "Acme", emailTo: "a@acme.example" };
const CONTACT_FACTS: Facts = { contactId: "c-1", name: "Old Co → New Co", bankAccountDetails: "(none) → 062-000 1", emailAddress: "old@x.example → new@x.example" };
const EMPLOYEE_FACTS: Facts = { employeeId: "e-1", employees: 1, name: "Jane Citizen", email: "jane@x.example", fields: "FirstName, LastName" };
const PAY_RUN_FACTS: Facts = { payRuns: 1, status: "DRAFT", period: "2026-12-01 to 2026-12-07", paymentDate: "2026-12-08", calendar: "cal-1" };

/** A payment item whose payee, invoice number or bank account is `t`, written as codemode would quote it (JSON.stringify). */
const payeeItem = (t: string) => `Invoice number "INV-1" · payee ${JSON.stringify(t)} · account "062-000 1" · 10 AUD`;
const invoiceItem = (t: string) => `Invoice number ${JSON.stringify(t)} · payee "Acme" · account "062-000 1" · 10 AUD`;
const accountItem = (t: string) => `Invoice number "INV-1" · payee "Acme" · account ${JSON.stringify(t)} · 10 AUD`;
const items = (first: string) => [first, ...XERO_PAYMENT_ITEMS.slice(1)];

/** Each slot: the view with `t` in it. The clean seed is the same slot with "plain words". */
const SLOTS: Record<string, (t: string) => OwnerApprovalView> = {
  payee: (t) => xeroPayment(XERO_PAYMENT_FACTS, items(payeeItem(t))),
  invoiceNumber: (t) => xeroPayment(XERO_PAYMENT_FACTS, items(invoiceItem(t))),
  // finding S1: the account a payment pays, on its row and in the bankAccounts fact
  bankAccount: (t) => xeroPayment({ ...XERO_PAYMENT_FACTS, bankAccounts: t }, items(accountItem(t))),
  paymentItemRaw: (t) => xeroPayment(XERO_PAYMENT_FACTS, items(t)),
  reference: (t) => xeroPayment({ ...XERO_PAYMENT_FACTS, reference: t, date: t, currency: t }),
  emailContact: (t) => xeroView(EMAIL, { ...EMAIL_FACTS, contact: t, invoiceNumber: t }),
  emailTo: (t) => xeroView(EMAIL, { ...EMAIL_FACTS, emailTo: t }),
  contactBefore: (t) => xeroView(CONTACTS, { ...CONTACT_FACTS, name: `${t} → New Co` }),
  contactAfter: (t) => xeroView(CONTACTS, { ...CONTACT_FACTS, name: `Old Co → ${t}`, bankAccountDetails: `(none) → ${t}` }),
  contactEmail: (t) => xeroView(CONTACTS, { ...CONTACT_FACTS, emailAddress: `old@x.example → ${t}` }),
  employeeName: (t) => xeroView(EMPLOYEE, { ...EMPLOYEE_FACTS, name: t, email: t }),
  payRunPeriod: (t) => xeroView(PAY_RUN, { ...PAY_RUN_FACTS, period: t }),
};

interface Shape {
  kind: string;
  warns: number;
  rows: number;
  dts: number;
}

function shapeOf(main: PageNode, all: PageNode[]): Shape {
  return {
    kind: main.attrs.get("data-kind") ?? "",
    warns: all.filter((n) => hasClass(n, "warn")).length,
    rows: all.filter((n) => hasClass(n, "row")).length,
    dts: all.filter((n) => n.tag === "dt").length,
  };
}

async function check(html: string, raw: string, where: string, baseline: { authored: string; shape: Shape; parsed?: boolean }): Promise<void> {
  // the layout's fixed brand header (the one image I8 allows) opens the body exactly once; the rest is checked without it
  if (!html.includes(`<body>${BRAND_HEADER}`) || html.split(BRAND_HEADER).length !== 2) throw new Error(`${where}: brand header`);
  html = html.replace(BRAND_HEADER, "");
  const dom = await parsePage(html);
  const fail = (msg: string) => {
    throw new Error(`${where}: ${msg}`);
  };
  // I8
  for (const n of dom.all) {
    if (!ALLOWED_TAGS.has(n.tag)) fail(`element <${n.tag}>`);
    for (const k of n.attrs.keys()) if (!ALLOWED_ATTRS.has(k) && !k.startsWith("data-") && !k.startsWith("aria-")) fail(`attribute ${k} on <${n.tag}>`);
  }
  const scripts = select(dom, "script");
  if (scripts.length !== 1 || scripts[0]!.attrs.get("src") !== "/assets/approve.js" || textOf(scripts[0]!) !== "") fail("scripts");
  for (const n of dom.all) for (const v of n.attrs.values()) if (/javascript:|__pwned/i.test(v)) fail(`attribute value ${v.slice(0, 40)}`);
  // I7
  if (UNSAFE.test(textOf(dom.root).replace(LAYOUT, ""))) fail("unsafe code point in text");
  for (const n of select(dom, "[data-field]")) if (n.tag !== "bdi" && !hasClass(n, "literal")) fail(`marker on <${n.tag}>`);
  const main = select(dom, "main")[0]!;
  const cleaned = cleanDialogText(raw).trim();
  if (cleaned.length >= 8 && authoredText(main).includes(cleaned) && !baseline.authored.includes(cleaned)) fail("untrusted text outside an isolate");
  // I12: only Request details, closed, fixed summary
  const details = select(dom, "details");
  if (details.length !== 1 || !hasClass(details[0]!, "more") || details[0]!.attrs.has("open")) fail(`details ${details.length}`);
  if (authoredText(select(details[0]!, "summary")[0]!).trim() !== "Request details") fail("summary");
  // I2
  for (const n of select(dom, ".warn")) if (closest(n, "details")) fail("warning inside details");
  // I13
  for (const n of select(dom, "[data-field]")) {
    const field = n.attrs.get("data-field")!;
    const limit = FIELD_LIMITS[field];
    if (limit === undefined) fail(`unknown marker ${field}`);
    let t = textOf(n);
    if (hasClass(n, "literal") && t.startsWith('"')) {
      try {
        t = JSON.parse(t) as string;
      } catch {
        /* shown as is */
      }
    }
    if (t.length > limit! && !(t.length === limit! + 1 && t.endsWith("…"))) fail(`${field} shows ${t.length} units`);
  }
  // a quoted payee or invoice number always parses: the payment rows are never the literal fallback
  if (baseline.parsed && select(dom, ".what .rows [data-field=item]").length > 0) fail("payment items fell back to literal rows");
  // no forged card, warning, row or fact
  const shape = shapeOf(main, dom.all);
  for (const k of ["kind", "warns", "rows", "dts"] as const) if (shape[k] !== baseline.shape[k]) fail(`${k} ${String(shape[k])}, clean seed ${String(baseline.shape[k])}`);
}

describe("the hostile corpus in every untrusted slot of the Xero cards", () => {
  const texts = [...corpusFor("xeroPayee").map((e) => [e.id, e.text] as const), ...GENERATOR_SEEDS.map((s) => [`seed-${s}`, composeHostile(s, "xeroPayee")] as const)];
  for (const [slot, place] of Object.entries(SLOTS)) {
    it(`slot ${slot}`, async () => {
      const cleanHtml = renderApprovalPage({ tenantName: "acme", record: place("plain words"), csrf: CSRF });
      const cleanDom = await parsePage(cleanHtml);
      const cleanMain = select(cleanDom, "main")[0]!;
      const baseline = { authored: authoredText(cleanMain), shape: shapeOf(cleanMain, cleanDom.all), parsed: slot === "payee" || slot === "invoiceNumber" || slot === "bankAccount" };
      expect(baseline.shape.kind).toMatch(/^xero-/);
      let n = 0;
      for (const [id, t] of texts) {
        await check(renderApprovalPage({ tenantName: "acme", record: place(t), csrf: CSRF }), t, `${slot}/${id}`, baseline);
        n++;
      }
      expect(n).toBeGreaterThan(100);
    });
  }

  it("the check bites: a forged warning, row, dt or card, or a literal-row fallback, fails it (R3)", async () => {
    const v = SLOTS.payee!("plain words");
    const html = renderApprovalPage({ tenantName: "acme", record: v, csrf: CSRF });
    const dom = await parsePage(html);
    const main = select(dom, "main")[0]!;
    const baseline = { authored: authoredText(main), shape: shapeOf(main, dom.all), parsed: true };
    expect(html).toContain('<div class="rows">');
    expect(html).toContain('<dl class="gloss">');
    expect(html).toContain('data-kind="xero-payment"');
    const forgedWarn = html.replace('<section class="block">', '<div class="warn"><strong>forged</strong></div><section class="block">');
    await expect(check(forgedWarn, "x", "control", baseline)).rejects.toThrow(/warns/);
    const forgedRow = html.replace('<div class="rows">', '<div class="rows"><div class="row">forged</div>');
    await expect(check(forgedRow, "x", "control", baseline)).rejects.toThrow(/rows/);
    const forgedDt = html.replace('<dl class="gloss">', '<dl class="gloss"><dt>Forged</dt><dd>x</dd>');
    await expect(check(forgedDt, "x", "control", baseline)).rejects.toThrow(/dts/);
    const swapped = html.replace('data-kind="xero-payment"', 'data-kind="generic"');
    await expect(check(swapped, "x", "control", baseline)).rejects.toThrow(/kind/);
    const unparsable = renderApprovalPage({ tenantName: "acme", record: SLOTS.paymentItemRaw!("payee Acme"), csrf: CSRF });
    await expect(check(unparsable, "x", "control", baseline)).rejects.toThrow(/fell back to literal rows/);
  });
});
