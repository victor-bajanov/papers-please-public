// SPDX-License-Identifier: BUSL-1.1
/**
 * The Xero email invoice card (plan 2026-12-03 §2.5, §2.6, card P-E): when it
 * is ready, its gloss rows and their order, the total with its currency, the
 * three warnings keyed on fact labels only, and untrusted values kept inside
 * a `bdi` or `.literal` with their `data-field` marker.
 */
import { describe, expect, it } from "vitest";
import { LIMITS, type Display } from "@papers-please/contract";
import { formatTotal, visiblyBlank } from "../../src/site/pages/approval-blocks";
import {
  CONTACT_NOT_READ,
  EMAIL_INVOICE_CAPABILITY,
  EMAIL_INVOICE_PROMOTED,
  emailInvoiceReady,
  emailInvoiceWhat,
  INVOICE_NOT_READ,
  NO_EMAIL_ADDRESS,
} from "../../src/site/pages/xero-email-card";
import type { OwnerApprovalView } from "../../src/user/create-service";
import { cleanDialogText } from "../../src/util/clean-text";
import { composeHostile, corpusFor, FIELD_LIMITS, GENERATOR_SEEDS, HOSTILE_CORPUS } from "../fixtures/hostile-corpus";
import { generic } from "./approval-views";
import { authoredText, closest, hasClass, parsePage, select, textOf, type PageDom, type PageNode } from "./page-dom";

const INVOICE_ID = "8f3c2a1e-4b5d-4e6f-9a0b-1c2d3e4f5a6b";

const FULL: Display["facts"] = {
  invoiceId: INVOICE_ID,
  invoiceNumber: "INV-0042",
  total: 1250.5,
  currency: "AUD",
  dueDate: "2026-12-17",
  contact: "Acme Hosting Pty Ltd",
  emailTo: "accounts@acme-hosting.example, billing@acme-hosting.example",
};

function view(facts: Display["facts"]): OwnerApprovalView {
  return generic({
    deployment: "xero",
    provider: "xero",
    capability: EMAIL_INVOICE_CAPABILITY,
    category: "external_data_flow",
    targetKind: "organisation",
    targetValue: "Bajanov Advisory",
    display: {
      headline: "Confirm Xero email invoice (xero.accounting.emailInvoice)",
      requestLine: `POST api.xro/2.0/Invoices/${INVOICE_ID}/Email`,
      facts,
    },
  });
}

async function render(facts: Display["facts"]): Promise<{ dom: PageDom; main: PageNode }> {
  const dom = await parsePage(`<main>${emailInvoiceWhat(view(facts))}</main>`);
  return { dom, main: select(dom, "main")[0]! };
}

/** The gloss as [label, dd] pairs. */
function gloss(dom: PageDom): [string, PageNode][] {
  const dls = select(dom, "section.what dl.gloss");
  expect(dls).toHaveLength(1);
  const kids = dls[0]!.children.filter((c): c is PageNode => typeof c !== "string");
  const out: [string, PageNode][] = [];
  for (let i = 0; i < kids.length; i += 2) {
    expect(kids[i]!.tag).toBe("dt");
    expect(kids[i + 1]!.tag).toBe("dd");
    out.push([textOf(kids[i]!), kids[i + 1]!]);
  }
  return out;
}

const warnings = (dom: PageDom): string[] => select(dom, ".warn").map((n) => textOf(n));

describe("emailInvoiceReady (test 1)", () => {
  const d = (facts: Display["facts"]): Display => ({ headline: "h", facts });

  it("is false for invoiceId alone, true with invoiceNumber, true with invoiceNotRead", () => {
    expect(emailInvoiceReady(d({ invoiceId: INVOICE_ID }))).toBe(false);
    expect(emailInvoiceReady(d({ invoiceId: INVOICE_ID, invoiceNumber: "INV-1" }))).toBe(true);
    expect(emailInvoiceReady(d({ invoiceId: INVOICE_ID, invoiceNotRead: "not read" }))).toBe(true);
  });

  it("needs invoiceId to be a string and invoiceNumber to be a string", () => {
    expect(emailInvoiceReady(d({ invoiceNumber: "INV-1" }))).toBe(false);
    expect(emailInvoiceReady(d({ invoiceId: 7, invoiceNumber: "INV-1" }))).toBe(false);
    expect(emailInvoiceReady(d({ invoiceId: INVOICE_ID, invoiceNumber: 42 }))).toBe(false);
    expect(emailInvoiceReady({ headline: "h" } as Display)).toBe(false);
  });

  it("names the capability and promotes the card's own facts", () => {
    expect(EMAIL_INVOICE_CAPABILITY).toBe("xero:xero.accounting.emailInvoice");
    expect([...EMAIL_INVOICE_PROMOTED].sort()).toEqual(
      ["contact", "contactNotRead", "currency", "dueDate", "emailTo", "invoiceId", "invoiceNotRead", "invoiceNumber", "noEmailAddress", "total"].sort(),
    );
  });
});

describe("emailInvoiceWhat layout (test 2)", () => {
  it("is one section.what.block labelled Invoice email with the rows in the plan order", async () => {
    const { dom } = await render(FULL);
    expect(select(dom, "section.what")).toHaveLength(1);
    expect(hasClass(select(dom, "section.what")[0]!, "block")).toBe(true);
    expect(select(dom, "section.what h2.block-label").map(textOf)).toEqual(["Invoice email"]);
    expect(gloss(dom).map(([l]) => l)).toEqual(["Invoice", "Total", "Due", "Contact", "Sent to", "Invoice id"]);
    expect(warnings(dom)).toEqual([]);
  });

  it("puts every value in a bdi or .literal marked fact-value; Contact in a bdi, the rest literal", async () => {
    const { dom } = await render(FULL);
    const rows = Object.fromEntries(gloss(dom));
    const marked = (dd: PageNode) => select(dd, "[data-field=fact-value]");
    expect(marked(rows.Invoice!).map((n) => [n.tag === "bdi" || hasClass(n, "literal"), textOf(n)])).toEqual([[true, "INV-0042"]]);
    expect(hasClass(marked(rows.Invoice!)[0]!, "literal")).toBe(true);
    expect(marked(rows.Contact!)[0]!.tag).toBe("bdi");
    expect(textOf(marked(rows.Contact!)[0]!)).toBe("Acme Hosting Pty Ltd");
    expect(hasClass(marked(rows["Sent to"]!)[0]!, "literal")).toBe(true);
    expect(textOf(marked(rows["Sent to"]!)[0]!)).toBe("accounts@acme-hosting.example, billing@acme-hosting.example");
    expect(hasClass(marked(rows["Invoice id"]!)[0]!, "literal")).toBe(true);
    expect(textOf(marked(rows["Invoice id"]!)[0]!)).toBe(INVOICE_ID);
    expect(textOf(marked(rows.Due!)[0]!)).toBe("2026-12-17");
    for (const n of select(dom, "[data-field]")) expect(n.tag === "bdi" || hasClass(n, "literal")).toBe(true);
  });

  it("omits the rows whose facts are absent (an unread invoice shows only its id)", async () => {
    const { dom } = await render({ invoiceId: INVOICE_ID, invoiceNotRead: "Xero answered HTTP 404" });
    expect(gloss(dom).map(([l]) => l)).toEqual(["Invoice id"]);
  });

  it("uses only existing classes", async () => {
    const { dom } = await render({ ...FULL, total: "lots", noEmailAddress: true, contactNotRead: "not read", invoiceNotRead: "not read", contact: " " });
    const known = new Set(["what", "block", "block-label", "money", "gloss", "rows", "row", "sub", "warn", "literal", "placeholder", "muted"]);
    for (const n of dom.all) for (const c of (n.attrs.get("class") ?? "").split(/\s+/).filter(Boolean)) expect(known.has(c), c).toBe(true);
  });
});

describe("the total (test 3)", () => {
  it("is formatTotal plus the currency literal", async () => {
    const { dom } = await render(FULL);
    const dd = Object.fromEntries(gloss(dom)).Total!;
    expect(textOf(dd)).toBe(`${formatTotal(1250.5)} AUD`);
    const cur = select(dd, "[data-field=fact-value]");
    expect(cur).toHaveLength(1);
    expect(hasClass(cur[0]!, "literal")).toBe(true);
    expect(textOf(cur[0]!)).toBe("AUD");
  });

  it("is formatTotal alone without a currency", async () => {
    const { currency: _c, ...facts } = FULL as Record<string, string | number | boolean>;
    const { dom } = await render(facts);
    expect(textOf(Object.fromEntries(gloss(dom)).Total!)).toBe("1,250.50");
  });

  it("a string total renders 'not stated' and the literal", async () => {
    const { dom } = await render({ ...FULL, total: "1,250.50" });
    const dd = Object.fromEntries(gloss(dom)).Total!;
    expect(authoredText(dd)).toContain("not stated");
    const lit = select(dd, ".literal[data-field=fact-value]");
    expect(lit.map(textOf)).toContain('"1,250.50"');
  });

  it("a currency without a total still shows: 'not stated' then the currency literal (R1)", async () => {
    const { total: _t, ...facts } = FULL as Record<string, string | number | boolean>;
    const { dom } = await render(facts);
    const dd = Object.fromEntries(gloss(dom)).Total!;
    expect(dd).toBeDefined();
    expect(textOf(dd)).toBe("not stated AUD");
    const marked = select(dd, "[data-field=fact-value]");
    expect(marked).toHaveLength(1);
    expect(hasClass(marked[0]!, "literal")).toBe(true);
    expect(textOf(marked[0]!)).toBe("AUD");
  });

  it("neither total nor currency: no Total row", async () => {
    const { total: _t, currency: _c, ...facts } = FULL as Record<string, string | number | boolean>;
    const { dom } = await render(facts);
    expect(gloss(dom).map(([l]) => l)).not.toContain("Total");
  });
});

describe("no recipients and no warning (code review A4)", () => {
  it("{invoiceId, invoiceNumber} alone shows a Sent to row reading the muted 'not stated'", async () => {
    const { dom } = await render({ invoiceId: INVOICE_ID, invoiceNumber: "INV-0042" });
    expect(gloss(dom).map(([l]) => l)).toEqual(["Invoice", "Sent to", "Invoice id"]);
    const dd = Object.fromEntries(gloss(dom))["Sent to"]!;
    expect(select(dd, ".muted").map(textOf)).toEqual(["not stated"]);
    expect(select(dd, "[data-field]")).toHaveLength(0);
    expect(textOf(dd)).toBe("not stated");
  });

  for (const k of ["invoiceNotRead", "contactNotRead", "noEmailAddress"] as const) {
    it(`${k} present: no 'not stated' Sent to row`, async () => {
      const { dom } = await render({ invoiceId: INVOICE_ID, invoiceNumber: "INV-0042", [k]: k === "noEmailAddress" ? true : "not read" });
      expect(gloss(dom).map(([l]) => l)).not.toContain("Sent to");
    });
  }
});

describe("a maximal codemode emailTo (R4)", () => {
  it("shows whole: the page adds no cut", async () => {
    // coupled to codemode's ADDRESS_MAX (56, packages/providers/xero/src/email-invoice.ts): three cut addresses plus " (+999)" = 182 units, under the 200 fact-value limit
    const emailTo = ["a", "b", "c"].map((x) => x.repeat(56) + "…").join(", ") + " (+999)";
    expect(emailTo.length).toBe(182);
    const { dom } = await render({ ...FULL, emailTo });
    const shown = textOf(select(Object.fromEntries(gloss(dom))["Sent to"]!, "[data-field=fact-value]")[0]!);
    expect(shown).toBe(emailTo);
    expect(shown.endsWith("(+999)")).toBe(true);
    expect(shown.split("…").length - 1).toBe(3);
  });
});

describe("the warnings (test 4)", () => {
  it("pins the fixed sentences", () => {
    expect(INVOICE_NOT_READ).toEqual({ before: "This invoice could not be read from Xero (", after: "): its number, total and recipients are not shown." });
    expect(CONTACT_NOT_READ).toEqual({ before: "The contact's email addresses could not be read from Xero (", after: ")." });
    expect(NO_EMAIL_ADDRESS).toBe("Xero has no email address for this contact.");
  });

  const cases: [string, Display["facts"], string][] = [
    ["invoiceNotRead", { invoiceId: INVOICE_ID, invoiceNotRead: "Xero answered HTTP 404" }, "This invoice could not be read from Xero (Xero answered HTTP 404): its number, total and recipients are not shown."],
    ["contactNotRead", { ...FULL, emailTo: undefined as never, contactNotRead: "the answer could not be read" }, "The contact's email addresses could not be read from Xero (the answer could not be read)."],
    ["noEmailAddress", { ...FULL, emailTo: undefined as never, noEmailAddress: true }, "Xero has no email address for this contact."],
  ];

  for (const [key, facts, sentence] of cases) {
    it(`${key} gives exactly its own .warn, after the what-block and outside any details`, async () => {
      const clean = Object.fromEntries(Object.entries(facts!).filter(([, v]) => v !== undefined));
      const { dom } = await render(clean);
      expect(warnings(dom)).toEqual([sentence]);
      const w = select(dom, ".warn")[0]!;
      expect(closest(w, "details")).toBeNull();
      expect(closest(w, "section")).toBeNull();
    });
  }

  it("a warning's value is isolated and marked", async () => {
    const { dom } = await render({ invoiceId: INVOICE_ID, invoiceNotRead: "Xero answered HTTP 404" });
    const v = select(dom, ".warn [data-field=fact-value]");
    expect(v).toHaveLength(1);
    expect(v[0]!.tag === "bdi" || hasClass(v[0]!, "literal")).toBe(true);
    expect(authoredText(select(dom, ".warn")[0]!)).not.toContain("HTTP 404");
  });

  for (const [id, value] of [
    ["the warning sentence", NO_EMAIL_ADDRESS],
    ["a corpus string", corpusFor("factValue").find((e) => e.tags.includes("fake-verified"))!.text],
  ] as const) {
    it(`noEmailAddress with a value other than true (${id}): one .warn, the value in a marked bdi, the fixed sentence page-authored (R2)`, async () => {
      const { dom } = await render({ ...FULL, emailTo: undefined as never, noEmailAddress: value });
      const ws = select(dom, ".warn");
      expect(ws).toHaveLength(1);
      const marked = select(ws[0]!, "[data-field=fact-value]");
      expect(marked).toHaveLength(1);
      expect(marked[0]!.tag).toBe("bdi");
      expect(textOf(marked[0]!)).toBe(cleanDialogText(value));
      expect(authoredText(ws[0]!).trim()).toBe(NO_EMAIL_ADDRESS);
    });
  }

  it("no warning fact, no warning", async () => {
    const { dom } = await render(FULL);
    expect(select(dom, ".warn")).toHaveLength(0);
  });

  it("all three together give the three sentences in order", async () => {
    const { dom } = await render({ invoiceId: INVOICE_ID, invoiceNotRead: "not read", contactNotRead: "not read", noEmailAddress: true });
    expect(warnings(dom)).toEqual([
      "This invoice could not be read from Xero (not read): its number, total and recipients are not shown.",
      "The contact's email addresses could not be read from Xero (not read).",
      "Xero has no email address for this contact.",
    ]);
  });
});

describe("hostile values (test 5)", () => {
  const ALLOWED_TAGS = new Set(["main", "section", "div", "span", "p", "h2", "dl", "dt", "dd", "bdi", "strong"]);
  const UNSAFE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;
  const LAYOUT = /[\t\n\r\f]/g;

  it("contact, emailTo and invoiceNumber render only inside a bdi or .literal, with no markup", async () => {
    const baseline = authoredText((await render({ ...FULL, contact: "plain words", emailTo: "plain words", invoiceNumber: "plain words" })).main);
    const texts = [...corpusFor("factValue").map((e) => [e.id, e.text] as const), ...GENERATOR_SEEDS.map((s) => [`seed-${s}`, composeHostile(s, "factValue")] as const)];
    let n = 0;
    const WARN_SLOTS = new Set(["invoiceNotRead", "contactNotRead", "noEmailAddress"]);
    for (const slot of ["contact", "emailTo", "invoiceNumber", "invoiceNotRead", "contactNotRead", "noEmailAddress"] as const) {
      // R3: the structure a plain value gives; a hostile value may not add or remove a section, row, marker or warning
      const base = (await render({ ...FULL, [slot]: "plain words" })).dom;
      const shape = (d: PageDom) => ({
        sections: select(d, "section").length,
        dts: select(d, "dt").length,
        // a visibly blank value is the unmarked (empty) placeholder in place of its marked isolate
        slots: select(d, "[data-field]").length + select(d, ".placeholder").length,
        warns: select(d, ".warn").length,
      });
      const want = shape(base);
      expect(want.sections, slot).toBe(1);
      expect(want.warns, slot).toBe(WARN_SLOTS.has(slot) ? 1 : 0);
      for (const [id, t] of texts) {
        const where = `${slot}/${id}`;
        const html = emailInvoiceWhat(view({ ...FULL, [slot]: t }));
        const { dom, main } = await render({ ...FULL, [slot]: t });
        expect(shape(dom), `${where} structure`).toEqual(want);
        for (const node of dom.all) {
          expect(ALLOWED_TAGS.has(node.tag), `${where} <${node.tag}>`).toBe(true);
          for (const k of node.attrs.keys()) expect(k === "class" || k === "data-field", `${where} attr ${k}`).toBe(true);
        }
        expect(/<(?:script|img|svg|iframe|style|form|base|meta|template|noscript|textarea|object|embed)[\s>/]/i.test(html), `${where} payload markup`).toBe(false);
        for (const node of dom.all) for (const v of node.attrs.values()) expect(/javascript:|__pwned/i.test(v), where).toBe(false);
        expect(UNSAFE.test(textOf(main).replace(LAYOUT, "")), `${where} unsafe code point`).toBe(false);
        for (const m of select(dom, "[data-field]")) {
          expect(m.tag === "bdi" || hasClass(m, "literal"), where).toBe(true);
          let shown = textOf(m);
          if (shown.startsWith('"')) {
            try {
              shown = JSON.parse(shown) as string;
            } catch {
              /* as is */
            }
          }
          const limit = FIELD_LIMITS[m.attrs.get("data-field")!]!;
          expect(shown.length <= limit || (shown.length === limit + 1 && shown.endsWith("…")), `${where} length ${shown.length}`).toBe(true);
        }
        const cleaned = cleanDialogText(t).trim();
        if (cleaned.length >= 8 && !baseline.includes(cleaned)) expect(authoredText(main).includes(cleaned), `${where} outside an isolate`).toBe(false);
        n++;
      }
    }
    expect(n).toBeGreaterThan(100);
  });
});

describe("text that copies a warning (test 6)", () => {
  it("a contact named like the no-address warning produces no .warn", async () => {
    const { dom } = await render({ ...FULL, contact: NO_EMAIL_ADDRESS });
    expect(select(dom, ".warn")).toHaveLength(0);
    const c = select(dom, "bdi[data-field=fact-value]").find((n) => textOf(n) === NO_EMAIL_ADDRESS);
    expect(c).toBeDefined();
  });

  it("an invoice number or emailTo naming a warning fact produces no .warn", async () => {
    const { dom } = await render({ ...FULL, invoiceNumber: "invoiceNotRead", emailTo: "noEmailAddress: true" });
    expect(select(dom, ".warn")).toHaveLength(0);
  });
});

describe("visibly blank values (test 7)", () => {
  const blanks = [...HOSTILE_CORPUS.filter((e) => visiblyBlank(e.text)).map((e) => e.text), "", " ", "​⁠", "ㅤ"];

  it("contact, emailTo, invoiceNumber, dueDate, currency, total and invoiceId show (empty)", async () => {
    expect(blanks.length).toBeGreaterThan(4);
    for (const t of blanks) {
      for (const k of ["contact", "emailTo", "invoiceNumber", "dueDate", "invoiceId"] as const) {
        const { dom } = await render({ ...FULL, [k]: t });
        const label = { contact: "Contact", emailTo: "Sent to", invoiceNumber: "Invoice", dueDate: "Due", invoiceId: "Invoice id" }[k];
        const dd = Object.fromEntries(gloss(dom))[label]!;
        expect(select(dd, ".placeholder").map(textOf), `${k}/${JSON.stringify(t)}`).toEqual(["(empty)"]);
      }
      const cur = Object.fromEntries(gloss((await render({ ...FULL, currency: t })).dom)).Total!;
      expect(select(cur, ".placeholder").map(textOf)).toEqual(["(empty)"]);
      const tot = Object.fromEntries(gloss((await render({ ...FULL, total: t })).dom)).Total!;
      expect(select(tot, ".placeholder").map(textOf)).toEqual(["(empty)"]);
    }
  });

  it("a blank warning value shows (empty) inside the warning", async () => {
    const { dom } = await render({ invoiceId: INVOICE_ID, invoiceNotRead: "​" });
    expect(warnings(dom)).toEqual(["This invoice could not be read from Xero ((empty)): its number, total and recipients are not shown."]);
    expect(select(dom, ".warn .placeholder")).toHaveLength(1);
  });
});

it("cuts long values at the fact-value limit", async () => {
  const long = "x".repeat(LIMITS.display.factValue + 50);
  const { dom } = await render({ ...FULL, contact: long });
  const c = select(dom, "bdi[data-field=fact-value]").find((n) => textOf(n).startsWith("xxx"))!;
  expect(textOf(c)).toBe("x".repeat(LIMITS.display.factValue) + "…");
});
