// SPDX-License-Identifier: BUSL-1.1
/**
 * The Xero contact change card (plan 2026-12-03 §2.5, §2.6 "Contact change",
 * card P-C): `splitChange`, the gloss rows in fact order with page-authored
 * arrows, the two warnings keyed on fact labels only, `ready`, and hostile
 * text kept inside its isolates. Fact shapes are the ones codemode's
 * `inspectContactWrite` / `inspectStoredContact` produce
 * (codemode:packages/providers/xero/src/__tests__/contact-edits.test.ts,
 * surface-review-contacts.test.ts).
 */
import { describe, expect, it } from "vitest";
import type { Display } from "@papers-please/contract";
import {
  BANK_DETAILS_WARNING,
  CUT_NOTE,
  CONTACT_CHANGE_CAPABILITIES,
  CONTACT_CHANGE_PROMOTED,
  contactChangeReady,
  contactChangeWhat,
  EMAIL_ADDRESSES_WARNING,
  splitChange,
  UNSPLIT_NOTE,
} from "../../src/site/pages/xero-contact-card";
import { AMBIGUOUS_KEYS_WARNING, UNEXPECTED_KEYS_WARNING } from "../../src/site/pages/approval-blocks";
import type { OwnerApprovalView } from "../../src/user/create-service";
import { cleanDialogText } from "../../src/util/clean-text";
import { composeHostile, corpusFor, FIELD_LIMITS, GENERATOR_SEEDS } from "../fixtures/hostile-corpus";
import { generic } from "./approval-views";
import { authoredText, hasClass, parsePage, select, textOf, type PageDom, type PageNode } from "./page-dom";

const SUPPLIER_ID = "c0ffee00-1111-4222-8333-000000000001";
const POST = "xero:xero.accounting.createContacts";
const UPSERT = "xero:xero.accounting.updateOrCreateContacts";

function contact(facts: Display["facts"], capability = POST): OwnerApprovalView {
  return generic({
    deployment: "xero",
    provider: "xero",
    capability,
    category: "financial_legal",
    display: { headline: `Confirm Xero contact change (${capability.slice(5)})`, requestLine: "POST api.xro/2.0/Contacts", facts },
  });
}

async function render(facts: Display["facts"]): Promise<{ dom: PageDom; main: PageNode; html: string }> {
  const html = `<main>${contactChangeWhat(contact(facts))}</main>`;
  const dom = await parsePage(html);
  return { dom, main: select(dom, "main")[0]!, html };
}

/** The gloss as [label, dd node] pairs, in order. */
function gloss(dom: PageDom): [string, PageNode][] {
  const dl = select(dom, ".what dl.gloss");
  expect(dl).toHaveLength(1);
  const kids = dl[0]!.children.filter((c): c is PageNode => typeof c !== "string");
  kids.forEach((k, i) => expect(k.tag).toBe(i % 2 === 0 ? "dt" : "dd"));
  const out: [string, PageNode][] = [];
  for (let i = 0; i < kids.length; i += 2) out.push([textOf(kids[i]!), kids[i + 1]!]);
  return out;
}

/** The quoted literals of a dd, JSON-decoded. */
function quoted(dd: PageNode): string[] {
  return select(dd, ".literal").filter((n) => !hasClass(n, "placeholder")).map((n) => JSON.parse(textOf(n)) as string);
}

const warns = (dom: PageDom): string[] => select(dom, ".warn").map(textOf);

// The bank repoint after the stored read (contact-edits.test.ts "the bank repoint").
/** R3: page-authored arrows a change-key row must carry: 1 for a change or unread row, 0 for plain, whole or cut. */
function arrowsFor(v: unknown): number {
  if (typeof v !== "string" || v.endsWith("…")) return 0;
  const k = splitChange(v).kind;
  return k === "change" || k === "unread" ? 1 : 0;
}

const CHANGE_KEYS = new Set(["name", "bankAccountDetails", "batchPayments", "emailAddress", "contactStatus", "taxNumber", "contactPersons", "xeroNetworkKey"]);

/** R3: each change-key row's authored arrow count matches its kind (rows follow the facts' order after Contact). */
function expectArrows(dom: PageDom, facts: Display["facts"], where = ""): void {
  const values = Object.entries(facts ?? {}).filter(([k]) => CHANGE_KEYS.has(k)).map(([, v]) => v);
  const rows = gloss(dom).slice(1);
  expect(rows.length, where).toBe(values.length);
  rows.forEach(([label, dd], i) => expect([...authoredText(dd)].filter((c) => c === "→").length, `${where} ${label}`).toBe(arrowsFor(values[i])));
}

const BANK_REPOINT: Display["facts"] = {
  contactId: SUPPLIER_ID,
  name: "Acme Supplies",
  bankAccountDetails: "062-000 1111 → 062-000 13371337",
  batchPayments: "BankAccountNumber=062-000 1111, BankAccountName=Acme Supplies → BankAccountNumber=062-000 13371337, BankAccountName=Acme Supplies",
};

describe("splitChange (plan 2.6)", () => {
  it("splits a stored before and after", () => {
    expect(splitChange("(none) → a@b.co")).toEqual({ kind: "change", before: "(none)", after: "a@b.co" });
    expect(splitChange("ACTIVE → ARCHIVED")).toEqual({ kind: "change", before: "ACTIVE", after: "ARCHIVED" });
  });

  it("an unread before: an arrow-first value is the unread form", () => {
    expect(splitChange("→ x")).toEqual({ kind: "unread", after: "x" });
    expect(splitChange("→ (cleared)")).toEqual({ kind: "unread", after: "(cleared)" });
  });

  it("three or more parts is whole", () => {
    expect(splitChange("a → b → c")).toEqual({ kind: "whole", value: "a → b → c" });
  });

  it("no arrow is no change", () => {
    expect(splitChange("plain")).toEqual({ kind: "plain", value: "plain" });
    expect(splitChange("")).toEqual({ kind: "plain", value: "" });
  });

  it("an arrow inside an old value gives whole, so it cannot pose as a different before", () => {
    // stored name "Acme → Evil", new name "Acme"
    expect(splitChange("Acme → Evil → Acme")).toEqual({ kind: "whole", value: "Acme → Evil → Acme" });
    // stored email with an arrow in it
    expect(splitChange("a@x.example → b@x.example → c@x.example")).toMatchObject({ kind: "whole" });
  });

  it("R2: an unread form whose rest holds another arrow is whole", () => {
    expect(splitChange("→ a → b")).toEqual({ kind: "whole", value: "→ a → b" });
  });

  it("R4: an arrow abutting the separator only shifts an arrow character into after", () => {
    expect(splitChange("A → → B")).toEqual({ kind: "change", before: "A", after: "→ B" });
  });
});

describe("rows in the shape inspectStoredContact produces", () => {
  it("the bank repoint: Contact first, then one row per change key in order; before and after quoted, arrow page-authored", async () => {
    const { dom, main } = await render(BANK_REPOINT);
    expect(select(dom, ".what.block .block-label").map(textOf)).toEqual(["Contact change"]);
    const rows = gloss(dom);
    expect(rows.map(([l]) => l)).toEqual(["Contact", "Name", "Bank details", "Batch payment details"]);
    const [, idDd] = rows[0]!;
    expect(select(idDd, ".literal[data-field=fact-value]").map(textOf).join("")).toContain(SUPPLIER_ID);
    expect(quoted(rows[1]![1])).toEqual(["Acme Supplies"]);
    expect(quoted(rows[2]![1])).toEqual(["062-000 1111", "062-000 13371337"]);
    expect(quoted(rows[3]![1])).toEqual([
      "BankAccountNumber=062-000 1111, BankAccountName=Acme Supplies",
      "BankAccountNumber=062-000 13371337, BankAccountName=Acme Supplies",
    ]);
    expectArrows(dom, BANK_REPOINT);
    // the arrow is the page's, outside every literal
    for (const [, dd] of rows.slice(2)) expect(authoredText(dd)).toContain("→");
    expect(authoredText(rows[1]![1])).not.toContain("→");
    // every value is marked
    for (const n of select(main, "[data-field]")) {
      expect(n.attrs.get("data-field")).toBe("fact-value");
      expect(n.tag === "bdi" || hasClass(n, "literal")).toBe(true);
    }
  });

  it("every change key gets its label, in the order the facts arrive", async () => {
    const facts: Display["facts"] = {
      contactId: SUPPLIER_ID,
      name: "Acme Supplies → Acme Supplies Pty Ltd",
      bankAccountDetails: "062-000 1111 → 062-000 13371337",
      batchPayments: "(none) → BankAccountNumber=062-000 13371337",
      emailAddress: "accounts@acme.example → accounts@attacker.example",
      contactStatus: "ACTIVE → ARCHIVED",
      taxNumber: "(none) → 12 345 678 901",
      contactPersons: "(none) → a@attacker.example (in emails)",
      xeroNetworkKey: "(none) → attacker-network-key",
    };
    const { dom } = await render(facts);
    expectArrows(dom, facts);
    const rows = gloss(dom);
    expect(rows.map(([l]) => l)).toEqual(["Contact", "Name", "Bank details", "Batch payment details", "Email", "Status", "Tax number", "Contact persons", "Xero Network key"]);
    expect(quoted(rows[1]![1])).toEqual(["Acme Supplies", "Acme Supplies Pty Ltd"]);
    expect(quoted(rows[4]![1])).toEqual(["accounts@acme.example", "accounts@attacker.example"]);
    expect(quoted(rows[5]![1])).toEqual(["ACTIVE", "ARCHIVED"]);
    expect(quoted(rows[8]![1])).toEqual(["(none)", "attacker-network-key"]);
  });

  it("the fact order decides the row order, not a fixed list", async () => {
    const { dom } = await render({ contactId: SUPPLIER_ID, xeroNetworkKey: "(none) → k", name: "Acme", emailAddress: "a → b" });
    expect(gloss(dom).map(([l]) => l)).toEqual(["Contact", "Xero Network key", "Name", "Email"]);
  });

  it("the unread form: before is the muted 'not read', after is quoted; a blank unread name is (empty)", async () => {
    const { dom } = await render({
      contactId: SUPPLIER_ID,
      name: "",
      bankAccountDetails: "→ 062-000 13371337",
      batchPayments: "→ BankAccountNumber=062-000 13371337, BankAccountName=Acme Supplies",
    });
    const rows = gloss(dom);
    expect(select(rows[1]![1], ".placeholder").map(textOf)).toEqual(["(empty)"]);
    for (const [, dd] of rows.slice(2)) {
      expect(select(dd, ".muted").map(textOf)).toEqual(["not read"]);
      expect(authoredText(dd)).toContain("→");
    }
    expect(quoted(rows[2]![1])).toEqual(["062-000 13371337"]);
  });

  it("a new contact by number: contactId 'number SUP-7', name '(new contact)' plain", async () => {
    const { dom } = await render({ contactId: "number SUP-7", name: "(new contact)", emailAddress: "(none) → a@attacker.example" });
    const rows = gloss(dom);
    expect(textOf(rows[0]![1])).toContain("number SUP-7");
    expect(quoted(rows[1]![1])).toEqual(["(new contact)"]);
    expect(quoted(rows[2]![1])).toEqual(["(none)", "a@attacker.example"]);
  });

  it("a value that cannot be split shows whole with the muted note", async () => {
    const { dom } = await render({ contactId: SUPPLIER_ID, name: "Acme → Evil → Acme", emailAddress: "x → y → z" });
    const rows = gloss(dom);
    for (const [, dd] of rows.slice(1)) {
      expect(select(dd, ".muted").map(textOf)).toEqual([UNSPLIT_NOTE]);
      expect(authoredText(dd)).not.toContain("→");
    }
    expect(quoted(rows[1]![1])).toEqual(["Acme → Evil → Acme"]);
  });

  it("a change key with no arrow is shown whole with the note (only name may be unchanged)", async () => {
    const { dom } = await render({ contactId: SUPPLIER_ID, name: "Acme", emailAddress: "accounts@acme.example" });
    const rows = gloss(dom);
    expect(select(rows[1]![1], ".muted")).toHaveLength(0);
    expect(select(rows[2]![1], ".muted").map(textOf)).toEqual([UNSPLIT_NOTE]);
    expect(quoted(rows[2]![1])).toEqual(["accounts@acme.example"]);
  });

  it("R1: a cut value is never unchanged and never a change pair: whole plus the cut note", async () => {
    expect(CUT_NOTE).toBe("(shortened: it may hide a change)");
    const emoji = "😀".repeat(99) + "…";
    const bank = "1111 → " + "𝟏".repeat(96) + "…";
    const facts: Display["facts"] = { contactId: SUPPLIER_ID, name: emoji, bankAccountDetails: bank };
    const { dom } = await render(facts);
    const rows = gloss(dom);
    expect(quoted(rows[1]![1])).toEqual([emoji]);
    expect(select(rows[1]![1], ".muted").map(textOf)).toEqual([CUT_NOTE]);
    expect(quoted(rows[2]![1])).toEqual([bank]);
    expect(select(rows[2]![1], ".muted").map(textOf)).toEqual([CUT_NOTE]);
    expectArrows(dom, facts);
    // (c) a short value ending in the cut mark over-reports, on purpose
    const short = (await render({ contactId: SUPPLIER_ID, name: "Acme…" })).dom;
    expect(quoted(gloss(short)[1]![1])).toEqual(["Acme…"]);
    expect(select(gloss(short)[1]![1], ".muted").map(textOf)).toEqual([CUT_NOTE]);
    // (d) an uncut unchanged name stays plain
    const plain = (await render({ contactId: SUPPLIER_ID, name: "Acme" })).dom;
    expect(select(gloss(plain)[1]![1], ".muted")).toHaveLength(0);
  });

  it("R2: an unread value whose rest holds an arrow shows whole with the unsplit note, no 'not read'", async () => {
    const facts: Display["facts"] = { contactId: SUPPLIER_ID, name: "→ Acme → X" };
    const { dom } = await render(facts);
    const dd = gloss(dom)[1]![1];
    expect(quoted(dd)).toEqual(["→ Acme → X"]);
    expect(select(dd, ".muted").map(textOf)).toEqual([UNSPLIT_NOTE]);
    expectArrows(dom, facts);
  });

  it("a number or boolean value is shown bare, whole", async () => {
    const { dom } = await render({ contactId: SUPPLIER_ID, name: "Acme", taxNumber: 42, contactStatus: true });
    const rows = gloss(dom);
    expect(textOf(rows[2]![1])).toContain("42");
    expect(textOf(rows[3]![1])).toContain("true");
  });

  it("facts that are not change keys are not rows (they go to Request details)", async () => {
    const { dom } = await render({ contactId: SUPPLIER_ID, name: "Acme", other: "x → y" });
    expect(gloss(dom).map(([l]) => l)).toEqual(["Contact", "Name"]);
    expect(CONTACT_CHANGE_PROMOTED.has("other")).toBe(false);
    for (const k of ["contactId", "name", "bankAccountDetails", "batchPayments", "emailAddress", "contactStatus", "taxNumber", "contactPersons", "xeroNetworkKey"]) {
      expect(CONTACT_CHANGE_PROMOTED.has(k)).toBe(true);
    }
  });

  it("a visibly blank before or after part shows (empty)", async () => {
    const { dom } = await render({ contactId: SUPPLIER_ID, name: "Acme", emailAddress: "​ → b@x.example" });
    const dd = gloss(dom)[2]![1];
    expect(select(dd, ".placeholder").map(textOf)).toEqual(["(empty)"]);
    expect(quoted(dd)).toEqual(["b@x.example"]);
  });

  it("a blank contactId shows (empty)", async () => {
    const { dom } = await render({ contactId: " ", name: "Acme", emailAddress: "a → b" });
    expect(select(gloss(dom)[0]![1], ".placeholder").map(textOf)).toEqual(["(empty)"]);
  });
});

describe("warnings (plan 2.6), keyed on fact labels only", () => {
  it("fixed texts", () => {
    expect(BANK_DETAILS_WARNING).toBe("This changes the bank details Xero pays this contact with.");
    expect(EMAIL_ADDRESSES_WARNING).toBe("This changes the email addresses Xero sends this contact's invoices and remittances to.");
  });

  it("bank warning for bankAccountDetails or batchPayments, outside the what-block", async () => {
    for (const facts of [BANK_REPOINT, { contactId: SUPPLIER_ID, name: "A", bankAccountDetails: "a → b" }, { contactId: SUPPLIER_ID, name: "A", batchPayments: "a → b" }]) {
      const { dom } = await render(facts);
      expect(warns(dom)).toEqual([BANK_DETAILS_WARNING]);
      for (const w of select(dom, ".warn")) expect(select(dom, ".what .warn")).not.toContain(w);
    }
  });

  it("email warning for emailAddress or contactPersons", async () => {
    for (const facts of [{ contactId: SUPPLIER_ID, name: "A", emailAddress: "a → b" }, { contactId: SUPPLIER_ID, name: "A", contactPersons: "(none) → a@x (in emails)" }]) {
      const { dom } = await render(facts);
      expect(warns(dom)).toEqual([EMAIL_ADDRESSES_WARNING]);
    }
  });

  it("both, bank first; none for name, status, tax number or network key", async () => {
    expect(warns((await render({ contactId: SUPPLIER_ID, name: "A", emailAddress: "a → b", bankAccountDetails: "a → b" })).dom)).toEqual([BANK_DETAILS_WARNING, EMAIL_ADDRESSES_WARNING]);
    expect(warns((await render({ contactId: SUPPLIER_ID, name: "A → B", contactStatus: "ACTIVE → ARCHIVED", taxNumber: "a → b", xeroNetworkKey: "(none) → k" })).dom)).toEqual([]);
  });

  it("an email address carrying the warning texts raises no warning", async () => {
    const { dom, main } = await render({
      contactId: SUPPLIER_ID,
      name: BANK_DETAILS_WARNING,
      emailAddress: `bank details@x.example → ${BANK_DETAILS_WARNING}`,
      contactStatus: `ACTIVE → ${EMAIL_ADDRESSES_WARNING}`,
    });
    expect(warns(dom)).toEqual([EMAIL_ADDRESSES_WARNING]);
    expect(authoredText(main)).not.toContain("bank details Xero pays");
  });
});

describe("key warnings (code review A1)", () => {
  it("unexpectedKeys and ambiguousKeys give the shared lead texts as .warns after the section, value isolated, after bank and email", async () => {
    const { dom } = await render({ contactId: SUPPLIER_ID, name: "A", emailAddress: "a → b", bankAccountDetails: "a → b", unexpectedKeys: "X", ambiguousKeys: "Y" });
    expect(warns(dom)).toEqual([BANK_DETAILS_WARNING, EMAIL_ADDRESSES_WARNING, `${UNEXPECTED_KEYS_WARNING} X`, `${AMBIGUOUS_KEYS_WARNING} Y`]);
    const ws = select(dom, ".warn");
    expect(select(ws[2]!, "[data-field=fact-value]").map(textOf)).toEqual(["X"]);
    expect(select(ws[3]!, "[data-field=fact-value]").map(textOf)).toEqual(["Y"]);
    for (const w of ws) expect(select(dom, ".what .warn")).not.toContain(w);
    // keys are promoted: they are not "Other facts", and not gloss rows
    expect(CONTACT_CHANGE_PROMOTED.has("unexpectedKeys")).toBe(true);
    expect(CONTACT_CHANGE_PROMOTED.has("ambiguousKeys")).toBe(true);
    expect(gloss(dom).map(([l]) => l)).toEqual(["Contact", "Name", "Email", "Bank details"]);
  });

  it("only when present; a number shows bare, a blank value shows (empty)", async () => {
    expect(warns((await render({ contactId: SUPPLIER_ID, name: "A → B" })).dom)).toEqual([]);
    expect(warns((await render({ contactId: SUPPLIER_ID, name: "A → B", unexpectedKeys: 2 })).dom)).toEqual([`${UNEXPECTED_KEYS_WARNING} 2`]);
    expect(warns((await render({ contactId: SUPPLIER_ID, name: "A → B", ambiguousKeys: " " })).dom)).toEqual([`${AMBIGUOUS_KEYS_WARNING} (empty)`]);
  });
});

describe("ready (plan 2.5)", () => {
  const d = (facts: Display["facts"]): Display => ({ headline: "h", facts });

  it("needs a string contactId and at least one change key", () => {
    expect(contactChangeReady(d(BANK_REPOINT))).toBe(true);
    expect(contactChangeReady(d({ contactId: SUPPLIER_ID, name: "Acme → Acme Pty" }))).toBe(true);
    expect(contactChangeReady(d({ contactId: SUPPLIER_ID, xeroNetworkKey: "(none) → k" }))).toBe(true);
    expect(contactChangeReady(d({ name: "A → B", emailAddress: "a → b" }))).toBe(false);
    expect(contactChangeReady(d({ contactId: 7, name: "A → B" }))).toBe(false);
    expect(contactChangeReady(d({ contactId: SUPPLIER_ID }))).toBe(false);
    expect(contactChangeReady(d({ contactId: SUPPLIER_ID, other: "a → b" }))).toBe(false);
    expect(contactChangeReady({ headline: "h" } as Display)).toBe(false);
  });

  it("the capabilities are the two bulk ops, provider-prefixed", () => {
    expect([...CONTACT_CHANGE_CAPABILITIES].sort()).toEqual([POST, UPSERT].sort());
  });
});

describe("hostile text in name, email and bank values stays isolated", () => {
  const SLOT_LIMIT = FIELD_LIMITS["fact-value"]!;
  const ALLOWED_TAGS = new Set(["main", "section", "h2", "dl", "dt", "dd", "span", "bdi", "div", "strong"]);
  const texts = [...corpusFor("factValue").map((e) => [e.id, e.text] as const), ...GENERATOR_SEEDS.map((s) => [`seed-${s}`, composeHostile(s, "factValue")] as const)];

  it("as before, after, unread after and whole value", async () => {
    const baseline = authoredText((await render({ contactId: SUPPLIER_ID, name: "plain words", emailAddress: "plain words → plain words", bankAccountDetails: "→ plain words" })).main);
    let n = 0;
    for (const [id, t] of texts) {
      const placements: Display["facts"][] = [
        { contactId: SUPPLIER_ID, name: t, emailAddress: `a@x.example → ${t}`, bankAccountDetails: `${t} → 062-000 1` },
        { contactId: t, name: `${t} → Acme`, emailAddress: `→ ${t}`, batchPayments: t },
        { contactId: SUPPLIER_ID, name: "😀".repeat(99) + "…", emailAddress: `a@x.example → ${t}…`, bankAccountDetails: "1111 → " + "𝟏".repeat(96) + "…" },
      ];
      for (const facts of placements) {
        const where = `${id}`;
        const { dom, main } = await render(facts);
        for (const node of dom.all) {
          expect(ALLOWED_TAGS.has(node.tag), `${where} <${node.tag}>`).toBe(true);
          for (const k of node.attrs.keys()) expect(["class", "data-field"], `${where} attr ${k}`).toContain(k);
        }
        for (const f of select(dom, "[data-field]")) {
          expect(f.tag === "bdi" || hasClass(f, "literal"), where).toBe(true);
          let shown = textOf(f);
          if (shown.startsWith('"')) {
            try {
              shown = JSON.parse(shown) as string;
            } catch {
              /* an unquoted literal (contactId) that begins with a quote */
            }
          }
          expect(shown.length <= SLOT_LIMIT || (shown.length === SLOT_LIMIT + 1 && shown.endsWith("…")), `${where} length ${shown.length}`).toBe(true);
        }
        const cleaned = cleanDialogText(t).trim();
        if (cleaned.length >= 8 && !baseline.includes(cleaned)) expect(authoredText(main).includes(cleaned), `${where} outside an isolate`).toBe(false);
        // no payload forges a warning, a row or a block
        const want = [BANK_DETAILS_WARNING, EMAIL_ADDRESSES_WARNING];
        expect(warns(dom), where).toEqual(want);
        expect(select(dom, "dt").map(textOf), where).toEqual(["Contact", "Name", "Email", facts.bankAccountDetails !== undefined ? "Bank details" : "Batch payment details"]);
        expect(select(dom, "section")).toHaveLength(1);
        expectArrows(dom, facts, where);
        n++;
      }
    }
    expect(n).toBeGreaterThan(100);
  });
});

describe("an unchanged name", () => {
  it("is a plain row: one quoted value, no arrow, no note", async () => {
    const { dom } = await render({ contactId: SUPPLIER_ID, name: "Acme Supplies", emailAddress: "a → b" });
    const dd = gloss(dom)[1]![1];
    expect(quoted(dd)).toEqual(["Acme Supplies"]);
    expect(authoredText(dd).trim()).toBe("");
    expect(select(dd, ".muted")).toHaveLength(0);
  });
});
