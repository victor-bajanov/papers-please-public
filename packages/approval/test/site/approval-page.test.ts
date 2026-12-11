// SPDX-License-Identifier: BUSL-1.1
/**
 * The redesigned approval page (card D; plan §2.2–§2.4; mockup v3). Each
 * request kind is rendered from a fixed view and checked for the §2.2
 * structure and the DOM contract the Bombadil primitives read:
 * `main[data-kind]`, `.p-status`,
 * `.p-who .chip`, `.what`, `.cmd .line .tok`, `.cmd .program`,
 * `#repo-state`, `details.group > summary .count`, `.money`, `.warn`,
 * `.reason`, `.grants`, `details.more`, `#items-more`, `.actions2`, and a
 * `data-field` marker on every untrusted `bdi`/`.literal`.
 */
import { describe, expect, it } from "vitest";
import { LIMITS } from "@papers-please/contract";
import { APP_CSS } from "../../src/site/assets/app-css";
import { APPROVAL_CSS } from "../../src/site/assets/approval-css";
import {
  cutForDisplay,
  DEVICE_LINES,
  renderApprovalPage,
  STATE_LABEL,
  UNBOUND_CONTEXT_WARNING,
  unboundScriptWarning,
  type ApprovalPageInput,
} from "../../src/site/pages/approval-page";
import { CREATED, generic, gmail, mail, mixedSenders, pp, xero, XERO_FACTS, XERO_PAYMENT_FACTS, XERO_PAYMENT_ITEMS, XERO_PAYMENT_LEGACY_ITEMS, XERO_PAYMENT_WORST_FACTS, XERO_WARNING_FACTS, xeroPayment } from "./approval-views";
import { ACCOUNT_LABEL, ACCOUNT_WARNING, BANK_ACCOUNTS_NOT_SHOWN, BLANK_ACTION, BLANK_HEADLINE, NON_AUD, PAYEE_UNKNOWN } from "../../src/site/pages/approval-blocks";
import { NO_SUBSCRIPTION_LINE as S16_LINE, noSubscriptionPrompt as s16Prompt } from "../../src/site/pages/approval-blocks";
import { authoredText, closest, parsePage, select, textOf, type PageDom, type PageNode } from "./page-dom";

const CSRF = { begin: "csrf-begin-1", approve: "csrf-approve-2", decline: "csrf-decline-3" };

async function render(record: ApprovalPageInput["record"], pending = true): Promise<{ html: string; dom: PageDom; main: PageNode }> {
  const html = renderApprovalPage({ tenantName: "acme", record, csrf: pending && record.state === "pending" ? CSRF : null });
  const dom = await parsePage(html);
  const main = select(dom, "main")[0]!;
  return { html, dom, main };
}

const one = (dom: PageDom | PageNode, sel: string): PageNode => {
  const found = select(dom, sel);
  if (found.length !== 1) throw new Error(`${sel}: ${found.length} elements`);
  return found[0]!;
};
const texts = (dom: PageDom | PageNode, sel: string) => select(dom, sel).map((n) => textOf(n));
const inDetails = (n: PageNode) => closest(n, "details") !== null;
const VETTING = /\b(checked|safe|verified|scanned)\b/i;

/** The checks every approval page passes, whatever its kind (I1, I2, I5, I8, I10, I11, I12, I13). */
function common(dom: PageDom, main: PageNode, pending: boolean): void {
  expect(main.attrs.get("data-kind")).toMatch(/^(pp|gmail-delete|xero-payment|xero-email-invoice|xero-contact-change|xero-employee|xero-pay-run|generic)$/);
  // I1: the action, the what-block and "If you approve" outside any details
  // the action: the untrusted text, or the fixed placeholder when it is visibly blank
  const h1 = one(dom, "h1");
  expect(textOf(h1).trim().length).toBeGreaterThan(0);
  for (const sel of [".what", ".grants"]) {
    const n = one(dom, sel);
    expect(inDetails(n), sel).toBe(false);
  }
  expect(one(dom, ".p-status").children.length).toBeGreaterThan(0);
  // I2: warnings and the reason outside details
  for (const n of select(dom, ".warn")) expect(inDetails(n)).toBe(false);
  for (const n of select(dom, ".reason")) expect(inDetails(n)).toBe(false);
  // I12: one Request details, closed, with its fixed summary and the UTC times
  const more = one(dom, "details.more");
  expect(textOf(one(more, "summary"))).toBe("Request details");
  for (const d of select(dom, "details")) expect(d.attrs.has("open")).toBe(false);
  const groups = Number(main.attrs.get("data-group-count"));
  // the standing block's "More limits" (Card F1) is the one other details a page may hold
  expect(select(dom, "details").length).toBe(1 + (groups >= 2 ? groups : 0) + select(dom, "details#standing-more").length);
  const utc = select(more, "time");
  expect(utc.length).toBeGreaterThanOrEqual(2);
  for (const t of utc) {
    expect(textOf(t)).toMatch(/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC$/);
    expect(Date.parse(textOf(t).replace(" UTC", "Z").replace(" ", "T"))).toBe(Date.parse(t.attrs.get("datetime")!));
  }
  // I5: no page-authored vetting claim; "contents signed" only in #repo-state
  const authored = authoredText(main).replace(/\(not verified\)/g, "");
  expect(authored).not.toMatch(VETTING);
  for (const n of dom.all) if (n.attrs.get("id") !== "repo-state" && n.children.some((c) => typeof c === "string" && /contents signed/.test(c))) throw new Error("contents signed outside #repo-state");
  // a bdi never carries .literal: the class rule (bidi-override) would beat the bdi isolate (battery I13 finding, round 6)
  for (const n of select(dom, "bdi")) expect((n.attrs.get("class") ?? "").split(" ")).not.toContain("literal");
  // I7: every untrusted marker is a bdi or a literal
  for (const n of select(dom, "[data-field]")) expect(n.tag === "bdi" || (n.attrs.get("class") ?? "").split(" ").includes("literal")).toBe(true);
  // I8: no inline style or script
  for (const n of dom.all) {
    expect(n.attrs.has("style")).toBe(false);
    for (const k of n.attrs.keys()) expect(k.startsWith("on")).toBe(false);
  }
  expect(select(dom, "style")).toHaveLength(0);
  expect(select(dom, "script").map((s) => s.attrs.get("src"))).toEqual(["/assets/approve.js"]);
  // I7 addition: the reason text and the items note are never inside details
  for (const n of [...select(dom, "[data-field=reason]"), ...select(dom, "#items-more")]) expect(inDetails(n)).toBe(false);
  // data-state: the stored state; pending exactly when both buttons are there (F1 review ruling)
  expect(main.attrs.get("data-state")).toMatch(/^(pending|approved|denied|expired|cancelled|failed)$/);
  expect(main.attrs.get("data-state") === "pending").toBe(pending);
  if (main.attrs.get("data-kind") === "pp") {
    expect(main.attrs.get("data-context-state")).toMatch(/^(none|bound|unbound-size|unbound-special|unavailable)$/);
    expect(main.attrs.get("data-script-state")).toMatch(/^(none|bound|unbound-[1-9][0-9]*)$/);
  }
  // I10: both buttons, Decline first, in the action bar
  if (pending) {
    const bar = one(dom, ".actions2");
    const buttons = select(bar, "button").map((b) => b.attrs.get("id"));
    expect(buttons).toEqual(["decline", "approve"]);
  } else {
    expect(select(dom, "#approve")).toHaveLength(0);
    expect(select(dom, "#decline")).toHaveLength(0);
  }
  // I11: chips only in the who row (and #repo-state in .cmd); .count only in group summaries; .odd only on group cards
  for (const c of select(dom, ".chip")) {
    if (c.attrs.get("id") === "repo-state") expect(closest(c, ".cmd")).not.toBeNull();
    else expect(closest(c, ".p-who")).not.toBeNull();
  }
  for (const c of select(dom, ".count")) expect(closest(c, "summary")?.parent && closest(c, "details.group")).toBeTruthy();
  for (const o of select(dom, ".odd")) expect(o.tag === "details").toBe(true);
}

describe("pp deploy/run page", () => {
  it("bound: the command tokenized with its full program path, the repository with signed untracked files, the secrets by name, no warning, no reason", async () => {
    const { dom, main } = await render(pp());
    common(dom, main, true);
    expect(main.attrs.get("data-kind")).toBe("pp");
    expect(main.attrs.get("data-context-state")).toBe("bound");
    expect(main.attrs.get("data-script-state")).toBe("none");
    expect(main.attrs.get("data-item-count")).toBe("2");
    expect(main.attrs.get("data-group-count")).toBe("0");
    // who: device and key protection in plain words, then the tenant
    expect(texts(dom, ".p-who .chip")).toEqual(["owner-mbp", "Secure Enclave key", "acme"]);
    // the command, literally, token by token
    const line = one(dom, ".what .cmd .line");
    expect(line.attrs.get("data-field")).toBe("command");
    expect(texts(line, ".tok")).toEqual(["pnpm", "exec", "wrangler", "deploy"]);
    expect(select(line, ".tok.prog").map(textOf)).toEqual(["pnpm"]);
    expect(textOf(line)).toBe("pnpm exec wrangler deploy");
    const program = one(dom, ".cmd .program");
    expect(textOf(program)).toBe("/opt/homebrew/bin/pnpm");
    expect(program.attrs.get("class")).toContain("literal");
    expect(texts(dom, ".cmd .arg")).toEqual(["exec", "wrangler", "deploy"]);
    expect(texts(dom, ".cmd .cwd")).toEqual(["/home/owner/code/papers-please/apps/approvals"]);
    // repository: commit, tree, and the untracked count as signed (never "checked")
    const repo = one(dom, "#repo-state");
    expect(textOf(repo)).toBe("2 untracked files, contents signed");
    expect(repo.attrs.get("class")).toBe("chip ok");
    expect(texts(dom, ".cmd .commit")).toEqual(["53360fb9c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6"]);
    // the tree state reads as a git fact, never a bare "clean" (review nit 3)
    expect(textOf(one(dom, ".cmd .tree"))).toBe("working tree clean");
    // fixed lines right under the command, outside details
    expect(texts(dom, "#device-notes li")).toEqual([...DEVICE_LINES]);
    expect(inDetails(one(dom, "#device-notes"))).toBe(false);
    // secrets: the vault entry title (display-only, a quoted claim), field
    const secrets = select(dom, ".secret");
    expect(secrets.map((s) => textOf(one(s, ".name")))).toEqual(["CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_API_TOKEN"]);
    expect(texts(dom, ".secret bdi[data-field=vault-label]")).toEqual(["Cloudflare deploy token (approvals)", "Cloudflare deploy token (approvals)"]);
    expect(textOf(secrets[0]!)).toContain("“Cloudflare deploy token (approvals)”");
    expect(textOf(secrets[0]!)).toContain("field account id");
    // the real name and field are marked, cut literals; the field on its own line, so a label cannot forge it (review nits 2, 4)
    expect(select(secrets[0]!, ".name").map((n) => [n.tag, n.attrs.get("class"), n.attrs.get("data-field")])).toEqual([["span", "literal name", "item"]]);
    expect(select(secrets[0]!, ".field .literal[data-field=item]").map(textOf)).toEqual(["account id"]);
    expect(select(dom, "#context-warning")).toHaveLength(0);
    expect(select(dom, "#script-warning")).toHaveLength(0);
    expect(select(dom, ".reason")).toHaveLength(0);
    expect(textOf(one(dom, ".grants"))).toBe(
      "Approving lets pp run this command once, with the 2 vault secrets listed above. If pp does not use this approval within 5 minutes, it lapses.",
    );
    // the vault refs (Display items), the device id and the headline move to Request details
    const more = one(dom, "details.more");
    expect(texts(more, "ol.items li bdi[data-field=item]")).toHaveLength(2);
    expect(textOf(more)).toContain("ppd_xzwN-Mx_7hQMqMo-Ecz6453FlMhVdHwtiT_AJofcius");
    expect(textOf(more)).toContain("Run a command with 2 vault secrets");
    expect(textOf(one(dom, "#approve"))).toBe("Approve with passkey");
  });

  it("a forged label suffix cannot pass for the field: the field is a separate literal", async () => {
    const { dom } = await render(pp({ labels: ["Prod”, field admin-password", null] }));
    const s0 = select(dom, ".secret")[0]!;
    expect(texts(s0, "bdi[data-field=vault-label]")).toEqual(["Prod”, field admin-password"]);
    expect(texts(s0, ".field .literal")).toEqual(["account id"]);
  });

  it("a long secret name or field is cut with the marker (I13)", async () => {
    const v = pp();
    v.device!.entries[0] = { ...v.device!.entries[0]!, name: "N".repeat(250), field: "f".repeat(250) };
    const { dom } = await render(v);
    const s0 = select(dom, ".secret")[0]!;
    expect(textOf(one(s0, ".name"))).toBe("N".repeat(200) + "…");
    expect(textOf(one(s0, ".field .literal"))).toBe("f".repeat(200) + "…");
  });

  it("without a stored label the entry ref shows as a literal", async () => {
    const { dom } = await render(pp({ labels: [null, "Token"] }));
    const secrets = select(dom, ".secret");
    expect(select(secrets[0]!, "bdi[data-field=vault-label]")).toHaveLength(0);
    expect(textOf(one(secrets[0]!, ".ref"))).toBe("k3j9xq2m4vbrt8wyp6dnhs5lce");
    expect(one(secrets[0]!, ".ref").attrs.get("class")).toContain("literal");
    expect(texts(secrets[1]!, "bdi[data-field=vault-label]")).toEqual(["Token"]);
  });

  it("a visibly blank stored label falls back to the entry ref (review finding 2)", async () => {
    const { dom } = await render(pp({ labels: ["\u034F", " \u200B"] }));
    for (const s of select(dom, ".secret")) {
      expect(select(s, "bdi[data-field=vault-label]")).toHaveLength(0);
      expect(textOf(one(s, ".ref"))).toBe("k3j9xq2m4vbrt8wyp6dnhs5lce");
    }
  });

  it("one untracked file and none read correctly", async () => {
    expect(textOf(one((await render(pp({ untracked: "1 file" }))).dom, "#repo-state"))).toBe("1 untracked file, contents signed");
    expect(textOf(one((await render(pp({ untracked: "0 files" }))).dom, "#repo-state"))).toBe("no untracked files");
  });

  for (const state of ["unbound-size", "unbound-special"] as const) {
    it(`${state}: the warning, outside details, and never "contents signed"`, async () => {
      const { dom, main, html } = await render(pp({ contextState: state }));
      common(dom, main, true);
      const w = one(dom, "#context-warning");
      expect(w.attrs.get("class")).toBe("warn");
      expect(textOf(w)).toBe(UNBOUND_CONTEXT_WARNING);
      expect(html).not.toContain("contents signed");
      // the reason the contents are unbound, page-authored from the context state (review finding 5)
      expect(textOf(one(dom, "#repo-state"))).toBe(state === "unbound-size" ? "2 untracked files, contents not bound: over 32 MiB" : "1 untracked file, contents not bound: special or unreadable file");
      expect(one(dom, "#repo-state").attrs.get("class")).toBe("chip");
    });
  }

  for (const state of ["none", "unavailable"] as const) {
    it(`${state}: no warning and no repository chip; the context fact stays in details`, async () => {
      const { dom, main } = await render(pp({ contextState: state }));
      common(dom, main, true);
      expect(select(dom, "#context-warning")).toHaveLength(0);
      expect(select(dom, "#repo-state")).toHaveLength(0);
    });
  }

  it("a script state with files bound by size warns with the count; an unknown state warns without", async () => {
    const { dom } = await render(pp({ scriptState: "unbound-3", scriptFact: "6 files, program b7d6c938d28f (3 not bound: over 256 MiB)" }));
    expect(textOf(one(dom, "#script-warning"))).toBe(unboundScriptWarning(3));
    expect(one(dom, "#script-warning").attrs.get("class")).toBe("warn");
    expect(inDetails(one(dom, "#script-warning"))).toBe(false);
  });

  it("a request line q cannot have written is one literal token", async () => {
    const { dom } = await render(pp({ display: { requestLine: "pnpm a'b'" } }));
    expect(texts(dom, ".cmd .line .tok")).toEqual(["pnpm a'b'"]);
  });

  it("assurance words: enclave and TPM marked, software plain, anything else literal", async () => {
    const chips = async (device: string) => select((await render(pp({ display: { facts: { ...pp().display.facts, device } } }))).dom, ".p-who .chip");
    expect((await chips("a (tpm)")).map(textOf)).toEqual(["a", "TPM key", "acme"]);
    expect((await chips("a (software)")).map((c) => [textOf(c), c.attrs.get("class")])).toEqual([
      ["a", "chip"],
      ["Software key", "chip"],
      ["acme", "chip"],
    ]);
    expect((await chips("a (quantum)")).map(textOf)).toEqual(["a", "quantum key", "acme"]);
    expect((await chips("no parens")).map(textOf)).toEqual(["no parens", "key protection not stated", "acme"]);
  });
});

describe("Gmail delete page", () => {
  it("three messages from one sender: plain rows, the permanent warning, no group cards", async () => {
    const items = [mail("newsletter@vendor.example", "Your December digest", 0), mail("newsletter@vendor.example", "Webinar reminder", 3), mail("newsletter@vendor.example", "Last chance: 20% off", 6)];
    const { dom, main } = await render(gmail(items));
    common(dom, main, true);
    expect(main.attrs.get("data-kind")).toBe("gmail-delete");
    expect(main.attrs.get("data-item-count")).toBe("3");
    expect(main.attrs.get("data-group-count")).toBe("1");
    expect(select(dom, "details.group")).toHaveLength(0);
    expect(texts(dom, ".what .row bdi[data-field=item-text]")).toEqual(["Your December digest — 2026-12-01", "Webinar reminder — 2026-11-28", "Last chance: 20% off — 2026-11-25"]);
    expect(texts(dom, ".what .row bdi[data-field=group-key]")).toEqual(Array(3).fill("newsletter@vendor.example"));
    expect(texts(dom, ".warn")).toContain("Permanent: these messages skip the bin and cannot be recovered.");
    expect(texts(dom, ".p-who .chip")).toEqual(["gmail-ba", "acme"]);
    // the request line is in the details, literally
    expect(texts(one(dom, "details.more"), "[data-field=command]")).toEqual(["POST gmail/v1/users/me/messages/batchDelete"]);
    expect(textOf(one(dom, "#approve"))).toBe("Approve");
  });

  it("25 messages from three senders: one closed card per sender with its count, the unusual ones first and marked", async () => {
    const { dom, main } = await render(gmail(mixedSenders()));
    common(dom, main, true);
    expect(main.attrs.get("data-item-count")).toBe("25");
    expect(main.attrs.get("data-group-count")).toBe("3");
    const cards = select(dom, "details.group");
    expect(cards.map((c) => [c.attrs.get("class"), textOf(one(c, "summary .count")), textOf(one(c, "summary bdi[data-field=group-key]")), select(c, "li").length])).toEqual([
      ["group odd", "1", "accounts@acme-hosting.example", 1],
      ["group odd", "1", "jane@client.example", 1],
      ["group", "23", "newsletter@vendor.example", 23],
    ]);
    expect(authoredText(one(cards[0]!, "summary")).replace(/\s+/g, " ").trim()).toBe("1 from only message from this sender");
    expect(authoredText(one(cards[2]!, "summary")).replace(/\s+/g, " ").trim()).toBe("23 from");
    for (const c of cards) expect(c.children[0] && typeof c.children[0] !== "string" && c.children[0].tag).toBe("summary");
    expect(texts(cards[2]!, "li bdi[data-field=item-text]")[0]).toBe("Your December digest — 2026-12-01");
    expect(textOf(one(dom, ".what .block-label"))).toBe("25 messages, by sender");
  });

  it("a sender key that is not a plain address is unusual with its own subline (ruling N3)", async () => {
    const items = [mail("a@x.example", "1"), mail("a@x.example", "2"), mail("PayPal <a@evil.example> junk", "3"), mail("PayPal <a@evil.example> junk", "4")];
    const { dom } = await render(gmail(items));
    const cards = select(dom, "details.group");
    expect(cards[0]!.attrs.get("class")).toBe("group odd");
    expect(authoredText(one(cards[0]!, "summary")).replace(/\s+/g, " ").trim()).toBe("2 from sender is not a plain address");
  });

  it("one sender whose key is not a plain address: rows with the amber marker and the subline, outside details (review S2)", async () => {
    const key = '"PayPal" <service@paypa1.example> (via)';
    const { dom, main } = await render(gmail([mail(key, "1"), mail(key, "2"), mail(key, "3")]));
    common(dom, main, true);
    expect(main.attrs.get("data-group-count")).toBe("1");
    const rows = one(dom, ".what .rows");
    expect(rows.attrs.get("class")).toBe("rows unusual");
    const note = one(dom, ".what .sender-note");
    expect(textOf(note)).toBe("sender is not a plain address");
    expect(inDetails(note)).toBe(false);
    // a plain single sender has neither
    const plain = await render(gmail([mail("a@x.example", "1"), mail("a@x.example", "2")]));
    expect(one(plain.dom, ".what .rows").attrs.get("class")).toBe("rows");
    expect(select(plain.dom, ".sender-note")).toHaveLength(0);
  });

  it("a single delete with no items shows its headline once, in the what-block (review nit 5)", async () => {
    const v = gmail([], { capability: "gmail:gmail.users.messages.delete" });
    const { html, dom } = await render({ ...v, display: { ...v.display, headline: "Permanently delete 1 Gmail message zq-unique" } });
    expect(html.split("zq-unique")).toHaveLength(2);
    expect(inDetails(select(dom, "bdi[data-field=headline]")[0]!)).toBe(false);
  });

  it("any item that does not parse: every item is a literal row, no groups (ruling E1, forged group: text)", async () => {
    const items = [mail("a@x.example", "1"), mail("b@x.example", "2"), 'x group:"boss@company.example" Payroll — 2026-12-01'];
    const { dom, main } = await render(gmail(items));
    common(dom, main, true);
    expect(main.attrs.get("data-group-count")).toBe("0");
    expect(select(dom, "details.group")).toHaveLength(0);
    expect(texts(dom, ".what .row bdi[data-field=item]")).toEqual(items);
  });

  it("over 25 items: 25 shown and a visible note of the rest", async () => {
    const items = [...mixedSenders(), mail("z@x.example", "extra")];
    const { dom, main } = await render(gmail(items));
    expect(main.attrs.get("data-item-count")).toBe("25");
    const more = one(dom, "#items-more");
    expect(textOf(more)).toBe("1 more not shown");
    expect(inDetails(more)).toBe(false);
    expect(select(dom, "details.group li")).toHaveLength(25);
  });

  it("a query shows under 'Chosen by this search', not as a command line", async () => {
    const v = gmail([mail("a@x.example", "1")]);
    const { dom } = await render({ ...v, display: { ...v.display, query: "q=in:inbox older_than:1d" } });
    expect(texts(dom, ".cmd [data-field=query]")).toEqual(["q=in:inbox older_than:1d"]);
    expect(select(dom, ".cmd .line")).toHaveLength(0);
  });
});

describe("Xero batch payment page", () => {
  it("the total at money size, the payments, accounts and bills under it, no warning", async () => {
    const { dom, main } = await render(xero(XERO_FACTS));
    common(dom, main, true);
    expect(main.attrs.get("data-kind")).toBe("xero-payment");
    expect(textOf(one(dom, ".what .money")).replace(/\s+/g, " ").trim()).toBe("1,250.50");
    const gloss = texts(dom, ".what dl.gloss dt");
    expect(gloss).toEqual(["Payments", "Batches", "From account", "Bank accounts", "Paid against"]);
    expect(texts(dom, ".what dl.gloss dd")).toEqual(["3", "1", "090", "062-000 12345678", "Invoice INV-0042, Invoice INV-0043, Invoice INV-0044"]);
    expect(select(dom, ".warn")).toHaveLength(0);
    expect(textOf(one(dom, ".reason bdi[data-field=reason]"))).toContain("Bills are due today");
    expect(textOf(one(dom, "#approve"))).toBe("Approve with passkey");
  });

  it("warning facts become visible warnings; a total that is not a number says so", async () => {
    const { dom, main } = await render(xero(XERO_WARNING_FACTS));
    common(dom, main, true);
    expect(textOf(one(dom, ".money")).trim()).toBe("Total unknown");
    const warns = texts(dom, ".warn");
    expect(warns).toEqual([
      "The total could not be added up from this request.",
      "1 of the payments has a zero or negative amount.",
      "Xero may read this request differently: payment is not an object",
      "The request has keys this page does not show: Reference",
      "The request has keys Xero could read more than one way: Amount",
    ]);
  });
});

describe("Xero batch payment: items in the what-block, query in Request details (plan 2026-12-03 2.6, P-D test 3)", () => {
  const items = (n: number) => Array.from({ length: n }, (_, i) => `Bill INV-${i + 1}: 100.00`);
  const squash = (s: string) => s.replace(/\s+/g, " ").trim();

  it("common case (order (d), first 8): currency, date and reference rows first, no Batches or 'Paid against', the payee warning", async () => {
    const v = xeroPayment();
    expect(Object.keys(v.display.facts ?? {}).length).toBeLessThanOrEqual(LIMITS.display.facts);
    // codemode order (d) with payeesUnknown ahead of currency (code-review #4)
    expect(Object.keys(v.display.facts ?? {})).toEqual(["total", "payments", "bankAccounts", "payeesUnknown", "currency", "date", "reference", "accounts"]);
    const { dom, main } = await render(v);
    common(dom, main, true);
    expect(main.attrs.get("data-kind")).toBe("xero-payment");
    expect(textOf(one(dom, ".what .money")).trim()).toBe("1,550.50");
    expect(texts(dom, ".what dl.gloss dt")).toEqual(["Currency", "Payment date", "Reference", "Payments", "From account", "Bank accounts"]);
    expect(texts(dom, ".what dl.gloss dd")).toEqual(["AUD (from the invoices' currency)", "2026-12-03", "December bills", "4", "090", "062-000 12345678, GB82 WEST 1234 5698 7654 32, 062-000 87654321"]);
    // the currency is shown as written, as a literal
    expect(texts(dom, ".what dl.gloss dd .literal[data-field=fact-value]")).toContain("AUD (from the invoices' currency)");
    expect(select(dom, ".what .rows .row")).toHaveLength(4);
    expect(texts(dom, ".warn")).toEqual([PAYEE_UNKNOWN.many(2)]);
  });

  it("worst case (order (d), first 8): no currency or payeesUnknown fact; every warning, and the payee warning from the items", async () => {
    const v = xeroPayment(XERO_PAYMENT_WORST_FACTS, [XERO_PAYMENT_ITEMS[0]!, XERO_PAYMENT_ITEMS[1]!, XERO_PAYMENT_ITEMS[2]!]);
    expect(Object.keys(v.display.facts ?? {}).length).toBeLessThanOrEqual(LIMITS.display.facts);
    const { dom, main } = await render(v);
    common(dom, main, true);
    expect(texts(dom, ".what dl.gloss dt")).toEqual(["Payments", "Bank accounts"]);
    expect(texts(dom, ".warn")).toEqual([
      PAYEE_UNKNOWN.one,
      NON_AUD.one,
      "1 of the payments has a zero or negative amount.",
      "Xero may read this request differently: payment is not an object",
      "The request has keys this page does not show: Reference",
      "The request has keys Xero could read more than one way: Amount",
    ]);
    const unknown = select(dom, ".what .rows .row")[1]!;
    expect(select(unknown, ".literal.placeholder").map((n) => textOf(n))).toEqual(["payee unknown"]);
  });

  it("a 'Paid to' list: payee isolated, invoice literal, the amount formatted with its currency", async () => {
    const { dom } = await render(xeroPayment());
    expect(texts(dom, ".what h2.block-label")).toEqual(["Payment", "Paid to"]);
    const rows = select(dom, ".what .rows .row");
    expect(rows).toHaveLength(4);
    const [r1, r2, r3, r4] = rows as [PageNode, PageNode, PageNode, PageNode];
    expect(texts(r1, "bdi[data-field=item-text]")).toEqual(["Acme Hosting Pty Ltd"]);
    expect(texts(r1, ".sub .literal[data-field=item-text]")).toEqual(["INV-0042"]);
    expect(squash(textOf(one(r1, ".sub")))).toBe("Invoice number INV-0042 · 1,250.50 AUD");
    // "payee unknown" is the page's own placeholder, never untrusted text
    expect(texts(r2, ".placeholder")).toEqual(["payee unknown"]);
    expect(select(r2, "bdi")).toHaveLength(0);
    expect(squash(textOf(one(r2, ".sub")))).toBe("Invoice id 11111111-0000-4000-8000-000000000001 · 100.00");
    expect(squash(textOf(one(r3, ".sub")))).toBe("Credit note number CN-7 · 200.00 AUD");
    expect(texts(r4, ".placeholder")).toEqual(["payee unknown"]);
    expect(texts(r4, ".sub .muted")).toEqual(["no invoice named", "amount unreadable"]);
    expect(squash(textOf(one(r4, ".sub")))).toBe("no invoice named · amount unreadable");
    for (const r of rows) expect(inDetails(r)).toBe(false);
  });

  it("a payee that poses as 'payee unknown' is shown isolated, not as the placeholder", async () => {
    const { dom } = await render(xeroPayment(XERO_PAYMENT_FACTS, ['Invoice id "x" · payee "payee unknown" · 1 AUD']));
    const row = one(dom, ".what .rows .row");
    expect(texts(row, "bdi[data-field=item-text]")).toEqual(["payee unknown"]);
    expect(select(row, ".placeholder")).toHaveLength(0);
  });

  it("a visibly blank payee or invoice number shows (empty)", async () => {
    const { dom } = await render(xeroPayment(XERO_PAYMENT_FACTS, ['Invoice number "​" · payee " " · 1 AUD']));
    expect(texts(one(dom, ".what .rows .row"), ".placeholder")).toEqual(["(empty)", "(empty)"]);
  });

  it("PAYEE_UNKNOWN and NON_AUD: singular and plural texts, after the total warning and before the existing four", async () => {
    const plural = await render(xeroPayment({ ...XERO_PAYMENT_FACTS, nonAudInvoices: 2 }));
    expect(texts(plural.dom, ".warn")).toEqual(["The payees of 2 payments could not be read from Xero.", "2 invoices in this batch are not in AUD."]);
    expect(PAYEE_UNKNOWN.many(2)).toBe("The payees of 2 payments could not be read from Xero.");
    expect(NON_AUD.many(2)).toBe("2 invoices in this batch are not in AUD.");
    const single = await render(xeroPayment({ ...XERO_PAYMENT_FACTS, payeesUnknown: 1, nonAudInvoices: 1 }, XERO_PAYMENT_ITEMS.slice(0, 2)));
    expect(texts(single.dom, ".warn")).toEqual([PAYEE_UNKNOWN.one, NON_AUD.one]);
    expect(PAYEE_UNKNOWN.one).toBe("The payee of 1 payment could not be read from Xero.");
    expect(NON_AUD.one).toBe("1 invoice in this batch is not in AUD.");
    const all = await render(xeroPayment({ ...XERO_WARNING_FACTS, payeesUnknown: 3, nonAudInvoices: 1 }, []));
    expect(texts(all.dom, ".warn")).toEqual([
      "The total could not be added up from this request.",
      "The payees of 3 payments could not be read from Xero.",
      "1 invoice in this batch is not in AUD.",
      "1 of the payments has a zero or negative amount.",
      "Xero may read this request differently: payment is not an object",
      "The request has keys this page does not show: Reference",
      "The request has keys Xero could read more than one way: Amount",
    ]);
    for (const w of select(all.dom, ".warn")) expect(inDetails(w)).toBe(false);
  });

  it("a non-number payeesUnknown or nonAudInvoices: the fixed sentence and the isolated value", async () => {
    const { dom } = await render(xeroPayment({ ...XERO_PAYMENT_FACTS, payeesUnknown: "some", nonAudInvoices: "<b>x</b>" }));
    const warns = select(dom, ".warn");
    expect(warns.map((w) => squash(textOf(w)))).toEqual([`${PAYEE_UNKNOWN.other} some`, `${NON_AUD.other} <b>x</b>`]);
    expect(warns.map((w) => texts(w, "bdi[data-field=fact-value]"))).toEqual([["some"], ["<b>x</b>"]]);
  });

  it("count warnings show count text only for a positive integer (R2)", async () => {
    const warnsFor = async (facts: Record<string, string | number | boolean>) =>
      select((await render(xeroPayment({ ...XERO_FACTS, ...facts }, []))).dom, ".warn").map((w) => squash(textOf(w)));
    for (const v of [0, -1]) {
      expect(await warnsFor({ payeesUnknown: v }), `payeesUnknown ${v}`).toEqual([]);
      expect(await warnsFor({ nonAudInvoices: v }), `nonAudInvoices ${v}`).toEqual([]);
    }
    expect(await warnsFor({ payeesUnknown: 1.5 })).toEqual([`${PAYEE_UNKNOWN.other} 1.5`]);
    expect(await warnsFor({ nonAudInvoices: 1.5 })).toEqual([`${NON_AUD.other} 1.5`]);
    expect(await warnsFor({ payeesUnknown: 1 })).toEqual([PAYEE_UNKNOWN.one]);
    expect(await warnsFor({ payeesUnknown: 3 })).toEqual([PAYEE_UNKNOWN.many(3)]);
    expect(await warnsFor({ nonAudInvoices: 1 })).toEqual([NON_AUD.one]);
    expect(await warnsFor({ nonAudInvoices: 3 })).toEqual([NON_AUD.many(3)]);
  });

  describe("payee-unknown rows always carry a visible warning (orchestrator ruling)", () => {
    const unknownItem = (i: number) => `Invoice number "INV-${i}" · payee unknown · account "062-000 1" · ${i}`;
    const warnsOf = async (facts: Record<string, string | number | boolean>, list: string[]) =>
      select((await render(xeroPayment({ ...XERO_FACTS, ...facts }, list))).dom, ".warn").map((w) => squash(textOf(w)));

    it("(a) no payeesUnknown fact and 2 payee-unknown items: exactly one warning, count 2", async () => {
      const w = await warnsOf({}, [unknownItem(1), XERO_PAYMENT_ITEMS[0]!, unknownItem(2)]);
      expect(w).toEqual([PAYEE_UNKNOWN.many(2)]);
    });

    it("(b) a payee whose text is literally 'payee unknown' inside a QSTR raises no warning", async () => {
      expect(await warnsOf({}, ['Invoice number "INV-1" · payee "payee unknown" · 1 AUD'])).toEqual([]);
    });

    it("(c) the fact and payee-unknown items both present: one warning, the fact's count", async () => {
      expect(await warnsOf({ payeesUnknown: 5 }, [unknownItem(1), unknownItem(2)])).toEqual([PAYEE_UNKNOWN.many(5)]);
    });

    it("a zero or negative fact does not hide payee-unknown rows: the items' count is used", async () => {
      expect(await warnsOf({ payeesUnknown: 0 }, [unknownItem(1)])).toEqual([PAYEE_UNKNOWN.one]);
    });

    it("(A3 b) items that do not parse, no fact: one fixed warning to check each payee (never a text match)", async () => {
      expect(PAYEE_UNKNOWN.unparsed).toBe("The payment rows could not be read; check each payee.");
      expect(await warnsOf({}, [unknownItem(1), "payee unknown"])).toEqual([PAYEE_UNKNOWN.unparsed]);
      expect(await warnsOf({}, ["Bill INV-1: 100.00"])).toEqual([PAYEE_UNKNOWN.unparsed]);
      // the fact, when present, still decides
      expect(await warnsOf({ payeesUnknown: 2 }, ["Bill INV-1: 100.00"])).toEqual([PAYEE_UNKNOWN.many(2)]);
    });

    it("(CR2 R2) a payeesUnknown of 0 or less counts as absent for unparsable items: the unparsed warning, once", async () => {
      for (const v of [0, -1]) expect(await warnsOf({ payeesUnknown: v }, ["Bill INV-1: 100.00"]), String(v)).toEqual([PAYEE_UNKNOWN.unparsed]);
    });

    it("(A3 a) a fact smaller than the parsed count: the larger count", async () => {
      expect(await warnsOf({ payeesUnknown: 1 }, [unknownItem(1), unknownItem(2), unknownItem(3)])).toEqual([PAYEE_UNKNOWN.many(3)]);
    });

    it("(A3 c) items that parse with every payee known, no fact: no payee warning", async () => {
      expect(await warnsOf({}, [XERO_PAYMENT_ITEMS[0]!, XERO_PAYMENT_ITEMS[2]!])).toEqual([]);
    });

    it("an unreadable invoice id (empty QSTR) renders Invoice id (empty) with the payee-unknown placeholder", async () => {
      const { dom } = await render(xeroPayment({ ...XERO_FACTS, payeesUnknown: 1 }, ['Invoice id "" · payee unknown · 5000']));
      const row = one(dom, ".what .rows .row");
      expect(select(row, "[data-field=item]")).toHaveLength(0);
      expect(select(row, ".literal.placeholder").map((n) => textOf(n))).toEqual(["payee unknown", "(empty)"]);
      expect(squash(textOf(one(row, ".sub")))).toBe("Invoice id (empty) · 5,000.00");
    });
  });

  describe("each row names the bank account Xero pays (finding S1)", () => {
    const G1 = "11111111-0000-4000-8000-000000000001";
    const row = (payee: string, account: string, amount = "10 AUD") => `Invoice id "${G1}" · payee ${JSON.stringify(payee)} · ${account} · ${amount}`;
    const rowsOf = async (list: string[], facts: Record<string, string | number | boolean> = { ...XERO_FACTS }) => {
      const r = await render(xeroPayment(facts, list));
      common(r.dom, r.main, true);
      return { ...r, rows: select(r.dom, ".what .rows .row") };
    };

    it("ACCOUNT_LABEL and ACCOUNT_WARNING are fixed texts", () => {
      expect(ACCOUNT_LABEL).toBe("Bank account");
      expect(ACCOUNT_WARNING).toEqual({
        none: "This payment names no bank account.",
        unreadable: "This payment's bank account could not be read from the request.",
        tooLong: "This payment's bank account is too long to show in full.",
      });
    });

    it("a named account: its own line on the row, the label then the account as written (a literal, marked item-text)", async () => {
      const { rows } = await rowsOf(XERO_PAYMENT_ITEMS as string[], XERO_PAYMENT_FACTS);
      expect(rows).toHaveLength(4);
      expect(rows.map((r) => texts(r, "[data-account] .literal[data-field=item-text]"))).toEqual([
        ["062-000 12345678"],
        ["062-000 12345678"],
        ["GB82 WEST 1234 5698 7654 32"],
        ["062-000 87654321"],
      ]);
      for (const r of rows) {
        const line = one(r, "[data-account]");
        expect(line.attrs.get("data-account")).toBe("named");
        expect(texts(line, ".muted")).toEqual([ACCOUNT_LABEL]);
        expect(select(r, ".warn")).toHaveLength(0);
        // the account line is not part of the target and amount line
        expect(select(one(r, ".sub"), "[data-account]")).toHaveLength(0);
      }
    });

    it("3 real bills and a 4th to another account: all four accounts are on their rows, none behind a (+N)", async () => {
      const accounts = ["062-000 11111111", "062-000 22222222", "062-000 33333333", "999-999 66666666", "999-999 77777777"];
      const { rows, dom } = await rowsOf(accounts.map((a, i) => row(`Supplier ${i + 1}`, `account ${JSON.stringify(a)}`)), {
        ...XERO_FACTS,
        bankAccounts: "062-000 11111111, 062-000 22222222, 062-000 33333333 (+2)",
      });
      expect(rows.map((r) => texts(r, "[data-account] .literal")[0])).toEqual(accounts);
      expect(texts(dom, ".warn")).toEqual([]);
    });

    const constants: Array<[string, keyof typeof ACCOUNT_WARNING]> = [
      ["no account named", "none"],
      ["account unreadable", "unreadable"],
      ["account too long", "tooLong"],
    ];
    for (const [word, key] of constants) {
      it(`"${word}": a visible warning on that row (outside details), and no account text`, async () => {
        const { rows, dom } = await rowsOf([row("Supplier 1", 'account "062-000 1"'), row("Supplier 2", word)]);
        expect(select(rows[0]!, ".warn")).toHaveLength(0);
        const w = one(rows[1]!, ".warn");
        expect(textOf(w)).toBe(ACCOUNT_WARNING[key]);
        expect(inDetails(w)).toBe(false);
        expect(select(rows[1]!, "[data-account]")).toHaveLength(0);
        expect(select(rows[1]!, "[data-field=item-text]").map((n) => textOf(n))).toEqual(["Supplier 2", G1]);
        expect(texts(dom, ".warn")).toEqual([ACCOUNT_WARNING[key]]);
      });
    }

    it("a long first account cannot hide the rest: it warns on its row, and the other rows show theirs", async () => {
      const { rows } = await rowsOf([row("Supplier 1", "account too long"), row("Supplier 2", 'account "999-999 66666666"')], {
        ...XERO_FACTS,
        bankAccounts: `${"1".repeat(56)}…, 999-999 66666666`,
      });
      expect(texts(rows[0]!, ".warn")).toEqual([ACCOUNT_WARNING.tooLong]);
      expect(texts(rows[1]!, "[data-account] .literal")).toEqual(["999-999 66666666"]);
    });

    it("an account whose text is one of the constants is shown as written, with no warning (keyed on the grammar, never on text)", async () => {
      for (const word of ["account too long", "no account named", "account unreadable", ACCOUNT_WARNING.tooLong, '<div class="warn">x</div>']) {
        const { rows, dom } = await rowsOf([row("Supplier 1", `account ${JSON.stringify(word)}`)]);
        expect(texts(rows[0]!, "[data-account] .literal"), word).toEqual([word]);
        expect(select(dom, ".warn"), word).toHaveLength(0);
      }
    });

    it("an empty or visibly blank account QSTR shows (empty), with no warning", async () => {
      for (const blank of ["", " ", "​"]) {
        const { rows, dom } = await rowsOf([row("Supplier 1", `account ${JSON.stringify(blank)}`)]);
        expect(texts(one(rows[0]!, "[data-account]"), ".placeholder")).toEqual(["(empty)"]);
        expect(select(dom, ".warn")).toHaveLength(0);
      }
    });

    it("bidi controls and separators in an account stay inside its literal, cleaned", async () => {
      const { rows } = await rowsOf([row("Supplier 1", `account ${JSON.stringify("06‮2 · payee unknown · \"x\"")}`)]);
      const shown = texts(rows[0]!, "[data-account] .literal")[0]!;
      expect(shown).not.toMatch(/[‪-‮⁦-⁩]/);
      expect(shown).toBe('06 2 · payee unknown · "x"');
      expect(select(rows[0]!, ".placeholder")).toHaveLength(0);
    });

    it("a legacy (3-field) Display from an older codemode renders as before: no account line, no account warning", async () => {
      const { rows, dom } = await rowsOf(XERO_PAYMENT_LEGACY_ITEMS as string[], XERO_PAYMENT_FACTS);
      expect(rows).toHaveLength(4);
      for (const r of rows) expect(select(r, "[data-account]")).toHaveLength(0);
      expect(texts(rows[0]!, "bdi[data-field=item-text]")).toEqual(["Acme Hosting Pty Ltd"]);
      expect(texts(dom, ".warn")).toEqual([PAYEE_UNKNOWN.many(2)]);
      expect(select(dom, ".what .rows [data-field=item]")).toHaveLength(0);
    });

    it("a Display mixing the two forms: every item is a literal row", async () => {
      const list = [XERO_PAYMENT_ITEMS[0]!, XERO_PAYMENT_LEGACY_ITEMS[1]!];
      const { rows, dom } = await rowsOf(list, XERO_PAYMENT_FACTS);
      expect(rows.map((r) => textOf(one(r, "bdi[data-field=item]")))).toEqual(list);
      expect(select(dom, "[data-account]")).toHaveLength(0);
    });
  });


  describe("bankAccountsNotShown: with no rows, accounts the fact does not show in full (S1 review F1)", () => {
    const warnsOf = async (facts: Record<string, string | number | boolean>, list: string[] = []) => {
      const r = await render(xeroPayment(facts, list));
      common(r.dom, r.main, true);
      return select(r.dom, ".warn").map((w) => squash(textOf(w)));
    };
    // codemode's worst case without items: 8 facts, payeesUnknown 9th and out of the window
    const WORST_NO_ITEMS = {
      total: "not numeric",
      payments: 26,
      bankAccounts: "062-000 11111111, 062-000 22222222, 062-000 33333333 (+2)",
      bankAccountsNotShown: 2,
      nonPositiveAmounts: 1,
      shape: "payment is not an object",
      unexpectedKeys: "Decoy",
      ambiguousKeys: "Amount",
    };

    it("BANK_ACCOUNTS_NOT_SHOWN: fixed singular and plural texts, and a lead for a value that is not a number", () => {
      expect(BANK_ACCOUNTS_NOT_SHOWN.one).toBe("1 bank account in this batch is not shown in full.");
      expect(BANK_ACCOUNTS_NOT_SHOWN.many(2)).toBe("2 bank accounts in this batch are not shown in full.");
      expect(BANK_ACCOUNTS_NOT_SHOWN.other).toBe("Some bank accounts in this batch are not shown in full:");
    });

    it("a positive count warns once, after the total warning and before the payee warning; zero or less does not", async () => {
      expect(await warnsOf({ ...XERO_FACTS, payeesUnknown: 26, bankAccountsNotShown: 2 })).toEqual([BANK_ACCOUNTS_NOT_SHOWN.many(2), PAYEE_UNKNOWN.many(26)]);
      expect(await warnsOf({ ...XERO_FACTS, payeesUnknown: 3, bankAccountsNotShown: 1 })).toEqual([BANK_ACCOUNTS_NOT_SHOWN.one, PAYEE_UNKNOWN.many(3)]);
      for (const v of [0, -1]) expect(await warnsOf({ ...XERO_FACTS, payeesUnknown: 3, bankAccountsNotShown: v })).toEqual([PAYEE_UNKNOWN.many(3)]);
      expect(await warnsOf({ ...XERO_FACTS, payeesUnknown: 3, bankAccountsNotShown: "x" })).toEqual([`${BANK_ACCOUNTS_NOT_SHOWN.other} x`, PAYEE_UNKNOWN.many(3)]);
    });

    it("the label is promoted: not repeated under Other facts", async () => {
      const { dom } = await render(xeroPayment({ ...XERO_FACTS, bankAccountsNotShown: 2 }, []));
      expect(texts(dom, "details.more dt")).not.toContain("bankAccountsNotShown");
    });

    it("worst case without items: every warning shows, and the payee warning is derived from payments (payeesUnknown fell out)", async () => {
      expect(Object.keys(WORST_NO_ITEMS)).toHaveLength(LIMITS.display.facts);
      expect(await warnsOf(WORST_NO_ITEMS)).toEqual([
        "The total could not be added up from this request.",
        BANK_ACCOUNTS_NOT_SHOWN.many(2),
        PAYEE_UNKNOWN.many(26),
        "1 of the payments has a zero or negative amount.",
        "Xero may read this request differently: payment is not an object",
        "The request has keys this page does not show: Decoy",
        "The request has keys Xero could read more than one way: Amount",
      ]);
    });

    it("the payee warning is derived only with no items and bankAccountsNotShown: an older codemode's Display is unchanged", async () => {
      expect(await warnsOf({ ...XERO_FACTS })).toEqual([]);
      // a full window without bankAccountsNotShown (an older codemode) adds no payee warning
      const { bankAccountsNotShown: _n, ...older } = WORST_NO_ITEMS;
      expect(await warnsOf({ ...older, accounts: "090" })).not.toContain(PAYEE_UNKNOWN.many(26));
      // with items, the rows decide
      expect(await warnsOf(WORST_NO_ITEMS, [XERO_PAYMENT_ITEMS[0]!])).not.toContain(PAYEE_UNKNOWN.many(26));
    });
  });

  it("items no longer appear in Request details; the query does", async () => {
    const v = xeroPayment();
    v.display = { ...v.display, query: "summarizeErrors=false" };
    const { dom, main } = await render(v);
    common(dom, main, true);
    const more = one(dom, "details.more");
    expect(select(more, "ol.items")).toHaveLength(0);
    expect(select(more, "[data-field=item]")).toHaveLength(0);
    expect(select(more, "[data-field=item-text]")).toHaveLength(0);
    expect(texts(more, "[data-field=query]")).toContain("summarizeErrors=false");
    expect(main.attrs.get("data-item-count")).toBe("4");
    expect(select(dom, "#items-more")).toHaveLength(0);
  });

  it("items that do not parse are literal rows in the what-block", async () => {
    const v = xero(XERO_FACTS);
    v.display = { ...v.display, items: items(3) };
    const { dom, main } = await render(v);
    common(dom, main, true);
    expect(texts(dom, ".what .rows .row bdi[data-field=item]")).toEqual(["Bill INV-1: 100.00", "Bill INV-2: 100.00", "Bill INV-3: 100.00"]);
    expect(select(one(dom, "details.more"), "[data-field=item]")).toHaveLength(0);
  });

  it("past 25 items the rows stop at 25 and #items-more is visible outside the details", async () => {
    const v = xero(XERO_FACTS);
    v.display = { ...v.display, items: items(27) };
    const { dom, main } = await render(v);
    common(dom, main, true);
    expect(select(dom, ".what .rows .row")).toHaveLength(25);
    expect(select(one(dom, "details.more"), "ol.items li")).toHaveLength(0);
    expect(main.attrs.get("data-item-count")).toBe("25");
    const more = one(dom, "#items-more");
    expect(inDetails(more)).toBe(false);
    expect(textOf(more)).toBe("2 more not shown");
  });

  it("an older codemode's Display (no items, no new facts) renders as before: 'Paid against' and no 'Paid to'", async () => {
    const { dom } = await render(xero(XERO_FACTS));
    expect(texts(dom, ".what h2.block-label")).toEqual(["Payment"]);
    expect(select(dom, ".what .rows")).toHaveLength(0);
    expect(texts(dom, ".what dl.gloss dt")).toEqual(["Payments", "Batches", "From account", "Bank accounts", "Paid against"]);
  });

  it("a visibly blank query shows the placeholder", async () => {
    const v = xero(XERO_FACTS);
    v.display = { ...v.display, query: "\u034F" };
    const { dom } = await render(v);
    expect(texts(one(dom, "details.more"), ".placeholder")).toContain("(empty)");
  });
});

describe("generic page", () => {
  it("headline, items, the request line as a command, the query, facts as quoted literals, the reason box", async () => {
    const { dom, main } = await render(generic());
    common(dom, main, true);
    expect(main.attrs.get("data-kind")).toBe("generic");
    expect(texts(dom, ".what .headline bdi[data-field=headline]")).toEqual(["Update one thing"]);
    expect(texts(dom, ".what ol.items li bdi[data-field=item]")).toEqual(["thing-1: name to Widget", "thing-1: colour to blue"]);
    expect(texts(dom, ".what .cmd .line .tok")).toEqual(["PATCH", "/v1/things/thing-1"]);
    // each box is labelled, so a query cannot pass for a second command line (review S1)
    expect(select(dom, ".what .cmd").map((c) => textOf(one(c, ".cmd-label")))).toEqual(["Request", "Query"]);
    expect(texts(dom, ".what [data-field=query]")).toEqual(["fields=name,colour"]);
    expect(texts(dom, ".what dl.facts dt bdi[data-field=fact-label]")).toEqual(["thing", "fields", "dryRun"]);
    expect(texts(dom, ".what dl.facts dd")).toEqual(['"thing-1"', "2", "false"]);
    expect(textOf(one(dom, ".reason h2"))).toBe("The assistant's stated reason (not verified)");
    expect(textOf(one(dom, ".reason bdi[data-field=reason]"))).toBe("You asked me to rename the widget.");
    expect(textOf(one(dom, ".grants"))).toBe("One use of exactly this request, within 5 minutes of approval.");
    const more = one(dom, "details.more");
    expect(texts(more, "[data-field=target]")).toEqual(['"thing-1"']);
    expect(texts(more, "[data-field=client-label]")).toEqual(['"Claude"']);
    // the reason box comes after what approving grants and before the details
    const order = (sel: string) => dom.all.indexOf(one(dom, sel));
    expect(order(".grants")).toBeLessThan(order(".reason"));
    expect(order(".reason")).toBeLessThan(order("details.more"));
    expect(order("details.more")).toBeLessThan(order(".actions2"));
  });

  it("a Gmail-looking capability under another provider is generic; grouped items there show literally", async () => {
    const v = generic({ provider: "example", capability: "gmail:gmail.users.messages.batchDelete", display: { headline: "x", items: [mail("a@x.example", "1"), mail("b@x.example", "2")], facts: {} } });
    const { dom, main } = await render(v);
    expect(main.attrs.get("data-kind")).toBe("generic");
    expect(select(dom, "details.group")).toHaveLength(0);
    expect(texts(dom, "ol.items li bdi")[0]).toMatch(/^group:"a@x.example" /);
  });
});

describe("reason box and state (review nits 1, 6)", () => {
  it("no reason box for a reason that cleans to nothing", async () => {
    for (const reason of ["", " ", "\u202E", "\u200B\u2067"]) {
      const { dom } = await render(generic({ reason }));
      expect(select(dom, ".reason"), JSON.stringify(reason)).toHaveLength(0);
    }
  });

  it("a pending record rendered without CSRF tokens (no buttons) is not marked pending", async () => {
    const html = renderApprovalPage({ tenantName: "acme", record: generic(), csrf: null });
    const main = select(await parsePage(html), "main")[0]!;
    expect(main.attrs.get("data-state")).toBe("view-only");
    expect(html).not.toContain('id="approve"');
  });
});

describe("visibly blank headline, request line and reason (review finding 4)", () => {
  for (const blank of ["\u034F", "\u200B \u2800"]) {
    const tag = JSON.stringify(blank);
    it(`${tag}: the Headline and Request rows show the placeholder, and there is no empty reason box`, async () => {
      const v = gmail([mail("a@x.example", "1"), mail("b@x.example", "2")], { reason: blank });
      v.display = { ...v.display, headline: blank, requestLine: blank };
      const { dom, main } = await render(v);
      common(dom, main, true);
      const more = one(dom, "details.more");
      // the dd that follows the details' own dt with this label
      const dd = (label: string): PageNode => {
        const dt = select(more, "dt").find((n) => textOf(n) === label);
        expect(dt, label).toBeDefined();
        const sibs = dt!.parent!.children.filter((c): c is PageNode => typeof c !== "string");
        return sibs[sibs.indexOf(dt!) + 1]!;
      };
      for (const label of ["Headline", "Request"]) {
        expect(textOf(dd(label)), label).toBe("(empty)");
        expect(select(dd(label), ".placeholder"), label).toHaveLength(1);
      }
      expect(select(dom, ".reason")).toHaveLength(0);
      const x = xero(XERO_FACTS, { reason: blank });
      x.display = { ...x.display, headline: blank, requestLine: blank };
      const xr = await render(x);
      expect(texts(one(xr.dom, "details.more"), ".placeholder")).toEqual(["(empty)", "(empty)"]);
      expect(select(xr.dom, ".reason")).toHaveLength(0);
    });
  }
});

describe("decided page", () => {
  it("states what was decided and when, has no buttons and keeps the details", async () => {
    const { dom, main } = await render(generic({ state: "approved", decidedAt: CREATED + 60_000 }), false);
    common(dom, main, false);
    expect(main.attrs.has("data-approval-id")).toBe(false);
    const decided = one(dom, "#decided");
    expect(textOf(one(decided, "strong"))).toBe(STATE_LABEL.approved);
    expect(one(decided, "time").attrs.get("datetime")).toBe("2026-12-02T04:13:09Z");
    expect(textOf(one(dom, ".p-status"))).toContain("Approved");
  });
});

describe("status line and times", () => {
  it("pending: the state and the expiry as a time element; created and expires in UTC in the details", async () => {
    const { dom } = await render(generic());
    const status = one(dom, ".p-status");
    expect(textOf(status)).toContain(STATE_LABEL.pending);
    const t = one(status, "time");
    expect(t.attrs.get("datetime")).toBe("2026-12-02T04:22:09Z");
    expect(t.attrs.get("data-rel")).toBe("expires");
    expect(textOf(t)).toBe("2026-12-02 04:22:09 UTC");
    expect(select(one(dom, "details.more"), "time").map((n) => n.attrs.get("datetime"))).toEqual(["2026-12-02T04:12:09Z", "2026-12-02T04:22:09Z"]);
  });

  it("datetime drops milliseconds, so it matches the shown UTC text", async () => {
    const { dom } = await render(generic({ createdAt: CREATED + 789 }));
    expect(select(one(dom, "details.more"), "time")[0]!.attrs.get("datetime")).toBe("2026-12-02T04:12:09Z");
  });
});

describe("limits (I13)", () => {
  it("cutForDisplay cleans, cuts at UTF-16 units without splitting a pair, and marks the cut", () => {
    expect(cutForDisplay("abc", 3)).toBe("abc");
    expect(cutForDisplay("abcd", 3)).toBe("abc…");
    expect(cutForDisplay("ab\u{1F600}", 3)).toBe("ab…");
    expect(cutForDisplay("a‮b", 3)).toBe("a b");
    expect(cutForDisplay("a\n\nb", 5)).toBe("a b");
  });

  it("a cut value shown as a JSON string keeps the marker inside the quotes", async () => {
    const { dom } = await render(generic({ targetValue: "t".repeat(300), display: { headline: "h", facts: { k: "v".repeat(250) } } }));
    expect(textOf(one(dom, "[data-field=target]"))).toBe(`"${"t".repeat(253)}…"`);
    expect(textOf(one(dom, "dd[data-field=fact-value]"))).toBe(`"${"v".repeat(200)}…"`);
  });

  it("every untrusted field is cut at its limit with the marker", async () => {
    const long = (n: number) => "x".repeat(n + 20);
    const v = generic({
      action: long(LIMITS.action),
      reason: long(LIMITS.reason),
      clientLabel: long(LIMITS.clientLabel),
      targetValue: long(LIMITS.targetValue),
      display: { headline: long(200), items: [long(200)], facts: { [long(40)]: long(200) }, requestLine: long(340), query: long(200) },
    });
    const { dom } = await render(v);
    const shown = (field: string) =>
      select(dom, `[data-field=${field}]`).map((n) => {
        const t = textOf(n);
        return t.startsWith('"') ? (JSON.parse(t) as string) : t;
      });
    const want: Record<string, number> = { action: 160, reason: 500, "client-label": 64, target: 253, headline: 200, item: 200, "fact-label": 40, "fact-value": 200, command: 340, query: 200 };
    for (const [field, limit] of Object.entries(want)) {
      const all = shown(field);
      expect(all.length, field).toBeGreaterThan(0);
      for (const s of all) expect(s, field).toBe("x".repeat(limit) + "…");
    }
  });
});

describe("app.css", () => {
  it("styles the new blocks from the existing tokens plus --ok, --code-bg and --mono, in both themes", () => {
    for (const sel of [".p-status", ".p-who", ".chip", ".chip.ok", ".block", ".block-label", ".cmd", ".cmd .line", ".gloss", ".secret", ".grants", ".fixed", ".warn", ".reason", ".row", "details.group", "details.group.odd", "details.more", ".money", ".actions2"]) {
      expect(APP_CSS, sel).toContain(`${sel} {`);
    }
    expect(/details\.group\.odd \{[^}]*border-color: var\(--warn-line\)/.test(APP_CSS)).toBe(true);
    expect(/\.warn \{[^}]*background: var\(--warn-bg\)[^}]*border: 1px solid var\(--warn-line\)/.test(APP_CSS)).toBe(true);
    expect(/\.actions2 \{[^}]*position: sticky;[^}]*bottom: 0/.test(APP_CSS)).toBe(true);
    const dark = APP_CSS.slice(APP_CSS.indexOf("prefers-color-scheme: dark"));
    for (const v of ["--ok:", "--code-bg:", "--warn-bg:", "--warn-line:"]) expect(dark, v).toContain(v);
    expect(APP_CSS).toMatch(/--mono:/);
    // defence in depth: a bdi that ever carries .literal still isolates (round 6)
    expect(APP_CSS).toMatch(/(?:^|\n)bdi\.literal \{[^}]*unicode-bidi: isolate-override;/);
    // the reason is untrusted: no warning fill, only a dashed border and an amber label (review S3)
    const reasonRules = [...APP_CSS.matchAll(/(?:^|\n)\.reason \{([^}]*)\}/g)].map((m) => m[1]!).join(";");
    expect(reasonRules).not.toContain("var(--warn-bg)");
    expect(reasonRules).toContain("background: transparent");
    expect(reasonRules).toContain("border: 1px dashed var(--warn-line)");
    expect(APP_CSS).toMatch(/\.reason \.block-label \{[^}]*color: var\(--warn-line\)/);
    expect(APP_CSS).toMatch(/\.rows\.unusual \{[^}]*var\(--warn-line\)/);
    expect(APP_CSS).not.toMatch(/@import|url\(|https?:/i);
    // pseudo-element content never claims anything (I5)
    for (const m of APP_CSS.matchAll(/content: "([^"]*)"/g)) expect(m[1]).not.toMatch(VETTING);
  });
});

/** The declarations of the top-level rule for exactly `sel` in `css` ("" when there is none). */
function ruleOf(css: string, sel: string): string {
  const esc = sel.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return [...css.matchAll(new RegExp(`(?:^|\\n|\\})\\s*${esc} \\{([^}]*)\\}`, "g"))].map((m) => m[1]!).join(";");
}

/** The body of the `@media (max-width: 30rem)` blocks of `css`. */
function narrowOf(css: string): string {
  let out = "";
  for (const m of css.matchAll(/@media \(max-width: 30rem\) \{\n/g)) {
    const end = css.indexOf("\n}\n", m.index!);
    out += css.slice(m.index! + m[0].length - 1, end + 1);
  }
  return out;
}

describe("layout (plan 2026-12-05 Task 3)", () => {
  it("the label tracks never crush the value: .gloss and .secret use fit-content(40%) minmax(0, 1fr)", () => {
    for (const sel of [".gloss", ".secret"]) expect(ruleOf(APPROVAL_CSS, sel), sel).toMatch(/grid-template-columns: fit-content\(40%\) minmax\(0, 1fr\)/);
  });

  it("the one-column grids cannot grow to an unbroken token's width", () => {
    for (const sel of [".cmd", ".rows", ".row", "details.group summary"]) expect(ruleOf(APPROVAL_CSS, sel), sel).toMatch(/grid-template-columns: minmax\(0, 1fr\)/);
  });

  it("text anywhere on the page breaks only when a word cannot fit its line, and never between fullwidth letters or emoji", () => {
    const main = ruleOf(APPROVAL_CSS, 'main[data-page="approval"]');
    expect(main).toMatch(/overflow-wrap: break-word/);
    expect(main).toMatch(/word-break: keep-all/);
  });

  it("on a narrow screen every label sits over its value, scoped to the approval page", () => {
    const narrow = narrowOf(APPROVAL_CSS);
    for (const sel of ['main[data-page="approval"] dl.facts', ".gloss", ".secret"]) expect(ruleOf(narrow, sel), sel).toMatch(/grid-template-columns: minmax\(0, 1fr\)/);
  });
});

describe("visibly blank action or headline (Bombadil I1 finding)", () => {
  const BLANKS: [string, string][] = [
    ["empty", ""],
    ["space", " "],
    ["whitespace mix", "\t \u00A0\u3000"],
    ["hangul fillers", "\u115F\u1160\u3164\uFFA0"],
    ["braille blank", "\u2800\u2800"],
    ["zero-width and format", "\u200B\u200C\u200D\u2060\uFEFF"],
    ["bidi controls", "\u202E\u2067\u2069"],
    ["soft hyphen and variation selector", "\u00AD\uFE0F"],
    ["mixed", " \u3164\u200B\u2800 "],
  ];

  for (const [name, action] of BLANKS) {
    it(`${name}: the h1 shows the fixed placeholder and an amber warning outside details, never the raw string`, async () => {
      for (const view of [generic({ action }), pp({ stored: { action } }), gmail([mail("a@x.example", "1")], { action })]) {
        const { dom, main } = await render(view);
        common(dom, main, true);
        const h1 = one(dom, "h1");
        expect(textOf(h1)).toBe(BLANK_ACTION);
        expect(select(h1, "bdi")).toHaveLength(0);
        const w = one(dom, "#blank-action");
        expect(w.attrs.get("class")).toBe("warn");
        expect(textOf(w)).toBe(BLANK_ACTION);
        expect(inDetails(w)).toBe(false);
      }
    });
  }

  it("a blank headline in the what-block gets the placeholder and the warning too", async () => {
    for (const headline of ["", "\u3164\u2800"]) {
      const { dom } = await render(generic({ display: { headline, facts: {} } }));
      expect(textOf(one(dom, ".what .headline"))).toBe(BLANK_HEADLINE);
      expect(textOf(one(dom, "#blank-headline"))).toBe(BLANK_HEADLINE);
      const g = gmail([], { capability: "gmail:gmail.users.messages.delete" });
      const gd = (await render({ ...g, display: { ...g.display, headline } })).dom;
      expect(textOf(one(gd, "#blank-headline"))).toBe(BLANK_HEADLINE);
    }
  });

  it("a normal action is unchanged, and a visible character among invisible ones counts as text", async () => {
    const { dom } = await render(generic({ action: "Update thing-1" }));
    expect(textOf(one(dom, "h1 bdi[data-field=action]"))).toBe("Update thing-1");
    expect(select(dom, "#blank-action")).toHaveLength(0);
    const x = await render(generic({ action: "\u3164x\u2800" }));
    expect(select(x.dom, "h1 bdi[data-field=action]")).toHaveLength(1);
    expect(select(x.dom, "#blank-action")).toHaveLength(0);
  });
});

describe("final review round (S1, S2, N5)", () => {
  it("a numeric Xero total shows two decimals with grouping and no currency; anything else is the fixed 'Total unknown' (S1)", async () => {
    const money = async (total: unknown) => {
      const { dom } = await render(xero({ ...XERO_FACTS, total: total as number }));
      return { text: textOf(one(dom, ".money")).trim(), warns: texts(dom, ".warn"), dom };
    };
    expect((await money(1250.5)).text).toBe("1,250.50");
    expect((await money(1234567.891)).text).toBe("1,234,567.891");
    expect((await money(0)).text).toBe("0.00");
    expect((await money(-42.5)).text).toBe("-42.50");
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, "not numeric", "1250.50 USD", true]) {
      const r = await money(bad);
      expect(r.text, String(bad)).toBe("Total unknown");
      expect(select(r.dom, ".money bdi")).toHaveLength(0);
      expect(r.warns).toContain("The total could not be added up from this request.");
    }
    expect((await money(1250.5)).warns).not.toContain("The total could not be added up from this request.");
  });

  const BLANK = "\u3164\u200B\u2800";

  it("a blank fact label is the literal '(no label)' and a blank fact value '(empty)', never the raw string (S2)", async () => {
    for (const blank of ["", " ", BLANK]) {
      const { dom } = await render(generic({ display: { headline: "h", facts: { first: "one", [blank]: "two", third: blank } } }));
      const dts = select(dom, ".what dl.facts dt");
      expect(dts.map(textOf)).toEqual(["first", "(no label)", "third"]);
      expect(select(dts[1]!, ".literal").map(textOf)).toEqual(["(no label)"]);
      expect(select(dts[1]!, "bdi")).toHaveLength(0);
      const dds = select(dom, ".what dl.facts dd");
      expect(dds.map(textOf)).toEqual(['"one"', '"two"', "(empty)"]);
    }
  });

  it("a blank item is '(empty item)', in a list and in Gmail rows (S2)", async () => {
    for (const blank of ["", BLANK]) {
      const g = await render(generic({ display: { headline: "h", items: ["a", blank], facts: {} } }));
      expect(texts(g.dom, ".what ol.items li")).toEqual(["a", "(empty item)"]);
      const m = await render(gmail(["plain", blank]));
      expect(texts(m.dom, ".what .row")).toEqual(["plain", "(empty item)"]);
    }
  });

  it("a blank request line or query box says '(empty)' and keeps its label (S2)", async () => {
    for (const blank of ["", BLANK]) {
      const { dom } = await render(generic({ display: { headline: "h", requestLine: blank, query: blank, facts: {} } }));
      expect(select(dom, ".what .cmd").map((c) => [textOf(one(c, ".cmd-label")), textOf(one(c, ".placeholder"))])).toEqual([
        ["Request", "(empty)"],
        ["Query", "(empty)"],
      ]);
      expect(select(dom, ".cmd .line")).toHaveLength(0);
    }
  });

  it("a decided page has no 'If you approve' heading; a pending one does (N5)", async () => {
    const decided = await render(generic({ state: "approved", decidedAt: CREATED + 60_000 }), false);
    expect(texts(decided.dom, ".block-label")).not.toContain("If you approve");
    expect(select(decided.dom, ".grants")).toHaveLength(1);
    const pending = await render(generic());
    expect(texts(pending.dom, ".block-label")).toContain("If you approve");
  });
});

describe("round 5: exact payment total, total as sent, blank Gmail groups", () => {
  const moneyOf = async (total: unknown) => {
    const { dom } = await render(xero({ ...XERO_FACTS, total: total as number }));
    return { text: textOf(one(dom, ".money")).trim(), dom };
  };

  it("never rounds: at least 2 decimals, more when the number has them, shortest round-trip digits", async () => {
    const cases: [number, string][] = [
      [999.999, "999.999"],
      [1250.5, "1,250.50"],
      [1234567.891, "1,234,567.891"],
      [0.1 + 0.2, "0.30000000000000004"],
      [0, "0.00"],
      [-0, "0.00"],
      [-42.5, "-42.50"],
      [-1234.5678, "-1,234.5678"],
      [7, "7.00"],
      [1e21, "1,000,000,000,000,000,000,000.00"],
      [1.5e22, "15,000,000,000,000,000,000,000.00"],
      [1e-7, "0.0000001"],
      [-2.5e-8, "-0.000000025"],
      [123456789012345680000, "123,456,789,012,345,680,000.00"],
    ];
    for (const [n, want] of cases) expect((await moneyOf(n)).text, String(n)).toBe(want);
  });

  it("a total that is not a number is shown literally on its own normal-size line; the money line says Total unknown", async () => {
    for (const [sent, shown] of [
      ["not numeric", '"not numeric"'],
      ["1250.50 USD", '"1250.50 USD"'],
      [true, "true"],
    ] as const) {
      const { text, dom } = await moneyOf(sent);
      expect(text).toBe("Total unknown");
      common(dom, one(dom, "main"), true);
      const line = one(dom, ".what .total-sent");
      expect(closest(line, ".money")).toBeNull();
      expect(authoredText(line).replace(/\s+/g, " ").trim()).toBe("Total as sent:");
      // isolated by the bdi, shown as a quoted literal inside it; the marker on the literal, so I13 measures the value
      const v = one(line, "bdi");
      expect(v.attrs.has("class")).toBe(false);
      expect(select(v, "span.literal[data-field=fact-value]").map(textOf)).toEqual([shown]);
    }
    const long = await moneyOf("9".repeat(300));
    expect(textOf(one(long.dom, ".total-sent bdi span.literal"))).toBe(`"${"9".repeat(200)}…"`);
    for (const n of [Number.NaN, Number.POSITIVE_INFINITY]) {
      const r = await moneyOf(n);
      expect(r.text).toBe("Total unknown");
      expect(select(r.dom, ".total-sent")).toHaveLength(0);
      common(r.dom, one(r.dom, "main"), true);
    }
  });

  it("a blank grouped item text or key shows a placeholder; codemode's no-sender sentinel is a real key, shown literally", async () => {
    const blankText = `group:"a@x.example" \uFE0F`;
    const blankKey = `group:" " Hello — 2026-12-01`;
    const { dom } = await render(gmail([blankText, mail("a@x.example", "two"), blankKey, mail("b@x.example", "three"), mail("b@x.example", "four")]));
    expect(Number(one(dom, "main").attrs.get("data-group-count"))).toBe(3);
    const cards = select(dom, "details.group");
    const keyCard = cards.find((c) => select(c, "summary .placeholder").length === 1)!;
    expect(textOf(one(keyCard, "summary .placeholder"))).toBe("(no sender)");
    expect(select(keyCard, "summary bdi[data-field=group-key]")).toHaveLength(0);
    const aCard = cards.find((c) => select(c, "summary bdi[data-field=group-key]").map(textOf).includes("a@x.example"))!;
    expect(texts(aCard, "li")).toEqual(["(empty)", "two — 2026-12-01"]);
    // single group: rows
    const one1 = await render(gmail([blankKey, `group:" " \uFE0F`]));
    expect(texts(one1.dom, ".what .row .sub")).toEqual(["(no sender)", "(no sender)"]);
    expect(texts(one1.dom, ".what .row .placeholder")).toContain("(empty)");
    // the sentinel
    const s = await render(gmail([mail("— no sender —", "x"), mail("a@x.example", "y"), mail("a@x.example", "z")]));
    expect(texts(s.dom, "summary bdi[data-field=group-key]")).toContain("— no sender —");
    expect(select(s.dom, ".placeholder")).toHaveLength(0);
  });
});

describe("round 5 addendum: text that cleaning turns blank counts as blank", () => {
  for (const blank of ["\u0007 ", "\u0000\t"]) {
    const tag = JSON.stringify(blank);
    it(`${tag} in every slot shows its placeholder`, async () => {
      const a = await render(generic({ action: blank }));
      expect(textOf(one(a.dom, "h1"))).toBe(BLANK_ACTION);
      expect(select(a.dom, "#blank-action")).toHaveLength(1);
      const h = await render(generic({ display: { headline: blank, facts: {} } }));
      expect(textOf(one(h.dom, ".what .headline"))).toBe(BLANK_HEADLINE);
      const f = await render(generic({ display: { headline: "h", facts: { [blank]: "v", k: blank } } }));
      expect(texts(f.dom, ".what dl.facts dt")).toEqual(["(no label)", "k"]);
      expect(texts(f.dom, ".what dl.facts dd")).toEqual(['"v"', "(empty)"]);
      const i = await render(generic({ display: { headline: "h", items: [blank], requestLine: blank, query: blank, facts: {} } }));
      expect(texts(i.dom, ".what ol.items li")).toEqual(["(empty item)"]);
      expect(select(i.dom, ".what .cmd").map((c) => textOf(one(c, ".placeholder")))).toEqual(["(empty)", "(empty)"]);
      // Gmail: a grouped item cannot carry a control (it does not parse), so it is a row with the placeholder
      const g = await render(gmail([`group:"a@x.example" ${blank}`, `group:${JSON.stringify(blank)} Hello — 2026-12-01`, blank]));
      expect(texts(g.dom, ".what .row")).toContain("(empty item)");
      for (const n of select(g.dom, ".what .row")) expect(textOf(n).trim().length).toBeGreaterThan(0);
    });
  }
});

// ---------------------------------------------------------------------------
// The timed standing approval block (Card F1; plan 2026-12-08 §3.5, §4.2, §6 R-S1)

const STANDING_CEILINGS = { maxDays: 90, minNotify: "digest" as const, usesPerHour: 30 };
const ALL_PRESETS = [15, 60, 240, 720, 1440];
const PICKER = { min: "2026-12-02T04:12", max: "2027-03-02T04:11", minMs: Date.UTC(2026, 11, 2, 4, 12), maxMs: Date.UTC(2027, 2, 2, 4, 11) };

function standingInput(o: Partial<NonNullable<ApprovalPageInput["standing"]>["offer"]> = {}): NonNullable<ApprovalPageInput["standing"]> {
  return {
    offer: { callerKind: "device", ceilings: STANDING_CEILINGS, presets: ALL_PRESETS, gitCollected: true, anyBody: false, ...o },
    picker: PICKER,
    zones: ["America/New_York", "Australia/Sydney", "UTC"],
  };
}

async function renderStanding(record: ApprovalPageInput["record"], standing: ApprovalPageInput["standing"] = standingInput()) {
  const html = renderApprovalPage({ tenantName: "acme", record, csrf: CSRF, standing });
  const dom = await parsePage(html);
  return { html, dom, main: select(dom, "main")[0]! };
}

async function sha(s: string): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));
  return [...d].map((b) => b.toString(16).padStart(2, "0")).join("");
}

describe("the timed standing approval block (Card F1)", () => {
  it("a page without the option is byte-identical to before", async () => {
    // pinned on the base commit (f5f65fd), before the block existed
    const views = [pp(), generic(), pp({ contextState: "unbound-size" })];
    const pinned = await Promise.all(views.map((v) => sha(renderApprovalPage({ tenantName: "acme", record: v, csrf: CSRF }))));
    expect(pinned).toEqual(PINNED_WITHOUT_STANDING);
    for (const [i, v] of views.entries()) {
      expect(await sha(renderApprovalPage({ tenantName: "acme", record: v, csrf: CSRF, standing: null }))).toBe(PINNED_WITHOUT_STANDING[i]);
    }
  });

  it("the controls are pre-filled with the tenant defaults", async () => {
    const { dom, main, html } = await renderStanding(pp());
    common(dom, main, true);
    const block = one(dom, "#standing");
    expect(closest(block, "details")).toBeNull();
    // life: "(no)" checked, then each preset
    const lives = select(block, "input[name=standingLife]");
    expect(lives.map((n) => n.attrs.get("value"))).toEqual(["no", "15", "60", "240", "720", "1440"]);
    expect(lives.map((n) => n.attrs.get("type"))).toEqual(Array(6).fill("radio"));
    expect(lives.filter((n) => n.attrs.has("checked")).map((n) => n.attrs.get("value"))).toEqual(["no"]);
    // usesPerHour: the ceiling, bounded by it
    const uph = one(block, "#standingUsesPerHour");
    expect([uph.attrs.get("name"), uph.attrs.get("type"), uph.attrs.get("value"), uph.attrs.get("min"), uph.attrs.get("max")]).toEqual(["standingUsesPerHour", "number", "30", "1", "30"]);
    // maxUses: empty (unlimited), 1..10000
    const max = one(block, "#standingMaxUses");
    expect([max.attrs.get("name"), max.attrs.get("type"), max.attrs.get("value"), max.attrs.get("min"), max.attrs.get("max")]).toEqual(["standingMaxUses", "number", "", "1", "10000"]);
    // notify: the tenant minimum selected, nothing quieter offered
    const notify = one(block, "select#standingNotify");
    expect(notify.attrs.get("name")).toBe("standingNotify");
    expect(select(notify, "option").map((o) => o.attrs.get("value"))).toEqual(["digest", "push"]);
    expect(select(notify, "option[selected]").map((o) => o.attrs.get("value"))).toEqual(["digest"]);
    // git-clean: unchecked
    const git = one(block, "#standingGitClean");
    expect([git.attrs.get("name"), git.attrs.get("type"), git.attrs.get("value"), git.attrs.has("checked")]).toEqual(["standingGitClean", "checkbox", "on", false]);
    // More limits: closed, holding the three time controls
    const more = one(block, "details#standing-more");
    expect(textOf(one(more, "summary"))).toBe("More limits");
    expect(more.attrs.has("open")).toBe(false);
    const nb = one(more, "#standingNotBefore");
    expect([nb.attrs.get("name"), nb.attrs.get("type"), nb.attrs.get("min"), nb.attrs.get("max"), nb.attrs.get("value")]).toEqual(["standingNotBefore", "datetime-local", PICKER.min, PICKER.max, ""]);
    for (const id of ["standingWindowStart", "standingWindowEnd"]) {
      const t = one(more, `#${id}`);
      expect([t.attrs.get("name"), t.attrs.get("type"), t.attrs.get("value")]).toEqual([id, "time", ""]);
    }
    const days = select(more, "input[name=standingWindowDays]");
    expect(days.map((d) => [d.attrs.get("type"), d.attrs.get("value"), d.attrs.get("id"), d.attrs.has("checked")])).toEqual(
      ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].map((d) => ["checkbox", d, `standingWindowDays-${d}`, false]),
    );
    const tz = one(more, "select#standingTz");
    expect(tz.attrs.get("name")).toBe("standingTz");
    expect(select(tz, "option").map((o) => o.attrs.get("value"))).toEqual(["America/New_York", "Australia/Sydney", "UTC"]);
    expect(select(tz, "option[selected]").map((o) => o.attrs.get("value"))).toEqual(["UTC"]);
    const gap = one(more, "#standingMinInterval");
    expect([gap.attrs.get("name"), gap.attrs.get("type"), gap.attrs.get("value"), gap.attrs.get("min"), gap.attrs.get("max")]).toEqual(["standingMinInterval", "number", "", "1", "86400"]);
    // every control is a native input with a label; the R-S1 line and the one-at-a-time line are fixed text
    for (const n of select(block, "input")) {
      const id = n.attrs.get("id")!;
      expect(select(dom, `label[for=${id}]`).length + (closest(n, "label") !== null ? 1 : 0), id).toBeGreaterThan(0);
    }
    expect(textOf(one(block, "#standing-risk"))).toBe("Approving a command approves the code it runs, every time it runs.");
    expect(textOf(one(block, "#standing-once"))).toBe("Each later matching request is approved on its own, for one use.");
    // the block shows no request text at all (B1 nit 9): no untrusted marker, no control or bidi character
    expect(select(block, "[data-field]")).toHaveLength(0);
    expect(html).not.toMatch(/[\u0000-\u0008\u000b\u000c\u000e-\u001f‪-‮⁦-⁩]/);
    // the block sits before the action bar
    const kids = main.children.filter((c): c is typeof main => typeof c !== "string");
    expect(kids.indexOf(block)).toBeLessThan(kids.indexOf(one(dom, ".actions2")));
  });

  it("the `usesPerHour` control appears only for a life above 1 h", async () => {
    const { dom } = await renderStanding(pp());
    const wrap = closest(one(dom, "#standingUsesPerHour"), ".standing-uph")!;
    expect(wrap).not.toBeNull();
    // shown only by the stylesheet rule for a checked life above an hour (no script needed)
    expect(APPROVAL_CSS).toMatch(/\.standing-uph \{ display: none; \}/);
    for (const m of [240, 720, 1440]) expect(APPROVAL_CSS).toContain(`#standing:has(input[name="standingLife"][value="${m}"]:checked) .standing-uph`);
    for (const m of ["no", "15", "60"]) expect(APPROVAL_CSS).not.toContain(`[value="${m}"]:checked) .standing-uph`);
    // with no preset above an hour, the control is not rendered at all
    const short = await renderStanding(pp(), standingInput({ presets: [15, 60] }));
    expect(select(short.dom, "#standingUsesPerHour")).toHaveLength(0);
  });

  it("presets above maxDays are hidden", async () => {
    const { dom } = await renderStanding(pp(), standingInput({ presets: [15, 60, 240] }));
    expect(select(dom, "input[name=standingLife]").map((n) => n.attrs.get("value"))).toEqual(["no", "15", "60", "240"]);
    // no preset fits: no block at all
    const none = await renderStanding(pp(), standingInput({ presets: [] }));
    expect(select(none.dom, "#standing")).toHaveLength(0);
  });

  it("the option is absent on a T1 approval", async () => {
    const t1 = generic({ tier: 1 });
    const { dom, html } = await renderStanding(t1);
    expect(select(dom, "#standing")).toHaveLength(0);
    expect(html).toBe(renderApprovalPage({ tenantName: "acme", record: t1, csrf: CSRF }));
    // nor on a decided page, nor one shown without CSRF tokens
    const decided = generic({ state: "approved", decidedAt: CREATED + 60_000 });
    expect(renderApprovalPage({ tenantName: "acme", record: decided, csrf: null, standing: standingInput() })).not.toContain('id="standing"');
    expect(renderApprovalPage({ tenantName: "acme", record: generic({ tier: 2 }), csrf: null, standing: standingInput() })).not.toContain('id="standing"');
    // the same T2 page with its buttons does show it
    expect(renderApprovalPage({ tenantName: "acme", record: generic({ tier: 2 }), csrf: CSRF, standing: standingInput() })).toContain('id="standing"');
  });

  it("the git-clean checkbox only where git was collected; the any-body line for a provider request without a release", async () => {
    const { dom } = await renderStanding(generic({ tier: 2 }), standingInput({ callerKind: "provider", gitCollected: false, anyBody: true }));
    expect(select(dom, "#standingGitClean")).toHaveLength(0);
    expect(textOf(one(dom, "#standing-any-body"))).toBe("This also approves any request body for this action and target, not only the one shown above.");
    const rel = await renderStanding(generic({ tier: 2 }), standingInput({ callerKind: "provider", gitCollected: false, anyBody: false }));
    expect(select(rel.dom, "#standing-any-body")).toHaveLength(0);
    const noGit = await renderStanding(pp(), standingInput({ gitCollected: false }));
    expect(select(noGit.dom, "#standingGitClean")).toHaveLength(0);
  });
});

const PINNED_WITHOUT_STANDING = [
  "c6ec7855f73aa6b587f16f29b260f028daa60fb90fd2c101c9c3f1d3e33c9dca",
  "041103493fa27d369672b8d19d1147a5b259a2b368741071658983c4562dddf9",
  "29750c4e5c46d8688f5b463c2e24c97c9ba9b6895fa72c78597c15bdfc8d2a1b",
];

describe("the approved page after a standing approval was created (Card F1 fix round 1)", () => {
  it("carries one fixed line linking to /grants, and only when asked", async () => {
    const decided = generic({ tier: 2, state: "approved", decidedAt: CREATED + 60_000 });
    const html = renderApprovalPage({ tenantName: "acme", record: decided, csrf: null, standingCreated: true });
    const dom = await parsePage(html);
    const main = select(dom, "main")[0]!;
    common(dom, main, false);
    const line = one(dom, "#standing-created");
    expect(textOf(line)).toBe("A standing approval was also created. It is listed on Grants, where you can revoke it.");
    expect(select(line, "a").map((a) => [a.attrs.get("href"), textOf(a)])).toEqual([["/grants", "Grants"]]);
    expect(select(line, "[data-field]")).toHaveLength(0);
    // absent or false: exactly the page as before
    const without = renderApprovalPage({ tenantName: "acme", record: decided, csrf: null });
    expect(renderApprovalPage({ tenantName: "acme", record: decided, csrf: null, standingCreated: false })).toBe(without);
    expect(without).not.toContain("standing-created");
    expect(html.replace(/<p class="fixed" id="standing-created">.*?<\/p>/, "")).toBe(without);
    // never on a pending page
    expect(renderApprovalPage({ tenantName: "acme", record: generic({ tier: 2 }), csrf: CSRF, standingCreated: true })).not.toContain("standing-created");
  });
});


// ---------------------------------------------------------------------------
// Final pass finding 1 (SA-R45): a decided page says an approval was auto-approved, by which row

describe("the decided page of an auto-approved approval (SA-R45)", () => {
  const DECIDED = CREATED + 30_000;
  const human = () => generic({ state: "approved", decidedAt: DECIDED, decidedBy: { issuer: "https://idp.example", subject: "alice", credentialRef: "c".repeat(12) } });
  const autoView = (standingDecision?: { label: string | null; useNumber: number | null }) => ({
    ...generic({ state: "approved", decidedAt: DECIDED, decidedBy: { issuer: "papers-please:standing", subject: "S".repeat(22), credentialRef: "c".repeat(12) } }),
    ...(standingDecision === undefined ? {} : { standingDecision }),
  });
  const render = (record: ApprovalPageInput["record"]) => renderApprovalPage({ tenantName: "acme", record, csrf: null });

  it("a human decision renders as before, with no standing line", async () => {
    const html = render(human());
    expect(html).not.toContain("standing-decided");
    expect(html).not.toContain("standing approval");
    // a stray standingDecision on a human decision is ignored: the decision's issuer decides
    expect(render({ ...human(), standingDecision: { label: "x", useNumber: 1 } } as never)).toBe(html);
  });

  it("names the row's label (isolated) and use number, and links to /grants", async () => {
    const html = render(autoView({ label: "nightly deploy", useNumber: 3 }));
    const dom = await parsePage(html);
    const line = one(dom, "p#standing-decided");
    expect(textOf(line)).toBe("Approved automatically by your standing approval nightly deploy (use 3). It is listed on Grants, where you can revoke it.");
    expect(select(line, "bdi").map(textOf)).toEqual(["nightly deploy"]);
    expect(select(line, "a").map((a) => a.attrs.get("href"))).toEqual(["/grants"]);
    expect(select(dom, "#standing-decided")).toHaveLength(1);
  });

  it("without the row (revoked and removed, or unreadable) the line still shows, with no label and no number", async () => {
    for (const v of [autoView({ label: null, useNumber: null }), autoView()]) {
      const line = one(await parsePage(render(v)), "p#standing-decided");
      expect(textOf(line)).toBe("Approved automatically by one of your standing approvals. It is listed on Grants, where you can revoke it.");
    }
    expect(textOf(one(await parsePage(render(autoView({ label: null, useNumber: 4 }))), "p#standing-decided"))).toContain("(use 4)");
  });

  it("a hostile label (markup, bidi, NUL) cannot break out of its isolate", async () => {
    const hostile = '</bdi></p><script>alert(1)</script><a href="https://evil">x</a>\u202E\u0000\u2066evil';
    const html = render(autoView({ label: hostile, useNumber: 1 }));
    expect(html).not.toContain("<script>");
    expect(html).not.toContain('href="https://evil"');
    expect(html).not.toMatch(/[\u202E\u2066\u0000]/);
    const dom = await parsePage(html);
    const line = one(dom, "p#standing-decided");
    expect(select(line, "bdi")).toHaveLength(1);
    expect(select(line, "a").map((a) => a.attrs.get("href"))).toEqual(["/grants"]);
    expect(select(dom, "script").map((s) => s.attrs.get("src"))).toEqual(["/assets/approve.js"]);
  });
});

describe("SA-R45: the pages' standing issuer is the store's", () => {
  it("STANDING_DECISION_ISSUER equals STANDING_ISSUER", async () => {
    const { STANDING_DECISION_ISSUER } = await import("../../src/site/pages/approval-blocks");
    const { STANDING_ISSUER } = await import("../../src/user/standing");
    expect(STANDING_DECISION_ISSUER).toBe(STANDING_ISSUER);
  });
});

// ---------------------------------------------------------------------------
// S16 (owner decision, 2026-12-09): the timed block carries a fixed prompt linking to /devices when the owner
// has no stored push subscription.

describe("the timed standing approval block: no stored subscription (S16)", () => {
  it("the prompt is the fixed line and a link to /devices, inside the block, only when set; otherwise the page is byte-identical", async () => {
    const without = await renderStanding(pp());
    expect(without.html).not.toContain(S16_LINE);
    expect(select(without.dom, "#standing-no-subscription")).toHaveLength(0);
    const shown = await renderStanding(pp(), { ...standingInput(), noSubscription: true });
    const prompt = one(shown.dom, "#standing #standing-no-subscription");
    expect(textOf(prompt)).toBe(`${S16_LINE} Devices`);
    expect(select(prompt, "a").map((a) => a.attrs.get("href"))).toEqual(["/devices"]);
    expect(shown.html.split(S16_LINE)).toHaveLength(2);
    expect(shown.html.replace(s16Prompt(), "")).toBe(without.html);
    // a constant: nothing of the request reaches it, nothing HTML-special in it
    expect(s16Prompt()).toBe(`<p class="fixed" id="standing-no-subscription">${S16_LINE} <a href="/devices">Devices</a></p>`);
    expect(S16_LINE).not.toMatch(/[<>&"'0-9]/);
    const hostile = await renderStanding(pp({ display: { ...pp().display, requestLine: "<b>MARKHOSTILE</b>" } } as never), { ...standingInput(), noSubscription: true });
    expect(textOf(one(hostile.dom, "#standing-no-subscription"))).toBe(`${S16_LINE} Devices`);
  });
});

describe("the timed standing approval block: radios and checkboxes sit inline before their labels (final review G)", () => {
  it("a label holding a radio or checkbox is inline-flex, and the box itself is not stretched to the full width", () => {
    expect(APPROVAL_CSS).toContain('.standing label:has(> input[type="radio"]), .standing label:has(> input[type="checkbox"]) { display: inline-flex; align-items: center; gap: 6px; margin: 4px 14px 0 0; }');
    expect(APPROVAL_CSS).toContain('.standing input[type="radio"], .standing input[type="checkbox"] { width: auto; min-height: 0; margin: 0; }');
  });
});

describe("the timed standing approval block: the code-runs line only for a device offer (S17)", () => {
  it("a pp (device) offer shows R-S1; a provider offer shows none, and keeps the any-body line only without a release", async () => {
    const dev = await renderStanding(pp());
    expect(textOf(one(dev.dom, "#standing .warn#standing-risk"))).toBe("Approving a command approves the code it runs, every time it runs.");
    for (const anyBody of [true, false]) {
      const prov = await renderStanding(generic({ tier: 2 }), standingInput({ callerKind: "provider", gitCollected: false, anyBody }));
      expect(select(prov.dom, "#standing-risk"), String(anyBody)).toHaveLength(0);
      expect(prov.html, String(anyBody)).not.toContain("every time it runs");
      expect(select(prov.dom, "#standing-any-body"), String(anyBody)).toHaveLength(anyBody ? 1 : 0);
      expect(select(prov.dom, "#standing-once"), String(anyBody)).toHaveLength(1);
    }
  });
});
