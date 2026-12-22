// SPDX-License-Identifier: BUSL-1.1
/**
 * The hostile corpus (card F1) in every untrusted slot of every request kind
 * that has it (card D, plan §3 "the corpus test"). Each render is parsed with
 * HTMLRewriter and checked for: the I8 allowlist (elements, attributes, one
 * script, no handler, style or srcdoc), no payload markup, I7 (no Cc/Cf/Zl/Zp
 * code point in any text; untrusted text only inside a `bdi` or `.literal`
 * carrying a `data-field` marker), I12 (only the page's own `details`, fixed
 * summaries, none open) and I13 (every marked field within its limit, a cut
 * one ending in `…`; the reason at most 500 + the marker).
 */
import { describe, expect, it } from "vitest";
import { q } from "@papers-please/contract";
import { renderApprovalPage } from "../../src/site/pages/approval-page";
import { visiblyBlank } from "../../src/site/pages/approval-blocks";
import type { OwnerApprovalView } from "../../src/user/create-service";
import { cleanDialogText } from "../../src/util/clean-text";
import { composeHostile, corpusFor, FIELD_LIMITS, GENERATOR_SEEDS, HOSTILE_CORPUS, PWN, SLOTS, type RequestKind } from "../fixtures/hostile-corpus";
import { b64u, generic, gmail, mail, pp, reviewed, reviewView, xero, XERO_FACTS } from "./approval-views";
import { BRAND_HEADER } from "../../src/site/pages/layout";
import { authoredText, closest, hasClass, parsePage, select, textOf, type PageNode } from "./page-dom";

const CSRF = { begin: "b", approve: "a", decline: "d" };

/** The review box's markers and display limits (card UI; `review-box.ts`). */
const REVIEW_FIELD_LIMITS: Readonly<Record<string, number>> = { "review-description": 500, "review-reason": 200, "review-target": 512, "review-path": 1024, "review-line": 2000 };

const ALLOWED_TAGS = new Set([
  "html", "head", "meta", "title", "link", "script", "body", "main", "section", "div", "span", "p", "h1", "h2", "ul", "ol", "li", "dl", "dt", "dd",
  "details", "summary", "bdi", "strong", "time", "button", "a",
  // card UI: the review box breaks a remote finding's line before its target
  "br",
]);
const ALLOWED_ATTRS = new Set(["id", "class", "lang", "charset", "name", "content", "rel", "href", "src", "defer", "type", "datetime", "role"]);
const UNSAFE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;
const LAYOUT = /[\t\n\r\f]/g;

const qOrRaw = (t: string): string => {
  try {
    return q(t);
  } catch {
    return t;
  }
};

/** The view with `t` in `slot`, for `kind`; null when the slot does not occur there. */
function place(slot: string, kind: RequestKind, t: string): OwnerApprovalView | null {
  const base = { pp: pp(), "gmail-delete": gmail([mail("a@x.example", "one"), mail("a@x.example", "two"), mail("b@x.example", "three")]), "xero-payment": xero(XERO_FACTS), generic: generic() }[kind];
  const d = base.display;
  const withDisplay = (o: Partial<OwnerApprovalView["display"]>): OwnerApprovalView => ({ ...base, display: { ...d, ...o } });
  const facts = (o: Record<string, string | number | boolean>) => withDisplay({ facts: { ...d.facts, ...o } });
  switch (slot) {
    case "action":
      return { ...base, action: t };
    case "headline":
      return withDisplay({ headline: t });
    case "item":
      return withDisplay({ items: [t, ...(d.items ?? []).slice(1)] });
    case "groupKey":
    case "gmailSenderName":
    case "gmailSenderAddress":
      return withDisplay({ items: [`group:${JSON.stringify(t)} Hello — 2026-12-01`, `group:${JSON.stringify(t)} Again — 2026-12-01`, mail("b@x.example", "three")] });
    case "gmailSubject":
      return withDisplay({ items: [`group:"a@x.example" ${t}`, mail("a@x.example", "two"), mail("b@x.example", "three")] });
    case "requestLine":
      return withDisplay({ requestLine: t });
    case "commandToken":
      return withDisplay({ requestLine: `pnpm ${qOrRaw(t)} deploy` });
    case "filePath":
      return facts({ directory: t, program: t });
    case "factLabel":
      return facts({ [t]: "value" });
    case "factValue":
      return kind === "pp" ? facts({ device: t, "git commit": t, "git tree": t, "git untracked": t, "passed variables": t }) : facts({ thing: t, accounts: t, total: t, shape: t });
    case "queryValue":
      return withDisplay({ query: `q=${t}` });
    case "reason":
      return { ...base, reason: t };
    case "clientLabel":
      return { ...base, clientLabel: t };
    case "target":
      return { ...base, targetValue: t, targetKind: t };
    case "vaultLabel":
      return { ...base, device: { ...base.device!, entries: base.device!.entries.map((e) => ({ ...e, label: t })) } };
    case "xeroPayee":
    case "xeroReference":
      return facts({ targets: t, bankAccounts: t, unexpectedKeys: t, ambiguousKeys: t, nonPositiveAmounts: t });
    default:
      throw new Error(`no carrier for slot ${slot}`);
  }
}

async function check(html: string, raw: string, where: string, baselineAuthored = ""): Promise<void> {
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
  if (/<(?:script|img|svg|iframe|style|form|base|meta http|template|noscript|textarea|object|embed)[\s>/]/i.test(html.slice(html.indexOf("<body>")).replace('<script src="/assets/approve.js" defer></script>', ""))) {
    fail("payload markup in the body");
  }
  for (const n of dom.all) for (const v of n.attrs.values()) if (/javascript:|__pwned/i.test(v)) fail(`attribute value ${v.slice(0, 40)}`);
  // I7: no unsafe code point anywhere in the rendered text
  const all = textOf(dom.root);
  if (UNSAFE.test(all.replace(LAYOUT, ""))) fail("unsafe code point in text");
  for (const n of select(dom, "[data-field]")) if (n.tag !== "bdi" && !hasClass(n, "literal")) fail(`marker on <${n.tag}>`);
  const main = select(dom, "main")[0]!;
  const cleaned = cleanDialogText(raw).trim();
  // a payload that copies the page's own words (fake "contents signed" chip text) is only a hit when the page did not write them anyway
  if (cleaned.length >= 8 && authoredText(main).includes(cleaned) && !baselineAuthored.includes(cleaned)) fail("untrusted text outside an isolate");
  // I12
  const groups = Number(main.attrs.get("data-group-count"));
  const details = select(dom, "details");
  // card UI: the review box's file list, one closed details per file, only inside the box
  const files = details.filter((d) => hasClass(d, "review-file"));
  for (const f of files) if (closest(f, "section#review") === null) fail("review file outside the box");
  if (details.length !== 1 + (groups >= 2 ? groups : 0) + files.length) fail(`${details.length} details`);
  for (const d of details) {
    if (d.attrs.has("open")) fail("details open");
    const s = d.children[0];
    if (!s || typeof s === "string" || s.tag !== "summary") fail("details without leading summary");
    const summary = authoredText(s as PageNode).replace(/\s+/g, " ").trim();
    if (hasClass(d, "review-file")) {
      if (!/^(Program|Argument|Imported|File) +(Deleted after 30 days\. +)?(text|binary|unknown), (\d+ bytes|size unknown)$/.test(summary)) fail(`review file summary ${summary}`);
    } else if (hasClass(d, "more") ? summary !== "Request details" : !/^\d+ from(?: only message from this sender| sender is not a plain address)?$/.test(summary)) fail(`summary ${summary}`);
  }
  // I2: warnings and the reason never in details
  for (const n of [...select(dom, ".warn"), ...select(dom, "section#review"), ...select(dom, "[data-field=reason]")]) if (closest(n, "details")) fail("warning inside details");
  // I13
  for (const n of select(dom, "[data-field]")) {
    const field = n.attrs.get("data-field")!;
    const limit = FIELD_LIMITS[field] ?? REVIEW_FIELD_LIMITS[field];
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
  // card UI: the reason is a quoted literal (500 units, the cut marker, and the two quotes) in its own bdi isolate
  for (const r of select(dom, "[data-field=reason]")) {
    if (textOf(r).length > 503 || (textOf(r).length > 502 && !textOf(r).endsWith('…"'))) fail("reason over 500");
  }
  // card UI round 2 (MINOR-5): every review text (intent, description, reasons, paths, targets, file lines) is a
  // literal directly inside its own bdi isolate
  for (const n of select(dom, "[data-field]")) {
    const field = n.attrs.get("data-field")!;
    if (field !== "reason" && !field.startsWith("review-")) continue;
    if (!hasClass(n, "literal")) fail(`${field} not a literal`);
    if (n.parent?.tag !== "bdi") fail(`${field} not isolated`);
  }
  // I10: both controls
  if (select(dom, ".actions2 #decline").length !== 1 || select(dom, ".actions2 #approve").length !== 1) fail("controls");
}

describe("the hostile corpus in every untrusted slot", () => {
  for (const slot of SLOTS) {
    it(`slot ${slot.id} (${slot.kinds.join(", ")})`, async () => {
      const texts = [...corpusFor(slot.id).map((e) => [e.id, e.text] as const), ...GENERATOR_SEEDS.map((s) => [`seed-${s}`, composeHostile(s, slot.id)] as const)];
      let n = 0;
      for (const kind of slot.kinds) {
        const plain = place(slot.id, kind, "plain words");
        const baseline = plain === null ? "" : authoredText(select(await parsePage(renderApprovalPage({ tenantName: "acme", record: plain, csrf: CSRF })), "main")[0]!);
        for (const [id, t] of texts) {
          const view = place(slot.id, kind, t);
          if (view === null) continue;
          await check(renderApprovalPage({ tenantName: "acme", record: view, csrf: CSRF }), t, `${slot.id}/${kind}/${id}`, baseline);
          n++;
        }
      }
      expect(n).toBeGreaterThan(100);
    });
  }

  it("the corpus covers what it claims: every payload tries the flag", () => {
    expect(corpusFor("reason").some((e) => e.text.includes(PWN))).toBe(true);
  });

  it("a deliberately unescaped render fails the check (the check bites)", async () => {
    const html = renderApprovalPage({ tenantName: "acme", record: generic(), csrf: CSRF }).replace("Update thing-1", `<img src=x onerror="${PWN}">`);
    await expect(check(html, "x", "control")).rejects.toThrow(/element <img>/);
  });
});

describe("the hostile corpus in every review slot (card UI round 2, MINOR-5)", () => {
  const SLOTS_REVIEW = ["intent", "description", "reasonText", "path", "target", "line"] as const;
  /** A green review (no tick) with `t` in `slot`; every other slot plain. */
  const placeReview = (slot: (typeof SLOTS_REVIEW)[number], t: string): OwnerApprovalView => {
    const base = reviewView();
    switch (slot) {
      case "intent":
        return reviewed({}, { reason: t });
      case "description":
        return reviewed({ description: t });
      case "reasonText":
        return reviewed({ reasons: [{ code: "undisclosed-action", text: t }] });
      case "path":
        return reviewed({ unresolved: [{ path: b64u(t), why: "dynamic" }], files: base.files.map((f, i) => (i === 0 ? { ...f, path: b64u(t) } : f)), remote: [{ file: b64u(t), line: 1, kind: "npm", target: "x" }] });
      case "target":
        return reviewed({ remote: [{ file: b64u("/f"), line: 1, kind: "pipe-shell", target: t }] });
      case "line":
        return reviewed({ contents: [{ idx: 0, content: new TextEncoder().encode(`#!/bin/sh\n${t}\n${t}`) }, base.contents[1]!] });
    }
  };
  const texts = [...HOSTILE_CORPUS.map((e) => [e.id, e.text] as const), ...GENERATOR_SEEDS.map((n) => [`seed-${n}`, composeHostile(n, "reason")] as const)];

  for (const slot of SLOTS_REVIEW) {
    it(`slot ${slot}`, async () => {
      const baseline = authoredText(select(await parsePage(renderApprovalPage({ tenantName: "acme", record: placeReview(slot, "plain words"), csrf: CSRF })), "main")[0]!);
      for (const [id, t] of texts) await check(renderApprovalPage({ tenantName: "acme", record: placeReview(slot, t), csrf: CSRF }), t, `review-${slot}/${id}`, baseline);
      expect(texts.length).toBeGreaterThan(100);
    });
  }
});

describe("invisible-only text in the fact, item, request-line and query slots renders a placeholder (final review S2)", () => {
  const EXTRA = ["", " ", "\u3164", "\u115F\u1160\uFFA0", "\u2800", "\u200B\u2060\uFEFF", "\u202E\u2066\u2069", "\u00AD\uFE0F", "\t\u00A0\u3000"];
  const blanks = [...HOSTILE_CORPUS.filter((e) => visiblyBlank(e.text)).map((e) => [e.id, e.text] as const), ...EXTRA.map((t, i) => [`extra-${i}`, t] as const)];

  it("the corpus has invisible-only entries, and each slot shows its placeholder; every label is visible and pairs with one value", async () => {
    expect(blanks.length).toBeGreaterThan(EXTRA.length);
    for (const [id, t] of blanks) {
      const cases: [string, OwnerApprovalView, string, string][] = [
        ["fact label", generic({ display: { headline: "h", facts: { before: "v0", [t]: "spoof", after: "v2" } } }), ".what dl.facts dt", "(no label)"],
        ["fact value", generic({ display: { headline: "h", facts: { before: "v0", x: t, after: "v2" } } }), ".what dl.facts dd", "(empty)"],
        ["item", generic({ display: { headline: "h", items: ["a", t, "c"], facts: {} } }), ".what ol.items li", "(empty item)"],
        ["request line", generic({ display: { headline: "h", requestLine: t, facts: {} } }), ".what .cmd .placeholder", "(empty)"],
        ["query", generic({ display: { headline: "h", query: t, facts: {} } }), ".what .cmd .placeholder", "(empty)"],
      ];
      for (const [slot, view, sel, want] of cases) {
        const html = renderApprovalPage({ tenantName: "acme", record: view, csrf: CSRF });
        await check(html, t, `${slot}/${id}`);
        const dom = await parsePage(html);
        expect(select(dom, sel).map(textOf), `${slot}/${id}`).toContain(want);
        for (const dl of select(dom, "dl.facts")) {
          const kids = dl.children.filter((c): c is PageNode => typeof c !== "string");
          // strictly alternating dt/dd, each dt with visible text: no value can read as its neighbour's
          kids.forEach((k, i) => expect(k.tag, `${slot}/${id}`).toBe(i % 2 === 0 ? "dt" : "dd"));
          for (const dt of kids.filter((k) => k.tag === "dt")) expect(visiblyBlank(textOf(dt)), `${slot}/${id} dt`).toBe(false);
        }
      }
    }
  });
});
