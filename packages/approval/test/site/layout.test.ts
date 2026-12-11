// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { APP_CSS, BASE_CSS } from "../../src/site/assets/app-css";
import { APPROVAL_CSS } from "../../src/site/assets/approval-css";
import { renderLayout } from "../../src/site/pages/layout";

function check(html: string): void {
  // Every <script> has a same-origin src and an empty body.
  for (const m of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
    expect(m[1]).toMatch(/\bsrc="\/assets\/[a-z][a-z0-9-]*\.js"/);
    expect(m[2]).toBe("");
  }
  expect(html).not.toMatch(/<style\b/i);
  expect(html).not.toMatch(/\sstyle\s*=/i);
  expect(html).not.toMatch(/\son[a-z]+\s*=/i);
  expect(html).not.toMatch(/javascript:/i);
  // No external URL: every src/href is a root-relative path.
  for (const m of html.matchAll(/\b(?:src|href|action)\s*=\s*"([^"]*)"/gi)) {
    expect(m[1]).toMatch(/^\/(?!\/)/);
  }
  expect(html).not.toMatch(/https?:\/\//i);
}

describe("renderLayout", () => {
  it("layout output contains no inline script, no style attribute, no external URL", () => {
    const html = renderLayout({ title: "Approvals", body: "<main><h1>Pending</h1></main>", script: "approve" });
    check(html);
    expect(html.startsWith("<!doctype html>")).toBe(true);
    expect(html).toContain('<link rel="stylesheet" href="/assets/app.css">');
    expect(html).toContain('<script src="/assets/approve.js" defer></script>');
    expect(html).toContain('<link rel="manifest" href="/manifest.webmanifest">');
    expect(html).toContain('<link rel="apple-touch-icon" href="/icons/icon-180.png">');
    // a declared icon, served by the static route, so the browser does not ask for /favicon.ico (a 404 on first load)
    expect(html).toContain('<link rel="icon" type="image/png" href="/icons/icon-192.png">');
    // the brand mark; it follows the viewer's light or dark setting by itself
    expect(html).toContain('<link rel="icon" type="image/svg+xml" href="/icons/favicon.svg">');
    // the logo, a fixed header before the page body (the one image I8 allows)
    expect(html).toContain(
      '<body><header class="brand"><a href="/"><img src="/icons/logo.svg" alt="Papers Please"></a></header><main><h1>Pending</h1></main>',
    );
    expect(html).toContain('<meta name="viewport"');
    expect(html).toContain('<meta name="referrer" content="no-referrer">');
    expect(html).toContain("<main><h1>Pending</h1></main>");
  });

  it("without a script there is no script tag", () => {
    const html = renderLayout({ title: "x", body: "" });
    check(html);
    expect(html).not.toMatch(/<script/i);
  });

  it("the title is escaped", () => {
    const html = renderLayout({ title: `</title><script>alert(1)</script>`, body: "" });
    expect(html).toContain("<title>&lt;/title&gt;&lt;script&gt;alert(1)&lt;/script&gt;</title>");
    check(html);
  });

  it("a script name that is not a plain asset name is refused", () => {
    for (const s of ["../x", "https://evil.test/x", "a.js", "A", "", "x y", "x\"onload"]) {
      expect(() => renderLayout({ title: "x", body: "", script: s })).toThrow("papers-please: invalid_request");
    }
  });
});

describe("APP_CSS", () => {
  it("loads nothing from outside the origin", () => {
    expect(APP_CSS.length).toBeGreaterThan(100);
    expect(APP_CSS).not.toMatch(/@import|url\(|https?:/i);
  });

  it("is the base rules then the approval rules, the approval selectors in the approval part (plan 2026-12-05 §3.1)", () => {
    expect(APP_CSS).toBe(BASE_CSS + APPROVAL_CSS);
    for (const sel of [".p-status", ".p-who", ".chip", ".chip.ok", ".block", ".block-label", ".cmd", ".cmd .line", ".gloss", ".secret", ".grants", ".fixed", ".warn", ".reason", ".row", "details.group", "details.group.odd", "details.more", ".money", ".actions2"]) {
      expect(APPROVAL_CSS, sel).toContain(`${sel} {`);
      expect(BASE_CSS, sel).not.toContain(`\n${sel} {`);
    }
    for (const css of [BASE_CSS, APPROVAL_CSS]) expect(css).not.toMatch(/@import|url\(|https?:/i);
  });

  /** The declarations of every base rule whose selector list is exactly `selector`. */
  const rule = (selector: string): string =>
    [...BASE_CSS.matchAll(/(?:^|\n)([^{}\n]+?) \{([^}]*)\}/g)]
      .filter((m) => m[1]!.trim() === selector)
      .map((m) => m[2]!)
      .join(";");

  it("the brand header lines up with the page column, wide pages included, and sizes the logo by height", () => {
    expect(rule("header.brand")).toMatch(/max-width: 40rem/);
    expect(rule("header.brand")).toMatch(/margin: 0 auto/);
    expect(rule("body:has(main.wide) > header.brand")).toMatch(/max-width: 100rem/);
    expect(rule("header.brand img")).toMatch(/height: 2.25rem/);
    expect(rule("header.brand img")).toMatch(/width: auto/);
    expect(rule("header.brand img")).toMatch(/display: block/);
  });

  it("tables are wide and scroll in their own region; headers and short cells do not wrap (plan 2026-12-05 §3.1, §3.2)", () => {
    expect(rule("main.wide")).toMatch(/max-width: 100rem/);
    expect(rule("main.wide > :not(.table-scroll)")).toMatch(/max-width: 40rem/);
    expect(rule(".table-scroll")).toMatch(/overflow-x: auto/);
    expect(rule(".table-scroll")).toMatch(/max-width: 100%/);
    expect(rule(".table-scroll:focus-visible")).toMatch(/outline: 2px solid var\(--accent\)/);
    expect(rule("th")).toMatch(/white-space: nowrap/);
    expect(rule(".nowrap")).toMatch(/white-space: nowrap/);
    expect(rule(".id")).toMatch(/font-family: var\(--mono\)/);
    expect(rule(".id")).toMatch(/overflow-wrap: anywhere/);
    // an identifier that does not fit after the text before it starts its own line, so it never wraps into short pieces at a hyphen
    expect(rule(".id")).toMatch(/display: inline-block/);
    expect(rule(".id")).toMatch(/max-width: 100%/);
    expect(BASE_CSS).not.toMatch(/break-all/);
    expect(rule(".cell")).toMatch(/min-width: 24ch/);
    expect(rule(".cell")).toMatch(/font-family: var\(--mono\)/);
    expect(rule(".cell.details")).toMatch(/min-width: 42ch/);
    expect(rule("dl.kv")).toMatch(/grid-template-columns: fit-content\(40%\) minmax\(0, 1fr\)/);
    expect(rule("dl.kv dd")).toMatch(/min-width: 0/);
  });

  it("text breaks a word only when it cannot fit, so no rule shrinks a track to one character (§1.1 item 2, §3.3)", () => {
    for (const sel of ["th, td", "p, li, dd, dt", "h1", "h2"]) expect(rule(sel), sel).not.toMatch(/overflow-wrap: anywhere/);
    expect(rule("p, li, dd, dt")).toMatch(/overflow-wrap: break-word/);
    expect(rule("h1")).toMatch(/overflow-wrap: break-word/);
    expect(rule("h2")).toMatch(/overflow-wrap: break-word/);
  });

  it("a .block's one column never grows past the page for an unbroken value, now that prose breaks only words that cannot fit (§3.3)", () => {
    const block = [...APPROVAL_CSS.matchAll(/(?:^|\n)\.block \{([^}]*)\}/g)].map((m) => m[1]!).join(";");
    expect(block).toMatch(/grid-template-columns: minmax\(0, 1fr\)/);
  });

  it("an opened Gmail group's one column never grows past the page for an unbroken subject (T2 review F1)", () => {
    const compact = [...APPROVAL_CSS.matchAll(/(?:^|\n)ol\.compact \{([^}]*)\}/g)].map((m) => m[1]!).join(";");
    expect(compact).toMatch(/grid-template-columns: minmax\(0, 1fr\)/);
  });

  it("a grant's target literal wraps as a whole box, and on a narrow screen a grant's facts stack label over value (grants pages only)", () => {
    expect(rule("ul.list dl.facts .literal")).toMatch(/display: inline-block/);
    expect(rule("ul.list dl.facts .literal")).toMatch(/max-width: 100%/);
    const narrow = /@media \(max-width: 30rem\) \{\s*ul\.list dl\.facts \{([^}]*)\}/.exec(BASE_CSS)?.[1] ?? "";
    expect(narrow).toMatch(/grid-template-columns: minmax\(0, 1fr\)/);
    // nothing about .literal changes outside the grants list (the approval page keeps its rules)
    expect([...BASE_CSS.matchAll(/(?:^|\n)([^{}\n]*\.literal[^{}\n]*) \{/g)].map((m) => m[1]!.trim())).toEqual([".literal", "bdi.literal", "ul.list dl.facts .literal", 'main[data-page="devices"] dl.facts .literal']);
  });

  it("on /devices a fact's literal (an allow-list ref, a fingerprint) wraps as a whole box, so a short ref never breaks in two (T4, devices page only)", () => {
    expect(rule('main[data-page="devices"] dl.facts .literal')).toMatch(/display: inline-block/);
    expect(rule('main[data-page="devices"] dl.facts .literal')).toMatch(/max-width: 100%/);
    // a value column next to "Key protection" is narrower than a 24-character ref at 390, so the facts stack there
    const narrow = /@media \(max-width: 30rem\) \{([^@]*?)\n\}/.exec(BASE_CSS)?.[1] ?? "";
    const stacked = /(?:^|\n)\s*main\[data-page="devices"\] dl\.facts \{([^}]*)\}/.exec(narrow)?.[1] ?? "";
    expect(stacked).toMatch(/grid-template-columns: minmax\(0, 1fr\)/);
  });

  it("dl.facts gives its labels at most 40% and its values the rest (§1.1 item 5, §3.3)", () => {
    expect(rule("dl.facts")).toMatch(/grid-template-columns: fit-content\(40%\) minmax\(0, 1fr\)/);
    expect(rule("dl.facts dd")).toMatch(/min-width: 0/);
  });
});

describe("APP_CSS: a hidden kind fieldset of the standing form stays hidden", () => {
  it("has a rule hiding .standing-form fieldset[hidden] that out-specifies the approval CSS's .standing fieldset display", () => {
    // `.standing fieldset { display: flex }` (approval CSS) also applies on /grants and beats the UA's [hidden] rule
    expect(APP_CSS).toMatch(/\.standing fieldset \{[^}]*display: flex/);
    expect(APP_CSS).toMatch(/\.standing-form fieldset\[hidden\] \{ display: none; \}/);
  });
});
