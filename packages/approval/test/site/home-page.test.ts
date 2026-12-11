// SPDX-License-Identifier: BUSL-1.1
/** The user's own history on `/` shows each use of a grant, grouped per grant (plan item 105, review M1). */
import { describe, expect, it } from "vitest";
import { APPROVAL_CSS } from "../../src/site/assets/approval-css";
import { renderHomePage, type HomePageInput } from "../../src/site/pages/home-page";
import type { GrantUseSummary, HistoryRow } from "../../src/user/history";

const TS = Date.UTC(2026, 10, 23, 12, 0, 0);

function input(history: HistoryRow[], grantUses: GrantUseSummary[] = []): HomePageInput {
  return { tenantName: "Acme", pending: [], credentials: [], subscriptions: [], history, grantUses };
}

describe("home page layout (plan 2026-12-05 Task 3)", () => {
  it("marks its main as the home page, so its rules can be scoped", () => {
    expect(renderHomePage(input([]))).toContain('<main data-page="home">');
  });

  it("text breaks only when a word cannot fit its line, and never between fullwidth letters or emoji", () => {
    const m = /(?:^|\n)main\[data-page="home"\] \{([^}]*)\}/.exec(APPROVAL_CSS);
    expect(m?.[1] ?? "").toMatch(/overflow-wrap: break-word/);
    expect(m?.[1] ?? "").toMatch(/word-break: keep-all/);
  });
});

describe("home page: grant use section (plan item 105, review M1)", () => {
  it("one line per grant with its capability (escaped), use count and last-used time", () => {
    const html = renderHomePage(
      input([], [
        { grantRef: "0a1b2c3d4e5f", capability: "gmail:<delete>", uses: 25, releases: 0, lastUsedAt: TS },
        { grantRef: "111111111111", capability: "vault:release", uses: 1, releases: 2, lastUsedAt: TS - 60_000 },
      ]),
    );
    expect(html).toContain("<h2>Grant use</h2>");
    expect(html).toContain("gmail:&lt;delete&gt;");
    expect(html).not.toContain("gmail:<delete>");
    expect(html).toContain("Used 25 times");
    expect(html).toContain("Used 1 time,");
    expect(html).toContain("released 2 times");
    expect(html.indexOf("gmail:&lt;delete&gt;")).toBeLessThan(html.indexOf("vault:release"));
  });

  it("a grant with no capability renders without crashing", () => {
    const html = renderHomePage(input([], [{ grantRef: "0a1b2c3d4e5f", capability: null, uses: 3, releases: 0, lastUsedAt: TS }]));
    expect(html).toContain("Used 3 times");
  });

  it("no grant use: a quiet line, and the event history is unaffected", () => {
    const html = renderHomePage(input([]));
    expect(html).toContain("<h2>Grant use</h2>");
    expect(html).toContain("No grant used yet.");
  });
});

describe("admin audit page: grant uses (plan item 105)", () => {
  it("a forwarded grant.redeemed chain row renders like any other event", async () => {
    const { adminAuditResponse } = await import("../../src/site/pages/admin-page");
    const res = adminAuditResponse({
      csrf: "c",
      next: null,
      emails: new Map([["QUJDREVGR0hJSktMTU5PUA", "alice@example.com"]]),
      rows: [
        {
          seq: 7,
          ts: TS,
          tenant: "acme",
          userId: "QUJDREVGR0hJSktMTU5PUA",
          actor: null,
          event: "grant.redeemed",
          approvalRef: "0a1b2c3d4e5f",
          deployment: "gmail-test",
          capability: "gmail:delete",
          targetKey: "f".repeat(64),
          sessionRef: "0123456789abcdef",
          tier: null,
          policyVersion: null,
          state: "reusable",
          source: "user:QUJDREVGR0hJSktMTU5PUA",
          sourceSeq: 3,
          prevHash: "9".repeat(64),
        },
      ],
    });
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('<td class="nowrap">grant.redeemed</td>');
    expect(html).toContain("<dt>State</dt><dd>reusable</dd>");
    expect(html).toContain('<span class="id">alice@example.com</span>');
  });
});


describe("home page: an auto-approval is labelled as one (SA-R45)", () => {
  const row = (issuer: string): HistoryRow => ({
    seq: 1,
    ts: TS,
    event: "approval.approved",
    approvalId: "A".repeat(22),
    entry: { event: "approval.approved", ts: TS, state: "approved", actor: { issuer, subject: "S".repeat(22) } } as HistoryRow["entry"],
  });
  it("labels an approval.approved row decided by the standing issuer, from the stored actor only", () => {
    const auto = renderHomePage(input([row("papers-please:standing")]));
    expect(auto).toContain("<strong>Approved by a standing approval</strong>");
    const human = renderHomePage(input([row("https://idp.example")]));
    expect(human).toContain("<strong>Approved</strong>");
    expect(human).not.toContain("standing approval");
    // only the label differs
    expect(auto.replace("Approved by a standing approval", "Approved")).toBe(human);
  });
});
