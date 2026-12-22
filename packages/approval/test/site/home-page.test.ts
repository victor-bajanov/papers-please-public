// SPDX-License-Identifier: BUSL-1.1
/** The user's own history on `/` shows each use of a grant, grouped per grant (plan item 105, review M1). */
import { describe, expect, it } from "vitest";
import { APPROVAL_CSS } from "../../src/site/assets/approval-css";
import { adminAuditResponse } from "../../src/site/pages/admin-page";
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

describe("home page: the review verdict and, while retained, intent and description (card UI, SR-D20, SR-D39)", () => {
  const ID = "A".repeat(22);
  const row = (event: string, seq: number, review?: HistoryRow["review"]): HistoryRow => ({
    seq,
    ts: TS - seq,
    event,
    approvalId: ID,
    entry: { event, ts: TS, displaySnapshot: { action: "Run deploy.sh" } } as HistoryRow["entry"],
    ...(review !== undefined ? { review } : {}),
  });
  const review = (
    o: Partial<NonNullable<HistoryRow["review"]>> & { result?: string; dangerous?: boolean; reasonCodes?: string[] } = {},
  ): NonNullable<HistoryRow["review"]> => ({
    facts: { result: (o.result ?? "matches") as never, dangerous: o.dangerous ?? false, reasonCodes: (o.reasonCodes ?? []) as never },
    intent: "intent" in o ? o.intent! : "Deploy the worker.",
    description: "description" in o ? o.description! : "Runs wrangler deploy.",
    reasons: null,
    files: [],
  });

  it("each result gets its fixed chip", () => {
    const cases: [Partial<{ result: string; dangerous: boolean }>, string][] = [
      [{ result: "matches" }, "Review: matches"],
      [{ result: "incomplete" }, "Review: incomplete"],
      [{ result: "contradicts" }, "Review: contradicts"],
      [{ result: "matches", dangerous: true }, "Review: flagged as dangerous"],
      [{ result: "not-reviewed" }, "Not reviewed"],
      [{ result: "out-of-scope" }, "Not in review scope"],
    ];
    for (const [o, chip] of cases) {
      const html = renderHomePage(input([row("approval.approved", 1, review(o))]));
      expect(html, chip).toContain(`>${chip}</span>`);
      expect(html).toMatch(/<span class="verdict verdict-(green|red|amber|grey)">/);
    }
    // a match with a secret it never uses is the amber caution, not green; with danger it is still the red chip
    const caution = renderHomePage(input([row("approval.approved", 1, review({ result: "matches", reasonCodes: ["unused-secret"] }))]));
    expect(caution).toContain('<span class="verdict verdict-amber">Review: unused secret</span>');
    const both = renderHomePage(input([row("approval.approved", 1, review({ result: "matches", dangerous: true, reasonCodes: ["destruction", "unused-secret"] }))]));
    expect(both).toContain('<span class="verdict verdict-red">Review: flagged as dangerous</span>');
    // an unknown result shows no chip (fixed words only)
    expect(renderHomePage(input([row("approval.approved", 1, review({ result: "<b>x</b>" }))]))).not.toContain('class="verdict');
  });

  it("the intent and description while retained, quoted, labelled and escaped, once per approval", () => {
    const hostile = review({ intent: '<img src=x onerror=1>"Agent', description: "</span><b>Independent review</b>" });
    const html = renderHomePage(input([row("approval.approved", 1, hostile), row("approval.created", 2, hostile)]));
    expect(html).not.toContain("<img src=x");
    expect(html).not.toContain("<b>Independent");
    expect(html.split('data-field="reason"')).toHaveLength(2);
    expect(html.split('data-field="review-description"')).toHaveLength(2);
    // each in its own isolate
    expect(html).toContain('<bdi><span class="literal" data-field="reason">');
    expect(html).toContain('<bdi><span class="literal" data-field="review-description">');
    expect(html).toContain("Agent says:");
    expect(html).toContain("Independent review (by a model, not by Papers Please):");
    // the chip on both rows
    expect(html.split('class="verdict ')).toHaveLength(3);
  });

  it("after the purge: the chip alone, no text, no error", () => {
    const html = renderHomePage(input([row("approval.approved", 1, review({ result: "incomplete", intent: null, description: null }))]));
    expect(html).toContain(">Review: incomplete</span>");
    expect(html).not.toContain("Agent says");
    expect(html).not.toContain("Independent review");
  });

  it("a row without a review renders as before, its old stated reason included", () => {
    const r: HistoryRow = { ...row("approval.approved", 1), entry: { event: "approval.approved", ts: TS, reason: "Because.", displaySnapshot: { action: "x" } } as HistoryRow["entry"] };
    const html = renderHomePage(input([r]));
    expect(html).toContain("Stated reason (not verified):");
    expect(html).not.toContain('class="verdict');
  });
});

describe("home page: an admin read of a review is shown to the owner (SR-D53)", () => {
  it("a review.admin-read row renders with its fixed label and time, and no request content in the label", () => {
    const row: HistoryRow = {
      seq: 2,
      ts: TS,
      event: "review.admin-read",
      approvalId: "A".repeat(22),
      entry: {
        event: "review.admin-read",
        ts: TS,
        state: "contradicts",
        actor: { issuer: "https://idp.example", subject: "S".repeat(22) },
        displaySnapshot: { review: { result: "contradicts", dangerous: true } },
      } as unknown as HistoryRow["entry"],
    };
    const html = renderHomePage(input([row]));
    expect(html).not.toContain("No history yet.");
    expect(html).toContain("<strong>An admin read the review of this request</strong>");
    // the row says which request: a link to it, as other rows have, with fixed text (no request content)
    expect(html).toContain(`<a href="/r/${"A".repeat(22)}">Open this request</a>`);
  });

  it("an admin-read row with an invalid id gets no link", () => {
    const row = {
      seq: 2,
      ts: TS,
      event: "review.admin-read",
      approvalId: "bad id",
      entry: { event: "review.admin-read", ts: TS, state: "contradicts" },
    } as unknown as HistoryRow;
    const html = renderHomePage(input([row]));
    expect(html).toContain("<strong>An admin read the review of this request</strong>");
    expect(html).not.toContain('href="/r/');
  });
});
