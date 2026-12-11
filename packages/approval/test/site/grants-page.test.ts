// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { renderGrantsPage } from "../../src/site/pages/grants-page";
import type { GrantRow } from "../../src/user/grants";

function row(o: Partial<GrantRow> = {}): GrantRow {
  return {
    grantId: "A".repeat(22),
    approvalId: "B".repeat(22),
    deployment: "gmail-test",
    principal: "gmail:alice",
    capability: "gmail.messages.delete",
    targetKey: "abcdef0123456789".repeat(4),
    targetKind: "message",
    targetValue: "msg-1",
    sessionRef: "0123456789abcdef",
    mode: "once",
    createdAt: 0,
    expiresAt: 0,
    consumedAt: null,
    lastCheckedAt: null,
    outcome: null,
    upstreamStatus: null,
    ...o,
  };
}

const page = (g: GrantRow) => renderGrantsPage({ csrf: "c", grants: [g], isAdmin: false });

describe("grants page target (owner decision: plain-text target via the approval join)", () => {
  it("shows the target as kind: value, the kind bidi-isolated and the value a quoted literal", () => {
    const html = page(row());
    expect(html).toContain('<dt>Target</dt><dd><bdi>message</bdi>: <span class="literal">&quot;msg-1&quot;</span></dd>');
    expect(html).not.toContain("abcdef012345");
  });

  it("escapes the target and strips bidi and control characters (G7)", () => {
    const html = page(row({ targetKind: "<i>k</i>", targetValue: '<script>"x"</script>‮gnp.exe' }));
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("<i>k</i>");
    expect(html).not.toContain("‮");
    expect(html).toContain("&lt;i&gt;k&lt;/i&gt;");
  });

  it("falls back to the 12-hex target digest when the approval row is gone", () => {
    const html = page(row({ targetKind: null, targetValue: null }));
    expect(html).toContain("<dt>Target</dt><dd><code>abcdef012345</code></dd>");
  });
});

// ---------------------------------------------------------------------------
// Card G1: the standing approvals section

import { parsePage, select, textOf } from "./page-dom";
import { NO_SUBSCRIPTION_LINE, noSubscriptionPrompt } from "../../src/site/pages/approval-blocks";
import { ANY_BODY_LINE, NEVER_LINE, NOTICE_UNDELIVERED_LINE, ONCE_GRANT_LINE, R_S1_LINE, REGEX_LINE, renderGrantsPage as render, standingState, type StandingSectionInput } from "../../src/site/pages/grants-page";
import { DEFAULT_POLICY, type StandingPolicy } from "../../src/tenant/policy";
import type { StandingListItem } from "../../src/user/standing";

const NOW = Date.UTC(2099, 0, 1, 12, 0, 30, 500);
const SECTION: StandingPolicy = { ...DEFAULT_POLICY.standing, enabled: true, maxDays: 30, usesPerHour: 12, minNotify: "digest" };

function standingInput(o: Partial<StandingSectionInput> = {}): StandingSectionInput {
  return { section: SECTION, rows: [], devices: [], prefill: null, fromApprovalId: null, now: NOW, zones: ["UTC", "Australia/Sydney", "America/New_York"], ...o };
}

function item(o: Partial<StandingListItem> = {}): StandingListItem {
  return {
    standingId: "S".repeat(22),
    kind: "configured",
    callerKind: "provider",
    label: "mail",
    deviceId: null,
    deployment: "codemode",
    spec: {
      kind: "configured",
      life: { days: 7 },
      limits: { usesPerHour: 10, notify: "push" },
      matcher: { callerKind: "provider", deployment: "codemode", principal: "p", capability: { eq: "gmail.send" }, targetKind: "mailbox", targetValue: { re: "ops@.*" } },
    },
    specDigest: "d".repeat(64),
    createdAt: NOW,
    notAfter: NOW + 7 * 86_400_000,
    notBefore: null,
    fromApprovalId: null,
    uses: 3,
    lastUsedAt: NOW,
    usesInLastHour: 2,
    effective: { usesPerHour: 10, maxUses: null, notify: "push", minIntervalSeconds: null },
    policyUnavailable: false,
    state: "active",
    revokedAt: null,
    revokedBy: null,
    ...o,
  };
}

const pageOf = (s: StandingSectionInput) => render({ csrf: "c", grants: [], isAdmin: false, standing: s });

describe("grants page: standing approvals (Card G1)", () => {
  it("the `notBefore` picker's min and max come from the server clock and `maxDays`", async () => {
    const dom = await parsePage(pageOf(standingInput()));
    const [nb] = select(dom, "input[name=standingNotBefore]");
    expect(nb!.attrs.get("type")).toBe("datetime-local");
    // now (12:00:30.5) to the minute, down; max = min + 30 days less one minute; in UTC, the zone picker's default
    expect(nb!.attrs.get("min")).toBe("2099-01-01T12:00");
    expect(nb!.attrs.get("max")).toBe("2099-01-31T11:59");
    expect(nb!.attrs.get("data-min-ms")).toBe(String(Date.UTC(2099, 0, 1, 12, 0)));
    expect(nb!.attrs.get("data-max-ms")).toBe(String(Date.UTC(2099, 0, 31, 11, 59)));
    const [life] = select(dom, "input[name=standingLifeDays]");
    expect(life!.attrs.get("max")).toBe("30");
    // a different clock and maxDays move them
    const other = await parsePage(pageOf(standingInput({ now: Date.UTC(2099, 5, 1), section: { ...SECTION, maxDays: 1 } })));
    const [nb2] = select(other, "input[name=standingNotBefore]");
    expect([nb2!.attrs.get("min"), nb2!.attrs.get("max")]).toEqual(["2099-06-01T00:00", "2099-06-01T23:59"]);
  });

  it("every time is a native picker: time inputs, seven day checkboxes and a zone select with UTC preselected", async () => {
    const dom = await parsePage(pageOf(standingInput()));
    expect(select(dom, "input[name=standingWindowStart]")[0]!.attrs.get("type")).toBe("time");
    expect(select(dom, "input[name=standingWindowEnd]")[0]!.attrs.get("type")).toBe("time");
    expect(select(dom, "input[name=standingWindowDays]").map((n) => [n.attrs.get("type"), n.attrs.get("value")])).toEqual(
      ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].map((d) => ["checkbox", d]),
    );
    const zones = select(dom, "select[name=standingTz] option");
    expect(zones.map((o) => o.attrs.get("value"))).toEqual(["UTC", "Australia/Sydney", "America/New_York"]);
    expect(zones[0]!.attrs.has("selected")).toBe(true);
    // the controls default to the tenant's ceilings and only narrow
    expect(select(dom, "input[name=standingUsesPerHour]")[0]!.attrs.get("value")).toBe("12");
    expect(select(dom, "select[name=standingNotify] option").map((o) => o.attrs.get("value"))).toEqual(["digest", "push"]);
  });

  it("the fixed lines are shown; a provider spec without release says any request body", async () => {
    const html = pageOf(standingInput({ rows: [item()] }));
    for (const line of [R_S1_LINE, ANY_BODY_LINE, ONCE_GRANT_LINE, NEVER_LINE, REGEX_LINE]) expect(html).toContain(line.replace(/"/g, "&quot;").replace(/'/g, "&#39;"));
    const dom = await parsePage(html);
    const facts = textOf(select(dom, "#standing ul.list li")[0]!);
    expect(facts).toContain("any request body");
    const withRelease = await parsePage(
      pageOf(standingInput({ rows: [item({ spec: { ...(item().spec as object), matcher: { ...((item().spec as { matcher: object }).matcher), release: { ref: { eq: "vault-ref" } } } } })] })),
    );
    expect(textOf(select(withRelease, "#standing ul.list li")[0]!)).not.toContain("any request body");
  });

  it("lists label, kind, deployment, matcher, expiry, limits, uses and state; damaged rows are revocable with no spec", async () => {
    const dom = await parsePage(
      pageOf(
        standingInput({
          rows: [
            item(),
            item({ standingId: "N".repeat(22), state: "not-yet-active", notBefore: NOW + 86_400_000 }),
            item({ standingId: "D".repeat(22), spec: null, specDigest: null, effective: null, state: "damaged" }),
            item({ standingId: "R".repeat(22), state: "revoked", revokedBy: "recovered" }),
            item({ standingId: "P".repeat(22), effective: null, policyUnavailable: true }),
          ],
        }),
      ),
    );
    const items = select(dom, "#standing ul.list li").map(textOf);
    expect(items[0]).toContain("Configured");
    expect(items[0]).toContain("codemode");
    expect(items[0]).toContain('exactly "gmail.send"');
    expect(items[0]).toContain('matches pattern "ops@.*"');
    expect(items[0]).toContain("at most 10 per hour");
    expect(items[0]).toMatch(/Uses in the last hour\s*2/);
    expect(items[0]).toMatch(/Total uses\s*3/);
    expect(items[1]).toContain("Not yet active");
    expect(items[2]).toContain("unreadable");
    expect(items[3]).toContain("Revoked (recovered)");
    expect(items[4]).toContain("Policy unavailable");
    const revocable = select(dom, "button[data-revoke-standing]").map((b) => b.attrs.get("data-revoke-standing"));
    expect(revocable).toEqual(["S".repeat(22), "N".repeat(22), "D".repeat(22), "P".repeat(22)]);
  });

  it("an unknown state or revokedBy is shown as its cleaned raw word, never thrown on", () => {
    expect(standingState({ state: "revoked", revokedBy: "some-new‮reason" })).toBe("Revoked (some-new reason)");
    expect(standingState({ state: "weird" as never, revokedBy: null })).toBe("Unknown (weird)");
  });

  it("hostile spec values, labels and prefill (NUL, newline, bidi, HTML) are neutralised wherever they are shown", async () => {
    const evil = 'a\u0000b\nc‮<script>alert(1)</script>"';
    const html = pageOf(
      standingInput({
        rows: [item({ label: evil, spec: { ...(item().spec as object), matcher: { callerKind: "provider", deployment: "codemode", principal: evil, capability: { eq: evil }, targetKind: evil, targetValue: { re: evil } } } })],
        prefill: { standingCallerKind: "provider", standingCapability: evil, standingTargetValue: "plain value" },
        fromApprovalId: "F".repeat(22),
      }),
    );
    expect(html).not.toContain("<script>alert");
    expect(html).not.toContain("‮");
    expect(html).not.toContain("\u0000");
    // a prefilled value that cleaning would change is left blank; a clean one is kept
    const dom = await parsePage(html);
    expect(select(dom, "input[name=standingCapability]")[0]!.attrs.has("value")).toBe(false);
    expect(select(dom, "input[name=standingTargetValue]")[0]!.attrs.get("value")).toBe("plain value");
  });

  it("no New form when disabled or the policy cannot be read; the list still shows", async () => {
    expect(pageOf(standingInput({ section: { ...SECTION, enabled: false }, rows: [item()] }))).toContain("turned off");
    const off = await parsePage(pageOf(standingInput({ section: null, rows: [item()] })));
    expect(select(off, "form[data-standing-form]")).toEqual([]);
    expect(select(off, "button[data-revoke-standing]")).toHaveLength(1);
  });
});

import { APP_CSS } from "../../src/site/assets/app-css";

describe("app.css for the standing form (Card G1)", () => {
  it("styles the classes the standing section uses, with nothing from elsewhere", () => {
    for (const sel of [".standing-form fieldset", ".fixed-line", ".restate", ".confirm", "label.day", ".note:empty"]) expect(APP_CSS, sel).toContain(sel);
    expect(APP_CSS).not.toMatch(/url\(|@import/);
  });
});

describe("grants page: the full matcher is shown (review finding 3)", () => {
  it("a long pattern, field value and version are shown whole, up to the spec caps", async () => {
    const pattern = "wrangler deploy( x){0}" + "a".repeat(203) + "|.*";
    expect(pattern.length).toBe(228);
    const eq = "e".repeat(1023) + "Z";
    const version = "v".repeat(63) + "Q";
    const spec = item().spec as { matcher: Record<string, unknown> };
    const dom = await parsePage(
      pageOf(standingInput({ rows: [item({ spec: { ...spec, matcher: { ...spec.matcher, targetValue: { re: pattern }, capability: { eq }, release: { ref: { eq: "r" }, version } } } })] })),
    );
    const text = textOf(select(dom, "#standing ul.list li")[0]!);
    expect(text).toContain(JSON.stringify(pattern));
    expect(text).toContain(JSON.stringify(eq));
    expect(text).toContain(JSON.stringify(version));
  });
});

describe("grants page: out-of-range stored instants (review finding 6)", () => {
  it("a stored instant beyond the Date range shows '-' and the row keeps its revoke button", async () => {
    const html = pageOf(standingInput({ rows: [item({ notAfter: 8.7e15, notBefore: 8.7e15, createdAt: 8.7e15 })] }));
    const dom = await parsePage(html);
    const text = textOf(select(dom, "#standing ul.list li")[0]!);
    expect(text).toMatch(/Expires\s*-/);
    expect(text).toMatch(/Starts\s*-/);
    expect(select(dom, "button[data-revoke-standing]")).toHaveLength(1);
  });
});

describe("grants page: hidden characters are marked (review finding 10)", () => {
  it("a listed value that cleaning changes carries a fixed marker; a clean one does not", async () => {
    const spec = item().spec as { matcher: Record<string, unknown> };
    const dom = await parsePage(
      pageOf(standingInput({ rows: [item({ spec: { ...spec, matcher: { ...spec.matcher, capability: { eq: "gmail\u0000send" }, targetValue: { re: "ops@‮.*" } } } }), item({ standingId: "C".repeat(22) })] })),
    );
    const [dirty, clean] = select(dom, "#standing ul.list li").map(textOf);
    expect(dirty!.match(/\(contains hidden characters\)/g)).toHaveLength(2);
    expect(clean).not.toContain("hidden characters");
  });
});


describe("/grants: undelivered standing notices (SA-R43)", () => {
  const standing = (noticeUndelivered?: boolean) => ({
    section: { ...DEFAULT_POLICY.standing, enabled: true },
    rows: [],
    devices: [],
    prefill: null,
    fromApprovalId: null,
    now: Date.UTC(2099, 0, 1),
    zones: ["UTC"],
    ...(noticeUndelivered === undefined ? {} : { noticeUndelivered }),
  });
  it("shows the one fixed line only when set; without it the page is byte-identical", () => {
    const without = renderGrantsPage({ csrf: "c", grants: [], isAdmin: false, standing: standing() });
    expect(renderGrantsPage({ csrf: "c", grants: [], isAdmin: false, standing: standing(false) })).toBe(without);
    expect(without).not.toContain(NOTICE_UNDELIVERED_LINE);
    const shown = renderGrantsPage({ csrf: "c", grants: [], isAdmin: false, standing: standing(true) });
    expect(shown.split(NOTICE_UNDELIVERED_LINE)).toHaveLength(2);
    expect(shown).toContain(`<p class="fixed-line" data-fixed="notice-undelivered">${NOTICE_UNDELIVERED_LINE}</p>`);
    // the rest of the page is unchanged
    expect(shown.replace(`<p class="fixed-line" data-fixed="notice-undelivered">${NOTICE_UNDELIVERED_LINE}</p>`, "")).toBe(without);
    // a constant: no count, no id, nothing HTML-special
    expect(NOTICE_UNDELIVERED_LINE).not.toMatch(/[<>&"'0-9]/);
  });
});

describe("/grants: no stored push subscription (S16)", () => {
  const standing = (o: { noSubscription?: true; enabled?: boolean; rows?: boolean } = {}) => ({
    section: { ...DEFAULT_POLICY.standing, enabled: o.enabled ?? true },
    rows: [],
    devices: [],
    prefill: null,
    fromApprovalId: null,
    now: Date.UTC(2099, 0, 1),
    zones: ["UTC"],
    ...(o.noSubscription === true ? { noSubscription: true as const } : {}),
  });
  const PROMPT = `<p class="fixed-line" data-fixed="no-subscription">${NO_SUBSCRIPTION_LINE} <a href="/devices">Devices</a></p>`;

  it("shows the fixed prompt with a link to /devices only when set, before the list and the New form; otherwise byte-identical", async () => {
    const without = renderGrantsPage({ csrf: "c", grants: [], isAdmin: false, standing: standing() });
    expect(without).not.toContain(NO_SUBSCRIPTION_LINE);
    const shown = renderGrantsPage({ csrf: "c", grants: [], isAdmin: false, standing: standing({ noSubscription: true }) });
    expect(shown.split(PROMPT)).toHaveLength(2);
    expect(shown.indexOf(PROMPT)).toBeLessThan(shown.indexOf("No standing approvals."));
    expect(shown.indexOf(PROMPT)).toBeLessThan(shown.indexOf('id="standing-form"'));
    expect(shown.replace(PROMPT, "")).toBe(without);
    const dom = await parsePage(shown);
    expect(select(dom, '#standing [data-fixed="no-subscription"] a').map((a) => a.attrs.get("href"))).toEqual(["/devices"]);
    expect(noSubscriptionPrompt('class="fixed-line" data-fixed="no-subscription"')).toBe(PROMPT);
  });

  it("is shown when the tenant has standing approvals off too (the list is still shown)", () => {
    const shown = renderGrantsPage({ csrf: "c", grants: [], isAdmin: false, standing: standing({ noSubscription: true, enabled: false }) });
    expect(shown.split(PROMPT)).toHaveLength(2);
  });
});

describe("/grants: the code-runs line only for device standing approvals (S17)", () => {
  it("the New form shows R-S1 only inside the device fieldset; the provider fieldset keeps the any-body and once lines; no list row shows it", async () => {
    const html = render({ csrf: "c", grants: [], isAdmin: false, standing: standingInput({ rows: [item()] }) });
    const dom = await parsePage(html);
    const r1 = select(dom, '[data-fixed="r-s1"]');
    expect(r1).toHaveLength(1);
    expect(select(dom, 'fieldset.matcher[data-kind="device"] [data-fixed="r-s1"]')).toHaveLength(1);
    expect(select(dom, 'fieldset.matcher[data-kind="provider"] [data-fixed="r-s1"]')).toHaveLength(0);
    expect(select(dom, 'fieldset.matcher[data-kind="provider"] [data-fixed="any-body"]')).toHaveLength(1);
    expect(select(dom, 'fieldset.matcher[data-kind="provider"] [data-fixed="once-grant"]')).toHaveLength(1);
    expect(html.split(R_S1_LINE)).toHaveLength(2);
    for (const li of select(dom, "#standing ul.list li")) expect(textOf(li)).not.toContain(R_S1_LINE);
  });
});
