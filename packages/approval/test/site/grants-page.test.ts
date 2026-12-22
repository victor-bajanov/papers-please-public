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
    allowUnusedSecrets: false,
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
    // SR13: the revoked row is listed after the live ones, in the ended section
    expect(items[3]).toContain("Policy unavailable");
    expect(items[4]).toContain("Revoked (recovered)");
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

// ---------------------------------------------------------------------------
// #72 SR10: the site release set editor and the listed set; SR13: ended rows in one closed details

import { SET_LINE } from "../../src/site/pages/grants-page";
import { closest } from "./page-dom";

describe("grants page: site release sets (SR10)", () => {
  it("the provider fieldset holds 16 set rows of host, ref with mode, version, with labels, and the fixed set line", async () => {
    const dom = await parsePage(pageOf(standingInput()));
    const provider = select(dom, 'fieldset.matcher[data-kind="provider"]')[0]!;
    const editors = select(provider, "[data-set-editor]");
    expect(editors).toHaveLength(1);
    const rows = select(editors[0]!, ".set-row");
    expect(rows).toHaveLength(16);
    rows.forEach((r, i) => {
      expect(r.attrs.get("data-set-row"), String(i)).toBe(String(i));
      // without the script every row shows: none is hidden by the server
      expect(r.attrs.has("hidden"), String(i)).toBe(false);
      for (const [name, max] of [["standingSetHost", "253"], ["standingSetRef", "1024"], ["standingSetVersion", "64"]] as const) {
        const [el] = select(r, `input[name=${name}]`);
        expect(el, `${name} ${i}`).toBeDefined();
        expect(el!.attrs.get("id")).toBe(`${name}-${i}`);
        expect(el!.attrs.get("type")).toBe("text");
        expect(el!.attrs.get("maxlength")).toBe(max);
        expect(el!.attrs.has("value")).toBe(false);
        const labels = select(dom, `label[for=${name}-${i}]`);
        expect(labels, `${name}-${i}`).toHaveLength(1);
        expect(textOf(labels[0]!).trim()).not.toBe("");
      }
      const [mode] = select(r, "select[name=standingSetRefMode]");
      expect(mode!.attrs.get("id")).toBe(`standingSetRefMode-${i}`);
      expect(select(mode!, "option").map((o) => [o.attrs.get("value"), o.attrs.has("selected")])).toEqual([["exact", true], ["regex", false]]);
      const remove = select(r, "button[data-set-remove]");
      expect(remove.map((b) => [b.attrs.get("type"), b.attrs.get("data-set-remove"), textOf(b)])).toEqual([["button", String(i), "Remove"]]);
    });
    expect(select(editors[0]!, "button[data-set-add]").map((b) => [b.attrs.get("type"), textOf(b)])).toEqual([["button", "Add host"]]);
    // the fixed set line, once, inside the editor
    const line = select(editors[0]!, '[data-fixed="set"]');
    expect(line.map(textOf)).toEqual([SET_LINE]);
    expect(SET_LINE).not.toMatch(/[<>&"'0-9]/);
    // the order rule the owner must follow is stated (an out-of-order list is refused, never re-sorted)
    expect(SET_LINE).toContain("Hosts must be listed in sorted (byte) order, as the request sends them.");
    // a ref may be a pattern and a blank version means any version: the line claims exactness for the hosts only (CR 2, SEC F6)
    expect(SET_LINE).toContain("Later requests are approved only for exactly these hosts, each with the vault entry or pattern given.");
    expect(SET_LINE).not.toContain("exactly these hosts and vault entries");
    // the single release fields and the any-body line sit together, so the script can hide them for a set
    const single = select(provider, "[data-single-release]");
    expect(single).toHaveLength(1);
    for (const n of ["input[name=standingReleaseRef]", "input[name=standingReleaseVersion]", '[data-fixed="any-body"]']) expect(select(single[0]!, n), n).toHaveLength(1);
    expect(closest(editors[0]!, "[data-single-release]")).toBeNull();
  });

  it("a prefill from a set fills the rows in order; a prefill value that cleaning would change is left blank", async () => {
    const prefill = {
      standingCallerKind: "provider",
      standingTargetKind: "site",
      standingTargetValue: "example.com",
      standingSetHost0: "example.com",
      standingSetRef0: "ppdevitem00000000000000001",
      standingSetHost1: "login.example.com",
      standingSetRef1: "bad‮ref",
      standingSetVersion1: "3",
    };
    const dom = await parsePage(pageOf(standingInput({ prefill, fromApprovalId: "F".repeat(22) })));
    const value = (id: string) => select(dom, `#${id}`)[0]!.attrs.get("value");
    expect([value("standingSetHost-0"), value("standingSetRef-0"), value("standingSetVersion-0")]).toEqual(["example.com", "ppdevitem00000000000000001", undefined]);
    expect([value("standingSetHost-1"), value("standingSetRef-1"), value("standingSetVersion-1")]).toEqual(["login.example.com", undefined, "3"]);
    for (let i = 2; i < 16; i++) expect([value(`standingSetHost-${i}`), value(`standingSetRef-${i}`), value(`standingSetVersion-${i}`)], String(i)).toEqual([undefined, undefined, undefined]);
    expect(value("standingTargetKind")).toBe("site");
  });

  it("a listed spec with releases shows one Release set row with every host, ref matcher and version, hostile values neutralised and marked", async () => {
    const evil = 'a\u0000b\nc‮<script>alert(1)</script>"';
    const spec = item().spec as { matcher: Record<string, unknown> };
    const matcher = {
      ...spec.matcher,
      targetKind: "site",
      targetValue: { eq: "example.com" },
      releases: [
        { host: "example.com", ref: { eq: "ppdevitem00000000000000001" } },
        { host: "login.example.com", ref: { re: evil }, version: "3" },
        { host: "x<b>y</b>.example.com", ref: { eq: "r2" }, version: "v‮9" },
      ],
    };
    const html = pageOf(standingInput({ rows: [item({ spec: { ...spec, matcher } })] }));
    expect(html).not.toContain("<script>alert");
    expect(html).not.toContain("<b>y</b>");
    expect(html).not.toContain("‮");
    expect(html).not.toContain("\u0000");
    const dom = await parsePage(html);
    const li = select(dom, "#standing ul.list li")[0]!;
    const dts = select(li, "dt").map(textOf);
    expect(dts.filter((t) => t === "Release set")).toHaveLength(1);
    // a set row replaces the single Release row (a set is never "any request body")
    expect(dts).not.toContain("Release");
    expect(textOf(li)).not.toContain("any request body");
    const dd = select(li, "dd")[dts.indexOf("Release set")]!;
    const text = textOf(dd);
    expect(text).toContain('example.com: exactly "ppdevitem00000000000000001", any version');
    expect(text).toContain("login.example.com: matches pattern ");
    expect(text).toContain('version "3"');
    expect(text).toContain("x<b>y</b>.example.com: exactly \"r2\"");
    // every entry, in stored order
    expect(text.indexOf("example.com: exactly")).toBeLessThan(text.indexOf("login.example.com"));
    expect(text.indexOf("login.example.com")).toBeLessThan(text.indexOf("x<b>y</b>"));
    // the pattern and the version with hidden characters carry the fixed marker
    expect(text.match(/\(contains hidden characters\)/g)).toHaveLength(2);
    // hosts are isolated
    expect(select(dd, "bdi").map(textOf)).toEqual(["example.com", "login.example.com", "x<b>y</b>.example.com"]);
  });
});

describe("grants page: ended standing approvals (SR13)", () => {
  const rows = () => [
    item({ standingId: "A".repeat(22), label: "live one" }),
    item({ standingId: "R".repeat(22), label: "revoked one", state: "revoked", revokedBy: "user", revokedAt: NOW }),
    item({ standingId: "N".repeat(22), label: "not yet", state: "not-yet-active", notBefore: NOW + 86_400_000 }),
    item({ standingId: "E".repeat(22), label: "expired one", state: "expired" }),
    item({ standingId: "X".repeat(22), label: "used up", state: "exhausted" }),
    item({ standingId: "D".repeat(22), label: "damaged one", spec: null, specDigest: null, effective: null, state: "damaged" }),
  ];

  it("SR13: revoked and expired standing rows are inside one closed details with a summary that counts them; live, not-yet-active, exhausted and damaged rows are outside it; with no ended row there is no details; the page holds no inline script or style", async () => {
    const html = pageOf(standingInput({ rows: rows() }));
    const dom = await parsePage(html);
    const details = select(dom, "#standing details");
    expect(details).toHaveLength(1);
    const d = details[0]!;
    expect(d.attrs.get("class")).toBe("ended");
    expect(d.attrs.has("open")).toBe(false);
    // the summary is the details' first element, fixed words and the count
    const first = d.children.find((c) => typeof c !== "string");
    expect(first !== undefined && typeof first !== "string" && first.tag).toBe("summary");
    expect(select(d, "summary").map(textOf)).toEqual(["Ended standing approvals (2)"]);
    const label = (li: (typeof details)[number]) => textOf(select(li, "strong")[0]!);
    const inside = select(d, "ul.list li").map(label);
    expect(inside).toEqual(["revoked one", "expired one"]);
    const outside = select(dom, "#standing ul.list li").filter((li) => closest(li, "details") === null).map(label);
    expect(outside).toEqual(["live one", "not yet", "used up", "damaged one"]);
    // after the live list, inside the standing section, before the New form
    expect(html.indexOf('<details class="ended">')).toBeGreaterThan(html.indexOf("live one"));
    expect(html.indexOf('<details class="ended">')).toBeLessThan(html.indexOf('id="standing-form"'));
    expect(closest(d, "section")!.attrs.get("id")).toBe("standing");
    // ended rows keep no revoke button; every live one keeps its own
    expect(select(d, "button")).toHaveLength(0);
    expect(select(dom, "button[data-revoke-standing]").map((b) => b.attrs.get("data-revoke-standing"))).toEqual(["A", "N", "X", "D"].map((c) => c.repeat(22)));
    // no ended row: no details, and the live list is as before
    const liveOnly = pageOf(standingInput({ rows: rows().filter((r) => r.state !== "revoked" && r.state !== "expired") }));
    expect(liveOnly).not.toContain("<details");
    expect(liveOnly).not.toContain("Ended standing approvals");
    // only ended rows: the live list says so, the details still holds them
    const endedOnly = await parsePage(pageOf(standingInput({ rows: rows().filter((r) => r.state === "revoked" || r.state === "expired") })));
    expect(textOf(select(endedOnly, "#standing")[0]!)).toContain("No live standing approvals.");
    expect(select(endedOnly, "#standing details.ended summary").map(textOf)).toEqual(["Ended standing approvals (2)"]);
    // no inline script or style anywhere on the page (the CSP is unchanged: script-src 'self' only)
    for (const s of select(dom, "script")) expect(s.attrs.has("src")).toBe(true);
    expect(select(dom, "style")).toHaveLength(0);
    expect(dom.all.filter((n) => n.attrs.has("style") || [...n.attrs.keys()].some((k) => k.startsWith("on")))).toEqual([]);
  });
});

describe("app.css for the set editor and the ended section (#72 SR10, SR13)", () => {
  it("styles .set-rows, .set-row and details.ended, every new rule scoped to the grants page, hidden rows not shown", () => {
    const rules = APP_CSS.split("\n").filter((l) => /set-row|data-single-release|details\.ended/.test(l));
    for (const sel of ["main[data-page=\"grants\"] .set-rows", "main[data-page=\"grants\"] .set-row", "main[data-page=\"grants\"] details.ended"]) {
      expect(rules.some((r) => r.includes(sel)), sel).toBe(true);
    }
    // layout plan §232: every selector of these rules starts with the grants page's main
    for (const r of rules) {
      const selectors = r.slice(0, r.indexOf("{")).split(",").map((x) => x.trim());
      for (const s of selectors) expect(s.startsWith('main[data-page="grants"] '), s).toBe(true);
    }
    // a row or the single release block the script hides stays hidden whatever display the rules give it
    expect(rules.some((r) => r.includes('main[data-page="grants"] .set-row[hidden]') && r.includes("display: none"))).toBe(true);
    expect(rules.some((r) => r.includes('main[data-page="grants"] [data-single-release][hidden]') && r.includes("display: none"))).toBe(true);
    expect(rules.some((r) => r.includes('main[data-page="grants"] .set-rows[hidden]') && r.includes("display: none"))).toBe(true);
  });
});

describe("grants page: signing standing approvals (plan P10, SB19)", async () => {
  const { HIDDEN_MARKER, SIGN_SCOPE_LINE, signRateLine } = await import("../../src/site/pages/grants-page");
  const FP = (c: string) => `SHA256:${c.repeat(42)}A`;
  const DEVICE = `ppd_${"Q".repeat(42)}A`;
  const loginRow = item({
    callerKind: "device",
    deviceId: DEVICE,
    deployment: null,
    spec: {
      kind: "configured",
      life: { days: 7 },
      limits: { usesPerHour: 80, notify: "push" },
      matcher: { callerKind: "sign", deviceId: DEVICE, entryRef: "ssh-key-ref", keyFingerprint: FP("K"), purpose: "login", login: { user: "git", destinations: [FP("A"), FP("B"), FP("C")], hops: [FP("H")] } },
    },
  });
  const gitRow = (root: string, origin?: string) =>
    item({
      callerKind: "device",
      deviceId: DEVICE,
      deployment: null,
      spec: {
        kind: "timed",
        life: { minutes: 1440 },
        limits: { usesPerHour: 100, notify: "push" },
        matcher: { callerKind: "sign", deviceId: DEVICE, entryRef: "ssh-key-ref", keyFingerprint: FP("K"), purpose: "sshsig", sshsig: { namespace: "git", repo: { root, ...(origin !== undefined ? { origin } : {}) } } },
      },
    });

  it("lists a login row: the key, entry, user, every destination and the hop path", async () => {
    const dom = await parsePage(pageOf(standingInput({ rows: [loginRow] })));
    const t = textOf(select(dom, "#standing ul.list li")[0]!);
    for (const s of ["SSH logins", '"git"', FP("A"), FP("B"), FP("C"), FP("K"), '"ssh-key-ref"', `forwarded through "${FP("H")}"`]) expect(t).toContain(s);
  });

  it("lists a git row with its repository and origin; no origin says so; hostile repo text is neutralised and marked", async () => {
    const hostile = 'x‮<img src=x onerror="a">​';
    const html = pageOf(standingInput({ rows: [gitRow("/home/u/repo"), gitRow(`/r/${hostile}`, hostile)] }));
    const dom = await parsePage(html);
    const [plain, bad] = select(dom, "#standing ul.list li");
    expect(textOf(plain!)).toContain("git commits and tags");
    expect(textOf(plain!)).toContain('"/home/u/repo"');
    expect(textOf(plain!)).toContain("none: only a repository without one");
    expect(html).not.toContain("<img src=x");
    expect(html).not.toContain("‮");
    expect(select(bad!, ".note").map((n) => textOf(n))).toEqual([HIDDEN_MARKER, HIDDEN_MARKER]);
  });

  it("the New form offers the Signing kind only when signing is on, with every sign field, both purposes and the fixed lines", async () => {
    const off = await parsePage(pageOf(standingInput()));
    expect(select(off, 'input[name="standingCallerKind"][value="sign"]')).toHaveLength(0);
    expect(select(off, 'fieldset[data-kind="sign"]')).toHaveLength(0);
    const on = await parsePage(pageOf(standingInput({ sign: { usesPerHour: 100 }, devices: [{ deviceId: DEVICE, name: "laptop", fingerprint: "QQQQ-QQQQ", active: true } as never] })));
    expect(select(on, 'input[name="standingCallerKind"][value="sign"]')).toHaveLength(1);
    const fs = select(on, 'fieldset[data-kind="sign"]')[0]!;
    const names = select(fs, "[name]").map((n) => n.attrs.get("name"));
    expect([...new Set(names)]).toEqual([
      "standingSignDeviceId",
      "standingSignEntryRef",
      "standingSignKeyFingerprint",
      "standingSignPurpose",
      "standingSignUser",
      "standingSignDestinations",
      "standingSignHops",
      "standingSignRepoRoot",
      "standingSignRepoOrigin",
      "standingSignUsesPerHour",
    ]);
    // review F1: the Signing kind's own rate box, bounded by and pre-filled with sign.usesPerHour (D16), its label the real bound
    const rate = select(fs, 'input[name="standingSignUsesPerHour"]')[0]!;
    expect([rate.attrs.get("type"), rate.attrs.get("min"), rate.attrs.get("max"), rate.attrs.get("value")]).toEqual(["number", "1", "100", "100"]);
    expect(textOf(select(fs, 'label[for="standingSignUsesPerHour"]')[0]!)).toBe("At most this many signatures per hour (1 to 100)");
    // the standing rate box is marked as the non-signing kinds' (admin.js hides it under Signing)
    expect(select(on, '[data-rate="standing"] input[name="standingUsesPerHour"]')).toHaveLength(1);
    expect(select(fs, 'input[name="standingSignPurpose"]').map((n) => n.attrs.get("value"))).toEqual(["login", "sshsig"]);
    expect(select(fs, "[data-sign-purpose]").map((n) => n.attrs.get("data-sign-purpose"))).toEqual(["login", "sshsig"]);
    expect(textOf(select(fs, '[data-fixed="sign-scope"]')[0]!)).toBe(SIGN_SCOPE_LINE);
    expect(textOf(select(fs, '[data-fixed="sign-rate"]')[0]!)).toBe(signRateLine(100));
    // still no inline script or style
    expect(select(on, "script").map((s) => s.attrs.get("src"))).toEqual(["/assets/admin.js"]);
    for (const n of on.all) expect(n.attrs.has("style")).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// #77 NM9: `pp run --no-masking` on /grants (the New form's checkbox, the listed row's Output line, prefill)

import { NO_MASKING_LINE } from "../../src/site/pages/approval-blocks";

describe("/grants: unmasked output (#77 NM9)", () => {
  const DEVICE_ID = `ppd_${"Q".repeat(42)}A`;
  const deviceItem = (masking?: "off") =>
    item({
      callerKind: "device",
      deviceId: DEVICE_ID,
      deployment: null,
      spec: {
        kind: "configured",
        life: { days: 7 },
        limits: { usesPerHour: 10, notify: "push" },
        matcher: {
          callerKind: "device",
          deviceId: DEVICE_ID,
          cwd: { eq: "/home/u/p" },
          program: { eq: "/usr/bin/gh" },
          requestLine: { eq: "gh auth token" },
          env: [{ name: "GH_TOKEN", ref: "gh-ro", field: "token" }],
          passEnv: [],
          conditions: [],
          ...(masking !== undefined ? { masking } : {}),
        },
      },
    });
  /** The `dd` that follows the `dt` labelled `label`, in the one listed row. */
  const ddOf = (dom: Awaited<ReturnType<typeof parsePage>>, label: string): string[] => {
    const dts = select(dom, "#standing ul.list li dl dt").filter((d) => textOf(d) === label);
    return dts.map((d) => {
      const kids = d.parent!.children.filter((c) => typeof c !== "string");
      const next = kids[kids.indexOf(d) + 1] as { tag: string };
      expect(next.tag).toBe("dd");
      return textOf(next as never);
    });
  };

  it("the device fieldset has the standingNoMasking checkbox, labelled with NO_MASKING_LINE; no other fieldset has it", async () => {
    const html = pageOf(standingInput());
    const dom = await parsePage(html);
    const box = select(dom, 'fieldset.matcher[data-kind="device"] input[name="standingNoMasking"]');
    expect(box).toHaveLength(1);
    expect(select(dom, 'input[name="standingNoMasking"]')).toHaveLength(1);
    expect(box[0]!.attrs.get("type")).toBe("checkbox");
    expect(box[0]!.attrs.get("value")).toBe("on");
    expect(box[0]!.attrs.has("checked")).toBe(false);
    expect(textOf(closest(box[0]!, "label")!).trim()).toBe(NO_MASKING_LINE);
    expect(html.split(NO_MASKING_LINE)).toHaveLength(2);
  });

  it("a listed device spec with masking off shows the Output row with the fixed line; one without shows `masked`; a provider row has no Output row", async () => {
    expect(ddOf(await parsePage(pageOf(standingInput({ rows: [deviceItem("off")] }))), "Output")).toEqual([NO_MASKING_LINE]);
    expect(ddOf(await parsePage(pageOf(standingInput({ rows: [deviceItem()] }))), "Output")).toEqual(["masked"]);
    expect(ddOf(await parsePage(pageOf(standingInput({ rows: [item()] }))), "Output")).toEqual([]);
    // a stored value the page does not know is not shown as masked (fail closed)
    const odd = deviceItem();
    (odd.spec as { matcher: Record<string, unknown> }).matcher.masking = "<b>on</b>";
    const oddHtml = pageOf(standingInput({ rows: [odd] }));
    expect(ddOf(await parsePage(oddHtml), "Output")).toEqual([NO_MASKING_LINE]);
    expect(oddHtml).not.toContain("<b>on</b>");
  });

  it("prefill checks the box", async () => {
    const prefill = { standingCallerKind: "device", standingDeviceId: DEVICE_ID, standingNoMasking: "on" };
    const box = (p: Record<string, string>) => async () => select(await parsePage(pageOf(standingInput({ prefill: p, fromApprovalId: "F".repeat(22) }))), 'input[name="standingNoMasking"]')[0]!;
    expect((await box(prefill)()).attrs.has("checked")).toBe(true);
    const { standingNoMasking: _n, ...masked } = prefill;
    expect((await box(masked)()).attrs.has("checked")).toBe(false);
    // only the exact value checks it
    expect((await box({ ...prefill, standingNoMasking: "yes" })()).attrs.has("checked")).toBe(false);
  });
});

import { UNUSED_SECRET_ROW_LINE } from "../../src/site/pages/grants-page";

describe("grants page: a standing approval made from a caution page", () => {
  it("a row with allowUnusedSecrets shows one fixed line; a row without it shows none", async () => {
    expect(UNUSED_SECRET_ROW_LINE).toBe("Also covers runs that get a secret they never use");
    const dom = await parsePage(pageOf(standingInput({ rows: [item({ allowUnusedSecrets: true, kind: "timed", label: null }), item({ standingId: "T".repeat(22) })] })));
    const items = select(dom, "#standing ul.list li");
    const lines = (li: (typeof items)[number]) => select(li, "[data-fixed=unused-secret]").map(textOf);
    expect(lines(items[0]!)).toEqual([UNUSED_SECRET_ROW_LINE]);
    expect(lines(items[1]!)).toEqual([]);
  });
});
