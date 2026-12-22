// SPDX-License-Identifier: Apache-2.0
// Site release sets on the provider API (papers-please #70; plan
// 2026-12-13-provider-release-set RS3, RS4, RS5): the constants, the site
// suffix rule and the set ref every party computes.
import { describe, expect, expectTypeOf, it } from "vitest";
import {
  RELEASE_SET_DOMAIN,
  RELEASE_SET_FEATURE,
  RELEASE_SET_LIMITS,
  SITE_RELEASE_SET_DOMAIN,
  SITE_TARGET_KIND,
  VAULT_LIMITS,
  checkSiteReleaseSet,
  isHostUnderSite,
  releaseSetRefOf,
  siteReleaseSetRefOf,
  type ApprovalRequest,
  type SiteReleaseApprovalRequest,
  type SiteReleaseEntry,
} from "../src/index";
import { concat, hex, lp, opt, sha256, u32 } from "../src/pp/bytes";

const site = "example.com";
const three: SiteReleaseEntry[] = [
  { host: "accounts.example.com", ref: "acct-1" },
  { host: "example.com", ref: "root:entry", version: "7" },
  { host: "login.example.com", ref: "login.2", version: "2026-12" },
];

async function expectedRef(s: string, entries: SiteReleaseEntry[]): Promise<string> {
  const parts: Uint8Array[] = [lp("papers-please-site-release-set-v1"), lp(s), u32(entries.length)];
  for (const e of entries) parts.push(lp(e.host), lp(e.ref), opt(e.version));
  return hex(await sha256(concat(...parts)));
}

/** `n` hosts under example.com in strict byte order. */
function hostsOf(n: number): SiteReleaseEntry[] {
  return Array.from({ length: n }, (_, i) => ({ host: `h${String(i).padStart(2, "0")}.example.com`, ref: `r${i}` }));
}

describe("site release set constants", () => {
  it("are the RS3 values", () => {
    expect(RELEASE_SET_FEATURE).toBe("release-set");
    expect(SITE_TARGET_KIND).toBe("site");
    expect(SITE_RELEASE_SET_DOMAIN).toBe("papers-please-site-release-set-v1");
    expect(RELEASE_SET_LIMITS).toEqual({ minEntries: 2, maxEntries: 16 });
    expect(Object.isFrozen(RELEASE_SET_LIMITS)).toBe(true);
    expectTypeOf<typeof RELEASE_SET_FEATURE>().toEqualTypeOf<"release-set">();
    expectTypeOf<typeof SITE_TARGET_KIND>().toEqualTypeOf<"site">();
  });

  it("the set never needs truncating on the page and fits one vault release's fields", () => {
    expect(RELEASE_SET_LIMITS.maxEntries).toBeLessThanOrEqual(25);
    expect(RELEASE_SET_LIMITS.maxEntries).toBe(VAULT_LIMITS.fieldsPerRelease);
  });

  it("SiteReleaseApprovalRequest is an ApprovalRequest, and a set excludes release and needs a site target", () => {
    expectTypeOf<SiteReleaseApprovalRequest>().toMatchTypeOf<ApprovalRequest>();
    type SetArm = Extract<SiteReleaseApprovalRequest, { releases: SiteReleaseEntry[] }>;
    type PlainArm = Exclude<SiteReleaseApprovalRequest, SetArm>;
    expectTypeOf<SetArm["releases"]>().toEqualTypeOf<SiteReleaseEntry[]>();
    expectTypeOf<SetArm["target"]>().toEqualTypeOf<{ kind: "site"; value: string }>();
    expectTypeOf<SetArm["release"]>().toEqualTypeOf<undefined>();
    expectTypeOf<PlainArm["releases"]>().toEqualTypeOf<undefined>();
    expectTypeOf<PlainArm["release"]>().toEqualTypeOf<ApprovalRequest["release"]>();
    expectTypeOf<SiteReleaseEntry>().toEqualTypeOf<{ host: string; ref: string; version?: string }>();
    const base = {
      caller: { principal: "user@example.com", sessionRef: "0123456789abcdef" },
      capability: "browser:login",
      display: { headline: "Sign in to example.com", items: ["example.com", "www.example.com"], facts: {} },
      requestDigest: "0".repeat(64),
      displayDigest: "0".repeat(64),
      tier: 2,
      minTier: 2,
      grant: "once",
      channel: "push",
      action: "Sign in",
      idempotencyKey: "k",
    } as const satisfies Omit<ApprovalRequest, "target">;
    const releases: SiteReleaseEntry[] = [
      { host: "example.com", ref: "a" },
      { host: "www.example.com", ref: "b" },
    ];
    const set: SiteReleaseApprovalRequest = { ...base, target: { kind: "site", value: "example.com" }, releases };
    const single: SiteReleaseApprovalRequest = { ...base, target: { kind: "host", value: "example.com" }, release: { ref: "a" } };
    const asRequest: ApprovalRequest = set;
    void [single, asRequest];
    // @ts-expect-error release and releases are exclusive
    const bad1: SiteReleaseApprovalRequest = { ...base, target: { kind: "site", value: "example.com" }, releases, release: { ref: "a" } };
    // @ts-expect-error a set's target kind is site
    const bad2: SiteReleaseApprovalRequest = { ...base, target: { kind: "host", value: "example.com" }, releases };
    // @ts-expect-error exactOptionalPropertyTypes: a version is absent, never undefined
    const bad: SiteReleaseEntry = { host: "example.com", ref: "r", version: undefined };
    void bad;
  });
});

describe("siteReleaseSetRefOf", () => {
  it("siteReleaseSetRefOf matches the hand-built byte vector for a three-entry set", async () => {
    const ref = await siteReleaseSetRefOf(site, three);
    expect(ref).toBe(await expectedRef(site, three));
    expect(ref).toMatch(/^[0-9a-f]{64}$/);
    // Pinned for regression: a change here changes every party's set ref.
    expect(ref).toBe("979895cc2f026d3fc6b799a906f65f461239bfaf794317d3b36aba20dbc4b705");
  });

  it("changing any host, ref or version changes the ref", async () => {
    const base = await siteReleaseSetRefOf(site, three);
    const variants: SiteReleaseEntry[][] = [];
    // host (kept in order and under the site)
    variants.push([{ ...three[0]!, host: "account.example.com" }, three[1]!, three[2]!]);
    variants.push([three[0]!, { ...three[1]!, host: "b.example.com" }, three[2]!]);
    variants.push([three[0]!, three[1]!, { ...three[2]!, host: "login2.example.com" }]);
    // ref
    for (let i = 0; i < 3; i++) variants.push(three.map((e, j) => (j === i ? { ...e, ref: `${e.ref}x` } : e)));
    // version: added, changed, removed
    variants.push([{ ...three[0]!, version: "1" }, three[1]!, three[2]!]);
    variants.push([three[0]!, { ...three[1]!, version: "8" }, three[2]!]);
    variants.push([three[0]!, three[1]!, { host: three[2]!.host, ref: three[2]!.ref }]);
    const refs = await Promise.all(variants.map((v) => siteReleaseSetRefOf(site, v)));
    for (const r of refs) expect(r).not.toBe(base);
    expect(new Set(refs).size).toBe(refs.length);
  });

  it("the site is bound: the same entries under a parent site give another ref", async () => {
    const entries: SiteReleaseEntry[] = [
      { host: "a.shop.example.com", ref: "a" },
      { host: "b.shop.example.com", ref: "b" },
    ];
    expect(await siteReleaseSetRefOf("shop.example.com", entries)).not.toBe(await siteReleaseSetRefOf(site, entries));
  });

  it("a reordered set is refused, not re-sorted", async () => {
    const reordered = [three[1]!, three[0]!, three[2]!];
    await expect(siteReleaseSetRefOf(site, reordered)).rejects.toThrow("papers-please: invalid_request");
    expect(checkSiteReleaseSet(site, reordered)).toEqual({ ok: false, reason: "order" });
  });

  it("an added or removed entry changes the ref", async () => {
    const base = await siteReleaseSetRefOf(site, three);
    const added = [...three, { host: "www.example.com", ref: "w" }];
    const removed = three.slice(0, 2);
    expect(await siteReleaseSetRefOf(site, added)).not.toBe(base);
    expect(await siteReleaseSetRefOf(site, removed)).not.toBe(base);
  });

  it("a duplicate host is refused", async () => {
    const dup = [three[0]!, { ...three[0]!, ref: "other" }];
    expect(checkSiteReleaseSet(site, dup)).toEqual({ ok: false, reason: "order" });
    await expect(siteReleaseSetRefOf(site, dup)).rejects.toThrow("papers-please: invalid_request");
  });

  it("a sparse array far over the cap is refused without being copied", async () => {
    const huge = new Array<SiteReleaseEntry>(2 ** 32 - 1);
    const started = Date.now();
    expect(checkSiteReleaseSet(site, huge)).toEqual({ ok: false, reason: "count" });
    await expect(siteReleaseSetRefOf(site, huge)).rejects.toThrow("papers-please: invalid_request");
    expect(Date.now() - started).toBeLessThan(1000);
  });

  it("an array with an overridden Symbol.iterator is read by index, never through its iterator (SEC-PP finding 3)", async () => {
    const two = [three[0]!, three[1]!];
    let walked = 0;
    const rigged = [three[0]!, three[1]!];
    Object.defineProperty(rigged, Symbol.iterator, {
      value: function* () {
        // an attacker's iterator would yield without end; this one is bounded so a regression fails instead of hanging
        for (let i = 0; i < 200; i++) {
          walked++;
          yield three[0]!;
        }
      },
    });
    expect(checkSiteReleaseSet(site, rigged)).toEqual({ ok: true });
    expect(await siteReleaseSetRefOf(site, rigged)).toBe(await siteReleaseSetRefOf(site, two));
    expect(walked).toBe(0);
  });

  it("a Proxy whose length changes after the first read is read with the first length only (SEC-PP finding 3)", async () => {
    const two = [three[0]!, three[1]!];
    const fresh = () => {
      let reads = 0;
      const proxy = new Proxy([three[0]!, three[1]!], {
        get(target, key, receiver) {
          if (key === "length") return ++reads === 1 ? 2 : 1000;
          return Reflect.get(target, key, receiver) as unknown;
        },
      });
      return { proxy, reads: () => reads };
    };
    const a = fresh();
    expect(checkSiteReleaseSet(site, a.proxy)).toEqual({ ok: true });
    expect(a.reads()).toBe(1);
    const b = fresh();
    expect(await siteReleaseSetRefOf(site, b.proxy)).toBe(await siteReleaseSetRefOf(site, two));
    expect(b.reads()).toBe(1);
  });

  it("an array with a hole is refused", async () => {
    const holey = [three[0]!] as SiteReleaseEntry[];
    holey.length = 2;
    expect(checkSiteReleaseSet(site, holey)).toEqual({ ok: false, reason: "host" });
    await expect(siteReleaseSetRefOf(site, holey)).rejects.toThrow("papers-please: invalid_request");
  });

  it("one entry and seventeen entries are refused; two and sixteen are accepted", async () => {
    expect(checkSiteReleaseSet(site, hostsOf(1))).toEqual({ ok: false, reason: "count" });
    expect(checkSiteReleaseSet(site, hostsOf(17))).toEqual({ ok: false, reason: "count" });
    expect(checkSiteReleaseSet(site, [])).toEqual({ ok: false, reason: "count" });
    expect(checkSiteReleaseSet(site, "nope" as unknown as SiteReleaseEntry[])).toEqual({ ok: false, reason: "count" });
    expect(checkSiteReleaseSet(site, hostsOf(2))).toEqual({ ok: true });
    expect(checkSiteReleaseSet(site, hostsOf(16))).toEqual({ ok: true });
    await expect(siteReleaseSetRefOf(site, hostsOf(1))).rejects.toThrow("papers-please: invalid_request");
    await expect(siteReleaseSetRefOf(site, hostsOf(17))).rejects.toThrow("papers-please: invalid_request");
    expect(await siteReleaseSetRefOf(site, hostsOf(16))).toMatch(/^[0-9a-f]{64}$/);
  });

  it("a non-normalised host (upper case, trailing dot, port) is refused", async () => {
    for (const host of ["Login.example.com", "login.example.com.", "login.example.com:443", " login.example.com", "login..example.com", ""]) {
      const entries = [three[0]!, { host, ref: "x" }];
      expect(checkSiteReleaseSet(site, entries), JSON.stringify(host)).toEqual({ ok: false, reason: "host" });
      await expect(siteReleaseSetRefOf(site, entries)).rejects.toThrow("papers-please: invalid_request");
    }
    expect(checkSiteReleaseSet(site, [three[0]!, 7 as unknown as SiteReleaseEntry])).toEqual({ ok: false, reason: "host" });
    expect(checkSiteReleaseSet(site, [three[0]!, null as unknown as SiteReleaseEntry])).toEqual({ ok: false, reason: "host" });
  });

  it("a non-normalised or single-label site is refused", () => {
    for (const s of ["Example.com", "example.com.", ".example.com", "", "com", "example.com:443"]) {
      expect(checkSiteReleaseSet(s, three), JSON.stringify(s)).toEqual({ ok: false, reason: "site" });
    }
  });

  it("a host outside the site is refused: example.org under example.com", async () => {
    const entries: SiteReleaseEntry[] = [
      { host: "example.com", ref: "a" },
      { host: "example.org", ref: "b" },
    ];
    expect(checkSiteReleaseSet(site, entries)).toEqual({ ok: false, reason: "site" });
    await expect(siteReleaseSetRefOf(site, entries)).rejects.toThrow("papers-please: invalid_request");
    // A label-boundary miss is outside the site too.
    expect(checkSiteReleaseSet(site, [{ host: "badexample.com", ref: "a" }, { host: "example.com", ref: "b" }])).toEqual({ ok: false, reason: "site" });
  });

  it("the site itself may be an entry host", async () => {
    const entries: SiteReleaseEntry[] = [
      { host: "example.com", ref: "a" },
      { host: "www.example.com", ref: "b" },
    ];
    expect(checkSiteReleaseSet(site, entries)).toEqual({ ok: true });
    expect(await siteReleaseSetRefOf(site, entries)).toBe(await expectedRef(site, entries));
  });

  it("a ref outside the VAULT_LIMITS grammar is refused", () => {
    for (const ref of ["", "..", "a/b", "x".repeat(129), 3 as unknown as string]) {
      expect(checkSiteReleaseSet(site, [three[0]!, { host: "b.example.com", ref }]), JSON.stringify(ref)).toEqual({ ok: false, reason: "ref" });
    }
  });

  it("a version-less entry and an entry with an empty version give different refs or the empty one is refused", async () => {
    const empty = [three[0]!, { host: "b.example.com", ref: "b", version: "" }];
    expect(checkSiteReleaseSet(site, empty)).toEqual({ ok: false, reason: "version" });
    await expect(siteReleaseSetRefOf(site, empty)).rejects.toThrow("papers-please: invalid_request");
    for (const version of ["a:b", "x".repeat(65), ".", 1 as unknown as string, undefined as unknown as string]) {
      const entries = [three[0]!, { host: "b.example.com", ref: "b", version }];
      expect(checkSiteReleaseSet(site, entries), String(version)).toEqual({ ok: false, reason: "version" });
    }
  });

  it("each member is read once, and only the copy is checked and hashed", async () => {
    let reads = 0;
    const flipping = {
      get host() {
        reads += 1;
        return reads === 1 ? "b.example.com" : "evil.example.org";
      },
      ref: "b",
    } as SiteReleaseEntry;
    const plain: SiteReleaseEntry = { host: "b.example.com", ref: "b" };
    expect(await siteReleaseSetRefOf(site, [three[0]!, flipping])).toBe(await siteReleaseSetRefOf(site, [three[0]!, plain]));
    expect(reads).toBe(1);
  });

  it("an unknown extra key is accepted and hashes as without it (exact keys are the approvals Worker's check)", async () => {
    const extra = { host: "b.example.com", ref: "b", label: "ignored" } as SiteReleaseEntry;
    const plain: SiteReleaseEntry = { host: "b.example.com", ref: "b" };
    expect(checkSiteReleaseSet(site, [three[0]!, extra])).toEqual({ ok: true });
    expect(await siteReleaseSetRefOf(site, [three[0]!, extra])).toBe(await siteReleaseSetRefOf(site, [three[0]!, plain]));
  });

  it("an inherited version is ignored: only own properties are read", async () => {
    const proto = { version: "9" };
    const inherited = Object.assign(Object.create(proto) as SiteReleaseEntry, { host: "b.example.com", ref: "b" });
    const plain: SiteReleaseEntry = { host: "b.example.com", ref: "b" };
    expect(await siteReleaseSetRefOf(site, [three[0]!, inherited])).toBe(await siteReleaseSetRefOf(site, [three[0]!, plain]));
  });

  it("the set ref differs from releaseRefOf and the device releaseSetRefOf for the same inputs", async () => {
    const entries: SiteReleaseEntry[] = [
      { host: "a.example.com", ref: "r" },
      { host: "b.example.com", ref: "r" },
    ];
    const set = await siteReleaseSetRefOf(site, entries);
    // The approvals Worker's single release ref (user/release.ts releaseRefOf): SHA-256(LP("papers-please-release-v1") ‖ LP(ref) ‖ OPT(version)).
    const single = hex(await sha256(concat(lp("papers-please-release-v1"), lp("r"), opt(undefined))));
    // The device set ref over the same names and refs.
    const device = await releaseSetRefOf(entries.map((e) => ({ name: e.host, ref: e.ref, field: "f" })));
    // The same bytes under another domain label.
    const parts: Uint8Array[] = [lp(RELEASE_SET_DOMAIN), lp(site), u32(2)];
    for (const e of entries) parts.push(lp(e.host), lp(e.ref), opt(e.version));
    const relabelled = hex(await sha256(concat(...parts)));
    for (const other of [single, device, relabelled]) expect(set).not.toBe(other);
    expect(SITE_RELEASE_SET_DOMAIN).not.toBe(RELEASE_SET_DOMAIN);
    expect(SITE_RELEASE_SET_DOMAIN).not.toBe("papers-please-release-v1");
  });
});

describe("isHostUnderSite", () => {
  it("accepts the site and its subdomains", () => {
    expect(isHostUnderSite("example.com", "example.com")).toBe(true);
    expect(isHostUnderSite("login.example.com", "example.com")).toBe(true);
    expect(isHostUnderSite("a.b.example.com", "example.com")).toBe(true);
  });

  it("isHostUnderSite refuses a suffix that is not on a label boundary (badexample.com under example.com)", () => {
    expect(isHostUnderSite("badexample.com", "example.com")).toBe(false);
    expect(isHostUnderSite("example.org", "example.com")).toBe(false);
    expect(isHostUnderSite("com", "example.com")).toBe(false);
  });

  it("refuses arguments that are not normalised, and a single-label site", () => {
    expect(isHostUnderSite("Login.example.com", "example.com")).toBe(false);
    expect(isHostUnderSite("login.example.com", "Example.com")).toBe(false);
    expect(isHostUnderSite("login.example.com", ".example.com")).toBe(false);
    expect(isHostUnderSite("login.example.com", "")).toBe(false);
    expect(isHostUnderSite("example.com", "com")).toBe(false);
    expect(isHostUnderSite("login.example.com.", "example.com")).toBe(false);
    expect(isHostUnderSite(1 as unknown as string, "example.com")).toBe(false);
  });
});
