// SPDX-License-Identifier: BUSL-1.1
/** Arrival checks of ProviderApi arguments (§4.2, §4.8, G5, G7; I6, C6, Q9, Q10, Q11). */
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  validateCancelArgs,
  validateCheckArgs,
  validateGetArgs,
  validateOutcomeArgs,
  validateRedeemArgs,
  validateReleaseArgs,
  validateReleases,
  validateRequest,
} from "../../src/rpc/validate-request";
import { targetKey } from "../../src/display/target";
import { REQUEST_DIGEST, SESSION, caller, request } from "./support";

const INVALID = "papers-please: invalid_request";

/** Wraps `o` so every key read (get, has, own-key listing, descriptor) is recorded. */
function spied<T extends object>(o: T, seen: Set<string>): T {
  return new Proxy(o, {
    get(t, k, r) {
      if (typeof k === "string") seen.add(k);
      return Reflect.get(t, k, r);
    },
    has(t, k) {
      if (typeof k === "string") seen.add(k);
      return Reflect.has(t, k);
    },
    getOwnPropertyDescriptor(t, k) {
      if (typeof k === "string") seen.add(k);
      return Reflect.getOwnPropertyDescriptor(t, k);
    },
    ownKeys(t) {
      seen.add("<ownKeys>");
      return Reflect.ownKeys(t);
    },
  });
}

describe("validateRequest", () => {
  it("a valid request comes back as a fresh copy with only the contract's fields", async () => {
    const raw = await request();
    const v = await validateRequest(raw);
    expect(v).toEqual(raw);
    expect(v).not.toBe(raw);
    expect(v.caller).not.toBe(raw.caller);
    expect(v.display).not.toBe(raw.display);
    expect(v.target).not.toBe(raw.target);
  });

  it("tenant/provider/deployment and other unknown keys are dropped and never read (I6)", async () => {
    const raw = {
      ...(await request()),
      tenant: "beta",
      provider: "xero",
      deployment: "beta-mail",
      props: { tenant: "beta" },
      __proto__polluted: 1,
    };
    const seen = new Set<string>();
    const callerSeen = new Set<string>();
    const targetSeen = new Set<string>();
    const wrapped = spied(
      {
        ...raw,
        caller: spied({ ...raw.caller, tenant: "beta", deployment: "beta-mail" }, callerSeen),
        target: spied({ ...raw.target, tenant: "beta" }, targetSeen),
      },
      seen,
    );
    const v = await validateRequest(wrapped);
    for (const k of ["tenant", "provider", "deployment", "props", "__proto__polluted", "<ownKeys>"]) {
      expect(seen.has(k), k).toBe(false);
      expect(callerSeen.has(k), k).toBe(false);
      expect(targetSeen.has(k), k).toBe(false);
    }
    expect(Object.keys(v).sort()).toEqual(
      ["action", "caller", "capability", "category", "channel", "display", "displayDigest", "grant", "idempotencyKey", "minTier", "reason", "requestDigest", "target", "tier"].sort(),
    );
    expect(Object.keys(v.caller).sort()).toEqual(["clientLabel", "principal", "sessionRef"]);
    expect(Object.keys(v.target).sort()).toEqual(["kind", "value"]);
  });

  it("channel 'url' (or anything but 'push') is invalid_request (C6)", async () => {
    await expect(validateRequest(await request({ channel: "url" }))).rejects.toThrow(INVALID);
    await expect(validateRequest({ ...(await request()), channel: undefined })).rejects.toThrow(INVALID);
  });

  it("a well-formed release passes as a fresh { ref, version? } (P3-03, VAULT_LIMITS)", async () => {
    const withVersion = await validateRequest(await request({ release: { ref: "ppdevitem00000000000000001", version: "7" } }));
    expect(withVersion.release).toEqual({ ref: "ppdevitem00000000000000001", version: "7" });
    const noVersion = await validateRequest(await request({ release: { ref: "a.b:c-d_e" } }));
    expect(noVersion.release).toEqual({ ref: "a.b:c-d_e" });
    expect(Object.keys(noVersion.release!)).toEqual(["ref"]);
    expect((await validateRequest(await request({ release: { ref: "r".repeat(128), version: "v".repeat(64) } }))).release).toBeDefined();
    // an explicit undefined is absent, and gives no release key
    const absent = await validateRequest({ ...(await request()), release: undefined });
    expect("release" in absent).toBe(false);
    // the copy is fresh
    const rel = { ref: "entry-1" };
    const v = await validateRequest(await request({ release: rel }));
    expect(v.release).not.toBe(rel);
  });

  it("a release with an over-long ref, bad characters, empty version or extra keys is invalid_request", async () => {
    const bad: unknown[] = [
      { ref: "r".repeat(129) },
      { ref: "" },
      { ref: "." },
      { ref: ".." },
      { ref: "a/b" },
      { ref: "a b" },
      { ref: "é" },
      { ref: 1 },
      {},
      { ref: "ok", version: "" },
      { ref: "ok", version: "v".repeat(65) },
      { ref: "ok", version: "a:b" },
      { ref: "ok", version: ".." },
      { ref: "ok", version: 7 },
      { ref: "ok", version: null },
      { ref: "ok", tenant: "beta" },
      { ref: "ok", version: "1", extra: 1 },
      null,
      "ok",
      ["ok"],
    ];
    for (const release of bad) {
      await expect(validateRequest({ ...(await request()), release }), JSON.stringify(release)).rejects.toThrow(INVALID);
    }
    const getter = { version: "1" };
    Object.defineProperty(getter, "ref", { get: () => "ok", enumerable: true });
    await expect(validateRequest({ ...(await request()), release: getter })).rejects.toThrow(INVALID);
  });

  it("displayDigest mismatch is invalid_request (Q9, G7)", async () => {
    const raw = await request();
    const other = "f".repeat(64);
    await expect(validateRequest(await request({ displayDigest: other }))).rejects.toThrow(INVALID);
    // a display that sanitising would change is refused even with its own digest
    await expect(validateRequest(await request({ display: { headline: "Delete‮one", facts: {} } }))).rejects.toThrow(INVALID);
    expect(raw.displayDigest).not.toBe(other);
  });

  it("the idempotency key must be requestDigest ‖ displayDigest ‖ sessionRef (Q10)", async () => {
    const raw = await request();
    await expect(validateRequest({ ...raw, idempotencyKey: raw.idempotencyKey.slice(1) })).rejects.toThrow(INVALID);
    await expect(validateRequest({ ...raw, idempotencyKey: "x" })).rejects.toThrow(INVALID);
  });

  it("digests are 64 lower-case hex and sessionRef 16 lower-case hex", async () => {
    await expect(validateRequest(await request({ requestDigest: "A".repeat(64) }))).rejects.toThrow(INVALID);
    await expect(validateRequest(await request({ requestDigest: "1".repeat(63) }))).rejects.toThrow(INVALID);
    await expect(validateRequest(await request({ sessionRef: "0123456789ABCDEF" }))).rejects.toThrow(INVALID);
    await expect(validateRequest(await request({ sessionRef: "0123456789abcde" }))).rejects.toThrow(INVALID);
  });

  it("tier ∈ {1,2,3}, minTier ∈ {1,2}, minTier ≤ tier", async () => {
    for (const tier of [0, 4, "2", 2.5, null]) {
      await expect(validateRequest(await request({ tier: tier as 1 }))).rejects.toThrow(INVALID);
    }
    for (const minTier of [0, 3, "1"]) {
      await expect(validateRequest(await request({ minTier: minTier as 1 }))).rejects.toThrow(INVALID);
    }
    await expect(validateRequest(await request({ tier: 1, minTier: 2 }))).rejects.toThrow(INVALID);
    await expect(validateRequest(await request({ tier: 3, minTier: 2 }))).resolves.toMatchObject({ tier: 3 });
  });

  it("every contract bound is applied", async () => {
    const long = (n: number) => "a".repeat(n);
    const bad: Partial<Parameters<typeof request>[0]>[] = [
      { principal: "" },
      { principal: long(257) },
      { principal: "alice‮" },
      { caller: { principal: "a", sessionRef: SESSION, clientLabel: long(65) } },
      { caller: { principal: "a", sessionRef: SESSION, clientLabel: "" } },
      { caller: { principal: "a", sessionRef: SESSION, clientLabel: "x​y" } },
      { capability: "" },
      { capability: long(257) },
      { category: long(65) },
      { category: "a\nb" },
      { target: { kind: "Message", value: "m" } },
      { target: { kind: "message", value: "" } },
      { reason: long(501) },
      { reason: "ok \ud800" },
      { action: "" },
      { action: long(161) },
      { grant: "always" as "once" },
      { grant: { maxReuseSeconds: 0 } },
      { grant: { maxReuseSeconds: 1.5 } },
    ];
    for (const o of bad) {
      await expect(validateRequest(await request(o)), JSON.stringify(o)).rejects.toThrow(INVALID);
    }
    for (const raw of [null, undefined, "x", 1, [], { caller: null }]) {
      await expect(validateRequest(raw)).rejects.toThrow(INVALID);
    }
  });

  it("the model's reason is sanitised on arrival, not refused for formatting", async () => {
    const v = await validateRequest(await request({ reason: "  line one\nline‮ two  " }));
    expect(v.reason).toBe("line one line two");
    const blank = await validateRequest(await request({ reason: " \n " }));
    expect("reason" in blank).toBe(false);
  });

  it("a grant offer keeps only maxReuseSeconds", async () => {
    const v = await validateRequest(await request({ grant: { maxReuseSeconds: 900, extra: 1 } as { maxReuseSeconds: number } }));
    expect(v.grant).toEqual({ maxReuseSeconds: 900 });
  });

  it("an accessor property is refused, never invoked", async () => {
    const raw = await request();
    let called = false;
    const o = { ...raw };
    Object.defineProperty(o, "capability", {
      enumerable: true,
      get() {
        called = true;
        return raw.capability;
      },
    });
    await expect(validateRequest(o)).rejects.toThrow(INVALID);
    expect(called).toBe(false);
  });
});

/** A site release set request (RS8–RS10): target `site`, one Display item per entry, no `release`. */
async function setRequest(
  entries: unknown[],
  o: { site?: string; items?: string[]; extra?: Record<string, unknown> } = {},
): Promise<Record<string, unknown>> {
  const items = o.items ?? entries.map((e) => `${(e as { host: string }).host} sign-in`);
  const base = await request({ target: { kind: "site", value: o.site ?? "example.com" }, display: { headline: "Sign in", items, facts: {} } });
  return { ...base, releases: entries, ...o.extra };
}

const E = (host: string, ref = `entry-${host}`, version?: string) => (version === undefined ? { host, ref } : { host, ref, version });
const PAIR = [E("example.com", "entry-1", "3"), E("www.example.com", "entry-2")];

describe("validateRequest: site release sets (RS5, RS6, RS8–RS10)", () => {
  it("a valid two-host set on example.com is accepted and copied", async () => {
    const raw = await setRequest(PAIR);
    const v = await validateRequest(raw);
    expect(v.releases).toEqual(PAIR);
    expect(v.releases).not.toBe(raw.releases);
    v.releases!.forEach((e, i) => expect(e).not.toBe(PAIR[i]));
    expect(Object.keys(v.releases![1]!)).toEqual(["host", "ref"]);
    expect(v.target).toEqual({ kind: "site", value: "example.com" });
    expect("release" in v).toBe(false);
    // a request without releases gives no releases key; an explicit undefined is absent
    expect("releases" in (await validateRequest(await request()))).toBe(false);
    expect("releases" in (await validateRequest({ ...(await request()), releases: undefined }))).toBe(false);
  });

  it("example.com + example.org is refused", async () => {
    for (const site of ["example.com", "example.org"]) {
      await expect(validateRequest(await setRequest([E("example.com"), E("example.org")], { site }))).rejects.toThrow(INVALID);
    }
  });

  it("a.github.io + b.github.io is refused", async () => {
    for (const site of ["github.io", "a.github.io", "b.github.io"]) {
      await expect(validateRequest(await setRequest([E("a.github.io"), E("b.github.io")], { site }))).rejects.toThrow(INVALID);
    }
    // two hosts under one private-suffix registrable domain are a valid set
    expect((await validateRequest(await setRequest([E("a.github.io"), E("www.a.github.io")], { site: "a.github.io" }))).releases).toHaveLength(2);
  });

  it("a set containing github.io itself is refused", async () => {
    await expect(validateRequest(await setRequest([E("a.github.io"), E("github.io")], { site: "github.io" }))).rejects.toThrow(INVALID);
    // the suffix rule alone would pass a site that is not a registrable domain: the PSL rule refuses it (RS5)
    await expect(validateRequest(await setRequest([E("a.co.uk"), E("b.co.uk")], { site: "co.uk" }))).rejects.toThrow(INVALID);
    await expect(validateRequest(await setRequest([E("a.www.example.com"), E("b.www.example.com")], { site: "www.example.com" }))).rejects.toThrow(INVALID);
  });

  it("release and releases together are refused", async () => {
    // RPC callers are untyped: the exclusive union is enforced at run time, from either side
    // a valid set that also carries a release
    const onSet = await setRequest(PAIR, { extra: { release: { ref: "entry-1" } } });
    await expect(validateRequest(onSet)).rejects.toThrow(INVALID);
    // a valid single release that also carries releases
    const onSingle = { ...(await request({ target: { kind: "host", value: "example.com" }, release: { ref: "entry-1" } })), releases: PAIR };
    await expect(validateRequest(onSingle)).rejects.toThrow(INVALID);
    // the pair is refused as such, before either is parsed: neither the entries nor the release are read
    for (const base of [onSet, onSingle]) {
      const seen = new Set<string>();
      const releaseSeen = new Set<string>();
      const spiedEntries = (base.releases as object[]).map((e) => spied(e, seen));
      await expect(validateRequest({ ...base, releases: spiedEntries, release: spied({ ref: "entry-1" }, releaseSeen) })).rejects.toThrow(INVALID);
      expect([...seen]).toEqual([]);
      expect([...releaseSeen]).toEqual([]);
    }
    // the key order does not matter
    const { releases, ...rest } = onSet;
    await expect(validateRequest({ releases, ...rest })).rejects.toThrow(INVALID);
  });

  it("target kind site without releases, and releases with target kind host, are refused", async () => {
    const noReleases = await setRequest(PAIR);
    delete noReleases.releases;
    await expect(validateRequest(noReleases)).rejects.toThrow(INVALID);
    await expect(validateRequest({ ...(await setRequest(PAIR)), releases: undefined })).rejects.toThrow(INVALID);
    const onHost = await setRequest(PAIR);
    onHost.target = { kind: "host", value: "example.com" };
    await expect(validateRequest(onHost)).rejects.toThrow(INVALID);
    // a site target with a single release is refused too
    const single = { ...(await setRequest(PAIR)), release: { ref: "entry-1" } };
    delete (single as Record<string, unknown>).releases;
    await expect(validateRequest(single)).rejects.toThrow(INVALID);
  });

  it("an entry with an extra key is refused", async () => {
    const bad: unknown[][] = [
      [{ ...PAIR[0], tenant: "beta" }, PAIR[1]],
      [PAIR[0], { ...PAIR[1], extra: 1 }],
      [{ host: "example.com", ref: "entry-1", version: undefined }, PAIR[1]],
      [{ host: "example.com", ref: "entry-1", version: "" }, PAIR[1]],
      [{ host: "example.com" }, PAIR[1]],
      [{ host: "example.com", ref: "a/b" }, PAIR[1]],
      [null, PAIR[1]],
      ["example.com", PAIR[1]],
      [["example.com", "entry-1"], PAIR[1]],
    ];
    for (const entries of bad) await expect(validateRequest(await setRequest(entries, { items: ["example.com", "www.example.com"] })), JSON.stringify(entries)).rejects.toThrow(INVALID);
    // an accessor is refused, never invoked
    let called = false;
    const getter = { ref: "entry-1" };
    Object.defineProperty(getter, "host", { enumerable: true, get: () => ((called = true), "example.com") });
    await expect(validateRequest(await setRequest([getter, PAIR[1]], { items: ["example.com", "www.example.com"] }))).rejects.toThrow(INVALID);
    expect(called).toBe(false);
    // releases that are not an array of 2..16 entries
    for (const releases of [{}, "example.com", null, [], [PAIR[0]], { 0: PAIR[0], 1: PAIR[1], length: 2 }]) {
      await expect(validateRequest({ ...(await setRequest(PAIR)), releases }), JSON.stringify(releases)).rejects.toThrow(INVALID);
    }
    const sparse: unknown[] = [PAIR[0]];
    sparse.length = 2;
    await expect(validateRequest({ ...(await setRequest(PAIR)), releases: sparse })).rejects.toThrow(INVALID);
  });

  it("an unsorted or duplicate set is refused", async () => {
    await expect(validateRequest(await setRequest([PAIR[1], PAIR[0]]))).rejects.toThrow(INVALID);
    await expect(validateRequest(await setRequest([E("www.example.com", "entry-1"), E("www.example.com", "entry-2")]))).rejects.toThrow(INVALID);
    // a host that is not normaliseHost-stable is refused, never normalised
    await expect(validateRequest(await setRequest([E("Example.com"), E("www.example.com")]))).rejects.toThrow(INVALID);
    await expect(validateRequest(await setRequest([E("example.com"), E("www.example.com")], { site: "Example.com" }))).rejects.toThrow(INVALID);
  });

  it("a Display with fewer items than entries is refused", async () => {
    await expect(validateRequest(await setRequest(PAIR, { items: ["example.com"] }))).rejects.toThrow(INVALID);
    await expect(validateRequest(await setRequest(PAIR, { items: ["example.com", "www.example.com", "extra.example.com"] }))).rejects.toThrow(INVALID);
    const noItems = await request({ target: { kind: "site", value: "example.com" }, display: { headline: "Sign in", facts: {} } });
    await expect(validateRequest({ ...noItems, releases: PAIR })).rejects.toThrow(INVALID);
  });

  it("an item that does not start with its host is refused", async () => {
    const bad: string[][] = [
      ["www.example.com", "example.com"], // out of entry order
      ["example.com sign-in", "example.com"],
      ["example.comx", "www.example.com"], // a prefix, not the host followed by a space
      ["example.com", " www.example.com"],
      ["example.com", "Www.example.com"],
      ["example.com", ""],
    ];
    for (const items of bad) await expect(validateRequest(await setRequest(PAIR, { items })), JSON.stringify(items)).rejects.toThrow(INVALID);
    // exactly the host, or the host and a space, is accepted
    expect((await validateRequest(await setRequest(PAIR, { items: ["example.com", "www.example.com — Work account"] }))).releases).toHaveLength(2);
  });

  it("a Display whose item would be cut is refused", async () => {
    // a 201-character item exceeds LIMITS.display.item: the page would have to cut it
    const long = `example.com ${"x".repeat(201 - "example.com ".length)}`;
    expect(long).toHaveLength(201);
    await expect(validateRequest(await setRequest(PAIR, { items: [long, "www.example.com"] }))).rejects.toThrow(INVALID);
    // a host longer than the item bound can therefore never be in a set
    const deep = `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.example.com`;
    expect(deep.length).toBeGreaterThan(200);
    await expect(validateRequest(await setRequest([E("example.com"), E(deep)], { items: ["example.com", deep.slice(0, 200)] }))).rejects.toThrow(INVALID);
  });

  it("sixteen entries with sixteen items are accepted", async () => {
    const hosts = Array.from({ length: 16 }, (_, i) => `h${String(i).padStart(2, "0")}.example.com`);
    const sixteen = hosts.map((h, i) => E(h, `entry-${i}`, String(i)));
    const v = await validateRequest(await setRequest(sixteen, { items: hosts }));
    expect(v.releases).toEqual(sixteen);
    // seventeen is refused, even with seventeen items, and on the count alone: no entry is read
    const hosts17 = [...hosts, "h16.example.com"];
    const seen = new Set<string>();
    const seventeen = hosts17.map((h) => spied(E(h), seen));
    await expect(validateRequest(await setRequest(seventeen, { items: hosts17 }))).rejects.toThrow(INVALID);
    expect([...seen]).toEqual([]);
  });

  describe("caps before parsing (review F1)", () => {
    afterEach(() => {
      vi.unstubAllGlobals();
      vi.restoreAllMocks();
    });

    it("a host over 253 characters is refused before the host parser sees it", async () => {
      const long = `${"a".repeat(60)}.`.repeat(4) + "www.example.com";
      expect(long.length).toBeGreaterThan(253);
      const parsed: string[] = [];
      const RealURL = URL;
      vi.stubGlobal(
        "URL",
        new Proxy(RealURL, {
          construct(target, args) {
            parsed.push(String(args[0]));
            return Reflect.construct(target, args);
          },
        }),
      );
      // a short item, so the Display bound does not refuse first: only the host cap can keep it from the parser
      await expect(validateRequest(await setRequest([E("example.com"), E(long)], { items: ["example.com", "www.example.com"] }))).rejects.toThrow(INVALID);
      expect(parsed.filter((u) => u.includes(long))).toEqual([]);
      // the spy does see hosts within the cap
      await expect(validateRequest(await setRequest(PAIR, { items: ["example.com", "www.example.com"] }))).resolves.toBeDefined();
      expect(parsed.some((u) => u.includes("www.example.com"))).toBe(true);
    });

    it("a ref or version over its VAULT_LIMITS length is refused before the grammar is tested", async () => {
      const test = vi.spyOn(RegExp.prototype, "test");
      const longRef = "r".repeat(129);
      const longVersion = "v".repeat(65);
      await expect(validateRequest(await setRequest([E("example.com", longRef), E("www.example.com")]))).rejects.toThrow(INVALID);
      await expect(validateRequest(await setRequest([E("example.com", "entry-1", longVersion), E("www.example.com")]))).rejects.toThrow(INVALID);
      const tested = test.mock.calls.map((c) => String(c[0]));
      expect(tested.filter((x) => x === longRef || x === longVersion)).toEqual([]);
      // the bounds themselves are accepted
      expect((await validateRequest(await setRequest([E("example.com", "r".repeat(128), "v".repeat(64)), E("www.example.com")]))).releases).toHaveLength(2);
    });
  });

  it("an item hole fails closed as invalid_request (review N2)", () => {
    const items: string[] = ["example.com"];
    items.length = 2;
    expect(() => validateReleases(PAIR, { kind: "site", value: "example.com" }, { headline: "Sign in", items, facts: {} })).toThrow(INVALID);
  });

  it("a symbol-keyed or non-enumerable extra key on an entry is refused (review N3)", async () => {
    const withSymbol = { ...PAIR[1], [Symbol("x")]: 1 };
    await expect(validateRequest(await setRequest([PAIR[0], withSymbol]))).rejects.toThrow(INVALID);
    const hidden = { ...PAIR[1] };
    Object.defineProperty(hidden, "tenant", { value: "beta", enumerable: false });
    await expect(validateRequest(await setRequest([PAIR[0], hidden]))).rejects.toThrow(INVALID);
  });

  it("a host with a port, userinfo, trailing dot, IP literal or Unicode label is refused, never normalised (review N3)", async () => {
    const forms = ["www.example.com:443", "user@www.example.com", "www.example.com.", "wwü.example.com", "127.0.0.1", "[::1]"];
    for (const host of forms) {
      await expect(validateRequest(await setRequest([E("example.com"), E(host)], { items: ["example.com", host] })), host).rejects.toThrow(INVALID);
    }
    // the same forms as the site
    for (const site of ["example.com:443", "example.com.", "127.0.0.1"]) {
      await expect(validateRequest(await setRequest(PAIR, { site })), site).rejects.toThrow(INVALID);
    }
  });
});


describe("other method arguments", () => {
  const ID = "AAAAAAAAAAAAAAAAAAAAAA";

  it("getApproval: caller, id and a clamped waitMs; unknown keys dropped", () => {
    const v = validateGetArgs({ caller: { ...caller(), tenant: "beta" }, approvalId: ID, waitMs: 60_000, deployment: "x" });
    expect(v).toEqual({ caller: caller(), approvalId: ID, waitMs: 25_000 });
    expect(validateGetArgs({ caller: caller(), approvalId: ID })).toEqual({ caller: caller(), approvalId: ID });
    expect(() => validateGetArgs({ caller: caller(), approvalId: "short" })).toThrow(INVALID);
    expect(() => validateGetArgs({ caller: caller(), approvalId: ID, waitMs: -1 })).toThrow(INVALID);
    expect(() => validateGetArgs({ caller: caller(), approvalId: ID, waitMs: Number.NaN })).toThrow(INVALID);
    expect(() => validateGetArgs({ caller: { principal: "a", sessionRef: "nothex" }, approvalId: ID })).toThrow(INVALID);
  });

  it("cancelApproval: caller and id", () => {
    expect(validateCancelArgs({ caller: caller(), approvalId: ID, waitMs: 5 })).toEqual({ caller: caller(), approvalId: ID });
    expect(() => validateCancelArgs({ caller: caller() })).toThrow(INVALID);
  });

  it("redeemGrant: digests and target are checked; the target becomes its key", async () => {
    const target = { kind: "message", value: "msg-1" };
    const v = await validateRedeemArgs({
      caller: caller(),
      capability: "gmail:x",
      target,
      requestDigest: REQUEST_DIGEST,
      displayDigest: "2".repeat(64),
      tenant: "beta",
    });
    expect(v).toEqual({ caller: caller(), capability: "gmail:x", targetKey: await targetKey(target), requestDigest: REQUEST_DIGEST, displayDigest: "2".repeat(64) });
    await expect(validateRedeemArgs({ caller: caller(), capability: "gmail:x", target, requestDigest: "x", displayDigest: "2".repeat(64) })).rejects.toThrow(INVALID);
    await expect(validateRedeemArgs({ caller: caller(), capability: "gmail:x", target: { kind: "", value: "v" }, requestDigest: REQUEST_DIGEST, displayDigest: "2".repeat(64) })).rejects.toThrow(INVALID);
  });

  it("checkGrant, releaseGrants and reportOutcome check ids, outcome and status; grantIds is bounded", () => {
    expect(validateCheckArgs({ caller: caller(), grantId: ID })).toEqual({ caller: caller(), grantId: ID });
    expect(() => validateCheckArgs({ caller: caller(), grantId: 1 })).toThrow(INVALID);
    expect(validateReleaseArgs({ caller: caller() })).toEqual({ caller: caller() });
    expect(validateReleaseArgs({ caller: caller(), grantIds: [ID] })).toEqual({ caller: caller(), grantIds: [ID] });
    expect(() => validateReleaseArgs({ caller: caller(), grantIds: ["nope"] })).toThrow(INVALID);
    expect(() => validateReleaseArgs({ caller: caller(), grantIds: ID })).toThrow(INVALID);
    expect(() => validateReleaseArgs({ caller: caller(), grantIds: Array.from({ length: 101 }, () => ID) })).toThrow(INVALID);
    expect(validateOutcomeArgs({ caller: caller(), grantId: ID, outcome: "executed", upstreamStatus: 204 })).toEqual({
      caller: caller(),
      grantId: ID,
      outcome: "executed",
      upstreamStatus: 204,
    });
    expect(() => validateOutcomeArgs({ caller: caller(), grantId: ID, outcome: "maybe" })).toThrow(INVALID);
    expect(() => validateOutcomeArgs({ caller: caller(), grantId: ID, outcome: "failed", upstreamStatus: 99 })).toThrow(INVALID);
  });
});
