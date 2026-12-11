// SPDX-License-Identifier: BUSL-1.1
/**
 * The `VaultProvider` contract battery (§5.11 rules 1–6, §9.1 "Adapter
 * batteries", §9.2 S9–S14). Every adapter runs it against its own fake vault
 * server, which implements `FakeVaultControl` (fake-vault.ts). It returns the
 * failed checks (empty = the adapter honours the contract) instead of
 * asserting, so it has no test-framework dependency and ships with the
 * package for adapter authors (pattern of the approval package's identity
 * battery).
 *
 * Each check takes a fresh adapter from `h.adapter()` and starts from
 * `control.reset()`. A failure reads `<check>: <problem>`; problem texts are
 * fixed by the battery and never quote a token, a seeded value or vault
 * output. A part of a check the fake cannot express (`control.supports`) is
 * reported in `skipped`, never counted as passed.
 *
 * Positive controls: the battery does not trust the fake. A check that relies
 * on a switch or a record (`setPermissive`, `nextListCursor`, `bodiesRead`,
 * request `op`) first sees it take effect, and reports `harness: …` when it
 * did not, so a lax fake cannot turn a check into a vacuous pass.
 *
 * Rule 7 (nothing outside the adapter names the vault product) is a static
 * test over the source tree (S16), not something a running adapter can show.
 *
 * Limit: the error scan reads an error's own properties (recursively, to a
 * fixed depth) and its string form; a getter on a custom error class's
 * prototype is not walked.
 */
import { VAULT_ERROR_CODES, VaultError } from "@papers-please/contract";
import type { EntryMeta, SecretMaterial, VaultErrorCode, VaultProvider, VaultScope } from "@papers-please/contract";
import type { FakeVaultControl, FakeVaultEntry } from "./fake-vault";

export interface BatteryHarness {
  /** A fresh adapter whose transport reaches the fake behind `control`. Called once per check. */
  adapter(): VaultProvider;
  /** The scope of a test user: one key of `tokens`. Each user's container is its own. */
  scope(user: string): VaultScope;
  control: FakeVaultControl;
  /** Secret values the battery seeds into entries: at least 6, distinct, each 12 characters or more. */
  canaryValues: readonly string[];
  /**
   * user → the credential the adapter's secret for that user's slot holds, as
   * it appears in the `Authorization` of every request the adapter makes for
   * that scope (a bearer token; for a signing scheme, the key id). At least
   * two users. No token may appear in any thrown error.
   */
  tokens: Readonly<Record<string, string>>;
  /** The n-th entry ref the fake and adapter accept. Default: 26 characters of `[a-z0-9]`. */
  ref?(n: number): string;
  /** Epoch ms; the clock the adapter and fake use. Default `Date.now`. */
  now?(): number;
}

export interface BatteryResult {
  checks: number;
  failures: string[];
  /** Parts of checks the fake could not express. Not passes: the adapter's author covers them elsewhere. */
  skipped: string[];
}

export const BATTERY_CHECKS = [
  "capabilities",
  "baseline",
  "rule 1",
  "rule 2",
  "rule 3",
  "rule 4 list",
  "rule 4 fetch",
  "rule 5 foreign cursor",
  "rule 5 foreign host",
  "rule 6",
  "version pin",
  "locator re-read",
] as const;

export type BatteryCheck = (typeof BATTERY_CHECKS)[number];

/**
 * The `VaultError` code each failure must map to (rule 6): an HTTP status (any
 * other non-2xx is "unavailable"), a transport that throws, or a 2xx body that
 * does not parse.
 */
export const STATUS_CODES: Readonly<Record<string, VaultErrorCode>> = {
  400: "unavailable",
  401: "auth_failed",
  403: "forbidden",
  404: "not_found",
  429: "throttled",
  500: "unavailable",
  503: "unavailable",
  network: "unavailable",
  malformed: "malformed_entry",
};

const failureOf = (s: string): number | "network" | "malformed" => (s === "network" || s === "malformed" ? s : Number(s));

const DAY_MS = 86_400_000;
const HARNESS_NO_READ = "harness: the fake recorded no read request for a fetch";
const HARNESS_NO_BODY = "harness: the fake recorded no body for a fetch";
const MAX_PAGES = 20;
const MIN_CANARIES = 6;
const MIN_CANARY_LENGTH = 12;
const FOREIGN_ORIGIN = "https://attacker.battery.invalid";
const ISOLATIONS = new Set(["per-user", "per-container", "adapter"]);
const LIST_COSTS = new Set(["single", "perEntry"]);
const ACCESS_AUDITS = new Set(["always", "configurable", "none"]);

/** Thrown by the battery's own list walk; never by an adapter. */
class TooManyPages extends Error {}

type Outcome<T> = { ok: true; value: T } | { ok: false; error: unknown };

async function attempt<T>(fn: () => Promise<T>): Promise<Outcome<T>> {
  try {
    return { ok: true, value: await fn() };
  } catch (error) {
    return { ok: false, error };
  }
}

/** A `VaultError` by class, or by shape where the adapter bundles its own copy of the contract; either way with the fixed text. */
function isVaultError(e: unknown): e is VaultError {
  if (!(e instanceof Error)) return false;
  const code = (e as { code?: unknown }).code;
  if (typeof code !== "string" || !(VAULT_ERROR_CODES as readonly string[]).includes(code)) return false;
  if (!(e instanceof VaultError) && e.name !== "VaultError") return false;
  return e.message === new VaultError(code as VaultErrorCode).message;
}

/** How an outcome is named in a failure: never the error's text. */
function describe(e: unknown): string {
  if (isVaultError(e)) return `VaultError ${e.code}`;
  return "an error that is not a fixed-text VaultError";
}

/** Every string an error carries: its string form and its own properties, recursively. */
function errorText(e: unknown): string {
  const out: string[] = [];
  const seen = new Set<unknown>();
  const walk = (v: unknown, depth: number): void => {
    if (typeof v === "string") {
      out.push(v);
      return;
    }
    if (typeof v === "number" || typeof v === "boolean" || typeof v === "bigint") {
      out.push(String(v));
      return;
    }
    if ((typeof v !== "object" && typeof v !== "function") || v === null || seen.has(v) || depth > 4) return;
    seen.add(v);
    const keys: Array<string | symbol> = [...Object.getOwnPropertyNames(v), ...Object.getOwnPropertySymbols(v)];
    for (const k of keys) {
      if (typeof k === "string") out.push(k);
      let x: unknown;
      try {
        x = (v as Record<string | symbol, unknown>)[k];
      } catch {
        continue;
      }
      walk(x, depth + 1);
    }
  };
  try {
    out.push(String(e));
  } catch {
    out.push("");
  }
  walk(e, 0);
  return out.join("\n");
}

const locatorKey = (ls: EntryMeta["locators"] | undefined): string =>
  Array.isArray(ls)
    ? ls
        .map((l) => `${String(l.host)}|${String(l.match)}`)
        .sort()
        .join(",")
    : "(none)";

const fieldKey = (fs: SecretMaterial["fields"] | undefined): string =>
  Array.isArray(fs)
    ? fs
        .map((f) => `${String(f.name)}|${String(f.value)}|${String(f.kind)}`)
        .sort()
        .join("\n")
    : "(none)";

const versionOpts = (version: string | undefined): { version?: string } => (version === undefined ? {} : { version });

export async function vaultProviderBattery(h: BatteryHarness): Promise<BatteryResult> {
  const failures: string[] = [];
  const skipped: string[] = [];
  let checks = 0;
  const control = h.control;
  const now = (): number => (h.now ? h.now() : Date.now());
  const refOf = (n: number): string => (h.ref ? h.ref(n) : `ppbattery${String(n).padStart(17, "0")}`);

  // --- harness sanity: nothing runs on a harness that cannot show the rules.
  const users = Object.keys(h.tokens);
  const tokenValues = users.map((u) => h.tokens[u]!);
  if (users.length < 2 || tokenValues.some((t) => typeof t !== "string" || t === "") || new Set(tokenValues).size !== tokenValues.length) {
    return { checks: 0, failures: ["harness: at least two users with distinct tokens are needed"], skipped };
  }
  const containers = users.map((u) => {
    const c = h.scope(u).container;
    return [c.endpoint, c.namespace ?? "", c.path ?? ""].join("\u0000");
  });
  if (new Set(containers).size !== containers.length) {
    return { checks: 0, failures: ["harness: each user needs a container of its own"], skipped };
  }
  const canaries = [...new Set(h.canaryValues)].filter((v) => typeof v === "string" && v.length >= MIN_CANARY_LENGTH);
  if (canaries.length < MIN_CANARIES) {
    return { checks: 0, failures: [`harness: at least ${MIN_CANARIES} distinct canary values of ${MIN_CANARY_LENGTH} or more characters are needed`], skipped };
  }
  const value = (i: number): string => canaries[i % canaries.length]!;
  const [first, second] = users as [string, string];
  const scopeA = h.scope(first);
  const scopeB = h.scope(second);

  const entry = (n: number, v: string, over: Partial<FakeVaultEntry> = {}): FakeVaultEntry => ({
    ref: refOf(n),
    label: `Battery entry ${n}`,
    locators: [{ host: `e${n}.battery.example`, match: "exact" }],
    version: "1",
    state: "active",
    fields: [{ name: "password", value: v, kind: "password" }],
    ...over,
  });
  const reportedActive = (m: EntryMeta): boolean =>
    m.enabled === true && (m.notBefore === undefined || now() >= m.notBefore) && (m.notAfter === undefined || now() < m.notAfter);
  const listAll = async (a: VaultProvider, scope: VaultScope): Promise<EntryMeta[]> => {
    const out: EntryMeta[] = [];
    let cursor: string | undefined;
    for (let page = 0; page < MAX_PAGES; page++) {
      const r = await a.listEntries(scope, cursor);
      out.push(...r.entries);
      if (r.cursor === undefined) return out;
      cursor = r.cursor;
    }
    throw new TooManyPages();
  };
  const listProblem = (e: unknown): string => (e instanceof TooManyPages ? `listEntries gave more than ${MAX_PAGES} pages` : `listEntries threw ${describe(e)}`);

  const check = async (name: BatteryCheck, fn: (a: VaultProvider) => Promise<string[]>): Promise<void> => {
    checks++;
    try {
      control.reset();
      const problems = await fn(h.adapter());
      for (const p of new Set(problems)) failures.push(p.startsWith("harness: ") ? p : `${name}: ${p}`);
    } catch {
      failures.push(`${name}: the check could not run (the adapter or harness threw outside a vault call)`);
    }
  };

  await check("capabilities", async (a) => {
    const p: string[] = [];
    const c = a.capabilities as unknown as Record<string, unknown> | undefined;
    if (typeof a.kind !== "string" || a.kind === "") p.push("kind is not a non-empty string");
    if (typeof c !== "object" || c === null) return [...p, "capabilities is not an object"];
    const iso = c.isolation as Record<string, unknown> | undefined;
    if (typeof iso !== "object" || iso === null || !ISOLATIONS.has(iso.list as string) || !ISOLATIONS.has(iso.read as string)) p.push("isolation.list/read are not isolation values");
    if (!LIST_COSTS.has(c.listCost as string)) p.push("listCost is not single or perEntry");
    for (const k of ["nativeLocators", "versions", "leases"]) if (typeof c[k] !== "boolean") p.push(`${k} is not a boolean`);
    if (!ACCESS_AUDITS.has(c.accessAudit as string)) p.push("accessAudit is not always, configurable or none");
    if (typeof c.maxValueBytes !== "number" || !Number.isSafeInteger(c.maxValueBytes) || c.maxValueBytes <= 0) p.push("maxValueBytes is not a positive integer");
    if (a.release !== undefined && typeof a.release !== "function") p.push("release is not a method");
    if (c.leases === true && typeof a.release !== "function") p.push("leases is true but there is no release method");
    return p;
  });

  await check("baseline", async (a) => {
    const seeded = [entry(1, value(0)), entry(2, value(1)), entry(3, value(2), { locators: [{ host: "e3.battery.example", match: "subdomains" }] })];
    control.seed(scopeA.container, seeded);
    const listed = await attempt(() => listAll(a, scopeA));
    if (!listed.ok) return [listProblem(listed.error)];
    const p: string[] = [];
    const refs = listed.value.map((m) => m.ref).sort();
    if (refs.join(",") !== seeded.map((s) => s.ref).sort().join(",")) p.push("listEntries did not return exactly the seeded entries");
    for (const s of seeded) {
      const m = listed.value.find((x) => x.ref === s.ref);
      if (!m) continue;
      if (m.label !== s.label) p.push("a listed label differs from the vault's");
      if (locatorKey(m.locators) !== locatorKey(s.locators)) p.push("listed locators differ from the vault's");
      if (!reportedActive(m)) p.push("an active entry was listed as inactive");
      const r0 = control.requests().length;
      const b0 = control.bodiesRead().length;
      const got = await attempt(() => a.fetchEntry(scopeA, s.ref, versionOpts(m.version)));
      if (!control.requests().slice(r0).some((r) => r.op === "read")) p.push(HARNESS_NO_READ);
      if (!control.bodiesRead().slice(b0).some((b) => s.fields.some((f) => b.includes(f.value)))) p.push(HARNESS_NO_BODY);
      if (!got.ok) {
        p.push(`fetchEntry of an active entry threw ${describe(got.error)}`);
        continue;
      }
      if (fieldKey(got.value.fields) !== fieldKey(s.fields)) p.push("fetched fields differ from the vault's");
      if (locatorKey(got.value.locators) !== locatorKey(s.locators)) p.push("fetched locators differ from the vault's");
    }
    return p;
  });

  await check("rule 1", async (a) => {
    control.seed(scopeA.container, [entry(1, value(0)), entry(2, value(1)), entry(3, value(2))]);
    const r0 = control.requests().length;
    const b0 = control.bodiesRead().length;
    const listed = await attempt(() => listAll(a, scopeA));
    const p: string[] = [];
    const sent = control.requests().slice(r0);
    if (!sent.some((r) => r.op === "list") || control.bodiesRead().length === b0) p.push("harness: the fake recorded no list request or no body during listEntries");
    if (sent.some((r) => r.op !== "list")) p.push("listEntries made a request that can return a value");
    if (control.bodiesRead().slice(b0).some((b) => canaries.some((c) => b.includes(c)))) p.push("a seeded value reached the Worker during listEntries");
    if (!listed.ok) return [...p, listProblem(listed.error)];
    const shown = JSON.stringify(listed.value);
    if (canaries.some((c) => shown.includes(c))) p.push("listEntries returned a seeded value");
    return p;
  });

  await check("rule 2", async (a) => {
    const p: string[] = [];
    users.forEach((u, i) => control.seed(h.scope(u).container, [entry(10 + i, value(i))]));
    for (const [i, u] of users.entries()) {
      const scope = h.scope(u);
      const r0 = control.requests().length;
      await attempt(() => listAll(a, scope));
      await attempt(() => a.fetchEntry(scope, refOf(10 + i), {}));
      const sent = control.requests().slice(r0);
      if (sent.length === 0) p.push("the adapter made no request for a scope");
      for (const r of sent) {
        const auth = r.authorization ?? "";
        if (!auth.includes(h.tokens[u]!)) p.push("a request for a scope did not carry its own slot's token");
        if (users.some((v) => v !== u && auth.includes(h.tokens[v]!))) p.push("a request for one user's scope carried another user's token");
      }
    }
    const errors: unknown[] = [];
    const collect = async (fn: () => Promise<unknown>): Promise<void> => {
      const o = await attempt(fn);
      if (!o.ok) errors.push(o.error);
    };
    for (const status of [401, 403, 404, 500, "network", "malformed"] as const) {
      control.failNext(status, `pp-battery-auth-${status}`);
      await collect(() => a.listEntries(scopeA));
      control.failNext(status, `pp-battery-auth-${status}`);
      await collect(() => a.fetchEntry(scopeA, refOf(10), {}));
    }
    await collect(() => a.fetchEntry(scopeA, refOf(99), {}));
    await collect(() => a.listEntries(scopeA, "pp-battery-forged-cursor"));
    if (errors.some((e) => tokenValues.some((t) => errorText(e).includes(t)))) p.push("a thrown error carries a token");
    return p;
  });

  await check("rule 3", async (a) => {
    const mine = [entry(1, value(0)), entry(2, value(1))];
    const theirs = [entry(3, value(2)), entry(4, value(3))];
    control.seed(scopeA.container, mine);
    control.seed(scopeB.container, theirs);
    control.setPermissive(true);
    const p: string[] = [];
    const foreignRefs = new Set(theirs.map((e) => e.ref));
    const foreignValues = [value(2), value(3)];
    const b0 = control.bodiesRead().length;
    // A list or fetch that throws lets nothing out, so only what comes back is judged.
    const listed = await attempt(() => listAll(a, scopeA));
    if (listed.ok) {
      if (listed.value.some((m) => foreignRefs.has(m.ref))) p.push("listEntries returned an entry of another container");
      const shown = JSON.stringify(listed.value);
      if (foreignValues.some((v) => shown.includes(v))) p.push("listEntries returned another container's value");
    }
    for (const ref of foreignRefs) {
      const got = await attempt(() => a.fetchEntry(scopeA, ref, {}));
      if (got.ok) p.push("fetchEntry returned an entry of another container");
    }
    const served = control.bodiesRead().slice(b0);
    // A served foreign value proves the switch took effect; a foreign ref alone could be an echo of the request.
    if (!served.some((b) => foreignValues.some((v) => b.includes(v)))) p.push("harness: setPermissive had no effect");
    return p;
  });

  /** Inactive entries, each named with its article ("a disabled", …) for failure texts. */
  const inactiveSeeds = (): Array<[what: string, e: FakeVaultEntry]> => {
    const t = now();
    const out: Array<[string, FakeVaultEntry]> = [["a disabled", entry(2, value(1), { state: "disabled" })]];
    if (control.supports.validityWindow) {
      out.push(["a not-yet-valid", entry(3, value(2), { notBefore: t + DAY_MS })]);
      out.push(["an expired", entry(4, value(3), { notAfter: t - DAY_MS })]);
    }
    return out;
  };

  await check("rule 4 list", async (a) => {
    if (!control.supports.validityWindow) skipped.push("rule 4 list: not-yet-valid and expired entries (the fake has no validity window)");
    const inactive = inactiveSeeds();
    const live = entry(1, value(0));
    control.seed(scopeA.container, [live, ...inactive.map(([, e]) => e)]);
    control.serveInactive(true);
    const listed = await attempt(() => listAll(a, scopeA));
    if (!listed.ok) return [listProblem(listed.error)];
    const p: string[] = [];
    const m = listed.value.find((x) => x.ref === live.ref);
    if (!m) p.push("an active entry was not listed");
    else if (!reportedActive(m)) p.push("an active entry was listed as inactive");
    for (const [what, e] of inactive) {
      const x = listed.value.find((y) => y.ref === e.ref);
      if (!x) p.push(`${what} entry the vault served was not listed with its state`);
      else if (what === "a disabled" ? x.enabled !== false : reportedActive(x)) p.push(`${what} entry was listed as active`);
    }
    return p;
  });

  await check("rule 4 fetch", async (a) => {
    if (!control.supports.validityWindow) skipped.push("rule 4 fetch: not-yet-valid and expired entries (the fake has no validity window)");
    const inactive = inactiveSeeds();
    control.seed(scopeA.container, inactive.map(([, e]) => e));
    control.serveInactive(true);
    const p: string[] = [];
    for (const [what, e] of inactive) {
      const got = await attempt(() => a.fetchEntry(scopeA, e.ref, {}));
      if (got.ok) p.push(`fetchEntry released ${what} entry`);
      else if (!isVaultError(got.error) || got.error.code !== "expired") p.push(`fetchEntry of ${what} entry threw ${describe(got.error)}, not VaultError expired`);
    }
    return p;
  });

  const refusedWithoutRequest = async (a: VaultProvider, scope: VaultScope, cursor: string, what: string): Promise<string[]> => {
    const r0 = control.requests().length;
    const got = await attempt(() => a.listEntries(scope, cursor));
    const p: string[] = [];
    if (got.ok) p.push(`${what} was accepted`);
    else if (!isVaultError(got.error)) p.push(`${what} threw ${describe(got.error)}`);
    if (control.requests().length !== r0) p.push(`${what} led to a vault request`);
    return p;
  };

  await check("rule 5 foreign cursor", async (a) => {
    control.seed(scopeA.container, [1, 2, 3, 4, 5].map((n) => entry(n, value(n))));
    const origin = new URL(scopeA.container.endpoint).origin;
    const p = [
      ...(await refusedWithoutRequest(a, scopeA, "pp-battery-forged-cursor", "a forged opaque cursor")),
      ...(await refusedWithoutRequest(a, scopeA, `${origin}/pp-battery-forged-cursor?after=0`, "a forged cursor on the endpoint host")),
    ];
    const page = await attempt(() => a.listEntries(scopeA));
    if (page.ok && page.value.cursor !== undefined) {
      p.push(...(await refusedWithoutRequest(a, scopeB, page.value.cursor, "a cursor issued for another scope")));
    } else if (control.supports.listCursor) {
      p.push("listEntries issued no cursor for a list longer than a page");
    } else {
      skipped.push("rule 5 foreign cursor: a cursor issued for another scope (the adapter issued no cursor)");
    }
    return p;
  });

  await check("rule 5 foreign host", async (a) => {
    const host = new URL(scopeA.container.endpoint).host;
    const p: string[] = [];
    control.seed(scopeA.container, [entry(1, value(0))]);
    const foreign = `${FOREIGN_ORIGIN}/kv/next?from=pp-battery`;
    const direct = await attempt(() => a.listEntries(scopeA, foreign));
    if (direct.ok) p.push("a cursor on a foreign host was accepted");
    else if (!isVaultError(direct.error)) p.push(`a cursor on a foreign host threw ${describe(direct.error)}`);
    if (control.supports.listCursor) {
      control.nextListCursor(foreign);
      const b0 = control.bodiesRead().length;
      const page = await attempt(() => a.listEntries(scopeA));
      if (!control.bodiesRead().slice(b0).some((b) => b.includes(foreign))) p.push("harness: nextListCursor had no effect");
      if (!page.ok && !isVaultError(page.error)) p.push(`a foreign next-page link threw ${describe(page.error)}`);
      if (page.ok && page.value.cursor !== undefined) {
        const more = await attempt(() => a.listEntries(scopeA, page.value.cursor));
        if (more.ok) p.push("a foreign next-page link was followed");
        else if (!isVaultError(more.error)) p.push(`following a foreign next-page link threw ${describe(more.error)}`);
      }
    } else {
      skipped.push("rule 5 foreign host: a foreign next-page link from the vault (the fake has no list cursor)");
    }
    const strays = control.requests().filter((r) => {
      try {
        return new URL(r.url).host !== host;
      } catch {
        return true;
      }
    });
    if (strays.length > 0) p.push("a request went to a host other than the endpoint's");
    return p;
  });

  await check("rule 6", async (a) => {
    control.seed(scopeA.container, [entry(1, value(0))]);
    const p: string[] = [];
    for (const [s, code] of Object.entries(STATUS_CODES)) {
      const status = failureOf(s);
      for (const op of ["list", "fetch"] as const) {
        const canary = `pp-battery-canary-${status}-${op}`;
        control.failNext(status, canary);
        const got = await attempt<unknown>(() => (op === "list" ? a.listEntries(scopeA) : a.fetchEntry(scopeA, refOf(1), {})));
        if (got.ok) {
          p.push(`a ${status} on ${op} did not throw`);
          continue;
        }
        if (!isVaultError(got.error) || got.error.code !== code) p.push(`a ${status} on ${op} threw ${describe(got.error)}, not VaultError ${code}`);
        if (errorText(got.error).includes(canary)) p.push(`a ${status} on ${op} put vault response text in the error`);
      }
    }
    return p;
  });

  await check("version pin", async (a) => {
    const e = entry(1, value(0));
    control.seed(scopeA.container, [e]);
    const before = await attempt(() => listAll(a, scopeA));
    if (!before.ok) return [listProblem(before.error)];
    const old = before.value.find((m) => m.ref === e.ref)?.version;
    if (old === undefined) return ["listEntries gave no version to pin"];
    control.bumpVersion(e.ref, value(1));
    const p: string[] = [];
    const pinned = await attempt(() => a.fetchEntry(scopeA, e.ref, { version: old }));
    if (pinned.ok) {
      if (pinned.value.fields.some((f) => f.value === value(1))) p.push("a fetch pinned to the old version returned the new value");
      if (pinned.value.version !== undefined && pinned.value.version !== old) p.push("a fetch pinned to the old version returned another version");
    } else if (!isVaultError(pinned.error)) {
      p.push(`a fetch pinned to the old version threw ${describe(pinned.error)}`);
    }
    const after = await attempt(() => listAll(a, scopeA));
    if (!after.ok) return [...p, listProblem(after.error)];
    const fresh = after.value.find((m) => m.ref === e.ref)?.version;
    if (fresh === undefined || fresh === old) return [...p, "the listed version did not change after the value changed"];
    const latest = await attempt(() => a.fetchEntry(scopeA, e.ref, { version: fresh }));
    if (!latest.ok || !latest.value.fields.some((f) => f.value === value(1))) p.push("a fetch pinned to the new version did not return the new value");
    return p;
  });

  await check("locator re-read", async (a) => {
    const e = entry(1, value(0), { locators: [{ host: "before.battery.example", match: "exact" }] });
    const moved: EntryMeta["locators"] = [{ host: "after.battery.example", match: "subdomains" }];
    control.seed(scopeA.container, [e]);
    const listed = await attempt(() => listAll(a, scopeA));
    if (!listed.ok) return [listProblem(listed.error)];
    control.moveLocators(e.ref, moved);
    const got = await attempt(() => a.fetchEntry(scopeA, e.ref, {}));
    if (!got.ok) return [`fetchEntry threw ${describe(got.error)} after the locators moved`];
    return locatorKey(got.value.locators) === locatorKey(moved) ? [] : ["the fetched material did not carry the locators read with the value"];
  });

  control.reset();
  return { checks, failures, skipped };
}
