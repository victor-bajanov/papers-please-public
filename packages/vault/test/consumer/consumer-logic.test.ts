// SPDX-License-Identifier: BUSL-1.1
// The ConsumerApi logic (plan Q32; V4, V5, V7, V2) with a spy adapter and a
// spy verifier. The config is the real `loadConfig` over the test registries
// (test/harness/pool.ts), called on every method before the props check.
import { env } from "cloudflare:test";
import {
  approvalRef as ref12,
  siteReleaseSetRefOf,
  VAULT_CONTRACT,
  VaultError,
  type EntryMeta,
  type ReleaseResult,
  type SecretMaterial,
  type VaultScope,
  type VerifyForReleaseArgs,
  type VerifySiteReleaseArgs,
} from "@papers-please/contract";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ADAPTER_KINDS, CAPABILITIES_BY_KIND, type ServingAdapter } from "../../src/adapters/registry";
import { loadConfig } from "../../src/config/load";
import { adapterPort, type AdapterPort } from "../../src/consumer/adapter-port";
import { COLD_RETRY_DELAY_MS, COLD_RETRY_MIN_BUDGET_MS, CONNECT_READY_MS, CONNECT_READY_RETRY_AFTER_S, type ConnectReadiness } from "../../src/consumer/connect-port";
import { createConsumerApi, type ConsumerDeps } from "../../src/consumer/consumer-logic";
import { isVaultRefusal, vaultRefusal } from "../../src/util/errors";
import { TEST_APPROVER_REFS } from "../harness/pool";

const PROPS = { contract: 1, deployment: "browser-test", provider: "browser", tenant: "acme" };
const ALICE = { principal: "alice@example.com", sessionRef: "0123456789abcdef" };
const BOB = { principal: "bob@example.com", sessionRef: "fedcba9876543210" };
const REF = "abcdefghijklmnopqrstuvwxyz";
const HOST = "app.example.com";
const SECRET = "s3cret-value-that-must-not-leak";
const LABEL = "Example app login";
const NOW = Date.parse("2026-11-23T12:00:00Z");
const GRANT_EXPIRES = "2026-11-23T12:10:00Z";

const RELEASE = {
  caller: ALICE,
  grantId: "G".repeat(22),
  capability: "browser:login",
  target: { kind: "host" as const, value: HOST },
  ref: REF,
};

type VerifierMode = "ok" | "refuse" | "throw" | "hang" | "malformed";

interface Spies {
  verifierCalls: VerifyForReleaseArgs[];
  siteVerifierCalls: VerifySiteReleaseArgs[];
  listCalls: Array<{ scope: VaultScope; cursor: string | undefined }>;
  fetchCalls: Array<{ scope: VaultScope; ref: string; opts: { version?: string } }>;
  canServeCalls: Array<[string, string | undefined]>;
  /** The limits `ready` was asked with, one per call. */
  readyCalls: number[];
  /** The `prime` each `ready` call carried (R27). */
  readyPrimes: unknown[];
  /** Every scope the spy adapter's `prime` was called with. */
  primeCalls: VaultScope[];
  /** ready, ready-settled:<outcome>, verify, list and fetch, in the order they happened. */
  order: string[];
  lines: string[];
}

/** A test adapter port: `build` with the `ready` the consumer logic awaits (R5). */
function withReady(build: (kind: string, scope: VaultScope) => ServingAdapter | undefined, ready: AdapterPort["ready"] = async () => "warm"): AdapterPort {
  return Object.assign(build, { ready });
}

interface Setup {
  verifier?: VerifierMode | (() => Promise<unknown>);
  /** The spy verifier's `verifySiteRelease` (default: ok); `"missing"` leaves the method out. */
  siteVerifier?: VerifierMode | "missing" | (() => Promise<unknown>);
  material?: SecretMaterial | (() => Promise<SecretMaterial>);
  /** Per-ref material (a set release); overrides `material`. */
  materialFor?: (ref: string) => Promise<SecretMaterial>;
  entries?: EntryMeta[] | ((cursor: string | undefined) => Promise<{ entries: EntryMeta[]; cursor?: string }>);
  /** Replaces the spy adapter port (CR#2). */
  adapterFor?: ConsumerDeps["adapterFor"];
  /** The spy adapter's `canServe` answer (default: true). */
  canServe?: (ref: string, version: string | undefined) => unknown;
  vars?: Partial<Record<"CONSUMERS" | "SCOPES" | "ISOLATION_POLICY", string>>;
  props?: unknown;
  /** What the spy port's `ready` answers (default: warm at once); ignored when `adapterFor` is given. */
  ready?: ConnectReadiness | (() => Promise<ConnectReadiness>);
  /** Replaces the spy port's whole `ready` (a synchronous throw, a non-function). */
  rawReady?: unknown;
  /** The clock (default: NOW). */
  now?: () => number;
  /** The adapter limit (default: 30 ms). */
  adapterMs?: number;
  /** The ready limit passed to the port (default: the real CONNECT_READY_MS). */
  readyMs?: number;
  /** Replaces the real `loadConfig` call. */
  config?: ConsumerDeps["config"];
  /** Receives what the logic hands to `waitUntil` (default: dropped). */
  waitUntil?: ConsumerDeps["waitUntil"];
}

const VARS = { DEPLOYMENT_NAME: env.DEPLOYMENT_NAME, CONSUMERS: env.CONSUMERS, SCOPES: env.SCOPES, ISOLATION_POLICY: env.ISOLATION_POLICY };

type Loose<T> = { [K in keyof T]?: T[K] | undefined };

function material(over: Loose<SecretMaterial> = {}): SecretMaterial {
  return { fields: [{ name: "password", value: SECRET, kind: "password" }], version: "3", locators: [{ host: HOST, match: "exact" }], ...over } as SecretMaterial;
}

function meta(over: Loose<EntryMeta> = {}): EntryMeta {
  return { ref: REF, label: LABEL, locators: [{ host: HOST, match: "exact" }], version: "3", enabled: true, ...over } as EntryMeta;
}

let spies: Spies;
let logSpy: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  spies = { verifierCalls: [], siteVerifierCalls: [], listCalls: [], fetchCalls: [], canServeCalls: [], readyCalls: [], readyPrimes: [], primeCalls: [], order: [], lines: [] };
  logSpy = vi.spyOn(console, "log").mockImplementation((...a: unknown[]) => {
    spies.lines.push(a.map(String).join(" "));
  });
});

afterEach(() => {
  logSpy.mockRestore();
});

function make(s: Setup = {}) {
  const vars = { ...VARS, ...s.vars };
  const adapter: ServingAdapter = {
    kind: "onepassword-connect",
    capabilities: CAPABILITIES_BY_KIND.get("onepassword-connect")!,
    canServe(ref, version) {
      spies.canServeCalls.push([ref, version]);
      return (s.canServe ? s.canServe(ref, version) : true) as boolean;
    },
    async prime(scope) {
      spies.primeCalls.push(structuredClone(scope));
      return 200;
    },
    async listEntries(scope, cursor) {
      spies.listCalls.push({ scope, cursor });
      spies.order.push("list");
      const e = s.entries ?? [meta()];
      return typeof e === "function" ? e(cursor) : { entries: e };
    },
    async fetchEntry(scope, ref, opts) {
      spies.fetchCalls.push({ scope, ref, opts });
      spies.order.push("fetch");
      if (s.materialFor) return s.materialFor(ref);
      const m = "material" in s ? s.material! : material();
      return typeof m === "function" ? m() : m;
    },
  };
  const mode = s.verifier ?? "ok";
  const siteMode = s.siteVerifier ?? "ok";
  const answerFor = async (m: VerifierMode | (() => Promise<unknown>)): Promise<never> => {
    if (typeof m === "function") return (await m()) as never;
    if (m === "ok") return { ok: true, leaseSeconds: 15, expiresAt: GRANT_EXPIRES } as never;
    if (m === "refuse") return { ok: false } as never;
    if (m === "throw") throw new Error(`verifier exploded: ${SECRET}`);
    if (m === "hang") return new Promise<never>(() => undefined);
    return { ok: "yes", leaseSeconds: 15, expiresAt: GRANT_EXPIRES } as never;
  };
  const siteVerifier =
    siteMode === "missing"
      ? {}
      : {
          async verifySiteRelease(a: VerifySiteReleaseArgs) {
            spies.siteVerifierCalls.push(a);
            spies.order.push("verify-site");
            return answerFor(siteMode);
          },
        };
  const deps: ConsumerDeps = {
    env: vars,
    config: s.config ?? (() => loadConfig(vars, ADAPTER_KINDS, CAPABILITIES_BY_KIND)),
    adapterFor:
      s.adapterFor ??
      withReady(
        (kind) => (kind === "onepassword-connect" ? adapter : undefined),
        async (limitMs, prime) => {
          spies.readyCalls.push(limitMs);
          spies.readyPrimes.push(prime);
          spies.order.push("ready");
          const r = s.ready ?? "warm";
          // settles on a later task, so a caller that does not await it would be seen
          const outcome = typeof r === "function" ? await r() : await new Promise<ConnectReadiness>((res) => setTimeout(() => res(r), 1));
          spies.order.push(`ready-settled:${outcome}`);
          return outcome;
        },
      ),
    verifier: {
      async verifyForRelease(a) {
        spies.verifierCalls.push(a);
        spies.order.push("verify");
        if (typeof mode === "function") return (await mode()) as never;
        if (mode === "ok") return { ok: true, leaseSeconds: 15, expiresAt: GRANT_EXPIRES };
        if (mode === "refuse") return { ok: false };
        if (mode === "throw") throw new Error(`verifier exploded: ${SECRET}`);
        if (mode === "hang") return new Promise<never>(() => undefined);
        return { ok: "yes", leaseSeconds: 15, expiresAt: GRANT_EXPIRES } as never;
      },
      ...siteVerifier,
    },
    now: s.now ?? (() => NOW),
    waitUntil: s.waitUntil ?? (() => undefined),
    timeouts: { verifyMs: 30, adapterMs: s.adapterMs ?? 30, ...(s.readyMs === undefined ? {} : { readyMs: s.readyMs }) },
  };
  // a port whose ready is not what the type says (a synchronous throw, not a function); `undefined` too
  if ("rawReady" in s) Object.assign(deps.adapterFor, { ready: s.rawReady });
  return createConsumerApi("props" in s ? s.props : PROPS, deps);
}

async function refusalOf(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    expect(isVaultRefusal(e)).toBe(true);
    return (e as Error).message;
  }
  throw new Error("expected a refusal");
}

function auditLines(): Array<Record<string, unknown>> {
  return spies.lines.filter((l) => l.startsWith("AUDIT ")).map((l) => JSON.parse(l.slice(6)) as Record<string, unknown>);
}

describe("hello", () => {
  it("hello announces release-set, and only that (releaseLease is not announced, Q39; RS-11)", async () => {
    expect(await make().hello()).toEqual({ contract: 3, minContract: 1, features: ["release-set"] });
    expect(auditLines()).toEqual([{ deployment: "vault-test", event: "vault.hello", consumer: "browser-test", code: "ok" }]);
  });

  it("checks props on every call: a mismatch throws registry_mismatch or contract_mismatch and writes consumer.registry-mismatch", async () => {
    expect(await refusalOf(make({ props: { ...PROPS, tenant: "beta" } }).hello())).toBe("papers-please vault: registry_mismatch");
    expect(await refusalOf(make({ props: { ...PROPS, deployment: "ghost" } }).hello())).toBe("papers-please vault: registry_mismatch");
    expect(await refusalOf(make({ props: { ...PROPS, contract: VAULT_CONTRACT + 1 } }).hello())).toBe("papers-please vault: contract_mismatch");
    expect(await refusalOf(make({ props: null }).hello())).toBe("papers-please vault: registry_mismatch");
    const events = auditLines().map((l) => [l.event, l.code]);
    expect(events).toEqual([
      ["consumer.registry-mismatch", "registry_mismatch"],
      ["consumer.registry-mismatch", "registry_mismatch"],
      ["consumer.registry-mismatch", "contract_mismatch"],
      ["consumer.registry-mismatch", "registry_mismatch"],
    ]);
  });
});

describe("config (Q31, P3-05 L4)", () => {
  it("a config whose isolation check fails makes every call throw unavailable and writes config.invalid once", async () => {
    const shared = JSON.parse(env.SCOPES) as Record<string, Record<string, { slot: string }>>;
    shared["browser-test"]!["bob@example.com"]!.slot = "a";
    // H5: config.invalid is written once per isolate per config text, and another test uses this same broken config;
    // indented, the text is this test's own (the same config), so the line is not already written whatever the order
    const text = JSON.stringify(shared, null, 1);
    const api = make({ vars: { SCOPES: text } });
    expect(await refusalOf(api.hello())).toBe("papers-please vault: unavailable");
    expect(await refusalOf(api.listEntries({ caller: ALICE, host: HOST }))).toBe("papers-please vault: unavailable");
    expect(await refusalOf(api.release(RELEASE))).toBe("papers-please vault: unavailable");
    expect(await refusalOf(make({ vars: { SCOPES: text } }).hello())).toBe("papers-please vault: unavailable");
    expect(auditLines()).toEqual([{ deployment: "vault-test", event: "config.invalid", code: "unavailable" }]);
    expect(spies.verifierCalls).toEqual([]);
    expect(spies.listCalls).toEqual([]);
    expect(spies.fetchCalls).toEqual([]);
  });

  it("the config is loaded before the props check: an unparseable config is unavailable even for props that would mismatch", async () => {
    const api = make({ vars: { CONSUMERS: "{not json" }, props: { ...PROPS, deployment: "ghost" } });
    expect(await refusalOf(api.hello())).toBe("papers-please vault: unavailable");
    expect(auditLines().map((l) => l.event)).toEqual(["config.invalid"]);
  });
});

describe("release: verify before fetch (V5)", () => {
  it("fetchEntry is never called when the verifier refuses, throws, hangs or returns a malformed answer (V5)", async () => {
    const answers: Array<VerifierMode | (() => Promise<unknown>)> = [
      "refuse",
      "throw",
      "hang",
      "malformed",
      async () => ({ ok: true, leaseSeconds: -1, expiresAt: GRANT_EXPIRES }),
      async () => ({ ok: true, leaseSeconds: 15, expiresAt: "not a date" }),
      async () => ({ ok: true, leaseSeconds: 15, expiresAt: "2026-11-23T11:59:59Z" }),
      async () => ({ ok: true, leaseSeconds: 15 }),
      // review L2: expiresAt must be strict ISO UTC; leaseSeconds at most 3600
      async () => ({ ok: true, leaseSeconds: 15, expiresAt: "Mon, 23 Nov 2026 12:10:00 GMT" }),
      async () => ({ ok: true, leaseSeconds: 15, expiresAt: "2026-11-23T12:10:00+00:00" }),
      async () => ({ ok: true, leaseSeconds: 15, expiresAt: "2026-11-23T12:10:00.1Z" }),
      async () => ({ ok: true, leaseSeconds: 15, expiresAt: "2026-11-23" }),
      async () => ({ ok: true, leaseSeconds: 3601, expiresAt: GRANT_EXPIRES }),
      async () => ({ ok: true, leaseSeconds: 1.5, expiresAt: GRANT_EXPIRES }),
      async () => null,
      async () => "ok",
    ];
    for (const verifier of answers) {
      const r = await make({ verifier }).release(RELEASE);
      expect(r.ok, String(verifier)).toBe(false);
    }
    expect(spies.verifierCalls.length).toBe(answers.length);
    expect(spies.fetchCalls).toEqual([]);
  });

  it("a strict ISO expiresAt with or without milliseconds and leaseSeconds up to 3600 are accepted (review L2)", async () => {
    for (const expiresAt of ["2026-11-23T12:10:00Z", "2026-11-23T12:10:00.000Z"]) {
      expect(await make({ verifier: async () => ({ ok: true, leaseSeconds: 3600, expiresAt }) }).release(RELEASE), expiresAt).toMatchObject({
        ok: true,
        leaseSeconds: 3600,
        notAfter: Date.parse(GRANT_EXPIRES),
      });
    }
    expect(await make({ verifier: async () => ({ ok: true, leaseSeconds: 3601, expiresAt: GRANT_EXPIRES }) }).release(RELEASE)).toEqual({ ok: false, code: "no_grant" });
  });

  it("verifier throw and timeout give unavailable; refuse and malformed give no_grant (C10 at unit level)", async () => {
    expect(await make({ verifier: "throw" }).release(RELEASE)).toEqual({ ok: false, code: "unavailable" });
    expect(await make({ verifier: "hang" }).release(RELEASE)).toEqual({ ok: false, code: "unavailable" });
    expect(await make({ verifier: "refuse" }).release(RELEASE)).toEqual({ ok: false, code: "no_grant" });
    expect(await make({ verifier: "malformed" }).release(RELEASE)).toEqual({ ok: false, code: "no_grant" });
    expect(spies.lines.join("\n")).not.toContain(SECRET);
  });

  it("verifier tenant and deployment are the props-derived values even when arguments carry tenant/deployment keys (V7)", async () => {
    const smuggled = { ...RELEASE, tenant: "beta", deployment: "browser-beta", provider: "evil", principal: "bob@example.com", caller: { ...ALICE, tenant: "beta" } };
    expect((await make().release(smuggled)).ok).toBe(true);
    expect(spies.verifierCalls).toEqual([
      {
        tenant: "acme",
        deployment: "browser-test",
        principal: "alice@example.com",
        sessionRef: ALICE.sessionRef,
        grantId: RELEASE.grantId,
        capability: "browser:login",
        target: { kind: "host", value: HOST },
        ref: REF,
        approverRef: TEST_APPROVER_REFS.alice,
      },
    ]);
  });

  it("a release for another principal's grant passes that principal to the verifier, never the scope's", async () => {
    await make({ verifier: "refuse" }).release({ ...RELEASE, caller: BOB, version: "3" });
    expect(spies.verifierCalls.map((c) => [c.principal, c.sessionRef, c.version, c.approverRef])).toEqual([["bob@example.com", BOB.sessionRef, "3", TEST_APPROVER_REFS.bob]]);
    expect(spies.fetchCalls).toEqual([]);
    // and on ok, the fetch uses the caller's own scope
    await make().release({ ...RELEASE, caller: BOB });
    expect(spies.fetchCalls.map((c) => [c.scope.userId, c.scope.credentialSlot, c.scope.tenant, c.ref])).toEqual([["bob", "b", "acme", REF]]);
  });

  it("no transport or an unknown adapter kind answers unavailable before the verifier is called, so a once grant is not used up (CR#2)", async () => {
    // the Worker's real port with no CONNECT binding (prod until the Container exists)
    expect(await make({ adapterFor: adapterPort({ ...VARS }) }).release(RELEASE)).toEqual({ ok: false, code: "unavailable" });
    // a port that knows no adapter for the scope's kind
    expect(await make({ adapterFor: withReady(() => undefined) }).release(RELEASE)).toEqual({ ok: false, code: "unavailable" });
    // a port that throws
    expect(
      await make({
        adapterFor: withReady(() => {
          throw new Error("no adapter");
        }),
      }).release(RELEASE),
    ).toEqual({ ok: false, code: "unavailable" });
    expect(spies.verifierCalls).toEqual([]);
    expect(spies.fetchCalls).toEqual([]);
    expect(auditLines().map((l) => [l.event, l.code])).toEqual([
      ["vault.release", "unavailable"],
      ["vault.release", "unavailable"],
      ["vault.release", "unavailable"],
    ]);
  });

  it("a missing or empty slot token, or a container the adapter refuses, answers unavailable before the verifier is called (CR#2, review L1)", async () => {
    const connectSeen: string[] = [];
    const CONNECT = {
      async fetch(req: Request): Promise<Response> {
        connectSeen.push(req.url);
        return new Response("{}", { status: 500 });
      },
    } as unknown as Fetcher;
    const TOKENS = { OP_TOKEN_A: env.OP_TOKEN_A, OP_TOKEN_B: env.OP_TOKEN_B };
    // no OP_TOKEN_A for alice's slot "a"; an empty one; one that is not header-safe
    for (const tokens of [{ OP_TOKEN_B: env.OP_TOKEN_B }, { ...TOKENS, OP_TOKEN_A: "" }, { ...TOKENS, OP_TOKEN_A: "has space\n" }]) {
      expect(await make({ adapterFor: adapterPort({ ...VARS, ...tokens, CONNECT }) }).release(RELEASE), JSON.stringify(Object.keys(tokens))).toEqual({
        ok: false,
        code: "unavailable",
      });
    }
    // containers the config accepts but the Connect adapter refuses: a namespace that is not a Connect vault id, a path
    const scopes = JSON.parse(env.SCOPES) as Record<string, Record<string, { container: Record<string, string> }>>;
    const shortNs = structuredClone(scopes);
    shortNs["browser-test"]!["alice@example.com"]!.container.namespace = "not-a-vault-id";
    const withPath = structuredClone(scopes);
    withPath["browser-test"]!["alice@example.com"]!.container.path = "x";
    for (const SCOPES of [JSON.stringify(shortNs), JSON.stringify(withPath)]) {
      const vars = { ...VARS, SCOPES };
      expect(await make({ vars: { SCOPES }, adapterFor: adapterPort({ ...vars, ...TOKENS, CONNECT }) }).release(RELEASE), SCOPES).toEqual({
        ok: false,
        code: "unavailable",
      });
    }
    expect(spies.verifierCalls).toEqual([]);
    expect(connectSeen).toEqual([]);
    // the control: with the token and a good container the verifier is reached
    await make({ adapterFor: adapterPort({ ...VARS, ...TOKENS, CONNECT }) }).release(RELEASE);
    expect(spies.verifierCalls.length).toBe(1);
  });

  it("a ref or version the adapter can never serve answers unavailable before the verifier is called (MYTHOS L3)", async () => {
    expect(await make({ canServe: () => false }).release(RELEASE)).toEqual({ ok: false, code: "unavailable" });
    expect(await make({ canServe: () => false }).release({ ...RELEASE, version: "3" })).toEqual({ ok: false, code: "unavailable" });
    // anything but true, or a throw, is not servable (fail closed)
    expect(await make({ canServe: () => "yes" }).release(RELEASE)).toEqual({ ok: false, code: "unavailable" });
    expect(
      await make({
        canServe: () => {
          throw new Error(`canServe exploded: ${SECRET}`);
        },
      }).release(RELEASE),
    ).toEqual({ ok: false, code: "unavailable" });
    expect(spies.canServeCalls).toEqual([
      [REF, undefined],
      [REF, "3"],
      [REF, undefined],
      [REF, undefined],
    ]);
    expect(spies.verifierCalls).toEqual([]);
    expect(spies.fetchCalls).toEqual([]);
    expect(spies.lines.join("\n")).not.toContain(SECRET);
    // the control: a servable ref reaches the verifier
    expect((await make().release({ ...RELEASE, version: "3" })).ok).toBe(true);
    expect(spies.verifierCalls.length).toBe(1);
  });

  it("over the real Connect port, a ref that is not a Connect id or a version that is not an integer never reaches the verifier (MYTHOS L3)", async () => {
    const connectSeen: string[] = [];
    const CONNECT = {
      async fetch(req: Request): Promise<Response> {
        connectSeen.push(req.url);
        return new Response("{}", { status: 500 });
      },
    } as unknown as Fetcher;
    const TOKENS = { OP_TOKEN_A: env.OP_TOKEN_A, OP_TOKEN_B: env.OP_TOKEN_B };
    const port = adapterPort({ ...VARS, ...TOKENS, CONNECT });
    // each passes the release contract (isReleaseRef / isReleaseVersion) but not Connect's id or version rule
    for (const bad of [{ ref: "ABCDEFGHIJKLMNOPQRSTUVWXYZ" }, { ref: "abcdefghijklmnopqrstuvwxy" }, { ref: "item:abc" }, { version: "v3" }, { version: "03" }, { version: "1.0" }]) {
      expect(await make({ adapterFor: port }).release({ ...RELEASE, ...bad }), JSON.stringify(bad)).toEqual({ ok: false, code: "unavailable" });
    }
    expect(spies.verifierCalls).toEqual([]);
    expect(connectSeen).toEqual([]);
    // the control: a Connect id and an integer version reach the verifier
    await make({ adapterFor: port }).release({ ...RELEASE, version: "3" });
    expect(spies.verifierCalls.length).toBe(1);
  });

  it("a principal with no scope gets no_grant without reaching the verifier or the adapter", async () => {
    expect(await make().release({ ...RELEASE, caller: { ...ALICE, principal: "mallory@example.com" } })).toEqual({ ok: false, code: "no_grant" });
    expect(spies.verifierCalls).toEqual([]);
    expect(spies.fetchCalls).toEqual([]);
  });

  it("invalid arguments throw invalid_request before the verifier", async () => {
    expect(await refusalOf(make().release({ ...RELEASE, grantId: "short" }))).toBe("papers-please vault: invalid_request");
    expect(spies.verifierCalls).toEqual([]);
    expect(auditLines().map((l) => [l.event, l.code])).toEqual([["vault.release", "invalid_request"]]);
  });

  it("if the fetch fails after a successful verify, the answer is a refusal and nothing tries to undo the verify (decision 60)", async () => {
    const r = await make({ material: async () => Promise.reject(new VaultError("unavailable")) }).release(RELEASE);
    expect(r).toEqual({ ok: false, code: "unavailable" });
    expect(spies.verifierCalls.length).toBe(1);
  });
});

describe("release: adapter errors and value checks", () => {
  it("adapter not_found/expired/throttled/other map to not_found/entry_inactive/unavailable(+retryAfter)/unavailable", async () => {
    const cases: Array<[unknown, unknown]> = [
      [new VaultError("not_found"), { ok: false, code: "not_found" }],
      [new VaultError("expired"), { ok: false, code: "entry_inactive" }],
      [new VaultError("throttled", 7), { ok: false, code: "unavailable", retryAfterSeconds: 7 }],
      [new VaultError("throttled"), { ok: false, code: "unavailable" }],
      [new VaultError("auth_failed"), { ok: false, code: "unavailable" }],
      [new VaultError("forbidden"), { ok: false, code: "unavailable" }],
      [new VaultError("malformed_entry"), { ok: false, code: "unavailable" }],
      [new Error(`boom ${SECRET}`), { ok: false, code: "unavailable" }],
      ["string", { ok: false, code: "unavailable" }],
    ];
    for (const [err, want] of cases) {
      expect(await make({ material: async () => Promise.reject(err) }).release(RELEASE), String(err)).toEqual(want);
    }
    // the error is sanitised the adapter's way (freshVaultError) before its code is mapped: a forged
    // VaultError with a code outside the contract, a malformed retryAfterSeconds or an accessor code is unavailable
    const forged = (fields: Record<string, PropertyDescriptor>) => Object.create(VaultError.prototype, fields) as unknown;
    let getterCalls = 0;
    for (const err of [
      forged({ code: { value: "not_found" }, retryAfterSeconds: { value: "x" } }),
      forged({ code: { value: "expired" }, retryAfterSeconds: { value: -1 } }),
      forged({ code: { value: "throttled" }, retryAfterSeconds: { value: 3601 } }),
      forged({ code: { value: `leak ${SECRET}` } }),
      forged({ code: { get: () => (getterCalls++, "not_found") } }),
    ]) {
      expect(await make({ material: async () => Promise.reject(err) }).release(RELEASE)).toEqual({ ok: false, code: "unavailable" });
    }
    expect(getterCalls).toBe(0);
    expect(await make({ material: async () => Promise.reject(forged({ code: { value: "throttled" }, retryAfterSeconds: { value: 3600 } })) }).release(RELEASE)).toEqual({
      ok: false,
      code: "unavailable",
      retryAfterSeconds: 3600,
    });
    // a hanging fetch times out
    expect(await make({ material: () => new Promise<never>(() => undefined) }).release(RELEASE)).toEqual({ ok: false, code: "unavailable" });
    expect(spies.lines.join("\n")).not.toContain(SECRET);
  });

  it("locators that no longer match give locator_mismatch; a value of 7 characters gives too_short; a version mismatch gives not_found", async () => {
    expect(await make({ material: material({ locators: [{ host: "other.example.com", match: "exact" }] }) }).release(RELEASE)).toEqual({
      ok: false,
      code: "locator_mismatch",
    });
    expect(await make({ material: material({ locators: [] }) }).release(RELEASE)).toEqual({ ok: false, code: "locator_mismatch" });
    expect(await make({ material: material({ locators: [{ host: "example.com", match: "exact" }] }) }).release(RELEASE)).toEqual({
      ok: false,
      code: "locator_mismatch",
    });
    expect(await make({ material: material({ fields: [{ name: "password", value: "1234567" }] }) }).release(RELEASE)).toEqual({ ok: false, code: "too_short" });
    expect(
      await make({ material: material({ fields: [{ name: "a", value: SECRET }, { name: "b", value: "short" }] }) }).release(RELEASE),
    ).toEqual({ ok: false, code: "too_short" });
    expect(await make({ material: material({ version: "4" }) }).release({ ...RELEASE, version: "3" })).toEqual({ ok: false, code: "not_found" });
    expect(await make({ material: material({ version: undefined }) }).release({ ...RELEASE, version: "3" })).toEqual({ ok: false, code: "not_found" });
    // a subdomains locator matches a subdomain host
    expect((await make({ material: material({ locators: [{ host: "example.com", match: "subdomains" }] }) }).release(RELEASE)).ok).toBe(true);
  });

  it("field names that differ only in case are duplicates, whatever the adapter (P3-13 W1)", async () => {
    // The spy adapter is not the Connect adapter: this is the Worker's own check.
    const dup = material({ fields: [{ name: "X-Api", value: SECRET, kind: "header" }, { name: "x-api", value: SECRET, kind: "header" }] });
    expect(await make({ material: dup }).release(RELEASE)).toEqual({ ok: false, code: "unavailable" });
    const distinct = material({ fields: [{ name: "X-Api", value: SECRET, kind: "header" }, { name: "X-Other", value: SECRET, kind: "header" }] });
    expect((await make({ material: distinct }).release(RELEASE)).ok).toBe(true);
  });

  it("an expired material, too many fields, an oversized value, a duplicate or bad field name or kind give unavailable or entry_inactive", async () => {
    expect(await make({ material: material({ notAfter: NOW }) }).release(RELEASE)).toEqual({ ok: false, code: "entry_inactive" });
    const many = Array.from({ length: 17 }, (_, i) => ({ name: `f${i}`, value: SECRET }));
    const bad: SecretMaterial[] = [
      material({ fields: many }),
      material({ fields: [] }),
      material({ fields: [{ name: "p", value: "x".repeat(16385) }] }),
      material({ fields: [{ name: "p", value: "é".repeat(8193) }] }),
      material({ fields: [{ name: "p", value: SECRET }, { name: "p", value: SECRET }] }),
      material({ fields: [{ name: "", value: SECRET }] }),
      material({ fields: [{ name: "n".repeat(129), value: SECRET }] }),
      material({ fields: [{ name: "p", value: SECRET, kind: "blob" as never }] }),
      material({ fields: [{ name: "p", value: 12345678 as never }] }),
      { fields: "nope", locators: [{ host: HOST, match: "exact" }] } as never,
      null as never,
    ];
    for (const m of bad) expect(await make({ material: m }).release(RELEASE), JSON.stringify(m)?.slice(0, 80)).toEqual({ ok: false, code: "unavailable" });
    // the bounds themselves pass
    const ok16 = Array.from({ length: 16 }, (_, i) => ({ name: `f${i}`, value: "x".repeat(16384) }));
    expect((await make({ material: material({ fields: ok16 }) }).release(RELEASE)).ok).toBe(true);
  });

  it("a header or cookie field whose name or value carries a C0/C1 control, or a header name that is not an RFC 9110 token, gives unavailable and releases nothing (MYTHOS L2)", async () => {
    const controls = ["\r", "\n", "\r\n", "\u0000", "\t", "\u0001", "\u001f", "\u007f", "\u0080", "\u0085", "\u009f"];
    const bad: Array<SecretMaterial["fields"][number]> = [];
    for (const kind of ["header", "cookie"] as const) {
      for (const c of controls) {
        bad.push({ name: "X-Key", value: `Bearer x${c}X-Evil: 1`, kind });
        bad.push({ name: `X${c}Key`, value: SECRET, kind });
      }
    }
    // header names: RFC 9110 token (tchar only)
    for (const name of ["X Key", "X-Key:", "X(Key)", "X/Key", "X;Key", "X=Key", "X\"Key", "X,Key", "X@Key", "Clé", "X[1]", "X{1}", "X?K", "X\\K"]) {
      bad.push({ name, value: SECRET, kind: "header" });
    }
    for (const f of bad) {
      // the bad field among good ones: the whole release is refused
      const m = material({ fields: [{ name: "password", value: SECRET, kind: "password" }, f] });
      expect(await make({ material: m }).release(RELEASE), JSON.stringify(f)).toEqual({ ok: false, code: "unavailable" });
    }
    expect(spies.lines.join("\n")).not.toContain(SECRET);
    // controls are not refused in password or text values (those are not headers)
    expect((await make({ material: material({ fields: [{ name: "note", value: "line one\nline two", kind: "text" }] }) }).release(RELEASE)).ok).toBe(true);
    // the control: tokens and printable values (spaces, quotes, `;` and `=` included) pass
    const good = material({
      fields: [
        { name: "Authorization", value: "Bearer abc.def-ghi", kind: "header" },
        { name: "x-api-key!#$%&'*+.^_`|~", value: "k3y-value \"quoted\" ~", kind: "header" },
        { name: "session", value: "abcdefgh; Path=/", kind: "cookie" },
      ],
    });
    expect((await make({ material: good }).release(RELEASE)).ok).toBe(true);
  });

  it("a header or cookie value outside printable ASCII (0x20-0x7e) gives unavailable: čĊ, U+2028, bidi overrides, fullwidth, Latin-1 (MYTHOS R1)", async () => {
    const payloads = ["Bearer x\u010d\u010aX-Evil: 1", "x\u2028y-value", "x\u202ey-value", "\uff21\uff22\uff23\uff24\uff25\uff26\uff27\uff28", "caf\u00e9-value", "x\u00a0y-value", "x\u{1f511}-value", "x\u0100\u0130-value"];
    for (const kind of ["header", "cookie"] as const) {
      for (const value of payloads) {
        const m = material({ fields: [{ name: "password", value: SECRET, kind: "password" }, { name: "X-Key", value, kind }] });
        expect(await make({ material: m }).release(RELEASE), JSON.stringify([kind, value])).toEqual({ ok: false, code: "unavailable" });
      }
    }
    expect(spies.fetchCalls.length).toBeGreaterThan(0);
    // non-ASCII stays allowed in password and text values
    expect((await make({ material: material({ fields: [{ name: "pw", value: "caf\u00e9-\u010d\u010a-p\u00e4ss", kind: "password" }] }) }).release(RELEASE)).ok).toBe(true);
    // every printable ASCII character passes
    const ascii = Array.from({ length: 0x7f - 0x20 }, (_, i) => String.fromCharCode(0x20 + i)).join("");
    expect((await make({ material: material({ fields: [{ name: "X-All", value: ascii, kind: "header" }, { name: "c", value: ascii, kind: "cookie" }] }) }).release(RELEASE)).ok).toBe(true);
  });

  it("notAfter is the minimum of the material's and the grant's expiry", async () => {
    const grant = Date.parse(GRANT_EXPIRES);
    const r1 = await make().release(RELEASE);
    expect(r1).toMatchObject({ ok: true, notAfter: grant, leaseSeconds: 15 });
    const r2 = await make({ material: material({ notAfter: grant - 60_000 }) }).release(RELEASE);
    expect(r2).toMatchObject({ ok: true, notAfter: grant - 60_000 });
    const r3 = await make({ material: material({ notAfter: grant + 60_000 }) }).release(RELEASE);
    expect(r3).toMatchObject({ ok: true, notAfter: grant });
  });

  it("an ok release returns fresh fields, the normalised locators read with the value, and nothing else; the audit line carries digests only", async () => {
    const m = material({
      fields: [{ name: "password", value: SECRET, kind: "password", extra: "x" } as never],
      locators: [{ host: "App.Example.com", match: "exact" }, { host: "bad host", match: "exact" }],
      leaseId: "lease-1",
    });
    const r = await make({ material: m }).release({ ...RELEASE, version: "3" });
    expect(r).toEqual({
      ok: true,
      fields: [{ name: "password", value: SECRET, kind: "password" }],
      locators: [{ host: HOST, match: "exact" }],
      leaseSeconds: 15,
      notAfter: Date.parse(GRANT_EXPIRES),
    });
    const lines = auditLines();
    expect(lines.map((l) => [l.event, l.code, l.count])).toEqual([["vault.release", "ok", 1]]);
    expect(Object.keys(lines[0]!).sort()).toEqual(["code", "connect", "consumer", "count", "deployment", "entryRef", "event", "grantRef", "hostRef", "ms", "principalRef", "readyMs", "sessionRef"]);
    const text = spies.lines.join("\n");
    for (const banned of [SECRET, HOST, REF, LABEL, "alice@example.com", RELEASE.grantId, "password"]) expect(text).not.toContain(banned);
  });
});

describe("listEntries", () => {
  it("listEntries returns metadata only and only for the requesting principal's scope; an unknown principal gets []", async () => {
    const entries = [
      meta(),
      meta({ ref: "other1", locators: [{ host: "other.example.com", match: "exact" }] }),
      meta({ ref: "disabled1", enabled: false }),
      meta({ ref: "sub1", label: "Sub‮ label", locators: [{ host: "example.com", match: "subdomains" }], version: undefined, fieldNames: ["password"] }),
    ];
    const r = await make({ entries }).listEntries({ caller: BOB, host: "APP.example.com" });
    expect(r).toEqual({
      entries: [
        { ref: REF, version: "3", label: LABEL, locators: [{ host: HOST, match: "exact" }] },
        { ref: "sub1", label: "Sub label", locators: [{ host: "example.com", match: "subdomains" }] },
      ],
    });
    expect(spies.listCalls.map((c) => [c.scope.userId, c.scope.credentialSlot, c.cursor])).toEqual([["bob", "b", undefined]]);
    expect(spies.fetchCalls).toEqual([]);

    expect(await make({ entries }).listEntries({ caller: { ...ALICE, principal: "mallory@example.com" }, host: HOST })).toEqual({ entries: [] });
    expect(spies.listCalls.length).toBe(1);
    expect(auditLines().map((l) => [l.event, l.code, l.count])).toEqual([
      ["vault.list", "ok", 2],
      ["vault.list", "ok", 0],
    ]);
    expect(spies.lines.join("\n")).not.toContain(LABEL);
  });

  it("wraps the adapter cursor in a vault cursor pinned to the scope and host, and refuses a raw, foreign or forged cursor (CR#3)", async () => {
    const pages: Record<string, { entries: EntryMeta[]; cursor?: string }> = {
      first: { entries: [meta()], cursor: "next" },
      next: { entries: [meta({ ref: "second1" })] },
    };
    const entries = async (c: string | undefined) => pages[c ?? "first"]!;
    const p1 = await make({ entries }).listEntries({ caller: ALICE, host: HOST });
    expect(p1.entries.map((e) => e.ref)).toEqual([REF]);
    expect(typeof p1.cursor).toBe("string");
    expect(p1.cursor).not.toBe("next");
    expect(p1.cursor!.length).toBeLessThanOrEqual(512);
    const p2 = await make({ entries }).listEntries({ caller: ALICE, host: HOST, cursor: p1.cursor! });
    expect(p2).toEqual({ entries: [expect.objectContaining({ ref: "second1" })] });
    expect(spies.listCalls.map((c) => c.cursor)).toEqual([undefined, "next"]);

    // the same cursor for another principal or another host is refused before the adapter
    const n = spies.listCalls.length;
    for (const args of [
      { caller: BOB, host: HOST, cursor: p1.cursor! },
      { caller: ALICE, host: "other.example.com", cursor: p1.cursor! },
      { caller: ALICE, host: HOST, cursor: "next" },
      { caller: ALICE, host: HOST, cursor: p1.cursor!.slice(0, -1) + (p1.cursor!.endsWith("a") ? "b" : "a") },
      { caller: ALICE, host: HOST, cursor: `${p1.cursor}x` },
    ]) {
      expect(await refusalOf(make({ entries }).listEntries(args)), JSON.stringify(args.cursor)).toBe("papers-please vault: unavailable");
    }
    expect(spies.listCalls.length).toBe(n);

    // an adapter cursor too long to carry is refused, never dropped
    expect(await refusalOf(make({ entries: async () => ({ entries: [], cursor: "x".repeat(500) }) }).listEntries({ caller: ALICE, host: HOST }))).toBe(
      "papers-please vault: unavailable",
    );
    expect(await refusalOf(make({ entries: async () => ({ entries: [], cursor: 7 as never }) }).listEntries({ caller: ALICE, host: HOST }))).toBe(
      "papers-please vault: unavailable",
    );
  });

  it("250 matches on one adapter page come back as 200 and then 50, nothing dropped (CR#3)", async () => {
    const many = Array.from({ length: 250 }, (_, i) => meta({ ref: `m${String(i).padStart(3, "0")}` }));
    const mixed = [...many.slice(0, 120), meta({ ref: "nomatch", locators: [{ host: "x.example.org", match: "exact" }] }), ...many.slice(120)];
    const entries = async () => ({ entries: mixed });
    const p1 = await make({ entries }).listEntries({ caller: ALICE, host: HOST });
    expect(p1.entries.length).toBe(200);
    expect(p1.cursor).toBeDefined();
    const p2 = await make({ entries }).listEntries({ caller: ALICE, host: HOST, cursor: p1.cursor! });
    expect(p2.entries.length).toBe(50);
    expect(p2.cursor).toBeUndefined();
    expect([...p1.entries, ...p2.entries].map((e) => e.ref)).toEqual(many.map((m) => m.ref));
    // both reads asked the adapter for the same page
    expect(spies.listCalls.map((c) => c.cursor)).toEqual([undefined, undefined]);
    // exactly 200 matches: no cursor and no empty second page
    const p = await make({ entries: async () => ({ entries: many.slice(0, 200) }) }).listEntries({ caller: ALICE, host: HOST });
    expect([p.entries.length, p.cursor]).toEqual([200, undefined]);
  });

  it("throws unavailable on any adapter error or timeout", async () => {
    expect(await refusalOf(make({ entries: async () => Promise.reject(new VaultError("forbidden")) }).listEntries({ caller: ALICE, host: HOST }))).toBe(
      "papers-please vault: unavailable",
    );
    expect(await refusalOf(make({ entries: () => new Promise<never>(() => undefined) }).listEntries({ caller: ALICE, host: HOST }))).toBe(
      "papers-please vault: unavailable",
    );
    expect(await refusalOf(make({ entries: async () => ({ entries: "x" as never }) }).listEntries({ caller: ALICE, host: HOST }))).toBe(
      "papers-please vault: unavailable",
    );
    expect(await refusalOf(make().listEntries({ caller: ALICE, host: "bad host" }))).toBe("papers-please vault: invalid_request");
  });
});

describe("Connect readiness (C6, C7, C8, N5)", () => {
  const LIST = { caller: ALICE, host: HOST };
  const unavailable = () => Promise.reject(new VaultError("unavailable"));
  const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

  it("a cold list waits for ready and then lists", async () => {
    const r = await make({ ready: "cold" }).listEntries(LIST);
    expect(r.entries.map((e) => e.ref)).toEqual([REF]);
    expect(spies.readyCalls).toEqual([CONNECT_READY_MS]);
    expect(spies.order).toEqual(["ready", "ready-settled:cold", "list"]);
    expect(auditLines().map((l) => [l.event, l.code, l.connect])).toEqual([["vault.list", "ok", "cold"]]);
  });

  it("a list whose ready times out is unavailable and sends Connect nothing (a list refusal is a bare error: it has no field for the 5 second hint)", async () => {
    expect(await refusalOf(make({ ready: "timeout" }).listEntries(LIST))).toBe("papers-please vault: unavailable");
    expect(spies.listCalls).toEqual([]);
    expect(spies.order).toEqual(["ready", "ready-settled:timeout"]);
    expect(auditLines().map((l) => [l.event, l.code, l.connect])).toEqual([["vault.list", "unavailable", "timeout"]]);
  });

  it("a list whose ready times out throws exactly the bare unavailable refusal: no hint, no other field, and its audit line carries connect timeout and readyMs", async () => {
    let t = NOW;
    let thrown: unknown;
    try {
      await make({
        now: () => t,
        ready: async () => {
          t += 6500;
          return "timeout";
        },
      }).listEntries(LIST);
    } catch (e) {
      thrown = e;
    }
    // the wire shape: what `vaultRefusal("unavailable")` builds, and nothing more
    expect(thrown).toBeInstanceOf(Error);
    expect(Object.getPrototypeOf(thrown)).toBe(Error.prototype);
    expect((thrown as Error).name).toBe("Error");
    expect((thrown as Error).message).toBe("papers-please vault: unavailable");
    expect(isVaultRefusal(thrown, "unavailable")).toBe(true);
    expect(Object.getOwnPropertyNames(thrown).sort()).toEqual(Object.getOwnPropertyNames(vaultRefusal("unavailable")).sort());
    expect(Object.keys(thrown as object)).toEqual([]);
    expect("retryAfterSeconds" in (thrown as object)).toBe(false);
    expect((thrown as Error).cause).toBeUndefined();
    expect(spies.listCalls).toEqual([]);
    const lines = auditLines();
    expect(lines).toHaveLength(1);
    expect([lines[0]!.event, lines[0]!.code, lines[0]!.connect, lines[0]!.readyMs]).toEqual(["vault.list", "unavailable", "timeout", 6500]);
    expect("retryAfterSeconds" in lines[0]!).toBe(false);
  });

  it("a release whose ready times out is unavailable with a 5 second hint and the verifier is never called", async () => {
    expect(await make({ ready: "timeout" }).release(RELEASE)).toEqual({ ok: false, code: "unavailable", retryAfterSeconds: CONNECT_READY_RETRY_AFTER_S });
    expect(CONNECT_READY_RETRY_AFTER_S).toBe(5);
    expect(spies.verifierCalls).toEqual([]);
    expect(spies.fetchCalls).toEqual([]);
    expect(spies.order).toEqual(["ready", "ready-settled:timeout"]);
    expect(auditLines().map((l) => [l.event, l.code, l.connect])).toEqual([["vault.release", "unavailable", "timeout"]]);
  });

  it("a ready that rejects or answers anything but warm, cold or timeout is a timeout", async () => {
    const answers: Array<() => Promise<ConnectReadiness>> = [
      async () => {
        throw new Error(`ready exploded: ${SECRET}`);
      },
      async () => "bogus" as never,
      async () => undefined as never,
    ];
    for (const ready of answers) {
      expect(await make({ ready }).release(RELEASE)).toEqual({ ok: false, code: "unavailable", retryAfterSeconds: 5 });
      expect(await refusalOf(make({ ready }).listEntries(LIST))).toBe("papers-please vault: unavailable");
    }
    // a port whose ready throws synchronously, or is not a function
    const rawReadies: unknown[] = [
      () => {
        throw new Error(`sync ${SECRET}`);
      },
      undefined,
      "warm",
    ];
    for (const rawReady of rawReadies) {
      expect(await make({ rawReady }).release(RELEASE)).toEqual({ ok: false, code: "unavailable", retryAfterSeconds: 5 });
      expect(await refusalOf(make({ rawReady }).listEntries(LIST))).toBe("papers-please vault: unavailable");
    }
    expect(spies.verifierCalls).toEqual([]);
    expect(spies.listCalls).toEqual([]);
    expect(spies.fetchCalls).toEqual([]);
    expect(spies.lines.join("\n")).not.toContain(SECRET);
    expect(auditLines().map((l) => l.connect)).toEqual(Array(12).fill("timeout"));
  });

  it("a port whose ready never settles is bounded by the ready limit: a timeout, with no grant spent", async () => {
    const t0 = Date.now();
    const never = () => new Promise<never>(() => undefined);
    expect(await make({ readyMs: 50, rawReady: never }).release(RELEASE)).toEqual({ ok: false, code: "unavailable", retryAfterSeconds: 5 });
    expect(await refusalOf(make({ readyMs: 50, rawReady: never }).listEntries(LIST))).toBe("papers-please vault: unavailable");
    expect(Date.now() - t0).toBeLessThan(2000);
    expect(spies.verifierCalls).toEqual([]);
    expect(spies.listCalls).toEqual([]);
    expect(auditLines().map((l) => l.connect)).toEqual(["timeout", "timeout"]);
  });

  it("a warm release calls ready, verify and fetch in that order", async () => {
    expect((await make({ ready: "warm" }).release(RELEASE)).ok).toBe(true);
    expect(spies.readyCalls).toEqual([CONNECT_READY_MS]);
    expect(spies.order).toEqual(["ready", "ready-settled:warm", "verify", "fetch"]);
    // a slow cold ready is waited for too: it settles before the verifier is called (N5)
    spies.order = [];
    const slow = async (): Promise<ConnectReadiness> => {
      await sleep(40);
      return "cold";
    };
    expect((await make({ ready: slow }).release(RELEASE)).ok).toBe(true);
    expect(spies.order).toEqual(["ready", "ready-settled:cold", "verify", "fetch"]);
  });

  it("after a cold ready one unavailable fetch is retried once and a second failure is unavailable", async () => {
    let n = 0;
    const once = () => (n++ === 0 ? unavailable() : Promise.resolve(material()));
    expect((await make({ ready: "cold", adapterMs: 2000, material: once }).release(RELEASE)).ok).toBe(true);
    expect(spies.fetchCalls.length).toBe(2);
    expect(spies.verifierCalls.length).toBe(1);

    spies.fetchCalls = [];
    expect(await make({ ready: "cold", adapterMs: 2000, material: unavailable }).release(RELEASE)).toEqual({ ok: false, code: "unavailable" });
    expect(spies.fetchCalls.length).toBe(2);

    // the list call gets the same single retry
    let m = 0;
    const listOnce = () => (m++ === 0 ? unavailable() : Promise.resolve({ entries: [meta()] }));
    expect((await make({ ready: "cold", adapterMs: 2000, entries: listOnce }).listEntries(LIST)).entries.length).toBe(1);
    expect(spies.listCalls.length).toBe(2);
    spies.listCalls = [];
    expect(await refusalOf(make({ ready: "cold", adapterMs: 2000, entries: unavailable }).listEntries(LIST))).toBe("papers-please vault: unavailable");
    expect(spies.listCalls.length).toBe(2);
  });

  /**
   * After a cold ready, the first adapter call takes `usedMs` of a 2000 ms adapter window on the
   * injected clock, then fails `unavailable`; a second call would succeed.
   */
  function coldRetryAfter(usedMs: number) {
    let t = NOW;
    let n = 0;
    const now = () => t;
    const first = <T>(ok: () => T) => () => {
      if (n++ > 0) return Promise.resolve(ok());
      t += usedMs;
      return unavailable();
    };
    return { now, material: first(() => material()), entries: first(() => ({ entries: [meta()] })) };
  }

  it("after a cold ready, a failure with under 600 ms of the adapter window left is not retried", async () => {
    expect(COLD_RETRY_MIN_BUDGET_MS).toBe(600);
    for (const used of [1401, 1999, 2000]) {
      spies.fetchCalls = [];
      spies.listCalls = [];
      const rel = coldRetryAfter(used);
      expect(await make({ ready: "cold", adapterMs: 2000, now: rel.now, material: rel.material }).release(RELEASE), `release ${used}`).toEqual({ ok: false, code: "unavailable" });
      expect(spies.fetchCalls.length, `release ${used}`).toBe(1);
      const list = coldRetryAfter(used);
      expect(await refusalOf(make({ ready: "cold", adapterMs: 2000, now: list.now, entries: list.entries }).listEntries(LIST)), `list ${used}`).toBe("papers-please vault: unavailable");
      expect(spies.listCalls.length, `list ${used}`).toBe(1);
    }
  });

  it("after a cold ready, a failure with 600 ms or more of the adapter window left is retried once", async () => {
    for (const used of [1400, 0]) {
      spies.fetchCalls = [];
      spies.listCalls = [];
      const rel = coldRetryAfter(used);
      expect((await make({ ready: "cold", adapterMs: 2000, now: rel.now, material: rel.material }).release(RELEASE)).ok, `release ${used}`).toBe(true);
      expect(spies.fetchCalls.length, `release ${used}`).toBe(2);
      const list = coldRetryAfter(used);
      expect((await make({ ready: "cold", adapterMs: 2000, now: list.now, entries: list.entries }).listEntries(LIST)).entries.length, `list ${used}`).toBe(1);
      expect(spies.listCalls.length, `list ${used}`).toBe(2);
    }
  });

  it("after a warm ready an unavailable fetch is not retried", async () => {
    expect(await make({ ready: "warm", adapterMs: 2000, material: unavailable }).release(RELEASE)).toEqual({ ok: false, code: "unavailable" });
    expect(spies.fetchCalls.length).toBe(1);
    expect(await refusalOf(make({ ready: "warm", adapterMs: 2000, entries: unavailable }).listEntries(LIST))).toBe("papers-please vault: unavailable");
    expect(spies.listCalls.length).toBe(1);
  });

  it("auth_failed, not_found, throttled and malformed_entry are never retried", async () => {
    const errors = [
      new VaultError("auth_failed"),
      new VaultError("not_found"),
      new VaultError("throttled", 7),
      new VaultError("throttled"),
      new VaultError("forbidden"),
      new VaultError("expired"),
      new VaultError("malformed_entry"),
    ];
    for (const err of errors) {
      spies.fetchCalls = [];
      spies.listCalls = [];
      await make({ ready: "cold", adapterMs: 2000, material: () => Promise.reject(err) }).release(RELEASE);
      expect(spies.fetchCalls.length, err.code).toBe(1);
      await refusalOf(make({ ready: "cold", adapterMs: 2000, entries: () => Promise.reject(err) }).listEntries(LIST));
      expect(spies.listCalls.length, err.code).toBe(1);
    }
  });

  it("the retry comes exactly COLD_RETRY_DELAY_MS (500 ms) after the first attempt fails: none at 499 ms, one at 500 ms", async () => {
    expect(COLD_RETRY_DELAY_MS).toBe(500);
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      for (const which of ["release", "list"] as const) {
        spies.fetchCalls = [];
        spies.listCalls = [];
        let n = 0;
        const calls = () => (which === "release" ? spies.fetchCalls : spies.listCalls).length;
        const api = make({
          ready: async () => "cold",
          adapterMs: 5000,
          material: () => (n++ === 0 ? unavailable() : Promise.resolve(material())),
          entries: () => (n++ === 0 ? unavailable() : Promise.resolve({ entries: [meta()] })),
        });
        const done = which === "release" ? api.release(RELEASE) : api.listEntries(LIST);
        // let the first attempt fail and the pause start, with no fake time passing
        for (let i = 0; i < 50; i++) await vi.advanceTimersByTimeAsync(0);
        expect(calls(), which).toBe(1);
        await vi.advanceTimersByTimeAsync(499);
        for (let i = 0; i < 20; i++) await vi.advanceTimersByTimeAsync(0);
        expect(calls(), `${which} at 499 ms`).toBe(1);
        await vi.advanceTimersByTimeAsync(1);
        for (let i = 0; i < 20; i++) await vi.advanceTimersByTimeAsync(0);
        expect(calls(), `${which} at 500 ms`).toBe(2);
        const r = await done;
        if (which === "release") expect((r as { ok: boolean }).ok).toBe(true);
        else expect((r as { entries: unknown[] }).entries.length).toBe(1);
      }
    } finally {
      vi.useRealTimers();
    }
  });

  it("after a cold ready a thrown value that is not a VaultError of code unavailable is answered at once and never retried", async () => {
    const odd = Object.assign(new VaultError("unavailable"), {});
    Object.defineProperty(odd, "code", { value: "bogus" });
    const thrownValues: unknown[] = [
      new Error(`adapter exploded: ${SECRET}`),
      Object.assign(new Error("x"), { code: "unavailable" }),
      { code: "unavailable" },
      "unavailable",
      odd,
      new Proxy(
        {},
        {
          getPrototypeOf() {
            throw new Error("trap");
          },
        },
      ),
    ];
    for (const thrown of thrownValues) {
      spies.fetchCalls = [];
      spies.listCalls = [];
      let n = 0;
      const once = () => (n++ === 0 ? Promise.reject(thrown) : Promise.resolve(material()));
      expect(await make({ ready: "cold", adapterMs: 2000, material: once }).release(RELEASE)).toEqual({ ok: false, code: "unavailable" });
      expect(spies.fetchCalls.length, String(thrown)).toBe(1);
      let m = 0;
      const listOnce = () => (m++ === 0 ? Promise.reject(thrown) : Promise.resolve({ entries: [meta()] }));
      expect(await refusalOf(make({ ready: "cold", adapterMs: 2000, entries: listOnce }).listEntries(LIST))).toBe("papers-please vault: unavailable");
      expect(spies.listCalls.length, String(thrown)).toBe(1);
    }
    expect(spies.lines.join("\n")).not.toContain(SECRET);
  });

  /** After a cold ready, `thrown` fails the first attempt (a second would succeed): one adapter call and the first failure's answer (`released`; list refusals are always unavailable). */
  async function expectNotRetried(thrown: unknown, label: string, released: ReleaseResult = { ok: false, code: "unavailable" }): Promise<void> {
    spies.fetchCalls = [];
    spies.listCalls = [];
    let n = 0;
    const once = () => (n++ === 0 ? Promise.reject(thrown) : Promise.resolve(material()));
    expect(await make({ ready: "cold", adapterMs: 2000, material: once }).release(RELEASE), label).toEqual(released);
    expect(spies.fetchCalls.length, label).toBe(1);
    let m = 0;
    const listOnce = () => (m++ === 0 ? Promise.reject(thrown) : Promise.resolve({ entries: [meta()] }));
    expect(await refusalOf(make({ ready: "cold", adapterMs: 2000, entries: listOnce }).listEntries(LIST)), label).toBe("papers-please vault: unavailable");
    expect(spies.listCalls.length, label).toBe(1);
  }

  it("a VaultError-prototype object whose code unavailable is inherited or an accessor, not an own data property, is not retried", async () => {
    const inherited = Object.create(Object.create(VaultError.prototype, { code: { value: "unavailable" } })) as object;
    expect(inherited instanceof VaultError).toBe(true);
    expect((inherited as VaultError).code).toBe("unavailable");
    await expectNotRetried(inherited, "inherited code");
    const accessor = Object.create(VaultError.prototype, { code: { get: () => "unavailable", enumerable: true } }) as object;
    expect((accessor as VaultError).code).toBe("unavailable");
    await expectNotRetried(accessor, "accessor code");
  });

  it("an error whose cause is a VaultError of code unavailable is not retried: a plain Error and another code", async () => {
    const plain = new Error("x", { cause: new VaultError("unavailable") });
    await expectNotRetried(plain, "plain Error with an unavailable cause");
    const other = new VaultError("not_found");
    Object.defineProperty(other, "cause", { value: new VaultError("unavailable") });
    expect(other.cause).toBeInstanceOf(VaultError);
    await expectNotRetried(other, "not_found with an unavailable cause", { ok: false, code: "not_found" });
  });

  it("a plain Error named VaultError with an own code unavailable is not retried", async () => {
    const lookalike = Object.assign(new Error("vault unavailable"), { name: "VaultError", code: "unavailable" });
    expect(lookalike instanceof VaultError).toBe(false);
    expect(Object.getOwnPropertyDescriptor(lookalike, "code")?.value).toBe("unavailable");
    await expectNotRetried(lookalike, "named lookalike");
  });

  it("the retry shares one adapter window: a first attempt that takes the whole window is not retried", async () => {
    const late = () => sleep(150).then(unavailable);
    expect(await make({ ready: "cold", adapterMs: 100, material: late }).release(RELEASE)).toEqual({ ok: false, code: "unavailable" });
    await sleep(700);
    expect(spies.fetchCalls.length).toBe(1);
    expect(await refusalOf(make({ ready: "cold", adapterMs: 100, entries: late }).listEntries(LIST))).toBe("papers-please vault: unavailable");
    await sleep(700);
    expect(spies.listCalls.length).toBe(1);
  });

  /**
   * Spies on every timer the logic starts: `live` holds the ones neither
   * fired nor cleared, `started` counts every `setTimeout`. The adapter's own
   * delays use `realSet`, so they are not counted.
   */
  function trackTimers() {
    const live = new Set<unknown>();
    const realSet = globalThis.setTimeout;
    const realClear = globalThis.clearTimeout;
    const t = { live, started: 0, realSleep: (ms: number) => new Promise<void>((r) => realSet(() => r(), ms)), restore: () => undefined as void };
    const setSpy = vi.spyOn(globalThis, "setTimeout").mockImplementation(((fn: (...a: unknown[]) => void, ms?: number, ...a: unknown[]) => {
      t.started++;
      const id = realSet(() => {
        live.delete(id);
        fn(...a);
      }, ms);
      live.add(id);
      return id;
    }) as typeof setTimeout);
    const clearSpy = vi.spyOn(globalThis, "clearTimeout").mockImplementation(((id: unknown) => {
      live.delete(id);
      realClear(id as never);
    }) as typeof clearTimeout);
    t.restore = () => {
      setSpy.mockRestore();
      clearSpy.mockRestore();
    };
    return t;
  }

  /** Whether every promise handed to `waitUntil` settles within `ms` (real time). */
  async function allSettle(handed: Array<Promise<unknown>>, ms: number): Promise<boolean> {
    const stuck = Symbol("stuck");
    const r = await Promise.race([Promise.allSettled(handed), new Promise((res) => setTimeout(() => res(stuck), ms))]);
    return r !== stuck;
  }

  it("a retry whose pause would outlast the window is cancelled with it: no timer survives, the waitUntil promise settles and nothing is fetched after the answer", async () => {
    const handed: Array<Promise<unknown>> = [];
    const waitUntil = (p: Promise<unknown>) => void handed.push(p);
    const t = trackTimers();
    try {
      const t0 = Date.now();
      expect(await make({ ready: async () => "cold", adapterMs: 100, material: unavailable, waitUntil }).release(RELEASE)).toEqual({ ok: false, code: "unavailable" });
      expect(t.live.size).toBe(0);
      expect(await refusalOf(make({ ready: async () => "cold", adapterMs: 100, entries: unavailable, waitUntil }).listEntries(LIST))).toBe("papers-please vault: unavailable");
      expect(t.live.size).toBe(0);
      expect(Date.now() - t0).toBeLessThan(450);
    } finally {
      t.restore();
    }
    // the pause cut short resolves, so the adapter window's own promise settles (no hung work for waitUntil)
    expect(handed.length).toBeGreaterThanOrEqual(2);
    expect(await allSettle(handed, 300)).toBe(true);
    await sleep(700);
    expect(spies.fetchCalls.length).toBe(1);
    expect(spies.listCalls.length).toBe(1);
  });

  it("a first attempt that outlasts the window and then fails starts no timer after the answer, and the waitUntil promise settles", async () => {
    const handed: Array<Promise<unknown>> = [];
    const waitUntil = (p: Promise<unknown>) => void handed.push(p);
    const t = trackTimers();
    try {
      const late = () => t.realSleep(150).then(unavailable);
      expect(await make({ ready: async () => "cold", adapterMs: 100, material: late, waitUntil }).release(RELEASE)).toEqual({ ok: false, code: "unavailable" });
      const afterRelease = t.started;
      expect(t.live.size).toBe(0);
      await t.realSleep(150);
      expect(t.started, "a timer started after the release answer").toBe(afterRelease);
      expect(t.live.size).toBe(0);

      expect(await refusalOf(make({ ready: async () => "cold", adapterMs: 100, entries: late, waitUntil }).listEntries(LIST))).toBe("papers-please vault: unavailable");
      const afterList = t.started;
      expect(t.live.size).toBe(0);
      await t.realSleep(150);
      expect(t.started, "a timer started after the list answer").toBe(afterList);
      expect(t.live.size).toBe(0);
    } finally {
      t.restore();
    }
    expect(handed.length).toBeGreaterThanOrEqual(2);
    expect(await allSettle(handed, 300)).toBe(true);
    await sleep(700);
    expect(spies.fetchCalls.length).toBe(1);
    expect(spies.listCalls.length).toBe(1);
  });

  it("hello never calls ready", async () => {
    await make({ ready: "cold" }).hello();
    expect(spies.readyCalls).toEqual([]);
    expect(Object.keys(auditLines()[0]!)).not.toContain("connect");
  });

  it("a refused request never wakes the container: every refusal before the adapter or canServe calls ready zero times", async () => {
    // Cursors minted, each valid for another principal, host or deployment (listing wakes the container, so mint first and reset)
    const paged = async () => ({ entries: [meta()], cursor: "next" });
    const scopes = JSON.parse(env.SCOPES) as Record<string, Record<string, Record<string, unknown>>>;
    const alice = scopes["browser-test"]!["alice@example.com"]!;
    scopes["browser-beta"] = { "alice@example.com": { ...alice, slot: "c", container: { ...(alice.container as object), namespace: "pp-test-beta-alice" } } };
    const twoDeployments = { SCOPES: JSON.stringify(scopes) };
    const BETA_PROPS = { ...PROPS, deployment: "browser-beta", tenant: "beta" };
    const bobCursor = (await make({ entries: paged }).listEntries({ caller: BOB, host: HOST })).cursor!;
    const otherHostCursor = (await make({ entries: paged }).listEntries({ caller: ALICE, host: "other.example.com" })).cursor!;
    const betaCursor = (await make({ entries: paged, vars: twoDeployments, props: BETA_PROPS }).listEntries(LIST)).cursor!;
    for (const c of [bobCursor, otherHostCursor, betaCursor]) expect(typeof c).toBe("string");
    // the alice/browser-test pair still lists under the two-deployment registry (so a refusal below is the cursor's)
    expect((await make({ entries: paged, vars: twoDeployments }).listEntries(LIST)).entries.length).toBe(1);
    spies.readyCalls = [];
    spies.listCalls = [];
    spies.order = [];
    spies.lines = [];

    const shared = JSON.parse(env.SCOPES) as Record<string, Record<string, { slot: string }>>;
    shared["browser-test"]!["bob@example.com"]!.slot = "a";
    const invalidConfig = { vars: { SCOPES: JSON.stringify(shared) } };
    const mallory = { ...ALICE, principal: "mallory@example.com" };
    const noAdapter = { adapterFor: withReady(() => undefined, async () => (spies.readyCalls.push(-1), "warm")) };
    const noBinding = { adapterFor: Object.assign(adapterPort({ ...VARS }), {}) };
    const real = noBinding.adapterFor.ready;
    noBinding.adapterFor.ready = (ms: number) => (spies.readyCalls.push(-2), real(ms));

    await refusalOf(make({ ready: "cold", ...invalidConfig }).hello());
    await refusalOf(make({ ready: "cold", ...invalidConfig }).listEntries(LIST));
    await refusalOf(make({ ready: "cold", ...invalidConfig }).release(RELEASE));
    for (const props of [{ ...PROPS, tenant: "beta" }, { ...PROPS, contract: VAULT_CONTRACT + 1 }, null]) {
      await refusalOf(make({ ready: "cold", props }).listEntries(LIST));
      await refusalOf(make({ ready: "cold", props }).release(RELEASE));
    }
    await refusalOf(make({ ready: "cold" }).listEntries({ caller: ALICE, host: "bad host" }));
    await refusalOf(make({ ready: "cold" }).release({ ...RELEASE, grantId: "short" }));
    expect(await make({ ready: "cold" }).listEntries({ caller: mallory, host: HOST })).toEqual({ entries: [] });
    expect(await make({ ready: "cold" }).release({ ...RELEASE, caller: mallory })).toEqual({ ok: false, code: "no_grant" });
    await refusalOf(make(noAdapter).listEntries(LIST));
    expect(await make(noAdapter).release(RELEASE)).toEqual({ ok: false, code: "unavailable" });
    await refusalOf(make(noBinding).listEntries(LIST));
    expect(await make(noBinding).release(RELEASE)).toEqual({ ok: false, code: "unavailable" });
    expect(await make({ ready: "cold", canServe: () => false }).release(RELEASE)).toEqual({ ok: false, code: "unavailable" });
    expect(
      await make({
        ready: "cold",
        canServe: () => {
          throw new Error("no");
        },
      }).release(RELEASE),
    ).toEqual({ ok: false, code: "unavailable" });
    await refusalOf(make({ ready: "cold" }).listEntries({ ...LIST, cursor: "forged" }));
    // N2: an adapter port that throws, a config() that throws, a truthy canServe that is not `true`,
    // and a well-formed cursor bound to another principal, host or deployment
    const throwingPort = {
      adapterFor: withReady(
        () => {
          throw new Error(`port exploded: ${SECRET}`);
        },
        async () => (spies.readyCalls.push(-3), "warm"),
      ),
    };
    await refusalOf(make(throwingPort).listEntries(LIST));
    expect(await make(throwingPort).release(RELEASE)).toEqual({ ok: false, code: "unavailable" });
    const throwingConfig = {
      ready: "cold" as const,
      config: () => {
        throw new Error(`config exploded: ${SECRET}`);
      },
    };
    await refusalOf(make(throwingConfig).hello());
    await refusalOf(make(throwingConfig).listEntries(LIST));
    await refusalOf(make(throwingConfig).release(RELEASE));
    for (const truthy of [1, "true", {}, [], Boolean(true).toString(), new Boolean(true)]) {
      expect(await make({ ready: "cold", canServe: () => truthy }).release(RELEASE), String(truthy)).toEqual({ ok: false, code: "unavailable" });
    }
    await refusalOf(make({ ready: "cold" }).listEntries({ ...LIST, cursor: bobCursor }));
    await refusalOf(make({ ready: "cold" }).listEntries({ ...LIST, cursor: otherHostCursor }));
    await refusalOf(make({ ready: "cold", vars: twoDeployments }).listEntries({ ...LIST, cursor: betaCursor }));

    expect(spies.readyCalls).toEqual([]);
    expect(spies.verifierCalls).toEqual([]);
    expect(spies.listCalls).toEqual([]);
    expect(spies.fetchCalls).toEqual([]);
    const lines = auditLines();
    expect(lines.length).toBeGreaterThan(10);
    for (const l of lines) expect(["connect", "readyMs"].filter((k) => k in l), JSON.stringify(l)).toEqual([]);
  });

  it("the vault.list and vault.release lines carry connect and readyMs, on success and on every failure after ready", async () => {
    let t = NOW;
    const now = () => t;
    const after = (ms: number, outcome: ConnectReadiness) => async () => {
      t += ms;
      return outcome;
    };
    await make({ now, ready: after(1234, "cold") }).listEntries(LIST);
    await refusalOf(make({ now, ready: after(6500, "timeout") }).listEntries(LIST));
    await refusalOf(make({ now, ready: after(3, "warm"), entries: () => Promise.reject(new VaultError("auth_failed")) }).listEntries(LIST));
    await make({ now, ready: after(4000, "cold") }).release(RELEASE);
    await make({ now, ready: after(6501, "timeout") }).release(RELEASE);
    await make({ now, ready: after(0, "warm"), verifier: "refuse" }).release(RELEASE);
    await make({ now, ready: after(7, "warm"), material: unavailable }).release(RELEASE);
    expect(auditLines().map((l) => [l.event, l.code, l.connect, l.readyMs])).toEqual([
      ["vault.list", "ok", "cold", 1234],
      ["vault.list", "unavailable", "timeout", 6500],
      ["vault.list", "unavailable", "warm", 3],
      ["vault.release", "ok", "cold", 4000],
      ["vault.release", "unavailable", "timeout", 6501],
      ["vault.release", "no_grant", "warm", 0],
      ["vault.release", "unavailable", "warm", 7],
    ]);
    // no other key is added
    expect(Object.keys(auditLines()[0]!).sort()).toEqual(["code", "connect", "consumer", "count", "deployment", "event", "hostRef", "ms", "principalRef", "readyMs", "sessionRef"]);
  });
});

// VB-24 (R27): credentialed readiness on the consumer path.
describe("credentialed readiness (VB-24, R27)", () => {
  const ALICE_SCOPE = { tenant: "acme", userId: "alice", credentialSlot: "a" };

  it("release and listEntries hand ready a prime of the caller's own resolved scope, at the ready step", async () => {
    const api = make();
    await api.listEntries({ caller: ALICE, host: HOST });
    expect(await api.release(RELEASE)).toMatchObject({ ok: true });
    expect(spies.readyPrimes).toHaveLength(2);
    for (const p of spies.readyPrimes) {
      expect(typeof p).toBe("function");
      expect(await (p as () => Promise<number>)()).toBe(200);
    }
    expect(spies.primeCalls).toHaveLength(2);
    for (const sc of spies.primeCalls) expect(sc).toMatchObject(ALICE_SCOPE);
    // bob's prime is bob's scope
    spies.readyPrimes = [];
    spies.primeCalls = [];
    await make().release({ ...RELEASE, caller: BOB });
    await (spies.readyPrimes[0] as () => Promise<number>)();
    expect(spies.primeCalls[0]).toMatchObject({ userId: "bob", credentialSlot: "b" });
  });

  it("no request primes before the registry checks passed (unregistered consumer, wrong tenant, old contract, no scope, no adapter, unservable ref, bad arguments)", async () => {
    const cases: Array<[string, Setup, "release" | "list"]> = [
      ["an unregistered consumer", { props: { ...PROPS, deployment: "ghost-consumer" } }, "release"],
      ["an unregistered consumer (list)", { props: { ...PROPS, deployment: "ghost-consumer" } }, "list"],
      ["another tenant", { props: { ...PROPS, tenant: "beta" } }, "release"],
      ["a contract out of range", { props: { ...PROPS, contract: 9 } }, "list"],
      ["no scope for the principal", {}, "release"],
      ["no scope for the principal (list)", {}, "list"],
      ["no adapter", { adapterFor: withReady(() => undefined, async (l, p) => (spies.readyCalls.push(l), spies.readyPrimes.push(p), "warm")) }, "release"],
      ["no adapter (list)", { adapterFor: withReady(() => undefined, async (l, p) => (spies.readyCalls.push(l), spies.readyPrimes.push(p), "warm")) }, "list"],
      ["an unservable ref", { canServe: () => false }, "release"],
      ["an invalid config", { vars: { SCOPES: "{" } }, "release"],
    ];
    for (const [name, setup, method] of cases) {
      spies.readyCalls = [];
      spies.readyPrimes = [];
      spies.primeCalls = [];
      const api = make(setup);
      const stranger = { principal: "nobody@example.com", sessionRef: "0123456789abcdef" };
      const caller = name.startsWith("no scope") ? stranger : ALICE;
      if (method === "release") await api.release({ ...RELEASE, caller }).catch(() => undefined);
      else await api.listEntries({ caller, host: HOST }).catch(() => undefined);
      expect(spies.readyCalls, name).toEqual([]);
      expect(spies.readyPrimes, name).toEqual([]);
      expect(spies.primeCalls, name).toEqual([]);
      expect(spies.verifierCalls, name).toEqual([]);
    }
    // invalid release arguments
    spies.readyCalls = [];
    await make()
      .release({ ...RELEASE, ref: 7 } as never)
      .catch(() => undefined);
    expect(spies.readyCalls).toEqual([]);
    expect(spies.primeCalls).toEqual([]);
  });

  /** The real adapter port over a fake namespace in "connect" mode, in front of a fake Connect that syncs only after a token. */
  async function connectWorld(dropPrime: boolean) {
    const { createFakeConnect, tokenDigest, FAKE_VAULT_CANARY } = await import("../../src/adapters/onepassword-connect/fake");
    const { createFakeNamespace } = await import("../harness/fake-namespace");
    const { TEST_NAMESPACES } = await import("../harness/pool");
    const fake = createFakeConnect({ tokenDigests: { [await tokenDigest(env.OP_TOKEN_A)]: [TEST_NAMESPACES.alice] } });
    fake.control.seed({ endpoint: "https://connect.internal", namespace: TEST_NAMESPACES.alice }, [
      { ref: REF, label: LABEL, locators: [{ host: HOST, match: "exact" }], version: "3", state: "active", fields: [{ name: "password", value: SECRET, kind: "password" }] },
    ]);
    const ns = createFakeNamespace(fake, { ready: "connect", connectMaxMs: 500 });
    const port = adapterPort({ OP_TOKEN_A: env.OP_TOKEN_A, CONNECT: ns.binding } as never);
    const adapterFor = withReady(
      (kind, scope) => port(kind, scope),
      (limitMs, prime) => {
        spies.readyCalls.push(limitMs);
        return dropPrime ? port.ready(limitMs) : port.ready(limitMs, prime);
      },
    );
    return { fake, ns, adapterFor, canary: FAKE_VAULT_CANARY };
  }

  it("a Connect that syncs only after a token request becomes ready through ready(limit, prime): list and release succeed", async () => {
    const w = await connectWorld(false);
    const api = make({ adapterFor: w.adapterFor, readyMs: 3000, adapterMs: 2000 });
    const listed = await api.listEntries({ caller: ALICE, host: HOST });
    expect(listed.entries.map((e) => e.ref)).toEqual([REF]);
    const r = await api.release(RELEASE);
    expect(r).toMatchObject({ ok: true, fields: [{ name: "password", value: SECRET }] });
    // one priming request with alice's token, then the reads; the warm release sent no second prime
    expect(w.fake.control.requests().map((q) => new URL(q.url).pathname)).toEqual(["/v1/vaults", expect.stringMatching(/\/items$/), expect.stringMatching(/\/items\/[a-z]{26}$/)]);
    const lines = auditLines().filter((l) => l.event !== "consumer.registry-mismatch");
    expect(lines.map((l) => [l.event, l.connect])).toEqual([
      ["vault.list", "cold"],
      ["vault.release", "warm"],
    ]);
  });

  it("without a prime it never becomes ready and the caller answers unavailable with no grant spent (verifyForRelease not called)", async () => {
    const w = await connectWorld(true);
    const api = make({ adapterFor: w.adapterFor, readyMs: 300 });
    expect(await api.release(RELEASE)).toEqual({ ok: false, code: "unavailable", retryAfterSeconds: CONNECT_READY_RETRY_AFTER_S });
    expect(await refusalOf(api.listEntries({ caller: ALICE, host: HOST }))).toBe("papers-please vault: unavailable");
    expect(spies.verifierCalls).toEqual([]);
    expect(w.fake.control.requests()).toEqual([]);
    expect(w.fake.control.synced()).toBe(false);
    await w.ns.idle();
  });

  it("the priming response's body and headers never leave the Durable Object: the canary is in no answer, audit line or error", async () => {
    const w = await connectWorld(false);
    const seen: string[] = [];
    const api = make({ adapterFor: w.adapterFor, readyMs: 3000, adapterMs: 2000, waitUntil: (p) => void p.then((v) => seen.push(JSON.stringify(v ?? null)), (e: unknown) => seen.push(String(e))) });
    seen.push(JSON.stringify(await api.listEntries({ caller: ALICE, host: HOST })));
    seen.push(JSON.stringify(await api.release(RELEASE)));
    await api.release({ ...RELEASE, ref: "zzzzzzzzzzzzzzzzzzzzzzzzzz" }).then((v) => seen.push(JSON.stringify(v)), (e: unknown) => seen.push(String(e)));
    expect(w.fake.control.bodiesRead()[0]).toContain(w.canary);
    expect(seen.join("\n")).not.toContain(w.canary);
    expect(spies.lines.join("\n")).not.toContain(w.canary);
  });
});

describe("releaseSet (RS-11)", () => {
  const SITE = "example.com";
  const HOST2 = "login.example.com";
  const REF2 = "zzzzzzzzzzzzzzzzzzzzzzzzzz";
  const SECRET2 = "second-secret-that-must-not-leak";
  const ENTRIES = [
    { host: HOST, ref: REF },
    { host: HOST2, ref: REF2, version: "7" },
  ];
  const SET = {
    caller: ALICE,
    grantId: "G".repeat(22),
    capability: "browser:login",
    target: { kind: "site" as const, value: SITE },
    entries: ENTRIES,
  };
  const grant = Date.parse(GRANT_EXPIRES);

  /** Each entry's material: its own value and a locator for its own host. */
  function setMaterial(over: Record<string, Loose<SecretMaterial>> = {}) {
    return async (ref: string): Promise<SecretMaterial> => {
      if (ref === REF) return material({ fields: [{ name: "password", value: SECRET, kind: "password" }], ...over[REF] });
      return material({ fields: [{ name: "password", value: SECRET2, kind: "password" }], version: "7", locators: [{ host: HOST2, match: "exact" }], ...over[REF2] });
    };
  }

  function leaksIn(text: string): string[] {
    return [SECRET, SECRET2, HOST, HOST2, SITE, REF, REF2, "alice@example.com", SET.grantId].filter((s) => text.includes(s));
  }

  it("a valid set releases every entry in request order with one lease and the smallest notAfter", async () => {
    const r = await make({ materialFor: setMaterial({ [REF]: { notAfter: grant - 120_000 }, [REF2]: { notAfter: grant - 60_000 } }) }).releaseSet(SET);
    expect(r).toEqual({
      ok: true,
      entries: [
        { host: HOST, ref: REF, fields: [{ name: "password", value: SECRET, kind: "password" }], locators: [{ host: HOST, match: "exact" }] },
        { host: HOST2, ref: REF2, fields: [{ name: "password", value: SECRET2, kind: "password" }], locators: [{ host: HOST2, match: "exact" }] },
      ],
      leaseSeconds: 15,
      notAfter: grant - 120_000,
    });
    // with no material expiry, the grant's
    expect(await make({ materialFor: setMaterial() }).releaseSet(SET)).toMatchObject({ ok: true, notAfter: grant });
    // the smallest is taken wherever it is: here on the second entry
    expect(await make({ materialFor: setMaterial({ [REF]: { notAfter: grant - 60_000 }, [REF2]: { notAfter: grant - 120_000 } }) }).releaseSet(SET)).toMatchObject({
      ok: true,
      notAfter: grant - 120_000,
    });
    expect(spies.siteVerifierCalls[0]).toEqual({
      tenant: "acme",
      deployment: "browser-test",
      principal: "alice@example.com",
      sessionRef: ALICE.sessionRef,
      grantId: SET.grantId,
      capability: "browser:login",
      target: { kind: "site", value: SITE },
      entries: ENTRIES,
      approverRef: TEST_APPROVER_REFS.alice,
    });
    expect(spies.verifierCalls).toEqual([]);
    expect(spies.canServeCalls.slice(0, 2)).toEqual([
      [REF, undefined],
      [REF2, "7"],
    ]);
    expect(spies.fetchCalls.slice(0, 2).map((c) => [c.ref, c.opts])).toEqual([
      [REF, {}],
      [REF2, { version: "7" }],
    ]);
    expect(spies.order.slice(0, 5)).toEqual(["ready", "ready-settled:warm", "verify-site", "fetch", "fetch"]);
  });

  it("one entry whose locator does not cover its host refuses the whole set with locator_mismatch and returns no fields", async () => {
    // the second entry's locator covers the first entry's host, not its own: checked per entry
    const r = await make({ materialFor: setMaterial({ [REF2]: { locators: [{ host: HOST, match: "exact" }] } }) }).releaseSet(SET);
    expect(r).toEqual({ ok: false, code: "locator_mismatch" });
    expect(leaksIn(JSON.stringify(r) + spies.lines.join("\n"))).toEqual([]);
  });

  it("a grant that expires while the entries are fetched releases nothing: no_grant, or entry_inactive when an entry's limit passed, with one line (review F1)", async () => {
    // the clock passes the grant's expiry during the second fetch
    let t = NOW;
    const pastGrant = async (ref: string) => {
      if (ref === REF2) t = grant + 1;
      return setMaterial()(ref);
    };
    const r = await make({ now: () => t, materialFor: pastGrant }).releaseSet(SET);
    expect(r).toEqual({ ok: false, code: "no_grant" });
    // exactly at the expiry is expired too
    t = NOW;
    const atGrant = async (ref: string) => {
      if (ref === REF2) t = grant;
      return setMaterial()(ref);
    };
    expect(await make({ now: () => t, materialFor: atGrant }).releaseSet(SET)).toEqual({ ok: false, code: "no_grant" });
    // the clock passes an entry's own limit (before the grant's) during the fetch
    t = NOW;
    const pastEntry = async (ref: string) => {
      if (ref === REF2) t = NOW + 61_000;
      return setMaterial({ [REF]: { notAfter: NOW + 60_000 } })(ref);
    };
    expect(await make({ now: () => t, materialFor: pastEntry }).releaseSet(SET)).toEqual({ ok: false, code: "entry_inactive" });
    const lines = auditLines();
    expect(lines.map((l) => [l.event, l.code])).toEqual([
      ["vault.release-set", "no_grant"],
      ["vault.release-set", "no_grant"],
      ["vault.release-set", "entry_inactive"],
    ]);
    expect(leaksIn(spies.lines.join("\n"))).toEqual([]);
  });

  it("on the single release, a grant that expires during the fetch releases nothing: no_grant, with one line (review F1)", async () => {
    let t = NOW;
    const pastGrant = async () => {
      t = grant + 1;
      return material();
    };
    expect(await make({ now: () => t, material: pastGrant }).release(RELEASE)).toEqual({ ok: false, code: "no_grant" });
    t = NOW;
    const pastEntry = async () => {
      t = NOW + 61_000;
      return material({ notAfter: NOW + 60_000 });
    };
    expect(await make({ now: () => t, material: pastEntry }).release(RELEASE)).toEqual({ ok: false, code: "entry_inactive" });
    // the control: a clock still before both limits releases
    t = NOW;
    expect((await make({ now: () => t, material: async () => ((t = grant - 1), material()) }).release(RELEASE)).ok).toBe(true);
    expect(auditLines().map((l) => [l.event, l.code])).toEqual([
      ["vault.release", "no_grant"],
      ["vault.release", "entry_inactive"],
      ["vault.release", "ok"],
    ]);
    expect(spies.lines.join("\n")).not.toContain(SECRET);
  });

  it("one entry not found refuses the whole set with not_found", async () => {
    const materialFor = async (ref: string) => {
      if (ref === REF2) throw new VaultError("not_found");
      return setMaterial()(ref);
    };
    expect(await make({ materialFor }).releaseSet(SET)).toEqual({ ok: false, code: "not_found" });
    // a version the vault no longer holds on one entry
    expect(await make({ materialFor: setMaterial({ [REF2]: { version: "8" } }) }).releaseSet(SET)).toEqual({ ok: false, code: "not_found" });
    // any other value check on one entry refuses the whole set too
    expect(await make({ materialFor: setMaterial({ [REF2]: { fields: [{ name: "password", value: "short", kind: "password" }] } }) }).releaseSet(SET)).toEqual({ ok: false, code: "too_short" });
    expect(await make({ materialFor: setMaterial({ [REF]: { notAfter: NOW - 1 } }) }).releaseSet(SET)).toEqual({ ok: false, code: "entry_inactive" });
    expect(leaksIn(spies.lines.join("\n"))).toEqual([]);
  });

  it("a host the adapter cannot serve refuses the set before the verifier is called", async () => {
    for (const canServe of [(ref: string) => ref !== REF2, (ref: string) => (ref === REF2 ? "yes" : true), (ref: string) => {
      if (ref === REF2) throw new Error("no");
      return true;
    }]) {
      expect(await make({ canServe }).releaseSet(SET)).toEqual({ ok: false, code: "unavailable" });
    }
    expect(spies.siteVerifierCalls).toEqual([]);
    expect(spies.readyCalls).toEqual([]);
    expect(spies.fetchCalls).toEqual([]);
    // no adapter, and no scope
    expect(await make({ adapterFor: withReady(() => undefined) }).releaseSet(SET)).toEqual({ ok: false, code: "unavailable" });
    expect(await make().releaseSet({ ...SET, caller: { ...ALICE, principal: "mallory@example.com" } })).toEqual({ ok: false, code: "no_grant" });
    expect(spies.siteVerifierCalls).toEqual([]);
  });

  it("a ready timeout answers unavailable with the 5 second hint and the verifier is never called", async () => {
    expect(await make({ ready: "timeout" }).releaseSet(SET)).toEqual({ ok: false, code: "unavailable", retryAfterSeconds: CONNECT_READY_RETRY_AFTER_S });
    expect(spies.siteVerifierCalls).toEqual([]);
  });

  it("a host outside the site is refused as invalid before the verifier is called", async () => {
    for (const entries of [
      [{ host: "app.example.org", ref: REF }, { host: HOST2, ref: REF2 }],
      [{ host: "badexample.com", ref: REF }, { host: HOST2, ref: REF2 }],
    ]) {
      expect(await refusalOf(make().releaseSet({ ...SET, entries }))).toBe("papers-please vault: invalid_request");
    }
    expect(await refusalOf(make().releaseSet({ ...SET, target: { kind: "site", value: "example.org" } }))).toBe("papers-please vault: invalid_request");
    expect(spies.siteVerifierCalls).toEqual([]);
    expect(spies.readyCalls).toEqual([]);
    expect(auditLines().map((l) => [l.event, l.code])).toEqual([
      ["vault.release-set", "invalid_request"],
      ["vault.release-set", "invalid_request"],
      ["vault.release-set", "invalid_request"],
    ]);
  });

  it("an unsorted, duplicate or single-entry set is refused", async () => {
    for (const entries of [[ENTRIES[1]!, ENTRIES[0]!], [ENTRIES[0]!, ENTRIES[0]!], [ENTRIES[0]!], []]) {
      expect(await refusalOf(make().releaseSet({ ...SET, entries })), JSON.stringify(entries)).toBe("papers-please vault: invalid_request");
    }
    expect(spies.siteVerifierCalls).toEqual([]);
  });

  it("verifier refuse and malformed give no_grant; throw, hang and an approvals build without verifySiteRelease give unavailable; nothing is fetched", async () => {
    expect(await make({ siteVerifier: "refuse" }).releaseSet(SET)).toEqual({ ok: false, code: "no_grant" });
    expect(await make({ siteVerifier: "malformed" }).releaseSet(SET)).toEqual({ ok: false, code: "no_grant" });
    expect(await make({ siteVerifier: async () => ({ ok: false, code: "not_found" }) }).releaseSet(SET)).toEqual({ ok: false, code: "no_grant" });
    expect(await make({ siteVerifier: "throw" }).releaseSet(SET)).toEqual({ ok: false, code: "unavailable" });
    expect(await make({ siteVerifier: "hang" }).releaseSet(SET)).toEqual({ ok: false, code: "unavailable" });
    expect(await make({ siteVerifier: "missing" }).releaseSet(SET)).toEqual({ ok: false, code: "unavailable" });
    expect(spies.fetchCalls).toEqual([]);
    expect(spies.lines.join("\n")).not.toContain(SECRET);
  });

  it("the verifier's too_many_live_hosts reaches the caller with retryAfterSeconds, on releaseSet and on release", async () => {
    const cap = (retryAfterSeconds: unknown) => async () => ({ ok: false, code: "too_many_live_hosts", retryAfterSeconds });
    expect(await make({ siteVerifier: cap(42) }).releaseSet(SET)).toEqual({ ok: false, code: "too_many_live_hosts", retryAfterSeconds: 42 });
    expect(await make({ verifier: cap(42) }).release(RELEASE)).toEqual({ ok: false, code: "too_many_live_hosts", retryAfterSeconds: 42 });
    expect(spies.fetchCalls).toEqual([]);
  });

  it("the vault clamps the verifier's retryAfterSeconds to a whole number of seconds in 1..3600, on releaseSet and on release", async () => {
    const cap = (retryAfterSeconds: unknown) => async () => ({ ok: false, code: "too_many_live_hosts", retryAfterSeconds });
    const cases: Array<[number, number]> = [
      [1, 1],
      [3600, 3600],
      [0, 1],
      [-0, 1],
      [-5, 1],
      [0.2, 1],
      [1.5, 2],
      [3599.01, 3600],
      [3601, 3600],
      [1e12, 3600],
      [Number.POSITIVE_INFINITY, 3600],
      [Number.NEGATIVE_INFINITY, 1],
    ];
    for (const [given, clamped] of cases) {
      expect(await make({ siteVerifier: cap(given) }).releaseSet(SET), `set ${given}`).toEqual({ ok: false, code: "too_many_live_hosts", retryAfterSeconds: clamped });
      expect(await make({ verifier: cap(given) }).release(RELEASE), `single ${given}`).toEqual({ ok: false, code: "too_many_live_hosts", retryAfterSeconds: clamped });
    }
    // a cap refusal without a usable retry-after, or with an inherited code, is not a well-formed answer: no_grant
    const malformed: Array<() => Promise<unknown>> = [
      cap(undefined),
      cap(Number.NaN),
      cap("10"),
      cap(null),
      async () => ({ ok: false, code: "too_many_live_hosts" }),
      async () => Object.assign(Object.create({ code: "too_many_live_hosts" }), { ok: false, retryAfterSeconds: 10 }),
      async () => ({ ok: "false", code: "too_many_live_hosts", retryAfterSeconds: 10 }),
    ];
    for (const answer of malformed) {
      expect(await make({ siteVerifier: answer }).releaseSet(SET)).toEqual({ ok: false, code: "no_grant" });
      expect(await make({ verifier: answer }).release(RELEASE)).toEqual({ ok: false, code: "no_grant" });
    }
    expect(spies.fetchCalls).toEqual([]);
  });

  it("a releaseSet call writes exactly one vault.release-set line on success and exactly one on each refusal", async () => {
    const calls: Array<() => Promise<unknown>> = [
      () => make({ materialFor: setMaterial() }).releaseSet(SET),
      () => make({ materialFor: setMaterial({ [REF2]: { locators: [{ host: HOST, match: "exact" }] } }) }).releaseSet(SET),
      () => make({ siteVerifier: async () => ({ ok: false, code: "too_many_live_hosts", retryAfterSeconds: 9 }) }).releaseSet(SET),
      () => make({ siteVerifier: "refuse" }).releaseSet(SET),
      () => make({ siteVerifier: "throw" }).releaseSet(SET),
      () => make({ canServe: () => false }).releaseSet(SET),
      () => make({ ready: "timeout" }).releaseSet(SET),
      () => make().releaseSet({ ...SET, caller: { ...ALICE, principal: "mallory@example.com" } }),
      () => make().releaseSet({ ...SET, entries: [ENTRIES[0]!] }).catch(() => undefined),
      () => make({ materialFor: async () => Promise.reject(new VaultError("unavailable")) }).releaseSet(SET),
      // an unexpected throw after validation (V4): a material whose every property read throws
      () =>
        make({
          materialFor: async () =>
            new Proxy({} as SecretMaterial, {
              getOwnPropertyDescriptor() {
                throw new Error(`trap: ${SECRET}`);
              },
            }),
        }).releaseSet(SET),
    ];
    for (const [i, call] of calls.entries()) {
      spies.lines = [];
      await call();
      const lines = auditLines();
      expect(lines.map((l) => l.event), `call ${i}`).toEqual(["vault.release-set"]);
    }
    // the unexpected throw answers unavailable, and its text reaches neither the answer nor the line
    spies.lines = [];
    const throwing = new Proxy({} as SecretMaterial, {
      getOwnPropertyDescriptor() {
        throw new Error(`trap: ${SECRET}`);
      },
    });
    expect(await make({ materialFor: async () => throwing }).releaseSet(SET)).toEqual({ ok: false, code: "unavailable" });
    expect(auditLines().map((l) => [l.event, l.code])).toEqual([["vault.release-set", "unavailable"]]);
    expect(spies.lines.join("\n")).not.toContain(SECRET);
  });

  it("the line carries setRef, siteRef and count and no host in clear", async () => {
    const setRef = await siteReleaseSetRefOf(SITE, ENTRIES);
    await make({ materialFor: setMaterial() }).releaseSet(SET);
    await make({ siteVerifier: async () => ({ ok: false, code: "too_many_live_hosts", retryAfterSeconds: 9 }) }).releaseSet(SET);
    const [ok, capped] = auditLines();
    expect(ok).toMatchObject({ event: "vault.release-set", code: "ok", count: 2, setRef: await ref12(setRef), siteRef: await ref12(SITE) });
    expect(Object.keys(ok!).sort()).toEqual(["code", "connect", "consumer", "count", "deployment", "event", "grantRef", "ms", "principalRef", "readyMs", "sessionRef", "setRef", "siteRef"]);
    expect(capped).toMatchObject({ event: "vault.release-set", code: "too_many_live_hosts", count: 2, setRef: await ref12(setRef), siteRef: await ref12(SITE) });
    expect(leaksIn(spies.lines.join("\n"))).toEqual([]);
    expect(spies.lines.join("\n")).not.toContain(setRef.slice(0, 12));
  });
});
