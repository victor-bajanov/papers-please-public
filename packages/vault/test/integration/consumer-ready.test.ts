// SPDX-License-Identifier: BUSL-1.1
// VB-04 (plan C6, C7, C8, C13, N5): the consumer path over a CONNECT namespace
// binding. The real `ConsumerApi` entrypoint runs with `CONNECT` replaced by
// the VB-03 fake namespace, whose stub wraps the pool's FakeConnect service
// binding (seeded with alice's and bob's test items), and with the pool's
// FakeVerifier as the approval. The namespace and the verifier write one
// shared, ordered log, so "ready settles before the verifier" is checked on
// the namespace's `ready-settled` event.
import { createExecutionContext, env, waitOnExecutionContext } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { ConsumerApi } from "../../src/consumer/consumer-api";
import { createFakeNamespace, type FakeNamespace, type FakeReady } from "../harness/fake-namespace";
import { FAKE_VAULT_CANARY } from "../../src/adapters/onepassword-connect/fake/index";
import { fakeConnect, fakeVerifier } from "../harness/integration-entry";
import { TEST_SECRETS } from "../harness/pool";
import { ALICE_ITEM, APP_HOST, SEEDED_VALUES } from "./seed";
import { auditLines, captureConsole } from "./support";

const PROPS = { contract: 1, deployment: "browser-test", provider: "browser", tenant: "acme" };
const ALICE = { principal: "alice@example.com", sessionRef: "0123456789abcdef" };
const GRANT = "G".repeat(22);
const RELEASE = { caller: ALICE, grantId: GRANT, capability: "browser:login", target: { kind: "host" as const, value: APP_HOST }, ref: ALICE_ITEM.ref, version: "1" };

const out = captureConsole();

type Runner = { CONNECT: Fetcher; VERIFIER: { verifyForRelease(a: unknown): Promise<unknown> } } & Record<string, unknown>;

/**
 * The entrypoint with `CONNECT` as a fake namespace over the pool's
 * FakeConnect, and `VERIFIER` wrapped so its calls land in the same log.
 */
function world(ready: FakeReady) {
  const log: string[] = [];
  const runner = env as unknown as Runner;
  const ns: FakeNamespace = createFakeNamespace(runner.CONNECT, {
    ready,
    // VB-24: the priming request (exactly /v1/vaults) is "prime"; item reads are "connect list" / "connect read"
    onEvent: (c) =>
      log.push(
        c.op === "ready-settled"
          ? `ready-settled:${c.outcome}`
          : c.op === "fetch"
            ? new URL(c.url).pathname === "/v1/vaults"
              ? "prime"
              : `connect ${new URL(c.url).pathname.split("/").length > 5 ? "read" : "list"}`
            : c.op,
      ),
  });
  const VERIFIER = {
    verifyForRelease(a: unknown) {
      log.push("verify");
      return runner.VERIFIER.verifyForRelease(a);
    },
  };
  const ctx = createExecutionContext();
  // the binding's props, as a stub consumer's service binding would carry them
  const bindingCtx = { props: { ...PROPS }, waitUntil: (p: Promise<unknown>) => ctx.waitUntil(p), passThroughOnException: () => undefined };
  const api = new ConsumerApi(bindingCtx as unknown as ExecutionContext, { ...runner, CONNECT: ns.binding, VERIFIER } as never);
  return { api, ns, log, settle: () => waitOnExecutionContext(ctx) };
}

describe("ConsumerApi over a CONNECT namespace binding", () => {
  it("list, approve, release against a namespace binding returns the seeded value's material", async () => {
    const { api, ns, log, settle } = world("cold");
    const listed = await api.listEntries({ caller: ALICE, host: APP_HOST });
    expect(listed).toEqual({ entries: [{ ref: ALICE_ITEM.ref, version: "1", label: ALICE_ITEM.label, locators: [{ host: APP_HOST, match: "exact" }] }] });

    // the approval: the fake verifier answers with a live grant
    fakeVerifier.setMode("ok");
    ns.setReady("warm");
    const r = await api.release(RELEASE);
    expect(r).toMatchObject({ ok: true, fields: [{ name: "password", value: ALICE_ITEM.value, kind: "password" }], locators: [{ host: APP_HOST, match: "exact" }], leaseSeconds: 15 });
    await settle();

    // ready settles before Connect is asked for any item, and before the verifier is called (N5);
    // VB-24 (re-pointed): each ready step also primes once, before it settles (a warm stub answers the prime itself)
    expect(log.filter((e) => e !== "prime")).toEqual(["ready", "ready-settled:cold", "connect list", "ready", "ready-settled:warm", "verify", "connect read"]);
    expect(log).toEqual(["ready", "prime", "ready-settled:cold", "connect list", "ready", "prime", "ready-settled:warm", "verify", "connect read"]);
    expect(ns.names.every((n) => n === "connect")).toBe(true);
    expect(fakeVerifier.calls().length).toBe(1);
    // the cold ready's prime reached Connect (status only); the warm one was answered by the stub
    expect((await fakeConnect()).control.requests().map((q) => [q.op, new URL(q.url).pathname.endsWith("/v1/vaults")])).toEqual([
      ["other", true],
      ["list", false],
      ["read", false],
    ]);
  });

  it("a release whose ready times out is unavailable with a 5 second hint: the verifier is not called and only the one priming request (status only) reaches Connect", async () => {
    // a container still starting: the fake stub never settles, the real 6.5 s limit answers timeout
    const { api, ns, log, settle } = world("never");
    const t0 = Date.now();
    expect(await api.release(RELEASE)).toEqual({ ok: false, code: "unavailable", retryAfterSeconds: 5 });
    expect(Date.now() - t0).toBeGreaterThanOrEqual(6000);
    await settle();
    // VB-24 (re-pointed): the only request Connect saw is the one priming request, answered status-only
    expect(log).toEqual(["ready", "prime"]);
    expect(ns.readyCount()).toBe(1);
    expect(fakeVerifier.calls()).toEqual([]);
    expect((await fakeConnect()).control.requests().map((q) => [q.op, new URL(q.url).pathname, q.authorization])).toEqual([["other", "/v1/vaults", `Bearer ${TEST_SECRETS.OP_TOKEN_A}`]]);
    expect(auditLines(out.lines).map((l) => [l.event, l.code, l.connect])).toEqual([["vault.release", "unavailable", "timeout"]]);
  }, 15_000);

  it("the audit lines carry connect and readyMs and no seeded value", async () => {
    const { api, ns, settle } = world({ after: 40, outcome: "cold" });
    await api.listEntries({ caller: ALICE, host: APP_HOST });
    ns.setReady("warm");
    fakeVerifier.setMode("ok");
    expect((await api.release(RELEASE)).ok).toBe(true);
    await api.hello();
    await settle();

    const lines = auditLines(out.lines);
    expect(lines.map((l) => [l.event, l.code, l.connect])).toEqual([
      ["vault.list", "ok", "cold"],
      ["vault.release", "ok", "warm"],
      ["vault.hello", "ok", undefined],
    ]);
    const [list, release] = lines;
    expect(Number.isSafeInteger(list!.readyMs)).toBe(true);
    // Date.now() in workerd moves on I/O and timers: the 40 ms wait is seen
    expect(list!.readyMs as number).toBeGreaterThanOrEqual(30);
    expect(Number.isSafeInteger(release!.readyMs)).toBe(true);
    expect("readyMs" in lines[2]!).toBe(false);
    const text = out.lines.join("\n");
    for (const banned of [...SEEDED_VALUES, ALICE_ITEM.label, APP_HOST, ALICE_ITEM.ref, ALICE.principal, GRANT, "password"]) {
      expect(text, banned).not.toContain(banned);
    }
  });

  // VB-24 (R27): the namespace stands for a real cold start: Connect syncs only after a token-bearing request.
  it("a Connect that syncs only after a token request becomes ready through ready(limit, prime): list then release, cold then warm", async () => {
    const fake = await fakeConnect();
    expect(fake.control.synced()).toBe(false);
    const { api, ns, log, settle } = world("connect");
    const listed = await api.listEntries({ caller: ALICE, host: APP_HOST });
    expect(listed.entries.map((e) => e.ref)).toEqual([ALICE_ITEM.ref]);
    fakeVerifier.setMode("ok");
    expect((await api.release(RELEASE)).ok).toBe(true);
    await settle();
    await ns.idle();
    expect(fake.control.synced()).toBe(true);
    expect(log).toEqual(["ready", "prime", "ready-settled:cold", "connect list", "ready", "prime", "ready-settled:warm", "verify", "connect read"]);
    // one token-bearing priming request reached Connect; the warm release's prime was answered by the Durable Object
    expect(fake.control.requests().map((q) => [new URL(q.url).pathname.endsWith("/v1/vaults"), q.authorization])).toEqual([
      [true, `Bearer ${TEST_SECRETS.OP_TOKEN_A}`],
      [false, `Bearer ${TEST_SECRETS.OP_TOKEN_A}`],
      [false, `Bearer ${TEST_SECRETS.OP_TOKEN_A}`],
    ]);
    expect(auditLines(out.lines).map((l) => [l.event, l.code, l.connect])).toEqual([
      ["vault.list", "ok", "cold"],
      ["vault.release", "ok", "warm"],
    ]);
    // the priming response's body (it carries the fake's canary) is in no line
    expect(out.lines.join("\n")).not.toContain(FAKE_VAULT_CANARY);
  });
});
