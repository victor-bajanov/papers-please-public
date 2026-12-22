// SPDX-License-Identifier: BUSL-1.1
// ConsumerApi over real service bindings with props (Q41, §9.1): stub
// consumer Workers → the real vault entry → FakeVerifier and FakeConnect.
import { env, SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { fakeConnect, fakeVerifier } from "../harness/integration-entry";
import { TEST_APPROVER_REFS, TEST_NAMESPACES, VERIFIER_PROPS } from "../harness/pool";
import { ALICE_ITEM, ALICE_SHORT_ITEM, APP_HOST, BOB_ITEM, SEEDED_VALUES, SHORT_HOST } from "./seed";
import { auditLines, call, captureConsole, type StubName } from "./support";

const ALICE = { principal: "alice@example.com", sessionRef: "0123456789abcdef" };
const BOB = { principal: "bob@example.com", sessionRef: "fedcba9876543210" };
const GRANT = "G".repeat(22);
const release = (over: Record<string, unknown> = {}) => ({
  caller: ALICE,
  grantId: GRANT,
  capability: "browser:login",
  target: { kind: "host", value: APP_HOST },
  ref: ALICE_ITEM.ref,
  ...over,
});

const out = captureConsole();

describe("ConsumerApi over real bindings", () => {
  it("STUB_CONSUMER's props reach ConsumerApi: hello answers", async () => {
    expect(await call("STUB_CONSUMER", "hello")).toEqual({ ok: true, value: { contract: 3, minContract: 1, features: ["release-set"] } });
    expect(auditLines(out.lines)).toEqual([{ deployment: "vault-test", event: "vault.hello", consumer: "browser-test", code: "ok" }]);
  });

  it("list -> release with a FakeVerifier ok gives the seeded value; the AUDIT lines carry no value, label or host", async () => {
    const listed = await call("STUB_CONSUMER", "listEntries", { caller: ALICE, host: APP_HOST });
    expect(listed).toEqual({ ok: true, value: { entries: [{ ref: ALICE_ITEM.ref, version: "1", label: ALICE_ITEM.label, locators: [{ host: APP_HOST, match: "exact" }] }] } });

    const before = Date.now();
    const r = await call("STUB_CONSUMER", "release", release({ version: "1", tenant: "beta", deployment: "browser-beta" }));
    expect(r.ok).toBe(true);
    const v = (r as { value: any }).value;
    expect(v).toMatchObject({ ok: true, fields: [{ name: "password", value: ALICE_ITEM.value, kind: "password" }], locators: [{ host: APP_HOST, match: "exact" }], leaseSeconds: 15 });
    expect(v.notAfter).toBeGreaterThan(before);

    // the verifier saw the props-derived identity and the vault Worker's own props
    const calls = fakeVerifier.calls();
    expect(calls).toEqual([
      {
        props: { ...VERIFIER_PROPS },
        args: {
          tenant: "acme",
          deployment: "browser-test",
          principal: ALICE.principal,
          sessionRef: ALICE.sessionRef,
          grantId: GRANT,
          capability: "browser:login",
          target: { kind: "host", value: APP_HOST },
          ref: ALICE_ITEM.ref,
          version: "1",
          // P3-14: the approver alice's SCOPES entry pins
          approverRef: TEST_APPROVER_REFS.alice,
        },
      },
    ]);
    // the fake Connect saw one list and one read, both with alice's token for alice's vault
    const reqs = (await fakeConnect()).control.requests();
    expect(reqs.map((q) => q.op)).toEqual(["list", "read"]);

    const lines = auditLines(out.lines);
    expect(lines.map((l) => [l.event, l.code])).toEqual([
      ["vault.list", "ok"],
      ["vault.release", "ok"],
    ]);
    const text = out.lines.join("\n");
    for (const banned of [...SEEDED_VALUES, ALICE_ITEM.label, APP_HOST, ALICE_ITEM.ref, ALICE.principal, GRANT, "password"]) {
      expect(text, banned).not.toContain(banned);
    }
  });

  it("bob's release reaches only bob's vault; alice's ref under bob's scope is not_found", async () => {
    const b = await call("STUB_CONSUMER_B", "release", release({ caller: BOB, ref: BOB_ITEM.ref }));
    expect((b as { value: any }).value.fields[0].value).toBe(BOB_ITEM.value);
    const cross = await call("STUB_CONSUMER_B", "release", release({ caller: BOB }));
    expect(cross).toEqual({ ok: true, value: { ok: false, code: "not_found" } });
    expect((await fakeConnect()).control.bodiesRead().join("\n")).not.toContain(ALICE_ITEM.value);
  });

  it("refusals: verifier refuse is no_grant with zero Connect requests; a 7-character value is too_short; a foreign host is locator_mismatch", async () => {
    fakeVerifier.setMode("refuse");
    expect(await call("STUB_CONSUMER", "release", release())).toEqual({ ok: true, value: { ok: false, code: "no_grant" } });
    expect((await fakeConnect()).control.requests()).toEqual([]);
    fakeVerifier.setMode("malformed");
    expect(await call("STUB_CONSUMER", "release", release())).toEqual({ ok: true, value: { ok: false, code: "no_grant" } });
    fakeVerifier.setMode("throw");
    expect(await call("STUB_CONSUMER", "release", release())).toEqual({ ok: true, value: { ok: false, code: "unavailable" } });
    expect((await fakeConnect()).control.requests()).toEqual([]);

    fakeVerifier.setMode("ok");
    expect(await call("STUB_CONSUMER", "release", release({ ref: ALICE_SHORT_ITEM.ref, target: { kind: "host", value: SHORT_HOST } }))).toEqual({
      ok: true,
      value: { ok: false, code: "too_short" },
    });
    expect(await call("STUB_CONSUMER", "release", release({ target: { kind: "host", value: "evil-example.com" } }))).toEqual({
      ok: true,
      value: { ok: false, code: "locator_mismatch" },
    });
    expect(out.lines.join("\n")).not.toContain(ALICE_SHORT_ITEM.value);
  });

  it("a verifier slower than the 2000 ms limit, or one that hangs, gives unavailable and no Connect request (C10)", async () => {
    fakeVerifier.setMode({ slow: 3000 });
    const t0 = Date.now();
    expect(await call("STUB_CONSUMER", "release", release())).toEqual({ ok: true, value: { ok: false, code: "unavailable" } });
    const took = Date.now() - t0;
    expect(took).toBeGreaterThanOrEqual(1900);
    expect(took).toBeLessThan(3000);
    fakeVerifier.setMode("hang");
    expect(await call("STUB_CONSUMER", "release", release())).toEqual({ ok: true, value: { ok: false, code: "unavailable" } });
    expect((await fakeConnect()).control.requests()).toEqual([]);
    expect(fakeVerifier.calls().length).toBe(2);
  }, 10_000);

  it("STUB_CONSUMER_GHOST, _MISMATCH and _OLD get errors on every method and FakeConnect sees zero requests", async () => {
    const want: Record<string, string> = {
      STUB_CONSUMER_GHOST: "papers-please vault: registry_mismatch",
      STUB_CONSUMER_MISMATCH: "papers-please vault: registry_mismatch",
      STUB_CONSUMER_OLD: "papers-please vault: contract_mismatch",
    };
    for (const [stub, error] of Object.entries(want)) {
      expect(await call(stub as StubName, "hello"), stub).toEqual({ ok: false, error });
      expect(await call(stub as StubName, "listEntries", { caller: ALICE, host: APP_HOST }), stub).toEqual({ ok: false, error });
      expect(await call(stub as StubName, "release", release()), stub).toEqual({ ok: false, error });
    }
    expect((await fakeConnect()).control.requests()).toEqual([]);
    expect(fakeVerifier.calls()).toEqual([]);
  });

  it("releaseLease, env, ctx and the private #api are not served over the binding", async () => {
    for (const m of ["releaseLease", "env", "ctx", "#api"]) {
      const r = await call("STUB_CONSUMER", m, { caller: ALICE, grantId: GRANT });
      expect(r.ok, m).toBe(false);
      // workerd's wording: `does not implement the method "env".` for an inherited
      // non-method (env, ctx), `does not implement "releaseLease".` for a name the
      // receiver does not have (releaseLease, the truly private #api).
      expect((r as { error: string }).error, m).toBe(
        m === "env" || m === "ctx" ? `The RPC receiver does not implement the method "${m}".` : `The RPC receiver does not implement "${m}".`,
      );
    }
  });

  it("the default fetch is 404 for GET /, POST /release and OPTIONS", async () => {
    for (const [method, path] of [
      ["GET", "/"],
      ["POST", "/release"],
      ["OPTIONS", "/"],
    ] as const) {
      const res = await SELF.fetch(`https://vault.example.test${path}`, { method });
      expect(res.status, `${method} ${path}`).toBe(404);
      expect(await res.text(), `${method} ${path}`).toBe("");
    }
  });

  it("the vault Worker writes nothing to the stores bound beside it (V8)", async () => {
    await call("STUB_CONSUMER", "release", release());
    expect((await env.SPY_KV.list()).keys).toEqual([]);
    expect((await env.SPY_R2.list()).objects).toEqual([]);
  });
});

describe("releaseSet over real bindings (RS-11, review F3)", () => {
  /** A second login of alice's on the same site, seeded for these tests only. */
  const LOGIN_HOST = "login.example.com";
  const LOGIN_ITEM = { ref: "ppitemalicelogin0000000003", label: "Alice login host (test)", value: "alice-login-secret-value-0003" } as const;
  const SET = {
    caller: ALICE,
    grantId: GRANT,
    capability: "browser:login",
    target: { kind: "site", value: "example.com" },
    entries: [
      { host: APP_HOST, ref: ALICE_ITEM.ref, version: "1" },
      { host: LOGIN_HOST, ref: LOGIN_ITEM.ref },
    ],
  };

  async function seedLogin(): Promise<void> {
    (await fakeConnect()).control.seed({ endpoint: "https://connect.internal", namespace: TEST_NAMESPACES.alice }, [
      {
        ref: LOGIN_ITEM.ref,
        label: LOGIN_ITEM.label,
        locators: [{ host: LOGIN_HOST, match: "exact" }],
        version: "1",
        state: "active",
        fields: [{ name: "password", value: LOGIN_ITEM.value, kind: "password" }],
      },
    ]);
  }

  it("a set releases both entries through verifySiteRelease with the props-derived identity; verifyForRelease is not called; one vault.release-set line", async () => {
    await seedLogin();
    const r = await call("STUB_CONSUMER", "releaseSet", { ...SET, tenant: "beta", deployment: "browser-beta" });
    expect(r.ok).toBe(true);
    const v = (r as { value: any }).value;
    expect(v).toMatchObject({
      ok: true,
      entries: [
        { host: APP_HOST, ref: ALICE_ITEM.ref, fields: [{ name: "password", value: ALICE_ITEM.value, kind: "password" }], locators: [{ host: APP_HOST, match: "exact" }] },
        { host: LOGIN_HOST, ref: LOGIN_ITEM.ref, fields: [{ name: "password", value: LOGIN_ITEM.value, kind: "password" }], locators: [{ host: LOGIN_HOST, match: "exact" }] },
      ],
      leaseSeconds: 15,
    });
    expect(fakeVerifier.calls()).toEqual([]);
    expect(fakeVerifier.siteCalls()).toEqual([
      {
        props: { ...VERIFIER_PROPS },
        args: {
          tenant: "acme",
          deployment: "browser-test",
          principal: ALICE.principal,
          sessionRef: ALICE.sessionRef,
          grantId: GRANT,
          capability: "browser:login",
          target: { kind: "site", value: "example.com" },
          entries: SET.entries,
          approverRef: TEST_APPROVER_REFS.alice,
        },
      },
    ]);
    const lines = auditLines(out.lines);
    expect(lines.map((l) => [l.event, l.code, l.count])).toEqual([["vault.release-set", "ok", 2]]);
    const text = out.lines.join("\n");
    for (const banned of [...SEEDED_VALUES, LOGIN_ITEM.value, APP_HOST, LOGIN_HOST, "example.com", ALICE_ITEM.ref, LOGIN_ITEM.ref, GRANT]) {
      expect(text, banned).not.toContain(banned);
    }
  });

  it("the cap refusal is clamped over the real RPC on both paths, and nothing is read from Connect", async () => {
    await seedLogin();
    const before = (await fakeConnect()).control.requests().length;
    for (const [given, clamped] of [
      [1.5, 2],
      [0, 1],
      [86_400, 3600],
    ] as const) {
      fakeVerifier.setMode({ cap: given });
      expect(await call("STUB_CONSUMER", "releaseSet", SET), `set ${given}`).toEqual({ ok: true, value: { ok: false, code: "too_many_live_hosts", retryAfterSeconds: clamped } });
      expect(await call("STUB_CONSUMER", "release", release()), `single ${given}`).toEqual({ ok: true, value: { ok: false, code: "too_many_live_hosts", retryAfterSeconds: clamped } });
    }
    expect((await fakeConnect()).control.requests().filter((q) => q.op === "read").length).toBe(0);
    expect((await fakeConnect()).control.requests().length).toBe(before);
    expect(fakeVerifier.siteCalls().length).toBe(3);
    expect(fakeVerifier.calls().length).toBe(3);
    expect(auditLines(out.lines).filter((l) => l.event === "vault.release-set").map((l) => l.code)).toEqual(["too_many_live_hosts", "too_many_live_hosts", "too_many_live_hosts"]);
  });

  it("an approvals build without verifySiteRelease gives unavailable before any read, with one line", async () => {
    await seedLogin();
    fakeVerifier.setSiteMissing(true);
    expect(await call("STUB_CONSUMER", "releaseSet", SET)).toEqual({ ok: true, value: { ok: false, code: "unavailable" } });
    expect((await fakeConnect()).control.requests().filter((q) => q.op === "read")).toEqual([]);
    expect(fakeVerifier.siteCalls()).toEqual([]);
    expect(auditLines(out.lines).map((l) => [l.event, l.code])).toEqual([["vault.release-set", "unavailable"]]);
  });
});
