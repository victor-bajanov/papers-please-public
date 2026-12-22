// SPDX-License-Identifier: BUSL-1.1
// The Connect adapter (Q34, Q35): per-slot tokens through the secret port,
// requests only through the transport, fixed status mapping, the 4000 ms
// timeout, no cursors, and ids re-validated on fetch before any request.
import { VaultError, type VaultScope } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { CONNECT_CAPABILITIES, CONNECT_KIND, createConnectAdapter } from "../../../src/adapters/onepassword-connect/adapter";
import { createFakeConnect, tokenDigest, type FakeConnect } from "../../../src/adapters/onepassword-connect/fake";
import { CONNECT_TIMEOUT_MS, connectGet, connectStatus } from "../../../src/adapters/onepassword-connect/transport";
import { freshVaultError } from "../../../src/util/vault-error";
import { d9KeyItem, sshKeyItem } from "../../../src/adapters/onepassword-connect/fake/seed";
import { parseSigningKey, SignKeyError } from "../../../src/sign/key-material";
import * as V from "../../fixtures/openssh/vectors";
import { ADAPTERS } from "../../../src/adapters/registry";

const ENDPOINT = "https://connect.internal";
const VAULT_A = "pptestvaultalice0000000000";
const VAULT_B = "pptestvaultbob000000000000";
const TOKEN_A = "pp-test-token-slot-a-not-a-secret";
const TOKEN_B = "pp-test-token-slot-b-not-a-secret";
const ITEM_A = "ppadapteritema000000000001";
const ITEM_B = "ppadapteritemb000000000001";
const VALUE_A = "pp-adapter-secret-a-000001";
const VALUE_B = "pp-adapter-secret-b-000001";
const SECRETS: Record<string, string> = { OP_TOKEN_A: TOKEN_A, OP_TOKEN_B: TOKEN_B };

const scopeA: VaultScope = { tenant: "acme", userId: "alice", credentialSlot: "a", container: { endpoint: ENDPOINT, namespace: VAULT_A } };
const scopeB: VaultScope = { tenant: "acme", userId: "bob", credentialSlot: "b", container: { endpoint: ENDPOINT, namespace: VAULT_B } };

async function world() {
  const fake = createFakeConnect({ origin: ENDPOINT, tokenDigests: { [await tokenDigest(TOKEN_A)]: [VAULT_A], [await tokenDigest(TOKEN_B)]: [VAULT_B] } });
  fake.control.seed(scopeA.container, [{ ref: ITEM_A, label: "A", locators: [{ host: "a.example", match: "exact" }], version: "1", state: "active", fields: [{ name: "password", value: VALUE_A, kind: "password" }] }]);
  fake.control.seed(scopeB.container, [{ ref: ITEM_B, label: "B", locators: [{ host: "b.example", match: "exact" }], version: "1", state: "active", fields: [{ name: "password", value: VALUE_B, kind: "password" }] }]);
  const asked: string[] = [];
  const adapter = createConnectAdapter({ transport: fake, secret: (n) => (asked.push(n), Object.hasOwn(SECRETS, n) ? SECRETS[n] : undefined) });
  return { fake, adapter, asked };
}

async function thrown(p: Promise<unknown>): Promise<VaultError> {
  try {
    await p;
  } catch (e) {
    expect(e).toBeInstanceOf(VaultError);
    return e as VaultError;
  }
  throw new Error("expected a VaultError");
}

/** A transport that answers every request with `make()` and records the requests. */
function scripted(make: (req: Request) => Response | Promise<Response>) {
  const seen: Request[] = [];
  return { seen, transport: { fetch: async (req: Request) => (seen.push(req), make(req)) } };
}

const fixedSecret = (n: string) => (n === "OP_TOKEN_A" ? TOKEN_A : undefined);

describe("adapters/onepassword-connect/adapter", () => {
  it("declares the Q34 identity and capabilities", () => {
    expect(CONNECT_KIND).toBe("onepassword-connect");
    expect(CONNECT_CAPABILITIES).toEqual({
      isolation: { list: "per-container", read: "per-container" },
      listCost: "single",
      nativeLocators: true,
      versions: false,
      leases: false,
      accessAudit: "none",
      maxValueBytes: 16384,
    });
    expect(Object.isFrozen(CONNECT_CAPABILITIES) && Object.isFrozen(CONNECT_CAPABILITIES.isolation)).toBe(true);
    const a = createConnectAdapter({ transport: { fetch: async () => new Response("[]") }, secret: () => undefined });
    expect(a.kind).toBe(CONNECT_KIND);
    expect(a.capabilities).toBe(CONNECT_CAPABILITIES);
    expect(a.release).toBeUndefined();
  });

  it("slot u1 reads OP_TOKEN_U1 only; a missing secret is auth_failed and nothing is requested", async () => {
    const asked: string[] = [];
    const t = scripted(() => new Response("[]"));
    const a = createConnectAdapter({ transport: t.transport, secret: (n) => (asked.push(n), n === "OP_TOKEN_U1" ? "tok-u1-not-secret" : undefined) });
    const u1: VaultScope = { ...scopeA, credentialSlot: "u1" };
    await a.listEntries(u1);
    expect(asked).toEqual(["OP_TOKEN_U1"]);
    expect(t.seen[0]?.headers.get("authorization")).toBe("Bearer tok-u1-not-secret");
    const u2: VaultScope = { ...scopeA, credentialSlot: "u2" };
    expect((await thrown(a.listEntries(u2))).code).toBe("auth_failed");
    expect((await thrown(a.fetchEntry(u2, ITEM_A, {}))).code).toBe("auth_failed");
    expect((await thrown(a.listEntries({ ...scopeA, credentialSlot: "U1" }))).code).toBe("auth_failed");
    expect(asked).toEqual(["OP_TOKEN_U1", "OP_TOKEN_U2", "OP_TOKEN_U2"]);
    expect(t.seen).toHaveLength(1);
  });

  it("user A's scope never sends user B's token and never names B's vault in a URL (S4 at adapter level)", async () => {
    const { fake, adapter } = await world();
    const listed = await adapter.listEntries(scopeA);
    expect(listed.entries.map((e) => e.ref)).toEqual([ITEM_A]);
    expect((await adapter.fetchEntry(scopeA, ITEM_A, {})).fields).toEqual([{ name: "password", value: VALUE_A, kind: "password" }]);
    // the item title rides along for the approval page (card B), never a value
    expect((await adapter.fetchEntry(scopeA, ITEM_A, {})).label).toBe("A");
    // B's item asked for through A's scope: A's vault path, A's token, and not found.
    expect((await thrown(adapter.fetchEntry(scopeA, ITEM_B, {}))).code).toBe("not_found");
    for (const r of fake.control.requests()) {
      expect(r.authorization).toBe(`Bearer ${TOKEN_A}`);
      expect(r.url).not.toContain(VAULT_B);
      expect(r.url.startsWith(`${ENDPOINT}/v1/vaults/${VAULT_A}/items`)).toBe(true);
    }
    // Even a vault that leaks B's item into A's path is not trusted (rule 3).
    fake.control.setPermissive(true);
    expect((await thrown(adapter.fetchEntry(scopeA, ITEM_B, {}))).code).toBe("not_found");
    expect((await adapter.listEntries(scopeA)).entries.map((e) => e.ref)).toEqual([ITEM_A]);
  });

  it("list requests only /items; it never requests a single item", async () => {
    const { fake, adapter } = await world();
    await adapter.listEntries(scopeA);
    expect(fake.control.requests().map((r) => [r.op, r.url])).toEqual([["list", `${ENDPOINT}/v1/vaults/${VAULT_A}/items`]]);
    expect(fake.control.bodiesRead().join("")).not.toContain(VALUE_A);
  });

  it("each request is a bodyless GET with a bearer token and JSON accepted, not following redirects", async () => {
    const t = scripted(() => new Response("[]"));
    await createConnectAdapter({ transport: t.transport, secret: fixedSecret }).listEntries(scopeA);
    const req = t.seen[0]!;
    expect(req.method).toBe("GET");
    expect(req.body).toBeNull();
    expect(req.redirect).toBe("manual");
    expect(req.headers.get("accept")).toBe("application/json");
    expect([...req.headers.keys()].sort()).toEqual(["accept", "authorization"]);
  });

  it("a version mismatch on fetch is not_found", async () => {
    const { adapter } = await world();
    expect((await adapter.fetchEntry(scopeA, ITEM_A, { version: "1" })).version).toBe("1");
    expect((await thrown(adapter.fetchEntry(scopeA, ITEM_A, { version: "2" }))).code).toBe("not_found");
    const { fake, adapter: b } = await world();
    for (const version of ["", "x", "1.0", "../1", " 1"]) expect((await thrown(b.fetchEntry(scopeA, ITEM_A, { version }))).code).toBe("not_found");
    expect(fake.control.requests()).toEqual([]);
  });

  it("an archived item is expired on fetch and listed disabled", async () => {
    const { fake, adapter } = await world();
    fake.control.seed(scopeA.container, [{ ref: "ppadapteritema000000000002", label: "Old", locators: [], version: "1", state: "disabled", fields: [{ name: "password", value: VALUE_A, kind: "password" }] }]);
    fake.control.serveInactive(true);
    expect((await adapter.listEntries(scopeA)).entries.find((e) => e.ref === "ppadapteritema000000000002")?.enabled).toBe(false);
    expect((await thrown(adapter.fetchEntry(scopeA, "ppadapteritema000000000002", {}))).code).toBe("expired");
  });

  it("401/403/404/429/500 map to auth_failed/forbidden/not_found/throttled/unavailable; Retry-After over 3600 or non-integer is dropped", async () => {
    const cases: Array<[number, string]> = [
      [401, "auth_failed"],
      [403, "forbidden"],
      [404, "not_found"],
      [429, "throttled"],
      [500, "unavailable"],
      [502, "unavailable"],
      [400, "unavailable"],
      [302, "unavailable"],
      [304, "unavailable"],
    ];
    for (const [status, code] of cases) {
      const t = scripted(() => new Response(status === 304 ? null : `{"message":"vault-body-canary ${TOKEN_A}"}`, { status, headers: status === 302 ? { location: "https://elsewhere.example/" } : {} }));
      const a = createConnectAdapter({ transport: t.transport, secret: fixedSecret });
      const e1 = await thrown(a.listEntries(scopeA));
      const e2 = await thrown(a.fetchEntry(scopeA, ITEM_A, {}));
      for (const e of [e1, e2]) {
        expect(e.code).toBe(code);
        expect(`${e.message}${JSON.stringify(e)}${String(e.stack)}`).not.toMatch(/vault-body-canary|pp-test-token/);
      }
      expect(t.seen).toHaveLength(2);
    }
    const retry = async (value: string | null): Promise<number | undefined> => {
      const t = scripted(() => new Response("", { status: 429, headers: value === null ? {} : { "retry-after": value } }));
      return (await thrown(createConnectAdapter({ transport: t.transport, secret: fixedSecret }).listEntries(scopeA))).retryAfterSeconds;
    };
    expect(await retry("1")).toBe(1);
    expect(await retry("0")).toBe(0);
    expect(await retry("3600")).toBe(3600);
    for (const v of [null, "3601", "1.5", "-1", "+1", "1 1", "1e3", "Wed, 21 Oct 2026 07:28:00 GMT", "99999999999999999999"]) expect(await retry(v)).toBeUndefined();
  });

  it("a non-2xx body is never read", async () => {
    let pulled = false;
    const t = scripted(() => new Response(new ReadableStream({ pull: () => void (pulled = true) }, { highWaterMark: 0 }), { status: 500 }));
    const a = createConnectAdapter({ transport: t.transport, secret: fixedSecret });
    expect((await thrown(a.listEntries(scopeA))).code).toBe("unavailable");
    expect(pulled).toBe(false);
  });

  it("a 2xx body that does not parse or has the wrong shape is malformed_entry; an oversized one is unavailable", async () => {
    for (const body of ["<html>", "", "{}", '{"items":[]}', "null"]) {
      const a = createConnectAdapter({ transport: scripted(() => new Response(body)).transport, secret: fixedSecret });
      expect((await thrown(a.listEntries(scopeA))).code).toBe("malformed_entry");
      expect((await thrown(a.fetchEntry(scopeA, ITEM_A, {}))).code).toBe("malformed_entry");
    }
    const big = "[" + " ".repeat(4 * 1024 * 1024) + "]";
    const a = createConnectAdapter({ transport: scripted(() => new Response(big)).transport, secret: fixedSecret });
    expect((await thrown(a.listEntries(scopeA))).code).toBe("unavailable");
  });

  it("a transport that throws, or answers with something that is not a Response, is unavailable without its message", async () => {
    const boom = createConnectAdapter({
      transport: {
        fetch: async () => {
          throw new VaultError("forbidden");
        },
      },
      secret: fixedSecret,
    });
    expect((await thrown(boom.listEntries(scopeA))).code).toBe("unavailable");
    const leaky = createConnectAdapter({
      transport: {
        fetch: async (req: Request) => {
          throw new Error(`refused ${req.headers.get("authorization")}`);
        },
      },
      secret: fixedSecret,
    });
    const e = await thrown(leaky.fetchEntry(scopeA, ITEM_A, {}));
    expect(e.code).toBe("unavailable");
    expect(`${e.message}${JSON.stringify(e)}${String(e.stack)}`).not.toContain(TOKEN_A);
    const odd = createConnectAdapter({ transport: { fetch: async () => ({ status: 200, ok: true, text: async () => "[]" }) as unknown as Response }, secret: fixedSecret });
    expect((await thrown(odd.listEntries(scopeA))).code).toBe("unavailable");
  });

  it("a hostile Response whose getters throw a forged VaultError cannot smuggle a code or retryAfterSeconds out (L1)", async () => {
    const forged = (code: string, retry?: unknown) => {
      const e = Object.create(VaultError.prototype) as Record<string, unknown>;
      e.code = code;
      if (retry !== undefined) e.retryAfterSeconds = retry;
      return e;
    };
    const payloads: Array<[string, unknown]> = [
      ["status", forged(`leak:${TOKEN_A}`)],
      ["headers", forged(`leak:${TOKEN_A}`)],
      ["status", forged("throttled", `leak:${TOKEN_A}`)],
      ["status", forged("throttled", 99999)],
      ["status", forged("throttled", 1.5)],
    ];
    for (const [getter, payload] of payloads) {
      class Evil extends Response {
        armed = false;
        override get status(): number {
          if (this.armed && getter === "status") throw payload;
          return 429;
        }
        override get headers(): Headers {
          if (this.armed && getter === "headers") throw payload;
          return new Headers();
        }
      }
      const a = createConnectAdapter({ transport: { fetch: async () => Object.assign(new Evil("[]"), { armed: true }) }, secret: fixedSecret });
      for (const p of [a.listEntries(scopeA), a.fetchEntry(scopeA, ITEM_A, {})]) {
        const e = await thrown(p);
        expect(e.code).toBe("unavailable");
        expect(e.retryAfterSeconds).toBeUndefined();
        expect(`${e.message}${JSON.stringify(e)}`).not.toContain(TOKEN_A);
        expect(e.message).toBe(new VaultError("unavailable").message);
      }
    }
  });

  it("freshVaultError keeps only a contract code and a retryAfterSeconds that is a safe integer 0..3600 (L1)", () => {
    const forged = (code: unknown, retry?: unknown) => {
      const e = Object.create(VaultError.prototype) as Record<string, unknown>;
      e.code = code;
      if (retry !== undefined) e.retryAfterSeconds = retry;
      return e;
    };
    const seen = (e: unknown) => {
      const f = freshVaultError(e);
      expect(f).toBeInstanceOf(VaultError);
      expect(f).not.toBe(e);
      expect(f.message).toBe(new VaultError(f.code).message);
      return [f.code, f.retryAfterSeconds];
    };
    expect(seen(forged("throttled", 7))).toEqual(["throttled", 7]);
    expect(seen(new VaultError("throttled", 3600))).toEqual(["throttled", 3600]);
    expect(seen(new VaultError("not_found"))).toEqual(["not_found", undefined]);
    for (const bad of [forged(`leak:${TOKEN_A}`), forged(undefined), forged("throttled", 3601), forged("throttled", -1), forged("throttled", 0.5), forged("throttled", "7"), new Error("x"), "x", null]) {
      expect(seen(bad)).toEqual(["unavailable", undefined]);
    }
  });

  it("a 2xx body that is not valid UTF-8 is malformed_entry, never a silently altered value (L3)", async () => {
    const item = JSON.stringify({ id: ITEM_A, title: "A", vault: { id: VAULT_A }, version: 1, fields: [{ id: "p", type: "CONCEALED", purpose: "PASSWORD", label: "password", value: "AAAAAAAAAAAAX" }] });
    const bytes = new TextEncoder().encode(item);
    bytes[bytes.indexOf(0x58)] = 0xff;
    const a = createConnectAdapter({ transport: scripted(() => new Response(bytes)).transport, secret: fixedSecret });
    expect((await thrown(a.fetchEntry(scopeA, ITEM_A, {}))).code).toBe("malformed_entry");
  });

  it("a content-length over the cap is unavailable before any body read (I4)", async () => {
    let pulled = false;
    const t = scripted(() => new Response(new ReadableStream({ pull: () => void (pulled = true) }, { highWaterMark: 0 }), { headers: { "content-length": String(4 * 1024 * 1024 + 1) } }));
    const a = createConnectAdapter({ transport: t.transport, secret: fixedSecret });
    expect((await thrown(a.listEntries(scopeA))).code).toBe("unavailable");
    expect(pulled).toBe(false);
  });

  // S6-b reuse-2 precondition (S6 sign-off C6). This pins today's answers: a
  // string chunk is unavailable, a number or ArrayBuffer chunk is
  // malformed_entry. Moving the transport onto readCappedBytes would make all
  // three unavailable (fail-closed), a behaviour change left to the owner.
  it("a 2xx body stream yielding a chunk that is not bytes: string unavailable, number and ArrayBuffer malformed_entry (today's answers)", async () => {
    const item = JSON.stringify({ id: ITEM_A, title: "A", vault: { id: VAULT_A }, version: 1, fields: [] });
    const chunks: Record<string, unknown> = { string: item, number: 7, arrayBuffer: new TextEncoder().encode(item).buffer };
    const codes: Record<string, string> = {};
    for (const [name, chunk] of Object.entries(chunks)) {
      const body = new ReadableStream({ start: (c) => (c.enqueue(chunk), c.close()) });
      const a = createConnectAdapter({ transport: scripted(() => new Response(body as ReadableStream<Uint8Array>)).transport, secret: fixedSecret });
      codes[name] = (await thrown(a.fetchEntry(scopeA, ITEM_A, {}))).code;
    }
    expect(codes).toEqual({ string: "unavailable", number: "malformed_entry", arrayBuffer: "malformed_entry" });
  });

  it("a token the Request constructor refuses is unavailable (get) or 0 (status), sends nothing and never carries the token (C9)", async () => {
    const bad = "pp-bad-token-canary\nx";
    const t = scripted(() => new Response("[]"));
    let e: unknown;
    try {
      await connectGet(t.transport, `${ENDPOINT}/v1/vaults`, bad);
    } catch (x) {
      e = x;
    }
    expect(e).toBeInstanceOf(VaultError);
    expect((e as VaultError).code).toBe("unavailable");
    expect(JSON.stringify([String(e), (e as Error).message, (e as Error).stack, (e as Error).cause ?? null])).not.toContain("pp-bad-token-canary");
    expect(await connectStatus(t.transport, `${ENDPOINT}/v1/vaults`, bad)).toBe(0);
    expect(t.seen).toEqual([]);
  });

  it("a hung transport times out as unavailable", async () => {
    expect(CONNECT_TIMEOUT_MS).toBe(4000);
    let signal: AbortSignal | undefined;
    const hung = { fetch: (req: Request) => ((signal = req.signal), new Promise<Response>(() => {})) };
    const a = createConnectAdapter({ transport: hung, secret: fixedSecret, timeoutMs: 30 });
    expect((await thrown(a.listEntries(scopeA))).code).toBe("unavailable");
    expect(signal?.aborted).toBe(true);
    // A body that never finishes is covered by the same timeout.
    const slow = { fetch: async () => new Response(new ReadableStream({ start: (c) => c.enqueue(new TextEncoder().encode("[")) })) };
    expect((await thrown(createConnectAdapter({ transport: slow, secret: fixedSecret, timeoutMs: 30 }).fetchEntry(scopeA, ITEM_A, {}))).code).toBe("unavailable");
  });

  it("any cursor is forbidden", async () => {
    const { fake, adapter } = await world();
    for (const cursor of ["", "x", `${ENDPOINT}/v1/vaults/${VAULT_A}/items`]) expect((await thrown(adapter.listEntries(scopeA, cursor))).code).toBe("forbidden");
    expect(fake.control.requests()).toEqual([]);
    expect((await adapter.listEntries(scopeA, undefined)).cursor).toBeUndefined();
  });

  it("canServe answers, without any request or token read, whether a ref and version could ever be fetched (MYTHOS L3)", async () => {
    const { fake, adapter, asked } = await world();
    expect(adapter.canServe(ITEM_A, undefined)).toBe(true);
    expect(adapter.canServe(ITEM_A, "0")).toBe(true);
    expect(adapter.canServe(ITEM_A, "1234567890123456")).toBe(true);
    // not a Connect id: upper case, 25 or 27 characters, other characters
    for (const ref of ["PPADAPTERITEMA000000000001", "ppadapteritema00000000001", "ppadapteritema0000000000001", "item:abc", "ppadapteritema00000000000-", "", "../x"]) {
      expect(adapter.canServe(ref, undefined), ref).toBe(false);
    }
    // not a Connect version: a leading zero, a letter, a dot, too long, empty
    for (const v of ["03", "v3", "1.0", "12345678901234567", ""]) expect(adapter.canServe(ITEM_A, v), v).toBe(false);
    // not strings at all
    expect(adapter.canServe(1 as unknown as string, undefined)).toBe(false);
    expect(adapter.canServe(ITEM_A, 3 as unknown as string)).toBe(false);
    expect(fake.control.requests().length).toBe(0);
    expect(asked).toEqual([]);
    // and every ref or version canServe refuses is one fetchEntry refuses as not_found without a request
    for (const [ref, version] of [["item:abc", undefined], [ITEM_A, "v3"]] as const) {
      expect((await thrown(adapter.fetchEntry(scopeA, ref, version === undefined ? {} : { version }))).code).toBe("not_found");
    }
    expect(fake.control.requests().length).toBe(0);
  });

  it("path segments are encoded (a ref with '/' or '..' never leaves the vault path)", async () => {
    const { fake, adapter } = await world();
    const refs = ["..", ".", "../items", "a/b", "%2e%2e", "..%2f..%2fvaults", `${ITEM_A}/..`, `${ITEM_A}?x=1`, `${ITEM_A}#x`, ITEM_A.toUpperCase(), `${ITEM_A}0`, ITEM_A.slice(1), "", " ".repeat(26), `../${VAULT_B}/items/${ITEM_B}`];
    for (const ref of refs) expect((await thrown(adapter.fetchEntry(scopeA, ref, {}))).code).toBe("not_found");
    expect(fake.control.requests()).toEqual([]);
    await adapter.fetchEntry(scopeA, ITEM_A, {});
    expect(fake.control.requests().map((r) => r.url)).toEqual([`${ENDPOINT}/v1/vaults/${VAULT_A}/items/${ITEM_A}`]);
  });

  it("a scope whose endpoint is not an https origin or whose namespace is not a Connect vault id is unavailable, and nothing is requested", async () => {
    const { fake, adapter } = await world();
    const bad: Array<VaultScope["container"]> = [
      { endpoint: "http://connect.internal", namespace: VAULT_A },
      { endpoint: "https://connect.internal/prefix", namespace: VAULT_A },
      { endpoint: "https://connect.internal/", namespace: VAULT_A },
      { endpoint: "https://user:pw@connect.internal", namespace: VAULT_A },
      { endpoint: "not a url", namespace: VAULT_A },
      { endpoint: ENDPOINT },
      { endpoint: ENDPOINT, namespace: ".." },
      { endpoint: ENDPOINT, namespace: `${VAULT_A}/../${VAULT_B}` },
      { endpoint: ENDPOINT, namespace: VAULT_A.toUpperCase() },
      { endpoint: ENDPOINT, namespace: VAULT_A, path: "prefix" },
    ];
    for (const container of bad) {
      const s = { ...scopeA, container };
      expect((await thrown(adapter.listEntries(s))).code).toBe("unavailable");
      expect((await thrown(adapter.fetchEntry(s, ITEM_A, {}))).code).toBe("unavailable");
    }
    expect(fake.control.requests()).toEqual([]);
  });

  it("the token is read on every call and never cached", async () => {
    const { fake } = await world();
    let token: string | undefined = TOKEN_A;
    const a = createConnectAdapter({ transport: fake as FakeConnect, secret: () => token });
    await a.listEntries(scopeA);
    token = undefined;
    expect((await thrown(a.listEntries(scopeA))).code).toBe("auth_failed");
    expect(fake.control.requests()).toHaveLength(1);
  });
});

// VB-24 (R27): the priming request that makes Connect start its sync.
describe("adapters/onepassword-connect/adapter prime", () => {
  const BODY_CANARY = "pp-prime-body-canary-never-read";

  it("prime sends one GET /v1/vaults with the bearer token and returns only the status; it never reads the body; a throw is 0", async () => {
    let pulled = false;
    const t = scripted(
      () =>
        new Response(
          new ReadableStream({
            pull: () => void (pulled = true),
          }, { highWaterMark: 0 }),
          { status: 200, headers: { "x-detail": BODY_CANARY } },
        ),
    );
    const a = createConnectAdapter({ transport: t.transport, secret: fixedSecret });
    const status = await a.prime(scopeA);
    expect(status).toBe(200);
    expect(pulled).toBe(false);
    expect(t.seen).toHaveLength(1);
    const req = t.seen[0]!;
    expect(req.method).toBe("GET");
    expect(req.url).toBe(`${ENDPOINT}/v1/vaults`);
    expect(req.headers.get("authorization")).toBe(`Bearer ${TOKEN_A}`);
    expect(req.headers.get("accept")).toBe("application/json");
    expect(req.redirect).toBe("manual");
    expect(req.body).toBeNull();
    // VB-24 review N1: exactly these two headers, nothing added
    expect([...req.headers]).toEqual([
      ["accept", "application/json"],
      ["authorization", `Bearer ${TOKEN_A}`],
    ]);

    for (const s of [204, 401, 403, 404, 429, 500, 503]) {
      const u = scripted(() => new Response(s === 204 ? null : BODY_CANARY, { status: s }));
      expect(await createConnectAdapter({ transport: u.transport, secret: fixedSecret }).prime(scopeA), String(s)).toBe(s);
      expect(u.seen).toHaveLength(1);
    }

    const throwing = { fetch: async () => Promise.reject(new Error(`boom ${BODY_CANARY}`)) };
    expect(await createConnectAdapter({ transport: throwing, secret: fixedSecret }).prime(scopeA)).toBe(0);
    const notResponse = { fetch: async () => ({ status: 200 }) as unknown as Response };
    expect(await createConnectAdapter({ transport: notResponse, secret: fixedSecret }).prime(scopeA)).toBe(0);
    const syncThrow = {
      fetch: () => {
        throw new Error("sync");
      },
    };
    expect(await createConnectAdapter({ transport: syncThrow, secret: fixedSecret }).prime(scopeA)).toBe(0);
  });

  it("prime against the fake Connect answers 200 for the slot's token and 401 for an unknown one, and only ever asks /v1/vaults", async () => {
    const { fake, adapter } = await world();
    expect(await adapter.prime(scopeA)).toBe(200);
    expect(await adapter.prime(scopeB)).toBe(200);
    const other = createConnectAdapter({ transport: fake, secret: () => "pp-unknown-token" });
    expect(await other.prime(scopeA)).toBe(401);
    expect(fake.control.requests().map((r) => [new URL(r.url).pathname, r.authorization])).toEqual([
      ["/v1/vaults", `Bearer ${TOKEN_A}`],
      ["/v1/vaults", `Bearer ${TOKEN_B}`],
      ["/v1/vaults", "Bearer pp-unknown-token"],
    ]);
  });

  it("prime with no token, a bad slot or a bad container is 0 and sends nothing", async () => {
    const t = scripted(() => new Response("[]"));
    const a = createConnectAdapter({ transport: t.transport, secret: fixedSecret });
    const bad: VaultScope[] = [
      scopeB, // no token for slot b in fixedSecret
      { ...scopeA, credentialSlot: "U1" },
      { ...scopeA, container: { endpoint: "http://connect.internal", namespace: VAULT_A } },
      { ...scopeA, container: { endpoint: `${ENDPOINT}/x`, namespace: VAULT_A } },
      { ...scopeA, container: { endpoint: ENDPOINT, namespace: "short" } },
      { ...scopeA, container: { endpoint: ENDPOINT, namespace: VAULT_A, path: "p" } },
    ];
    for (const s of bad) expect(await a.prime(s), JSON.stringify(s)).toBe(0);
    const secretThrows = createConnectAdapter({
      transport: t.transport,
      secret: () => {
        throw new Error("port");
      },
    });
    expect(await secretThrows.prime(scopeA)).toBe(0);
    expect(t.seen).toEqual([]);
  });

  it("prime is cut off at the adapter's per-call limit as 0, and the request is aborted", async () => {
    let signal: AbortSignal | undefined;
    const hung = { fetch: (req: Request) => ((signal = req.signal), new Promise<Response>(() => {})) };
    const t0 = Date.now();
    expect(await createConnectAdapter({ transport: hung, secret: fixedSecret, timeoutMs: 30 }).prime(scopeA)).toBe(0);
    expect(Date.now() - t0).toBeGreaterThanOrEqual(25);
    expect(signal?.aborted).toBe(true);
  });

  it("prime never throws and never logs, whatever the transport does", async () => {
    const logged: unknown[] = [];
    const orig = { log: console.log, error: console.error, warn: console.warn };
    console.log = console.error = console.warn = (...a: unknown[]) => void logged.push(a);
    try {
      const weird = [
        { fetch: async () => Promise.reject(BODY_CANARY) },
        { fetch: async () => null as unknown as Response },
        {
          fetch: async () =>
            Object.create(Response.prototype, {
              status: {
                get() {
                  throw new Error(BODY_CANARY);
                },
              },
            }) as Response,
        },
      ];
      for (const transport of weird) await expect(createConnectAdapter({ transport, secret: fixedSecret }).prime(scopeA)).resolves.toBe(0);
    } finally {
      Object.assign(console, orig);
    }
    expect(logged).toEqual([]);
  });
});

// D19: the signing-only fetch. The same request as fetchEntry, read by the signing reader.
describe("adapters/onepassword-connect/adapter fetchSigningKey (D19, SB14)", () => {
  const SSH_ITEM = "ppadaptersshkey00000000001";
  const D9_ITEM = "ppadapterd9key000000000001";
  const ed = V.opensshParts(V.VECTORS.ed25519.key);
  const pkcs8Pem = V.pkcs8Pem(V.pkcs8v2(ed.seeds.slice(0, 32), ed.publicKey));
  const edPubLine = V.VECTORS.ed25519.pub.trim().split(" ").slice(0, 2).join(" ");
  const d9Line = V.d9Line(V.VECTORS.mldsa44.key);
  const mlPubLine = V.VECTORS.mldsa44.pub.trimEnd();

  async function sshWorld() {
    const w = await world();
    w.fake.control.seedItems([
      sshKeyItem({ id: SSH_ITEM, vaultId: VAULT_A, title: "Deploy key", version: 2, privateKeyPem: pkcs8Pem, publicKey: edPubLine }),
      d9KeyItem({ id: D9_ITEM, vaultId: VAULT_A, title: "Hybrid key", version: 5, opensshBase64: d9Line, publicLine: mlPubLine, password: VALUE_A }),
    ]);
    return w;
  }

  async function signRefusal(p: Promise<unknown>): Promise<string> {
    try {
      await p;
    } catch (e) {
      if (e instanceof VaultError || e instanceof SignKeyError) return e.code;
      throw e;
    }
    throw new Error("expected a refusal");
  }

  it("reads an SSH Key item's PKCS#8 and a D9 item's OpenSSH line with one GET of the item each, and the keys parse to the items' public keys", async () => {
    const { fake, adapter } = await sshWorld();
    const a = await adapter.fetchSigningKey(scopeA, SSH_ITEM, {});
    // the item title rides along, display-only (key title plan, card C)
    expect(a).toEqual({ kind: "pkcs8-pem", value: pkcs8Pem, publicLine: edPubLine, label: "Deploy key" });
    const b = await adapter.fetchSigningKey(scopeA, D9_ITEM, { version: "5" });
    expect(b).toEqual({ kind: "openssh-base64", value: d9Line, publicLine: mlPubLine, label: "Hybrid key" });
    expect(fake.control.requests().map((r) => [r.url, r.authorization, r.op])).toEqual([
      [`${ENDPOINT}/v1/vaults/${VAULT_A}/items/${SSH_ITEM}`, `Bearer ${TOKEN_A}`, "read"],
      [`${ENDPOINT}/v1/vaults/${VAULT_A}/items/${D9_ITEM}`, `Bearer ${TOKEN_A}`, "read"],
    ]);
    expect(V.equalBytes((await parseSigningKey(a)).publicBlob, V.pubLineBlob(edPubLine))).toBe(true);
    expect(V.equalBytes((await parseSigningKey(b)).publicBlob, V.pubLineBlob(mlPubLine))).toBe(true);
  });

  it("fetchEntry of the same items never returns the key (the release half, pinned at the adapter)", async () => {
    const { adapter } = await sshWorld();
    expect((await thrown(adapter.fetchEntry(scopeA, SSH_ITEM, {}))).code).toBe("malformed_entry");
    const released = await adapter.fetchEntry(scopeA, D9_ITEM, {});
    expect(released.fields).toEqual([{ name: "password", value: VALUE_A, kind: "password" }]);
    expect(JSON.stringify(released)).not.toContain(d9Line.slice(0, 40));
  });

  it("the registry's Connect adapter serves it (the adapter port builds adapters through the registry)", async () => {
    const { fake } = await sshWorld();
    const adapter = ADAPTERS["onepassword-connect"]!.create({ transport: fake, secret: fixedSecret });
    expect(typeof adapter.fetchSigningKey).toBe("function");
    expect((await adapter.fetchSigningKey!(scopeA, SSH_ITEM, {})).kind).toBe("pkcs8-pem");
  });

  it("an item with no key is not_signing_key, as a fresh SignKeyError", async () => {
    const { adapter } = await sshWorld();
    const e = await adapter.fetchSigningKey(scopeA, ITEM_A, {}).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(SignKeyError);
    expect((e as SignKeyError).code).toBe("not_signing_key");
    expect(Object.keys(e as object).sort()).toEqual(["code", "name"]);
  });

  it("refs and versions canServe refuses are not_found without a request; another version or another vault's ref is not_found; archived is expired", async () => {
    const { fake, adapter } = await sshWorld();
    for (const [ref, version] of [["item:abc", undefined], ["..", undefined], [SSH_ITEM.toUpperCase(), undefined], [SSH_ITEM, "v2"], [SSH_ITEM, "02"]] as const) {
      expect(await signRefusal(adapter.fetchSigningKey(scopeA, ref, version === undefined ? {} : { version }))).toBe("not_found");
    }
    expect(fake.control.requests()).toEqual([]);
    expect(await signRefusal(adapter.fetchSigningKey(scopeA, SSH_ITEM, { version: "3" }))).toBe("not_found");
    expect(await signRefusal(adapter.fetchSigningKey(scopeB, SSH_ITEM, {}))).toBe("not_found");
    fake.control.seedItems([sshKeyItem({ id: "ppadaptersshkey00000000002", vaultId: VAULT_A, title: "Old", version: 1, privateKeyPem: pkcs8Pem, state: "ARCHIVED" })]);
    fake.control.serveInactive(true);
    expect(await signRefusal(adapter.fetchSigningKey(scopeA, "ppadaptersshkey00000000002", {}))).toBe("expired");
  });

  it("Connect's statuses map as for fetchEntry; a transport error is unavailable without its text", async () => {
    for (const [status, code] of [[401, "auth_failed"], [403, "forbidden"], [404, "not_found"], [429, "throttled"], [500, "unavailable"]] as const) {
      const { fake, adapter } = await sshWorld();
      fake.control.failNext(status, "pp-sign-canary");
      expect(await signRefusal(adapter.fetchSigningKey(scopeA, SSH_ITEM, {}))).toBe(code);
    }
    const leaky = createConnectAdapter({
      transport: {
        fetch: async () => {
          throw new SignKeyError("not_signing_key");
        },
      },
      secret: fixedSecret,
    });
    expect(await signRefusal(leaky.fetchSigningKey(scopeA, SSH_ITEM, {}))).toBe("unavailable");
  });

  it("a scope it cannot serve, or a missing token, is refused and nothing is requested", async () => {
    const { fake, adapter } = await sshWorld();
    expect(await signRefusal(adapter.fetchSigningKey({ ...scopeA, container: { endpoint: "http://connect.internal", namespace: VAULT_A } }, SSH_ITEM, {}))).toBe("unavailable");
    expect(await signRefusal(adapter.fetchSigningKey({ ...scopeA, credentialSlot: "zz" }, SSH_ITEM, {}))).toBe("auth_failed");
    expect(fake.control.requests()).toEqual([]);
  });
});
