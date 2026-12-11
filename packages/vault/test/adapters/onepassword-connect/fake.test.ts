// SPDX-License-Identifier: BUSL-1.1
// The fake Connect server (P3-07, Q34, Q36): exactly the Connect endpoints,
// fields and statuses the adapter relies on, bearer tokens checked by SHA-256,
// fixed-text error bodies that never echo the request, and the dev seed.
import { describe, expect, it } from "vitest";
import {
  createFakeConnect,
  DEV_ITEM_ID,
  DEV_VAULT_ID,
  FAKE_VAULT_CANARY,
  parseTokenDigests,
  tokenDigest,
} from "../../../src/adapters/onepassword-connect/fake";
import fakeConnectWorker from "../../../src/adapters/onepassword-connect/fake";

const ORIGIN = "https://connect.fake.test";
const VAULT_A = "ppfakevaulta00000000000000";
const VAULT_B = "ppfakevaultb00000000000000";
const TOKEN_A = "pp-fake-token-a-not-a-secret";
const TOKEN_B = "pp-fake-token-b-not-a-secret";
const ITEM = "ppfakeitem0000000000000001";

async function fake() {
  const f = createFakeConnect({ origin: ORIGIN, tokenDigests: { [await tokenDigest(TOKEN_A)]: [VAULT_A], [await tokenDigest(TOKEN_B)]: [VAULT_B] } });
  f.control.seed({ endpoint: ORIGIN, namespace: VAULT_A }, [
    { ref: ITEM, label: "Example", locators: [{ host: "example.com", match: "exact" }, { host: "sub.example", match: "subdomains" }], version: "4", state: "active", fields: [{ name: "password", value: "fake-secret-value-01", kind: "password" }] },
  ]);
  return f;
}

const get = (f: { fetch(r: Request): Promise<Response> }, path: string, token?: string, init: RequestInit = {}) =>
  f.fetch(new Request(ORIGIN + path, { ...init, headers: token === undefined ? {} : { authorization: `Bearer ${token}` } }));

describe("adapters/onepassword-connect/fake", () => {
  it("the fake list response has urls and no fields", async () => {
    const f = await fake();
    const r = await get(f, `/v1/vaults/${VAULT_A}/items`, TOKEN_A);
    expect(r.status).toBe(200);
    const body = (await r.json()) as Array<Record<string, unknown>>;
    expect(body).toHaveLength(1);
    expect(Object.keys(body[0]!).sort()).toEqual(["id", "title", "updatedAt", "urls", "vault", "version"]);
    expect(body[0]).toMatchObject({ id: ITEM, title: "Example", vault: { id: VAULT_A }, version: 4 });
    expect(body[0]!.urls).toEqual([
      { href: "https://example.com/", primary: true },
      { href: "https://sub.example/", primary: false, label: "papers-please:subdomains" },
    ]);
    expect(JSON.stringify(body)).not.toContain("fake-secret-value-01");
    expect(f.control.requests()).toEqual([{ url: `${ORIGIN}/v1/vaults/${VAULT_A}/items`, authorization: `Bearer ${TOKEN_A}`, op: "list" }]);
  });

  it("the full item adds fields with id, label, value, type and purpose, including a username field that is never a secret", async () => {
    const f = await fake();
    const r = await get(f, `/v1/vaults/${VAULT_A}/items/${ITEM}`, TOKEN_A);
    expect(r.status).toBe(200);
    const item = (await r.json()) as Record<string, unknown>;
    expect(item.fields).toEqual([
      { id: "username", type: "STRING", purpose: "USERNAME", label: "username", value: "battery-user@example.com" },
      { id: "password", type: "CONCEALED", purpose: "PASSWORD", label: "password", value: "fake-secret-value-01" },
    ]);
    expect(f.control.requests()[0]?.op).toBe("read");
    expect(f.control.bodiesRead().some((b) => b.includes("fake-secret-value-01"))).toBe(true);
  });

  it("unknown token 401, disallowed vault 403", async () => {
    const f = await fake();
    expect((await get(f, `/v1/vaults/${VAULT_A}/items`)).status).toBe(401);
    expect((await get(f, `/v1/vaults/${VAULT_A}/items`, "nope")).status).toBe(401);
    expect((await f.fetch(new Request(`${ORIGIN}/v1/vaults/${VAULT_A}/items`, { headers: { authorization: TOKEN_A } }))).status).toBe(401);
    expect((await get(f, `/v1/vaults/${VAULT_A}/items`, TOKEN_B)).status).toBe(403);
    expect((await get(f, `/v1/vaults/${VAULT_A}/items/${ITEM}`, TOKEN_B)).status).toBe(403);
  });

  it("an unknown item, vault path or method is 404 with a fixed body that never echoes the request", async () => {
    const f = await fake();
    const probe = "ppechoprobe000000000000009";
    const paths = [`/v1/vaults/${VAULT_A}/items/${probe}`, `/v1/vaults/${VAULT_A}/items/${probe}/x`, `/v2/${probe}`, `/v1/vaults/${VAULT_A}/items/%2e%2e%2f${probe}`, `/v1/vaults/${VAULT_A}/items?filter=${probe}`];
    const bodies = new Set<string>();
    for (const p of paths) {
      const r = await get(f, p, TOKEN_A);
      expect(r.status).toBe(404);
      const text = await r.text();
      expect(text).not.toContain(probe);
      bodies.add(text);
    }
    const post = await get(f, `/v1/vaults/${VAULT_A}/items`, TOKEN_A, { method: "POST" });
    expect(post.status).toBe(404);
    bodies.add(await post.text());
    expect(bodies.size).toBe(1);
    for (const b of f.control.bodiesRead()) expect(b).not.toContain(probe);
  });

  it("another origin is not served and recorded as other", async () => {
    const f = await fake();
    const r = await f.fetch(new Request(`https://evil.example/v1/vaults/${VAULT_A}/items`, { headers: { authorization: `Bearer ${TOKEN_A}` } }));
    expect(r.status).toBe(404);
    expect(f.control.requests()[0]?.op).toBe("other");
  });

  it("archived items are hidden unless serveInactive; then listed with state ARCHIVED", async () => {
    const f = await fake();
    f.control.seed({ endpoint: ORIGIN, namespace: VAULT_A }, [{ ref: "ppfakeitem0000000000000002", label: "Old", locators: [], version: "1", state: "disabled", fields: [{ name: "password", value: "fake-secret-value-02", kind: "password" }] }]);
    const list = async () => (await (await get(f, `/v1/vaults/${VAULT_A}/items`, TOKEN_A)).json()) as Array<Record<string, unknown>>;
    expect((await list()).map((i) => i.id)).toEqual([ITEM]);
    expect((await get(f, `/v1/vaults/${VAULT_A}/items/ppfakeitem0000000000000002`, TOKEN_A)).status).toBe(404);
    f.control.serveInactive(true);
    const all = await list();
    expect(all.find((i) => i.id === "ppfakeitem0000000000000002")?.state).toBe("ARCHIVED");
    expect(all.find((i) => i.id === ITEM)).not.toHaveProperty("state");
    expect((await get(f, `/v1/vaults/${VAULT_A}/items/ppfakeitem0000000000000002`, TOKEN_A)).status).toBe(200);
  });

  it("permissive serves other vaults' items through any allowed vault path", async () => {
    const f = await fake();
    f.control.seed({ endpoint: ORIGIN, namespace: VAULT_B }, [{ ref: "ppfakeitemb000000000000001", label: "B", locators: [], version: "1", state: "active", fields: [{ name: "password", value: "fake-secret-value-b1", kind: "password" }] }]);
    expect((await get(f, `/v1/vaults/${VAULT_A}/items/ppfakeitemb000000000000001`, TOKEN_A)).status).toBe(404);
    f.control.setPermissive(true);
    const r = await get(f, `/v1/vaults/${VAULT_A}/items/ppfakeitemb000000000000001`, TOKEN_A);
    expect(((await r.json()) as { vault: { id: string } }).vault.id).toBe(VAULT_B);
    const list = (await (await get(f, `/v1/vaults/${VAULT_A}/items`, TOKEN_A)).json()) as unknown[];
    expect(list).toHaveLength(2);
  });

  it("failNext gives one failure with the canary in body and headers, a network throw, or an unparseable 200", async () => {
    const f = await fake();
    f.control.failNext(429, "canary-429");
    const r = await get(f, `/v1/vaults/${VAULT_A}/items`, TOKEN_A);
    expect(r.status).toBe(429);
    expect(r.headers.get("retry-after")).toBe("1");
    expect(await r.text()).toContain("canary-429");
    expect((await get(f, `/v1/vaults/${VAULT_A}/items`, TOKEN_A)).status).toBe(200);
    f.control.failNext("network", "canary-net");
    await expect(get(f, `/v1/vaults/${VAULT_A}/items`, TOKEN_A)).rejects.toThrow("canary-net");
    f.control.failNext("malformed", "canary-bad");
    const m = await get(f, `/v1/vaults/${VAULT_A}/items`, TOKEN_A);
    expect(m.status).toBe(200);
    await expect(m.clone().json()).rejects.toThrow();
    expect(await m.text()).toContain("canary-bad");
  });

  it("bumpVersion replaces every value and the version (Connect keeps no old version); moveLocators edits the URLs", async () => {
    const f = await fake();
    f.control.bumpVersion(ITEM, "fake-secret-value-new");
    f.control.moveLocators(ITEM, [{ host: "moved.example", match: "exact" }]);
    const item = (await (await get(f, `/v1/vaults/${VAULT_A}/items/${ITEM}`, TOKEN_A)).json()) as { version: number; urls: unknown; fields: Array<{ value: string }> };
    expect(item.version).toBe(6);
    expect(item.urls).toEqual([{ href: "https://moved.example/", primary: true }]);
    expect(item.fields.map((x) => x.value)).toContain("fake-secret-value-new");
    expect(JSON.stringify(item)).not.toContain("fake-secret-value-01");
  });

  it("supports neither a validity window nor list cursors, and reset clears everything", async () => {
    const f = await fake();
    expect(f.control.supports).toEqual({ validityWindow: false, listCursor: false });
    await get(f, `/v1/vaults/${VAULT_A}/items`, TOKEN_A);
    f.control.reset();
    expect(f.control.requests()).toEqual([]);
    expect(f.control.bodiesRead()).toEqual([]);
    expect(await (await get(f, `/v1/vaults/${VAULT_A}/items`, TOKEN_A)).json()).toEqual([]);
  });

  it("every response carries the fake canary header (V15)", async () => {
    expect(FAKE_VAULT_CANARY).toBe("papers-please-fake-vault-canary");
    const f = await fake();
    expect((await get(f, `/v1/vaults/${VAULT_A}/items`, TOKEN_A)).headers.get("x-papers-please-fake")).toBe(FAKE_VAULT_CANARY);
    expect((await get(f, `/nope`, TOKEN_A)).headers.get("x-papers-please-fake")).toBe(FAKE_VAULT_CANARY);
  });
});

// VB-24 (R27): the fake models a real cold start: Connect syncs only after a token-bearing request.
describe("adapters/onepassword-connect/fake: sync after a token (R27)", () => {
  type Health = { dependencies: Array<{ service: string; status: string }> };
  const states = async (f: { fetch(r: Request): Promise<Response> }) => {
    const r = await get(f, "/health");
    expect(r.status).toBe(200);
    const body = (await r.json()) as Health;
    return Object.fromEntries(body.dependencies.filter((d) => ["sqlite", "sync", "account_data"].includes(d.service)).map((d) => [d.service, d.status]));
  };
  const SYNCED = { sqlite: "ACTIVE", sync: "ACTIVE", account_data: "AVAILABLE" };
  const UNSYNCED = { sqlite: "ACTIVE", sync: "TOKEN_NEEDED", account_data: "NOT_SYNCED" };

  it("/heartbeat answers 200 without a token; /health reports TOKEN_NEEDED / NOT_SYNCED until a request with a valid bearer token arrived, then ready", async () => {
    const f = await fake();
    expect((await get(f, "/heartbeat")).status).toBe(200);
    for (let i = 0; i < 5; i++) expect(await states(f)).toEqual(UNSYNCED);
    // no token, a wrong token and a token without the Bearer prefix do not start the sync
    await get(f, `/v1/vaults/${VAULT_A}/items`);
    await get(f, `/v1/vaults/${VAULT_A}/items`, "nope");
    await f.fetch(new Request(`${ORIGIN}/v1/vaults`, { headers: { authorization: TOKEN_A } }));
    expect(await states(f)).toEqual(UNSYNCED);
    expect(f.control.synced()).toBe(false);
    expect((await get(f, "/v1/vaults", TOKEN_A)).status).toBe(200);
    expect(await states(f)).toEqual(SYNCED);
    expect(f.control.synced()).toBe(true);
  });

  it("syncAfterPolls: ready only after that many /health polls once the token arrived", async () => {
    const f = createFakeConnect({ origin: ORIGIN, tokenDigests: { [await tokenDigest(TOKEN_A)]: [VAULT_A] }, syncAfterPolls: 2 });
    expect(await states(f)).toEqual(UNSYNCED);
    await get(f, `/v1/vaults/${VAULT_A}/items`, TOKEN_A);
    expect(await states(f)).toEqual(UNSYNCED);
    expect(await states(f)).toEqual(UNSYNCED);
    expect(await states(f)).toEqual(SYNCED);
  });

  it("syncedAtStart reports ready at once; reset returns to the starting state", async () => {
    const f = createFakeConnect({ origin: ORIGIN, tokenDigests: {}, syncedAtStart: true });
    expect(await states(f)).toEqual(SYNCED);
    const g = await fake();
    await get(g, "/v1/vaults", TOKEN_A);
    expect(await states(g)).toEqual(SYNCED);
    g.control.reset();
    expect(await states(g)).toEqual(UNSYNCED);
  });

  it("GET /v1/vaults with a valid token lists the token's vaults (with the canary); no token or a wrong one is 401; a query or another method is 404", async () => {
    const f = await fake();
    const r = await get(f, "/v1/vaults", TOKEN_A);
    expect(r.status).toBe(200);
    const text = await r.text();
    expect(text).toContain(FAKE_VAULT_CANARY);
    expect((JSON.parse(text) as Array<{ id: string }>).map((v) => v.id)).toEqual([VAULT_A]);
    expect((await get(f, "/v1/vaults")).status).toBe(401);
    expect((await get(f, "/v1/vaults", "nope")).status).toBe(401);
    expect((await get(f, "/v1/vaults?x=1", TOKEN_A)).status).toBe(404);
    expect((await get(f, "/v1/vaults", TOKEN_A, { method: "POST" })).status).toBe(404);
    expect((await get(f, "/v1/vaults/", TOKEN_A)).status).toBe(404);
    // recorded as "other" with its token: it is no list or read of items
    expect(f.control.requests()[0]).toEqual({ url: `${ORIGIN}/v1/vaults`, authorization: `Bearer ${TOKEN_A}`, op: "other" });
  });

  it("the token-less probes are counted apart and not recorded as vault requests", async () => {
    const f = await fake();
    await get(f, "/heartbeat");
    await get(f, "/health");
    expect(f.control.requests()).toEqual([]);
    expect(f.control.probes()).toEqual(["/heartbeat", "/health"]);
    f.control.reset();
    expect(f.control.probes()).toEqual([]);
  });
});

describe("adapters/onepassword-connect/fake: dev Worker (Q36)", () => {
  const DEV_TOKEN = "pp-dev-fake-connect-token-for-tests";
  const call = (env: Record<string, unknown>, path: string, token = DEV_TOKEN) =>
    fakeConnectWorker.fetch(new Request(`https://connect.internal${path}`, { headers: { authorization: `Bearer ${token}` } }), env);

  it("no TOKEN_DIGESTS: every request 401", async () => {
    for (const env of [{}, { TOKEN_DIGESTS: "" }, { TOKEN_DIGESTS: "not json" }, { TOKEN_DIGESTS: "[]" }, { TOKEN_DIGESTS: '{"x":"y"}' }]) {
      expect((await call(env, `/v1/vaults/${DEV_VAULT_ID}/items`)).status).toBe(401);
      expect((await call(env, `/v1/vaults/${DEV_VAULT_ID}/items/${DEV_ITEM_ID}`)).status).toBe(401);
    }
  });

  it("the dev seed serves the Q36 item to the dev token's digest", async () => {
    expect(DEV_VAULT_ID).toBe("ppdevreleasecheck000000000");
    expect(DEV_ITEM_ID).toBe("ppdevitem00000000000000001");
    const env = { TOKEN_DIGESTS: JSON.stringify({ [await tokenDigest(DEV_TOKEN)]: [DEV_VAULT_ID] }) };
    const list = (await (await call(env, `/v1/vaults/${DEV_VAULT_ID}/items`)).json()) as unknown[];
    expect(list).toEqual([
      { id: DEV_ITEM_ID, title: "Release check (test credential)", vault: { id: DEV_VAULT_ID }, version: 1, updatedAt: "2026-11-23T00:00:00Z", urls: [{ href: "https://release-check.example.com", primary: true }] },
    ]);
    const item = (await (await call(env, `/v1/vaults/${DEV_VAULT_ID}/items/${DEV_ITEM_ID}`)).json()) as { fields: unknown };
    expect(item.fields).toEqual([{ id: "password", type: "CONCEALED", purpose: "PASSWORD", label: "password", value: "papers-please-dev-test-secret-0001" }]);
    expect((await call(env, `/v1/vaults/${DEV_VAULT_ID}/items`, "wrong")).status).toBe(401);
    const other = { TOKEN_DIGESTS: JSON.stringify({ [await tokenDigest(DEV_TOKEN)]: ["ppsomeothervault0000000000"] }) };
    expect((await call(other, `/v1/vaults/${DEV_VAULT_ID}/items`)).status).toBe(403);
  });
});

describe("fake Connect Worker: TOKEN_DIGESTS (dev only)", () => {
  const D1 = "a".repeat(64);
  const D2 = "b".repeat(64);
  const V = "ppfakevaulta00000000000000";

  it("parses digest → vault ids into a null-prototype record", () => {
    const out = parseTokenDigests(JSON.stringify({ [D1]: [V], [D2]: [] }));
    expect(out).toEqual({ [D1]: [V], [D2]: [] });
    expect(Object.getPrototypeOf(out)).toBeNull();
  });

  it("is {} (every request 401) when absent, not JSON, not an object, or any part is invalid", () => {
    for (const raw of [undefined, 1, "", "not json", "[]", "null", JSON.stringify([[D1, [V]]])]) expect(parseTokenDigests(raw), String(raw)).toEqual({});
    for (const bad of [{ ["A".repeat(64)]: [V] }, { [D1]: V }, { [D1]: ["UPPERCASEVAULT000000000000"] }, { [D1]: [V], short: [V] }]) {
      expect(parseTokenDigests(JSON.stringify(bad))).toEqual({});
    }
  });

  it("refuses a repeated digest key as a whole, as the vault's registries do (no silently shadowed entry)", () => {
    expect(parseTokenDigests(`{"${D1}":["${V}"],"${D1}":[]}`)).toEqual({});
  });

  it("refuses a lone surrogate in a digest key or a vault id as a whole, as before Q10 (the digest and Connect id rules already refuse it)", () => {
    const raw = String.fromCharCode(0xd800);
    for (const text of [`{"${D1}\\ud800":["${V}"]}`, `{"${D1}":["${V}${raw}"]}`, `{"${D1}":["\\udc00"]}`, `{"${raw}":[]}`]) {
      expect(parseTokenDigests(text), JSON.stringify(text)).toEqual({});
    }
    expect(parseTokenDigests(`{"${D1}":["${V}"]}`)).toEqual({ [D1]: [V] });
  });
});
