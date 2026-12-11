// SPDX-License-Identifier: BUSL-1.1
/**
 * The dev fake Connect Worker (plan Q36) as deployed: src/index.ts, run in
 * workerd, with the Q36 seed. `TOKEN_DIGESTS` is its only secret: without it
 * every request is 401.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import worker from "../src/index";

const VAULT = "ppdevreleasecheck000000000";
const ITEM = "ppdevitem00000000000000001";
const OTHER_VAULT = "ppothervault00000000000000";
/** Test-only token; the digest below is what the upgrade script would put. Not a deployment value. */
const TOKEN = "fake-connect-worker-test-token-not-a-secret";
const SEEDED_VALUE = "papers-please-dev-test-secret-0001";

async function sha256Hex(s: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function digestsFor(vaults: string[]): Promise<string> {
  return JSON.stringify({ [await sha256Hex(TOKEN)]: vaults });
}

function get(path: string, token: string | null = TOKEN, method = "GET"): Request {
  return new Request(`https://connect.internal${path}`, { method, headers: token === null ? {} : { Authorization: `Bearer ${token}` } });
}

type Env = Parameters<typeof worker.fetch>[1];

afterEach(() => vi.restoreAllMocks());

describe("apps/fake-connect Worker", () => {
  it("no TOKEN_DIGESTS -> 401", async () => {
    for (const env of [{} as Env, { TOKEN_DIGESTS: "" } as Env, { TOKEN_DIGESTS: "not json" } as Env, { TOKEN_DIGESTS: '{"x":["y"]}' } as Env]) {
      for (const path of [`/v1/vaults/${VAULT}/items`, `/v1/vaults/${VAULT}/items/${ITEM}`, "/"]) {
        const r = await worker.fetch(get(path), env);
        expect(r.status, path).toBe(401);
        expect(await r.text()).not.toContain(SEEDED_VALUE);
      }
    }
  });

  it("the dev token's digest lists the seeded item with urls and no fields", async () => {
    const env = { TOKEN_DIGESTS: await digestsFor([VAULT]) } as Env;
    const r = await worker.fetch(get(`/v1/vaults/${VAULT}/items`), env);
    expect(r.status).toBe(200);
    const text = await r.text();
    expect(text).not.toContain(SEEDED_VALUE);
    const items = JSON.parse(text) as Array<Record<string, unknown>>;
    expect(items).toEqual([
      {
        id: ITEM,
        title: "Release check (test credential)",
        vault: { id: VAULT },
        version: 1,
        updatedAt: "2026-11-23T00:00:00Z",
        urls: [{ href: "https://release-check.example.com", primary: true }],
      },
    ]);
    expect(items[0]).not.toHaveProperty("fields");
    // The full item (the release fetch) carries the one concealed password field.
    const full = await worker.fetch(get(`/v1/vaults/${VAULT}/items/${ITEM}`), env);
    expect(full.status).toBe(200);
    expect(((await full.json()) as { fields: unknown }).fields).toEqual([
      { id: "password", type: "CONCEALED", purpose: "PASSWORD", label: "password", value: SEEDED_VALUE },
    ]);
  });

  it("another vault id -> 403", async () => {
    const env = { TOKEN_DIGESTS: await digestsFor([VAULT]) } as Env;
    for (const path of [`/v1/vaults/${OTHER_VAULT}/items`, `/v1/vaults/${OTHER_VAULT}/items/${ITEM}`]) {
      const r = await worker.fetch(get(path), env);
      expect(r.status, path).toBe(403);
      const body = await r.text();
      expect(body).not.toContain(OTHER_VAULT);
      expect(body).not.toContain(ITEM);
    }
    // A token for another vault only cannot read the dev vault either.
    const other = { TOKEN_DIGESTS: await digestsFor([OTHER_VAULT]) } as Env;
    expect((await worker.fetch(get(`/v1/vaults/${VAULT}/items`), other)).status).toBe(403);
  });

  it("a wrong token -> 401; the token itself is never echoed", async () => {
    const env = { TOKEN_DIGESTS: await digestsFor([VAULT]) } as Env;
    for (const token of [null, `${TOKEN}x`, ""]) {
      const r = await worker.fetch(get(`/v1/vaults/${VAULT}/items`, token), env);
      expect(r.status).toBe(401);
      expect(await r.text()).not.toContain(TOKEN);
    }
  });

  it("404 bodies are fixed text and never echo an id, a path or a query", async () => {
    const env = { TOKEN_DIGESTS: await digestsFor([VAULT]) } as Env;
    const unknownItem = "ppunknownitem0000000000001";
    const probes: Array<[string, string]> = [
      [`/v1/vaults/${VAULT}/items/${unknownItem}`, "GET"],
      [`/v1/vaults/${VAULT}/items?filter=title%20eq%20%22${unknownItem}%22`, "GET"],
      [`/v1/vaults/${VAULT}/items/${ITEM}`, "POST"],
      [`/v2/echo-${unknownItem}`, "GET"],
    ];
    const bodies = new Set<string>();
    for (const [path, method] of probes) {
      const r = await worker.fetch(get(path, TOKEN, method), env);
      expect(r.status, `${method} ${path}`).toBe(404);
      const body = await r.text();
      for (const id of [unknownItem, VAULT, ITEM, "echo"]) expect(body, `${method} ${path}`).not.toContain(id);
      bodies.add(body);
    }
    expect(bodies.size).toBe(1);
  });

  it("logs nothing", async () => {
    const spies = (["log", "info", "warn", "error", "debug"] as const).map((m) => vi.spyOn(console, m));
    const env = { TOKEN_DIGESTS: await digestsFor([VAULT]) } as Env;
    await worker.fetch(get(`/v1/vaults/${VAULT}/items/${ITEM}`), env);
    await worker.fetch(get(`/v1/vaults/${VAULT}/items`, null), env);
    for (const s of spies) expect(s).not.toHaveBeenCalled();
  });
});

// VB-24 (R27): the dev fake models Connect's cold start: no sync before a token-bearing request.
describe("apps/fake-connect Worker: sync after a token (R27)", () => {
  const states = async (env: Env) => {
    const r = await worker.fetch(get("/health", null), env);
    expect(r.status).toBe(200);
    const body = (await r.json()) as { dependencies: Array<{ service: string; status: string }> };
    return Object.fromEntries(body.dependencies.filter((d) => ["sqlite", "sync", "account_data"].includes(d.service)).map((d) => [d.service, d.status]));
  };

  it("/health is TOKEN_NEEDED / NOT_SYNCED until a request with the dev token arrived, then ready", async () => {
    // a digest set no other test uses, so this isolate's memoised fake starts unsynced
    const env = { TOKEN_DIGESTS: JSON.stringify({ [await sha256Hex(TOKEN)]: [VAULT, "ppsyncvault000000000000001"] }) } as Env;
    expect((await worker.fetch(get("/heartbeat", null), env)).status).toBe(200);
    expect(await states(env)).toEqual({ sqlite: "ACTIVE", sync: "TOKEN_NEEDED", account_data: "NOT_SYNCED" });
    expect((await worker.fetch(get(`/v1/vaults/${VAULT}/items`, `${TOKEN}x`), env)).status).toBe(401);
    expect(await states(env)).toEqual({ sqlite: "ACTIVE", sync: "TOKEN_NEEDED", account_data: "NOT_SYNCED" });
    expect((await worker.fetch(get("/v1/vaults"), env)).status).toBe(200);
    expect(await states(env)).toEqual({ sqlite: "ACTIVE", sync: "ACTIVE", account_data: "AVAILABLE" });
  });
});
