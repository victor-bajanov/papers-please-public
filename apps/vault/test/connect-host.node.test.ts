// SPDX-License-Identifier: BUSL-1.1
/**
 * VB-06: the Connect container's host logic (plan C5, C6, C9, C11, C13, N1,
 * N3, N6; run decisions R2, R9, R10, R13), over a scripted `ContainerLike`,
 * plus source tests for `connect-host.ts`, `connect-container.ts` (which
 * imports `cloudflare:workers` and so cannot load here) and `index.ts`.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  API_PORT,
  ConnectHost,
  INACTIVITY_MS,
  inactivityMs,
  INSTANCE_TYPE,
  isReadyHealth,
  MAX_HEALTH_BYTES,
  MAX_ROUNDS,
  NOT_READY_MESSAGE,
  POLL_INTERVAL_MS,
  POLL_LIMIT_MS,
  PRIME_FORWARD_LIMIT_MS,
  type ContainerLike,
  type StartOptions,
} from "../src/connect-host";

const SRC = join(import.meta.dirname, "..", "src");
const HOST_SRC = readFileSync(join(SRC, "connect-host.ts"), "utf8");
const CONTAINER_SRC = readFileSync(join(SRC, "connect-container.ts"), "utf8");
const INDEX_SRC = readFileSync(join(SRC, "index.ts"), "utf8");

const VAULT = "examplevaultid234567abcdef";
const ITEM = "exampleitemid234567abcdefg";
const ENDPOINT = "https://connect.internal";
const IMAGE = "registry.cloudflare.com/0123456789abcdef0123456789abcdef/vault-connect@sha256:" + "a".repeat(64);
/** A planted session secret: it may appear only in the start options. */
const CANARY = "Q0FOQVJZLXNlc3Npb24tdmFsdWUtbmV2ZXItbGVhdmVz";
const ENV = { OP_SESSION: CANARY };
/** A planted string in Connect's `/v1/vaults` answer (body and header): it must never leave the host (R27). */
const PRIME_CANARY = "pp-prime-response-canary-vault-list";
const PRIME_TOKEN = "pp-host-test-token-not-a-secret";

/** The shape of Connect 1.8.4's `/health`, recorded from the image built locally with an unusable credentials file (VB-06 report); the vendor-named dependency is renamed here. */
const UNSYNCED_HEALTH = {
  name: "Connect API",
  version: "1.8.4",
  dependencies: [
    { service: "sqlite", status: "ACTIVE", message: "Connected to /home/opuser/.op/data/.op/data/x.sqlite" },
    { service: "account_data", status: "NOT_SYNCED", message: "Account data is not available because synchronization has not yet started" },
    { service: "sync", status: "UNKNOWN" },
    { service: "vendor", status: "UNINITIALIZED", message: "Make a request with a valid bearer token to initialize" },
  ],
};
/** What Connect 1.8.4 reported with no token request (plan §16 R19, the owner's run): it never syncs on its own. */
const TOKEN_NEEDED_HEALTH = {
  name: "Connect API",
  version: "1.8.4",
  dependencies: [
    { service: "sqlite", status: "ACTIVE", message: "Connected" },
    { service: "account_data", status: "NOT_SYNCED" },
    { service: "sync", status: "TOKEN_NEEDED" },
  ],
};
/** The same body once synced (A7 README finding 1's states). */
const READY_HEALTH = {
  name: "Connect API",
  version: "1.8.4",
  dependencies: [
    { service: "sqlite", status: "ACTIVE", message: "Connected" },
    { service: "account_data", status: "AVAILABLE" },
    { service: "sync", status: "ACTIVE" },
    { service: "vendor", status: "ACTIVE" },
  ],
};

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
const okHeartbeat = () => new Response(".", { status: 200 });
const readyHealth = () => json(READY_HEALTH);
const refused = (): Response => {
  throw new Error("connection refused");
};

/** Every port any scripted container was asked for, across every test (R9: only 8080). */
const ALL_PORTS: number[] = [];

interface Script {
  /**
   * VB-24 (R27): a real cold start. `/health` answers TOKEN_NEEDED / NOT_SYNCED until a forwarded request
   * carrying `Bearer <token>` arrived, then (after `afterPolls` more polls) ready. Overrides `health`.
   */
  syncOnToken?: { token: string; afterPolls?: number };
  /** The answer to a forwarded `GET /v1/vaults` (default: 200 with a body and a header carrying PRIME_CANARY). */
  vaults?: (req: Request) => Response | Promise<Response>;
  running?: boolean;
  images?: Record<string, string> | null;
  heartbeat?: (n: number, req: Request) => Response | Promise<Response>;
  health?: (n: number, req: Request) => Response | Promise<Response>;
  api?: (req: Request) => Response | Promise<Response>;
  /** The first n starts throw (with the session value in the message, as a leak bait). */
  startThrows?: number;
  timeoutRejects?: boolean;
  /** VB-25: the first n setInactivityTimeout calls reject (the later ones succeed). */
  timeoutRejectsFirst?: number;
  /** VB-25: the setInactivityTimeout calls with these 1-based numbers reject. */
  timeoutRejectsAt?: number[];
  /** The first n setInactivityTimeout calls never settle. */
  timeoutHangs?: number;
}

function deferred<T = void>() {
  let resolve!: (v: T) => void;
  const promise = new Promise<T>((r) => {
    resolve = r;
  });
  return { promise, resolve };
}

function scripted(s: Script = {}) {
  const log = {
    ports: [] as number[],
    started: [] as StartOptions[],
    timeouts: [] as number[],
    requests: [] as Request[],
    forwards: [] as Request[],
    heartbeats: 0,
    healths: 0,
    /** Set once a forwarded request carried the sync token (syncOnToken). */
    tokenAt: -1,
    touches: 0,
    /** One shared call-order log: start, timeout, port, heartbeat, health. */
    calls: [] as string[],
  };
  let running = s.running ?? false;
  const container: ContainerLike = {
    get running() {
      log.touches++;
      return running;
    },
    get images() {
      log.touches++;
      return s.images === null ? undefined : (s.images ?? { connect: IMAGE });
    },
    start(options: StartOptions) {
      log.touches++;
      log.calls.push("start");
      log.started.push(structuredClone(options));
      if (log.started.length <= (s.startThrows ?? 0)) throw new Error(`start failed for ${options.env.OP_SESSION} ${options.image}`);
      running = true;
    },
    async setInactivityTimeout(ms: number) {
      log.touches++;
      log.calls.push("timeout");
      log.timeouts.push(ms);
      if (log.timeouts.length <= (s.timeoutHangs ?? 0)) return new Promise<void>(() => undefined);
      if (s.timeoutRejects || log.timeouts.length <= (s.timeoutRejectsFirst ?? 0) || (s.timeoutRejectsAt ?? []).includes(log.timeouts.length)) throw new Error(`timeout refused ${CANARY}`);
    },
    getTcpPort(port: number) {
      log.touches++;
      log.calls.push("port");
      log.ports.push(port);
      ALL_PORTS.push(port);
      return {
        fetch: async (input: Request | string | URL, init?: RequestInit): Promise<Response> => {
          const req = input instanceof Request && init === undefined ? input : new Request(input, init);
          log.requests.push(req);
          const path = new URL(req.url).pathname;
          if (path === "/heartbeat" || path === "/health") log.calls.push(path.slice(1));
          if (path === "/heartbeat") return (s.heartbeat ?? okHeartbeat)(log.heartbeats++, req);
          if (path === "/health") {
            const n = log.healths++;
            if (s.syncOnToken !== undefined) return json(log.tokenAt >= 0 && n - log.tokenAt >= (s.syncOnToken.afterPolls ?? 0) ? READY_HEALTH : TOKEN_NEEDED_HEALTH);
            return (s.health ?? readyHealth)(n, req);
          }
          log.forwards.push(req);
          log.calls.push(`forward ${path}`);
          if (s.syncOnToken !== undefined && log.tokenAt < 0 && req.headers.get("authorization") === `Bearer ${s.syncOnToken.token}`) log.tokenAt = log.healths;
          if (path === "/v1/vaults")
            return (s.vaults ?? (() => new Response(JSON.stringify([{ id: VAULT, name: PRIME_CANARY }]), { status: 200, headers: { "content-type": "application/json", "x-canary": PRIME_CANARY } })))(req);
          return (s.api ?? (() => json({ ok: true })))(req);
        },
      };
    },
  };
  return {
    container,
    log,
    /** The container stops (sleep, crash). */
    stop() {
      running = false;
    },
  };
}

function hostFor(s: Script = {}, env: { OP_SESSION?: string; CONNECT_SLEEP_MS?: string } = ENV) {
  const sc = scripted(s);
  const waits: number[] = [];
  const handed: Promise<unknown>[] = [];
  const host = new ConnectHost({
    container: sc.container,
    env,
    waitUntil: (p) => {
      handed.push(p);
    },
    wait: async (ms) => {
      waits.push(ms);
    },
  });
  return { host, ...sc, waits, handed };
}

const itemsUrl = `${ENDPOINT}/v1/vaults/${VAULT}/items`;
const itemUrl = `${itemsUrl}/${ITEM}`;
const adapterRequest = (url: string, headers: Record<string, string> = {}) =>
  new Request(url, { method: "GET", headers: { authorization: "Bearer tok", accept: "application/json", ...headers }, redirect: "manual" });

async function errorOf(p: Promise<unknown>): Promise<Error> {
  try {
    await p;
  } catch (e) {
    return e as Error;
  }
  throw new Error("expected a rejection");
}

afterEach(() => {
  vi.useRealTimers();
});

describe("constants (C9, R2, R9)", () => {
  it("the port, the inactivity timeout, the instance type and the poll limits are the plan's", () => {
    expect(API_PORT).toBe(8080);
    expect(INACTIVITY_MS).toBe(600_000);
    expect(INSTANCE_TYPE).toBe("basic");
    expect(POLL_INTERVAL_MS).toBe(200);
    expect(POLL_LIMIT_MS).toBe(1000);
    expect(MAX_ROUNDS).toBe(150);
    expect(MAX_HEALTH_BYTES).toBe(64 * 1024);
  });
});

describe("inactivityMs: the CONNECT_SLEEP_MS override (dev only, C9)", () => {
  it("unset is the plan's 600000", () => {
    expect(inactivityMs({})).toBe(600_000);
    expect(inactivityMs({ OP_SESSION: CANARY })).toBe(600_000);
  });

  it("a whole number of milliseconds from 60000 to 600000 is used as given", () => {
    for (const [raw, ms] of [["60000", 60_000], ["120000", 120_000], ["600000", 600_000]] as const) expect(inactivityMs({ CONNECT_SLEEP_MS: raw }), raw).toBe(ms);
  });

  it("anything else falls back to 600000: out of range, not plain digits, or not a string", () => {
    for (const raw of ["59999", "600001", "0", "", " 120000", "120000 ", "+120000", "120000.0", "1.2e5", "0x1d4c0", "0120000", "abc", "Infinity", "NaN"]) expect(inactivityMs({ CONNECT_SLEEP_MS: raw }), JSON.stringify(raw)).toBe(600_000);
    for (const raw of [120_000, null, true, {}]) expect(inactivityMs({ CONNECT_SLEEP_MS: raw as unknown as string }), String(raw)).toBe(600_000);
  });
});

describe("fetch: the C5 allow-list", () => {
  it("a GET for a vault's items or one item is forwarded to port 8080 with host container and the Authorization header intact", async () => {
    const t = hostFor();
    for (const url of [itemsUrl, itemUrl]) {
      const res = await t.host.fetch(adapterRequest(url, { host: "connect.internal" }));
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({ ok: true });
    }
    expect(t.log.forwards.map((r) => r.url)).toEqual([`http://container/v1/vaults/${VAULT}/items`, `http://container/v1/vaults/${VAULT}/items/${ITEM}`]);
    for (const r of t.log.forwards) {
      expect(r.method).toBe("GET");
      expect(r.headers.get("authorization")).toBe("Bearer tok");
      expect(r.headers.get("host")).toBeNull();
      expect(r.redirect).toBe("manual");
    }
    expect(new Set(t.log.ports)).toEqual(new Set([8080]));
  });

  it("only the headers the adapter sets (authorization, accept) are forwarded, and none is added", async () => {
    const t = hostFor();
    await t.host.fetch(
      adapterRequest(itemUrl, {
        host: "connect.internal",
        cookie: "a=b",
        "x-forwarded-for": "203.0.113.9",
        "cf-connecting-ip": "203.0.113.9",
        "content-type": "text/plain",
        "x-op-anything": "1",
        "user-agent": "evil",
      }),
    );
    expect([...t.log.forwards[0]!.headers]).toEqual([
      ["accept", "application/json"],
      ["authorization", "Bearer tok"],
    ]);
    const bare = hostFor();
    await bare.host.fetch(new Request(itemsUrl));
    expect([...bare.log.forwards[0]!.headers]).toEqual([]);
  });

  it("Connect's answer is passed back as is (a 401 for a missing token stays a 401)", async () => {
    const t = hostFor({ api: () => json({ status: 401, message: "Invalid token" }, 401) });
    const res = await t.host.fetch(new Request(itemsUrl));
    expect(res.status).toBe(401);
  });

  it("POST, PUT, DELETE, a path outside the two patterns, an id that is not 26 lower-case characters, and /heartbeat, /health, /metrics, /v1/activity all answer 404 and never start the container", async () => {
    const t = hostFor();
    const refusals: Request[] = [
      ...["POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"].map((method) => new Request(itemUrl, { method })),
      ...[
        "/",
        "/heartbeat",
        "/health",
        "/metrics",
        "/v1/activity",
        // VB-24 (re-pointed): GET /v1/vaults is now the priming request; its refusals are tested below
        `/v1/vaults/${VAULT}`,
        `/v1/vaults/${VAULT}/`,
        `/v1/vaults/${VAULT}/items/`,
        `/v1/vaults/${VAULT}/items/${ITEM}/`,
        `/v1/vaults/${VAULT}/items/${ITEM}/files`,
        `/v1/vaults/${VAULT}/items/${ITEM}/files/${ITEM}/content`,
        `/v1/vaults/${VAULT.toUpperCase()}/items`,
        `/v1/vaults/${VAULT}/items/${ITEM.toUpperCase()}`,
        `/v1/vaults/${VAULT.slice(1)}/items`,
        `/v1/vaults/${VAULT}x/items`,
        `/v1/vaults/${VAULT}/items/${ITEM.slice(1)}`,
        `/v1/vaults/${VAULT}/items/${ITEM}a`,
        `/v1/vaults/${VAULT}/items/${ITEM.slice(0, 25)}-`,
        `/v1/vaults/${VAULT}/items%2F${ITEM}`,
        `/v1/vaults/${VAULT}%2Fitems`,
        `/v1/vaults/${VAULT}/items/${ITEM.slice(0, 24)}%2e`,
        `//v1/vaults/${VAULT}/items`,
        `/v1//vaults/${VAULT}/items`,
        `/v1/vaults/${VAULT}//items`,
        `/v1/vaults/${VAULT}/items//${ITEM}`,
        `/v1/vaults/${VAULT}/items/${ITEM}/../${ITEM}/x`,
        `/v1/vaults/../vaults/${VAULT}/items/..`,
        `/V1/vaults/${VAULT}/items`,
        `/v1/Vaults/${VAULT}/items`,
        `/v1/vaults/${VAULT}/Items`,
        `/v2/vaults/${VAULT}/items`,
        `/x/v1/vaults/${VAULT}/items`,
        `/v1/vaults/${VAULT}/items;x`,
        `/v1/vaults/${VAULT}/items%00`,
      ].map((p) => new Request(`${ENDPOINT}${p}`, { headers: { authorization: "Bearer tok" } })),
    ];
    for (const req of refusals) {
      const res = await t.host.fetch(req);
      expect(res.status, `${req.method} ${req.url}`).toBe(404);
      expect(await res.text()).toBe("");
    }
    expect(t.log.touches).toBe(0);
    expect(t.log.started).toEqual([]);
    expect(t.log.requests).toEqual([]);
    expect(t.handed).toEqual([]);
  });

  it("any query string, an empty one included, or a fragment answers 404 (the adapter sends none) and never touches the container", async () => {
    const t = hostFor();
    for (const suffix of ["?", "?filter=title%20eq%20%22x%22", "?x=1", "?cursor=abc", "#frag", "?#"]) {
      for (const base of [itemsUrl, itemUrl]) {
        const res = await t.host.fetch(new Request(base + suffix));
        expect(res.status, base + suffix).toBe(404);
        expect(await res.text()).toBe("");
      }
    }
    expect(t.log.touches).toBe(0);
  });

  it("a failed start answers 503 with an empty body on fetch", async () => {
    const t = hostFor({ startThrows: 1 });
    const res = await t.host.fetch(adapterRequest(itemsUrl));
    expect(res.status).toBe(503);
    expect(await res.text()).toBe("");
    expect([...res.headers]).toEqual([]);
    expect(t.log.forwards).toEqual([]);
  });

  it("a ready that never comes answers 503 with an empty body, and nothing is forwarded", async () => {
    const t = hostFor({ heartbeat: refused });
    const res = await t.host.fetch(adapterRequest(itemsUrl));
    expect(res.status).toBe(503);
    expect(await res.text()).toBe("");
    expect(t.log.forwards).toEqual([]);
  });

  it("a forward that throws answers 503 with an empty body", async () => {
    const t = hostFor({
      api: () => {
        throw new Error(`socket closed ${CANARY} http://container/x`);
      },
    });
    const res = await t.host.fetch(adapterRequest(itemsUrl));
    expect(res.status).toBe(503);
    expect(await res.text()).toBe("");
  });
});

describe("ready: start (C6, C9, C11, R2)", () => {
  it("ready starts a stopped container once with exactly the image, basic, internet on, OP_SESSION and OP_LOG_LEVEL", async () => {
    const t = hostFor();
    expect(await t.host.ready()).toBe("cold");
    expect(t.log.started).toEqual([{ image: IMAGE, instance: "basic", enableInternet: true, env: { OP_SESSION: CANARY, OP_LOG_LEVEL: "warn" } }]);
    expect(await t.host.ready()).toBe("warm");
    expect(t.log.started).toHaveLength(1);
  });

  it("ready sets the inactivity timeout to 600000", async () => {
    const t = hostFor();
    await t.host.ready();
    expect(t.log.timeouts).toEqual([600_000]);
  });

  it("ready uses CONNECT_SLEEP_MS when set (dev's 120000), and only for the timeout: the start options are unchanged", async () => {
    const t = hostFor({}, { ...ENV, CONNECT_SLEEP_MS: "120000" });
    expect(await t.host.ready()).toBe("cold");
    expect(t.log.timeouts).toEqual([120_000]);
    expect(t.log.started).toEqual([{ image: IMAGE, instance: "basic", enableInternet: true, env: { OP_SESSION: CANARY, OP_LOG_LEVEL: "warn" } }]);
  });

  it("a fresh host over a running, synced container sets the timeout once, asks /health once with no token, and answers warm", async () => {
    // VB-25: a Durable Object that hibernated (or was evicted) comes back as a fresh host over a container still running
    const t = hostFor({ running: true }, { ...ENV, CONNECT_SLEEP_MS: "120000" });
    expect(await t.host.ready()).toBe("warm");
    expect(t.log.started).toEqual([]);
    expect(t.log.timeouts).toEqual([120_000]);
    expect(t.log.calls).toEqual(["timeout", "port", "health"]);
    expect(t.log.heartbeats).toBe(0);
    expect(t.log.healths).toBe(1);
    expect(t.log.forwards).toEqual([]);
    for (const r of t.log.requests) expect(r.headers.get("authorization")).toBeNull();
    // adoption is not a start: nothing handed to waitUntil
    expect(t.handed).toEqual([]);
    // from then on an in-memory warm: no request, and the timeout is not set again (R15)
    const before = t.log.calls.length;
    for (let i = 0; i < 3; i++) expect(await t.host.ready()).toBe("warm");
    expect(t.log.calls).toHaveLength(before);
  });

  it("no OP_SESSION rejects and nothing is started", async () => {
    for (const env of [{}, { OP_SESSION: "" }]) {
      const t = hostFor({}, env);
      const e = await errorOf(t.host.ready());
      expect(e.message).toBe(NOT_READY_MESSAGE);
      expect(t.log.started).toEqual([]);
      expect(t.log.requests).toEqual([]);
    }
  });

  it("no image rejects and nothing is started", async () => {
    for (const images of [null, {}, { connect: "" }, { other: IMAGE }]) {
      const t = hostFor({ images });
      expect((await errorOf(t.host.ready())).message).toBe(NOT_READY_MESSAGE);
      expect(t.log.started).toEqual([]);
    }
  });

  it("no container at all rejects", async () => {
    const host = new ConnectHost({ container: undefined, env: ENV, waitUntil: () => undefined, wait: async () => undefined });
    expect((await errorOf(host.ready())).message).toBe(NOT_READY_MESSAGE);
    expect((await host.fetch(new Request(itemsUrl))).status).toBe(503);
  });

  it("a start that throws rejects with the fixed error, and a later call starts again", async () => {
    const t = hostFor({ startThrows: 1 });
    const e = await errorOf(t.host.ready());
    expect(e.message).toBe(NOT_READY_MESSAGE);
    expect(await t.host.ready()).toBe("cold");
    expect(t.log.started).toHaveLength(2);
  });

  it("a timeout that cannot be set rejects (the start is not trusted to sleep)", async () => {
    const t = hostFor({ timeoutRejects: true });
    expect((await errorOf(t.host.ready())).message).toBe(NOT_READY_MESSAGE);
    expect(t.log.requests).toEqual([]);
  });
});

describe("ready: readiness polling (C6)", () => {
  it("ready waits for heartbeat and then for a health body with sqlite, sync and account_data in their ready states", async () => {
    const t = hostFor({
      heartbeat: (n) => (n < 2 ? refused() : n < 3 ? new Response("", { status: 503 }) : okHeartbeat()),
      health: (n) => (n < 2 ? json(UNSYNCED_HEALTH) : readyHealth()),
    });
    expect(await t.host.ready()).toBe("cold");
    expect(t.log.heartbeats).toBe(4);
    expect(t.log.healths).toBe(3);
    // heartbeat only until it answers 200, then health only
    const paths = t.log.requests.map((r) => new URL(r.url).pathname);
    expect(paths).toEqual(["/heartbeat", "/heartbeat", "/heartbeat", "/heartbeat", "/health", "/health", "/health"]);
    for (const r of t.log.requests) {
      expect(r.url.startsWith("http://container/")).toBe(true);
      expect(r.method).toBe("GET");
      expect(r.redirect).toBe("manual");
      expect([...r.headers]).toEqual([]);
    }
    // 200 ms between rounds: heartbeat ok and the first health share round 4, so six rounds, five pauses
    expect(t.waits).toEqual(Array(5).fill(200));
  });

  it("a health body that is not JSON, or lacks a dependency, is not ready", async () => {
    const bodies = ["not json", JSON.stringify({ name: "x", dependencies: READY_HEALTH.dependencies.filter((d) => d.service !== "sync") })];
    const t = hostFor({ health: (n) => (n < bodies.length ? new Response(bodies[n]) : readyHealth()) });
    expect(await t.host.ready()).toBe("cold");
    expect(t.log.healths).toBe(3);
  });

  it("isReadyHealth accepts the synced shape in any order, with other services and consistent repeats", () => {
    expect(isReadyHealth(JSON.stringify(READY_HEALTH))).toBe(true);
    expect(isReadyHealth(JSON.stringify({ dependencies: [...READY_HEALTH.dependencies].reverse() }))).toBe(true);
    expect(isReadyHealth(JSON.stringify({ dependencies: [...READY_HEALTH.dependencies, { service: "sync", status: "ACTIVE" }] }))).toBe(true);
    expect(isReadyHealth(JSON.stringify({ dependencies: [...READY_HEALTH.dependencies, 7, null, "x", { service: "other" }] }))).toBe(true);
  });

  it("isReadyHealth refuses every other shape", () => {
    const deps = READY_HEALTH.dependencies;
    const without = (svc: string) => deps.filter((d) => d.service !== svc);
    const withState = (svc: string, status: unknown) => deps.map((d) => (d.service === svc ? { ...d, status } : d));
    const bad: string[] = [
      "",
      "not json",
      "{",
      "null",
      "42",
      '"ready"',
      "[]",
      JSON.stringify([READY_HEALTH]),
      "{}",
      JSON.stringify({ dependencies: null }),
      JSON.stringify({ dependencies: {} }),
      JSON.stringify({ dependencies: Object.fromEntries(deps.map((d) => [d.service, d])) }),
      JSON.stringify({ dependencies: [] }),
      JSON.stringify(UNSYNCED_HEALTH),
      JSON.stringify({ dependencies: without("sqlite") }),
      JSON.stringify({ dependencies: without("sync") }),
      JSON.stringify({ dependencies: without("account_data") }),
      JSON.stringify({ dependencies: withState("sqlite", "AVAILABLE") }),
      JSON.stringify({ dependencies: withState("sync", "UNKNOWN") }),
      JSON.stringify({ dependencies: withState("sync", "active") }),
      JSON.stringify({ dependencies: withState("account_data", "ACTIVE") }),
      JSON.stringify({ dependencies: withState("account_data", "NOT_SYNCED") }),
      JSON.stringify({ dependencies: withState("account_data", undefined) }),
      JSON.stringify({ dependencies: withState("sqlite", true) }),
      JSON.stringify({ dependencies: withState("sync", ["ACTIVE"]) }),
      JSON.stringify({ dependencies: [...deps, { service: "sync", status: "UNKNOWN" }] }),
      JSON.stringify({ dependencies: [{ service: "sync", status: "UNKNOWN" }, ...deps] }),
      JSON.stringify({ dependencies: deps.map((d) => ({ ...d, service: d.service.toUpperCase() })) }),
      JSON.stringify({ dependencies: deps.map((d) => ({ name: d.service, status: d.status })) }),
    ];
    for (const b of bad) expect(isReadyHealth(b), b).toBe(false);
  });

  it("a health answer that is not 200 is not ready, whatever its body", async () => {
    const t = hostFor({ health: (n) => (n < 2 ? json(READY_HEALTH, n === 0 ? 503 : 204) : readyHealth()) });
    expect(await t.host.ready()).toBe("cold");
    expect(t.log.healths).toBe(3);
  });

  it("a health body over 64 KiB, or announced as larger, or not UTF-8, is not ready; one of exactly 64 KiB is read", async () => {
    const base = JSON.stringify(READY_HEALTH);
    const padded = (n: number) => base + " ".repeat(n - base.length);
    // a ready body whose only fault is one byte inside a string value: a lenient decode would read it as U+FFFD and accept it
    const marked = new TextEncoder().encode(JSON.stringify({ ...READY_HEALTH, name: "Connect@API" }));
    const invalidUtf8 = marked.map((b) => (b === 0x40 ? 0xff : b));
    expect(isReadyHealth(new TextDecoder().decode(invalidUtf8))).toBe(true);
    const answers: (() => Response)[] = [
      () => new Response(padded(MAX_HEALTH_BYTES + 1)),
      () => new Response(base, { headers: { "content-length": String(MAX_HEALTH_BYTES + 1) } }),
      () => new Response(invalidUtf8),
      () => new Response(padded(MAX_HEALTH_BYTES)),
    ];
    const t = hostFor({ health: (n) => answers[n]!() });
    expect(await t.host.ready()).toBe("cold");
    expect(t.log.healths).toBe(4);
  });

  it("each poll is cut off after 1 s, and the next round goes on", async () => {
    vi.useFakeTimers();
    const signals: AbortSignal[] = [];
    const t = hostFor({
      heartbeat: (n, req) => {
        signals.push(req.signal);
        return n === 0 ? new Promise<Response>(() => undefined) : okHeartbeat();
      },
      health: (n, req) => {
        signals.push(req.signal);
        return n === 0 ? new Promise<Response>(() => undefined) : readyHealth();
      },
    });
    const p = t.host.ready();
    await vi.advanceTimersByTimeAsync(POLL_LIMIT_MS - 1);
    expect(t.log.heartbeats).toBe(1);
    expect(signals[0]!.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(signals[0]!.aborted).toBe(true);
    expect(t.log.heartbeats).toBe(2);
    expect(t.log.healths).toBe(1);
    await vi.advanceTimersByTimeAsync(POLL_LIMIT_MS);
    expect(await p).toBe("cold");
    expect(t.log.healths).toBe(2);
    expect(signals[2]!.aborted).toBe(true);
  });

  it("after 150 rounds without readiness ready rejects with the fixed error, and the container is left running", async () => {
    const t = hostFor({ heartbeat: refused });
    const e = await errorOf(t.host.ready());
    expect(e.message).toBe(NOT_READY_MESSAGE);
    expect(t.log.heartbeats).toBe(MAX_ROUNDS);
    expect(t.waits).toEqual(Array(MAX_ROUNDS - 1).fill(POLL_INTERVAL_MS));
    expect(t.log.started).toHaveLength(1);
    expect(t.container.running).toBe(true);
  });

  it("the 150 rounds are shared by the heartbeat and the health polls", async () => {
    const t = hostFor({ heartbeat: (n) => (n < 10 ? refused() : okHeartbeat()), health: () => json(UNSYNCED_HEALTH) });
    await errorOf(t.host.ready());
    expect(t.log.heartbeats).toBe(11);
    expect(t.log.healths).toBe(MAX_ROUNDS - 10);
  });

  it("a timed-out start clears the shared promise: a later call polls again without a second start", async () => {
    let healthy = false;
    const t = hostFor({ health: () => (healthy ? readyHealth() : json(UNSYNCED_HEALTH)) });
    await errorOf(t.host.ready());
    healthy = true;
    expect(await t.host.ready()).toBe("cold");
    expect(t.log.started).toHaveLength(1);
    expect(t.log.timeouts).toEqual([600_000, 600_000]);
  });
});

describe("ready: shared start, warm and cold (C6)", () => {
  it("ten concurrent calls start the container once", async () => {
    const gate = deferred();
    const t = hostFor({
      health: async () => {
        await gate.promise;
        return readyHealth();
      },
    });
    const calls = Array.from({ length: 10 }, () => t.host.ready());
    await Promise.resolve();
    gate.resolve();
    expect(await Promise.all(calls)).toEqual(Array(10).fill("cold"));
    expect(t.log.started).toHaveLength(1);
    expect(t.log.heartbeats).toBe(1);
    expect(t.log.healths).toBe(1);
    expect(t.handed).toHaveLength(1);
  });

  it("a running, ready container answers warm without polling", async () => {
    const t = hostFor();
    await t.host.ready();
    const before = { requests: t.log.requests.length, ports: t.log.ports.length, timeouts: t.log.timeouts.length };
    for (let i = 0; i < 5; i++) expect(await t.host.ready()).toBe("warm");
    expect({ requests: t.log.requests.length, ports: t.log.ports.length, timeouts: t.log.timeouts.length }).toEqual(before);
    expect(t.handed).toHaveLength(1);
  });

  it("a warm fetch forwards without polling", async () => {
    const t = hostFor();
    await t.host.ready();
    const polls = t.log.heartbeats + t.log.healths;
    await t.host.fetch(adapterRequest(itemUrl));
    expect(t.log.heartbeats + t.log.healths).toBe(polls);
    expect(t.log.forwards).toHaveLength(1);
  });

  it("a container that stopped clears the ready flag: the next call starts it again and is cold", async () => {
    const t = hostFor();
    await t.host.ready();
    t.stop();
    expect(await t.host.ready()).toBe("cold");
    expect(t.log.started).toHaveLength(2);
    expect(await t.host.ready()).toBe("warm");
  });

  it("the start is handed to waitUntil once per start, and the handed promise never rejects", async () => {
    const t = hostFor({ startThrows: 1 });
    await errorOf(t.host.ready());
    expect(t.handed).toHaveLength(1);
    await expect(t.handed[0]).resolves.toBeUndefined();
    await t.host.ready();
    expect(t.handed).toHaveLength(2);
    await expect(t.handed[1]).resolves.toBeUndefined();
    await t.host.ready();
    expect(t.handed).toHaveLength(2);
  });

  it("a caller abandoning ready does not cancel or restart the start, which finishes under waitUntil", async () => {
    const gate = deferred();
    const t = hostFor({
      health: async () => {
        await gate.promise;
        return readyHealth();
      },
    });
    // the port gives up at its limit and drops this promise
    void t.host.ready().catch(() => undefined);
    await Promise.resolve();
    // a second caller during the start joins it
    const joined = t.host.ready();
    expect(t.log.started).toHaveLength(1);
    gate.resolve();
    await t.handed[0];
    expect(await joined).toBe("cold");
    expect(await t.host.ready()).toBe("warm");
    expect(t.log.started).toHaveLength(1);
    expect(t.handed).toHaveLength(1);
  });
});

describe("fix round 1 (VB-06 security review)", () => {
  it("a container that exits mid-poll is not polled further: ready rejects at once and the next call starts it again", async () => {
    let stop = () => undefined as void;
    const t = hostFor({
      heartbeat: (n) => {
        if (n === 3) stop();
        return n < 4 ? refused() : okHeartbeat();
      },
    });
    stop = t.stop;
    const e = await errorOf(t.host.ready());
    expect(e.message).toBe(NOT_READY_MESSAGE);
    expect(t.log.heartbeats).toBe(4);
    expect(t.log.started).toHaveLength(1);
    expect(await t.host.ready()).toBe("cold");
    expect(t.log.started).toHaveLength(2);
  });

  it("a setInactivityTimeout that never settles is cut off after 1 s with the fixed error, and the shared start clears", async () => {
    vi.useFakeTimers();
    const t = hostFor({ timeoutHangs: 1 });
    const first = errorOf(t.host.ready());
    await vi.advanceTimersByTimeAsync(POLL_LIMIT_MS - 1);
    expect(t.handed).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(1);
    const e = await first;
    expect(e.message).toBe(NOT_READY_MESSAGE);
    expect(e.message.includes(CANARY)).toBe(false);
    expect(t.log.requests).toEqual([]);
    const second = t.host.ready();
    await vi.advanceTimersByTimeAsync(0);
    expect(await second).toBe("cold");
    expect(t.log.timeouts).toEqual([600_000, 600_000]);
    expect(t.handed).toHaveLength(2);
  });

  it("a failed restart after a ready run never answers a stale warm (N5)", async () => {
    let healthy = true;
    const t = hostFor({ health: () => (healthy ? readyHealth() : json(UNSYNCED_HEALTH)) });
    expect(await t.host.ready()).toBe("cold");
    t.stop();
    healthy = false;
    expect((await errorOf(t.host.ready())).message).toBe(NOT_READY_MESSAGE);
    expect(t.log.started).toHaveLength(2);
    healthy = true;
    expect(await t.host.ready()).toBe("cold");
    expect(await t.host.ready()).toBe("warm");
  });

  it("the forwarded request carries the caller's signal: an abort by the caller reaches the forward", async () => {
    const t = hostFor();
    const controller = new AbortController();
    await t.host.fetch(new Request(itemsUrl, { signal: controller.signal }));
    const forwarded = t.log.forwards[0]!;
    expect(forwarded.signal.aborted).toBe(false);
    controller.abort();
    expect(forwarded.signal.aborted).toBe(true);
  });

  it("a heartbeat is ready only on exactly 200: a 204 or a 202 is not", async () => {
    const t = hostFor({
      heartbeat: (n) => (n === 0 ? new Response(null, { status: 204 }) : n === 1 ? new Response(".", { status: 202 }) : okHeartbeat()),
    });
    expect(await t.host.ready()).toBe("cold");
    expect(t.log.heartbeats).toBe(3);
  });

  it("a start runs start, then the timeout, then the port and the polls, in that order", async () => {
    const t = hostFor();
    await t.host.ready();
    expect(t.log.calls).toEqual(["start", "timeout", "port", "heartbeat", "health"]);
  });
});

describe("no secret leaves the start options (N6, C13)", () => {
  it("the planted session value is in no response, thrown message or recorded request, only in the start options", async () => {
    const seen: string[] = [];
    const record = async (x: unknown) => {
      if (x instanceof Response) {
        seen.push(String(x.status), JSON.stringify([...x.headers]), await x.text());
      } else if (x instanceof Error) {
        seen.push(x.message, String(x.stack), JSON.stringify(Object.entries(x)), String((x as { cause?: unknown }).cause));
      } else {
        seen.push(String(x));
      }
    };
    const cases: Script[] = [
      { startThrows: 1 },
      { timeoutRejects: true },
      { heartbeat: refused },
      { health: () => json(UNSYNCED_HEALTH) },
      {
        api: () => {
          throw new Error(CANARY);
        },
      },
      {},
    ];
    const allRequests: Request[] = [];
    for (const s of cases) {
      const t = hostFor(s);
      await t.host.ready().then(record, record);
      await record(await t.host.fetch(adapterRequest(itemUrl)));
      await record(await t.host.fetch(new Request(`${ENDPOINT}/v1/activity`)));
      for (const p of t.handed) await p.then(record, record);
      allRequests.push(...t.log.requests);
      for (const st of t.log.started) expect(st.env.OP_SESSION).toBe(CANARY);
    }
    for (const r of allRequests) seen.push(r.url, JSON.stringify([...r.headers]));
    const text = seen.join("\n");
    expect(text).not.toContain(CANARY);
    expect(text).not.toContain(IMAGE);
  });

  it("the fixed error carries no value: no URL, no image, no session", () => {
    expect(NOT_READY_MESSAGE).not.toMatch(/:\/\/|sha256|registry|session/i);
    expect(NOT_READY_MESSAGE.length).toBeLessThan(40);
  });
});

// ---------------------------------------------------------------------------
// VB-24 (R27): the priming request, `GET /v1/vaults`, the one new allow-listed request.

const vaultsUrl = `${ENDPOINT}/v1/vaults`;
const primeRequest = (headers: Record<string, string> = {}, url = vaultsUrl) =>
  new Request(url, { method: "GET", headers: { authorization: `Bearer ${PRIME_TOKEN}`, accept: "application/json", ...headers }, redirect: "manual" });

/** Every text form of a response: status, headers, body. */
async function shown(res: Response): Promise<string> {
  return `${res.status} ${JSON.stringify([...res.headers])} ${await res.text()}`;
}

describe("fetch: the priming request (VB-24, R27)", () => {
  it("the allow-list admits GET /v1/vaults with no query and nothing else new", async () => {
    const t = hostFor();
    const refusals: Request[] = [
      ...["POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"].map((method) => new Request(vaultsUrl, { method, headers: { authorization: `Bearer ${PRIME_TOKEN}` } })),
      ...[
        "/v1/vaults?",
        "/v1/vaults?x=1",
        "/v1/vaults?filter=name%20eq%20%22x%22",
        "/v1/vaults#frag",
        "/v1/vaults?#",
        "/v1/vaults/",
        "/v1/vaults/x",
        `/v1/vaults/${VAULT}`,
        "/v1/vaults/.json",
        "/v1/vaults.json",
        "/v1/vaults;x",
        "/v1/vaults%00",
        "/v1/vaults%2F",
        "/v1/vaults%2f",
        "/v1/%76aults",
        "/v1%2Fvaults",
        "/%761/vaults",
        "/V1/vaults",
        "/v1/Vaults",
        "/v1/VAULTS",
        "//v1/vaults",
        "/v1//vaults",
        "/v1/vaults//",
        "/x/v1/vaults",
        "/v2/vaults",
        "/v1",
        "/v1/",
        "/vaults",
      ].map((p) => new Request(`${ENDPOINT}${p}`, { headers: { authorization: `Bearer ${PRIME_TOKEN}` } })),
    ];
    for (const req of refusals) {
      const res = await t.host.fetch(req);
      expect(res.status, `${req.method} ${req.url}`).toBe(404);
      expect(await res.text()).toBe("");
    }
    expect(t.log.touches).toBe(0);
    expect(t.log.started).toEqual([]);
    expect(t.log.requests).toEqual([]);
    expect(t.handed).toEqual([]);
    // and the one that is admitted
    const ok = await t.host.fetch(primeRequest());
    expect(ok.status).toBe(200);
    expect(t.log.forwards.map((r) => r.url)).toEqual(["http://container/v1/vaults"]);
  });

  it("a Connect that syncs only after a token request becomes ready through the priming request (ready alone never does)", async () => {
    // ready alone: Connect reports TOKEN_NEEDED for all 150 rounds
    const alone = hostFor({ syncOnToken: { token: PRIME_TOKEN } });
    expect((await errorOf(alone.host.ready())).message).toBe(NOT_READY_MESSAGE);
    expect(alone.log.forwards).toEqual([]);

    // ready plus one priming request: up, then the token, then synced
    const gate = deferred();
    const t = hostFor({
      syncOnToken: { token: PRIME_TOKEN, afterPolls: 2 },
      heartbeat: async () => {
        await gate.promise;
        return okHeartbeat();
      },
    });
    const ready = t.host.ready();
    const primed = t.host.fetch(primeRequest());
    await new Promise((r) => setTimeout(r, 5));
    // the priming request waits for up: nothing is forwarded before the heartbeat answered
    expect(t.log.forwards).toEqual([]);
    gate.resolve();
    expect((await primed).status).toBe(200);
    expect(await ready).toBe("cold");
    expect(t.log.calls.indexOf("forward /v1/vaults")).toBeGreaterThan(t.log.calls.indexOf("heartbeat"));
    expect(t.log.started).toHaveLength(1);
    // the item paths still wait for the sync, and once synced go straight through
    expect((await t.host.fetch(adapterRequest(itemUrl))).status).toBe(200);
  });

  it("the priming request is never sent before up: a start that fails, or a heartbeat that never comes, answers 503 and forwards nothing", async () => {
    for (const s of [{ startThrows: 1 }, { heartbeat: refused }, { timeoutRejects: true }] as Script[]) {
      const t = hostFor(s);
      const res = await t.host.fetch(primeRequest());
      expect(res.status, JSON.stringify(Object.keys(s))).toBe(503);
      expect(await res.text()).toBe("");
      expect([...res.headers]).toEqual([]);
      expect(t.log.forwards).toEqual([]);
    }
    // no container, no session secret, no image: 503 and nothing started
    const none = new ConnectHost({ container: undefined, env: ENV, waitUntil: () => undefined, wait: async () => undefined });
    expect((await none.fetch(primeRequest())).status).toBe(503);
    const noSession = hostFor({}, {});
    expect((await noSession.host.fetch(primeRequest())).status).toBe(503);
    expect(noSession.log.started).toEqual([]);
    expect(noSession.log.forwards).toEqual([]);
  });

  it("a priming request alone starts the container once, with the same start options, and concurrent ready() callers share that start", async () => {
    const gate = deferred();
    const t = hostFor({
      health: async () => {
        await gate.promise;
        return readyHealth();
      },
    });
    const primed = t.host.fetch(primeRequest());
    const readies = Array.from({ length: 5 }, () => t.host.ready());
    const second = t.host.fetch(primeRequest());
    expect((await primed).status).toBe(200);
    expect((await second).status).toBe(200);
    gate.resolve();
    expect(await Promise.all(readies)).toEqual(Array(5).fill("cold"));
    expect(t.log.started).toEqual([{ image: IMAGE, instance: "basic", enableInternet: true, env: { OP_SESSION: CANARY, OP_LOG_LEVEL: "warn" } }]);
    expect(t.log.timeouts).toEqual([600_000]);
    expect(t.log.heartbeats).toBe(1);
    expect(t.handed).toHaveLength(1);
    expect(t.log.calls.slice(0, 4)).toEqual(["start", "timeout", "port", "heartbeat"]);
    expect(new Set(t.log.ports)).toEqual(new Set([8080]));
    // a priming request alone, with no ready() caller at all: the same start, handed to waitUntil
    const solo = hostFor();
    expect((await solo.host.fetch(primeRequest())).status).toBe(200);
    expect(solo.log.started).toEqual([{ image: IMAGE, instance: "basic", enableInternet: true, env: { OP_SESSION: CANARY, OP_LOG_LEVEL: "warn" } }]);
    expect(solo.log.timeouts).toEqual([600_000]);
    expect(solo.handed).toHaveLength(1);
    await solo.handed[0];
    expect(await solo.host.ready()).toBe("warm");
  });

  it("the priming response's body and headers never leave the Durable Object: the status only, and a canary in Connect's answer appears nowhere", async () => {
    const seen: string[] = [];
    const statuses: Array<[Script["vaults"], number]> = [
      [undefined, 200],
      [() => new Response(PRIME_CANARY, { status: 401, headers: { "x-canary": PRIME_CANARY, "www-authenticate": PRIME_CANARY } }), 401],
      [() => new Response(PRIME_CANARY, { status: 403, headers: { "x-canary": PRIME_CANARY } }), 403],
      [() => new Response(null, { status: 204, headers: { "x-canary": PRIME_CANARY } }), 204],
      [() => new Response(PRIME_CANARY, { status: 500, headers: { "set-cookie": `c=${PRIME_CANARY}` } }), 500],
      [() => new Response(PRIME_CANARY, { status: 302, headers: { location: `https://evil.example/${PRIME_CANARY}` } }), 302],
      [
        () => {
          throw new Error(`socket closed ${PRIME_CANARY} ${CANARY}`);
        },
        503,
      ],
      [() => Promise.reject(new Error(PRIME_CANARY)), 503],
      [() => ({ status: 1000, headers: new Headers(), body: null }) as unknown as Response, 503],
      [() => ({ status: "200", headers: new Headers(), body: null }) as unknown as Response, 503],
      [() => ({ status: 99, headers: new Headers(), body: null }) as unknown as Response, 503],
      [() => null as unknown as Response, 503],
    ];
    for (const [vaults, status] of statuses) {
      let pulled = false;
      const t = hostFor({
        vaults:
          vaults ??
          (() =>
            new Response(
              new ReadableStream({
                pull(c) {
                  pulled = true;
                  c.enqueue(new TextEncoder().encode(PRIME_CANARY));
                  c.close();
                },
              }, { highWaterMark: 0 }),
              { status: 200, headers: { "x-canary": PRIME_CANARY } },
            )),
      });
      const res = await t.host.fetch(primeRequest());
      expect(res.status).toBe(status);
      expect([...res.headers]).toEqual([]);
      expect(await res.text()).toBe("");
      seen.push(await shown(res));
      if (vaults === undefined) expect(pulled).toBe(false);
      for (const p of t.handed) await p.then((v) => seen.push(String(v)), (e: unknown) => seen.push(String(e)));
    }
    expect(seen.join("\n")).not.toContain(PRIME_CANARY);
    expect(seen.join("\n")).not.toContain(CANARY);
  });

  it("a warm ready sends Connect no priming request: the host answers 204 and forwards nothing", async () => {
    const t = hostFor();
    expect(await t.host.ready()).toBe("cold");
    const before = { requests: t.log.requests.length, ports: t.log.ports.length, started: t.log.started.length };
    for (let i = 0; i < 3; i++) {
      const res = await t.host.fetch(primeRequest());
      expect(res.status).toBe(204);
      expect(await res.text()).toBe("");
      expect([...res.headers]).toEqual([]);
    }
    expect({ requests: t.log.requests.length, ports: t.log.ports.length, started: t.log.started.length }).toEqual(before);
    expect(t.log.forwards).toEqual([]);
  });

  it("after the container stopped, a priming request starts it again and is forwarded (no stale 204)", async () => {
    const t = hostFor();
    await t.host.ready();
    t.stop();
    const res = await t.host.fetch(primeRequest());
    expect(res.status).toBe(200);
    expect(t.log.started).toHaveLength(2);
    expect(t.log.forwards.map((r) => new URL(r.url).pathname)).toEqual(["/v1/vaults"]);
  });

  it("the host forwards only accept and authorization for the priming request, to port 8080, as a bodyless GET that follows no redirect", async () => {
    const t = hostFor();
    await t.host.fetch(
      primeRequest({ host: "connect.internal", cookie: "a=b", "x-forwarded-for": "203.0.113.9", "cf-connecting-ip": "203.0.113.9", "user-agent": "evil", "content-type": "text/plain" }),
    );
    const f = t.log.forwards[0]!;
    expect(f.url).toBe("http://container/v1/vaults");
    expect(f.method).toBe("GET");
    expect(f.redirect).toBe("manual");
    expect(f.body).toBeNull();
    expect([...f.headers]).toEqual([
      ["accept", "application/json"],
      ["authorization", `Bearer ${PRIME_TOKEN}`],
    ]);
    const bare = hostFor();
    await bare.host.fetch(new Request(vaultsUrl));
    expect([...bare.log.forwards[0]!.headers]).toEqual([]);
    expect(new Set([...t.log.ports, ...bare.log.ports])).toEqual(new Set([8080]));
  });

  it("each priming request is forwarded once: no retry inside the host", async () => {
    const t = hostFor({ vaults: () => new Response(null, { status: 503 }) });
    expect((await t.host.fetch(primeRequest())).status).toBe(503);
    expect(t.log.forwards).toHaveLength(1);
  });
});

// ---------------------------------------------------------------------------
// VB-24 fix round 1 (security review S1, S2, N1, N2).

describe("fix round 1 (VB-24 security review)", () => {
  it("S1: an item path is never forwarded while Connect is only up: it waits for the sync the prime started", async () => {
    const t = hostFor({ syncOnToken: { token: PRIME_TOKEN, afterPolls: 3 } });
    const [item, primed] = await Promise.all([t.host.fetch(adapterRequest(itemUrl)), t.host.fetch(primeRequest())]);
    expect(primed.status).toBe(200);
    expect(item.status).toBe(200);
    const itemForward = t.log.calls.indexOf(`forward /v1/vaults/${VAULT}/items/${ITEM}`);
    expect(itemForward).toBeGreaterThan(-1);
    expect(itemForward).toBeGreaterThan(t.log.calls.lastIndexOf("health"));
    expect(t.log.calls.slice(0, itemForward).filter((c) => c === "health").length).toBeGreaterThanOrEqual(4);
    // with no priming request Connect never syncs: the item fetch is 503 and nothing is forwarded
    const alone = hostFor({ syncOnToken: { token: PRIME_TOKEN, afterPolls: 3 } });
    const res = await alone.host.fetch(adapterRequest(itemUrl));
    expect(res.status).toBe(503);
    expect(alone.log.forwards).toEqual([]);
  });

  it("S2: a priming forward that never answers is cut off at PRIME_FORWARD_LIMIT_MS with an empty 503, and the forwarded request is aborted", async () => {
    expect(PRIME_FORWARD_LIMIT_MS).toBe(4000);
    vi.useFakeTimers();
    const t = hostFor({ vaults: () => new Promise<Response>(() => undefined) });
    let answered: Response | undefined;
    void t.host.fetch(primeRequest()).then((r) => (answered = r));
    await vi.advanceTimersByTimeAsync(10);
    expect(t.log.forwards).toHaveLength(1);
    const forwarded = t.log.forwards[0]!;
    await vi.advanceTimersByTimeAsync(PRIME_FORWARD_LIMIT_MS - 20);
    expect(answered).toBeUndefined();
    expect(forwarded.signal.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(20);
    expect(answered?.status).toBe(503);
    expect(await answered!.text()).toBe("");
    expect([...answered!.headers]).toEqual([]);
    expect(forwarded.signal.aborted).toBe(true);
  });

  it("S2: the caller's abort reaches the priming forward, and no timer is left after an answer inside the limit", async () => {
    vi.useFakeTimers();
    const t = hostFor({ vaults: () => new Promise<Response>(() => undefined) });
    const controller = new AbortController();
    const p = t.host.fetch(new Request(vaultsUrl, { headers: { authorization: `Bearer ${PRIME_TOKEN}` }, signal: controller.signal }));
    await vi.advanceTimersByTimeAsync(10);
    const forwarded = t.log.forwards[0]!;
    expect(forwarded.signal.aborted).toBe(false);
    controller.abort();
    expect(forwarded.signal.aborted).toBe(true);
    await vi.advanceTimersByTimeAsync(PRIME_FORWARD_LIMIT_MS);
    expect((await p).status).toBe(503);
    // an answer inside the limit clears the limit timer
    const ok = hostFor();
    const q = ok.host.fetch(primeRequest());
    await vi.advanceTimersByTimeAsync(10);
    expect((await q).status).toBe(200);
    await ok.handed[0];
    expect(vi.getTimerCount()).toBe(0);
  });

  it("N2: once a priming forward of a start answered 200, later priming requests of that start are 204 and reach nothing, even before the sync is seen", async () => {
    const t = hostFor({ syncOnToken: { token: PRIME_TOKEN, afterPolls: 1000 } });
    expect((await t.host.fetch(primeRequest())).status).toBe(200);
    const [a, b] = await Promise.all([t.host.fetch(primeRequest()), t.host.fetch(primeRequest())]);
    expect([a.status, b.status]).toEqual([204, 204]);
    expect((await t.host.fetch(primeRequest())).status).toBe(204);
    expect(t.log.forwards.map((r) => new URL(r.url).pathname)).toEqual(["/v1/vaults"]);
  });

  it("N2: a 500 does not latch (two forwards, then none after the 200); a 401 does not latch either", async () => {
    let n = 0;
    const t = hostFor({ health: () => json(TOKEN_NEEDED_HEALTH), vaults: () => new Response(null, { status: n++ === 0 ? 500 : 200 }) });
    expect((await t.host.fetch(primeRequest())).status).toBe(500);
    expect((await t.host.fetch(primeRequest())).status).toBe(200);
    expect((await t.host.fetch(primeRequest())).status).toBe(204);
    expect(t.log.forwards).toHaveLength(2);
    const u = hostFor({ health: () => json(TOKEN_NEEDED_HEALTH), vaults: () => new Response(null, { status: 401 }) });
    expect((await u.host.fetch(primeRequest())).status).toBe(401);
    expect((await u.host.fetch(primeRequest())).status).toBe(401);
    expect(u.log.forwards).toHaveLength(2);
    for (const s of [204, 403, 302]) {
      const v = hostFor({ health: () => json(TOKEN_NEEDED_HEALTH), vaults: () => new Response(null, { status: s }) });
      await v.host.fetch(primeRequest());
      await v.host.fetch(primeRequest());
      expect(v.log.forwards, String(s)).toHaveLength(2);
    }
  });

  it("N2: a new start clears the latch: after the container stopped, a priming request is forwarded again", async () => {
    const t = hostFor({ health: () => json(TOKEN_NEEDED_HEALTH) });
    expect((await t.host.fetch(primeRequest())).status).toBe(200);
    expect((await t.host.fetch(primeRequest())).status).toBe(204);
    // the start gives up (150 rounds unsynced); the next priming request begins a new start
    await t.handed[0];
    expect((await t.host.fetch(primeRequest())).status).toBe(200);
    expect(t.log.started.length + 0).toBeGreaterThanOrEqual(1);
    expect(t.log.forwards).toHaveLength(2);
    // and after a sync, a stop and a restart
    const u = hostFor();
    await u.host.ready();
    u.stop();
    expect((await u.host.fetch(primeRequest())).status).toBe(200);
    expect(u.log.started).toHaveLength(2);
    expect(u.log.forwards).toHaveLength(1);
  });

  it("N1: the host cancels the forwarded response's body unread, and Response.error() from the forward answers 503", async () => {
    let cancelled = 0;
    let pulled = false;
    const t = hostFor({
      vaults: () =>
        new Response(
          new ReadableStream(
            {
              pull: () => void (pulled = true),
              cancel: () => void cancelled++,
            },
            { highWaterMark: 0 },
          ),
          { status: 200 },
        ),
    });
    expect((await t.host.fetch(primeRequest())).status).toBe(200);
    await new Promise((r) => setTimeout(r, 0));
    expect(cancelled).toBe(1);
    expect(pulled).toBe(false);
    const e = hostFor({ vaults: () => Response.error() });
    const res = await e.host.fetch(primeRequest());
    expect(res.status).toBe(503);
    expect(await res.text()).toBe("");
  });
});

describe("fix round 2 (VB-24 security re-check)", () => {
  /** TOKEN_NEEDED health that takes `ms` per poll, so a start stays current for a while (150 rounds). */
  const slowUnsynced = (ms: number) => () => new Promise<Response>((r) => setTimeout(() => r(json(TOKEN_NEEDED_HEALTH)), ms));

  it("R1: a late 200 for a forward made under an earlier start does not latch the current start", async () => {
    const first = deferred<Response>();
    let n = 0;
    const t = hostFor({ health: slowUnsynced(2), vaults: () => (n++ === 0 ? first.promise : new Response(null, { status: 500 })) });
    // start A: its priming forward stays pending
    const p1 = t.host.fetch(primeRequest());
    while (t.log.forwards.length < 1) await new Promise((r) => setTimeout(r, 1));
    // start A gives up (150 unsynced rounds); start B begins with the next priming request
    await t.handed[0];
    expect((await t.host.fetch(primeRequest())).status).toBe(500);
    // the old forward now answers 200: start B is still current and must stay unlatched
    first.resolve(new Response(null, { status: 200 }));
    expect((await p1).status).toBe(200);
    expect((await t.host.fetch(primeRequest())).status).toBe(500);
    expect(t.log.forwards).toHaveLength(3);
    expect(t.handed).toHaveLength(2);
  });

  it("R1: a priming forward cut off at the limit does not latch: the next priming request is forwarded", async () => {
    vi.useFakeTimers();
    let n = 0;
    const t = hostFor({ health: slowUnsynced(100), vaults: () => (n++ === 0 ? new Promise<Response>(() => undefined) : new Response(null, { status: 500 })) });
    const p1 = t.host.fetch(primeRequest());
    await vi.advanceTimersByTimeAsync(PRIME_FORWARD_LIMIT_MS);
    expect((await p1).status).toBe(503);
    const p2 = t.host.fetch(primeRequest());
    await vi.advanceTimersByTimeAsync(10);
    expect((await p2).status).toBe(500);
    expect(t.log.forwards).toHaveLength(2);
    expect(t.handed).toHaveLength(1);
  });

  it("N-a: a caller that had already aborted gets an empty 503, and the forwarded request carries an aborted signal", async () => {
    // as a real fetch does, the port rejects a request whose signal is already aborted
    const t = hostFor({
      vaults: (req) => {
        if (req.signal.aborted) throw new DOMException("aborted", "AbortError");
        return new Response(null, { status: 200 });
      },
    });
    const controller = new AbortController();
    controller.abort();
    const res = await t.host.fetch(new Request(vaultsUrl, { headers: { authorization: `Bearer ${PRIME_TOKEN}` }, signal: controller.signal }));
    expect(res.status).toBe(503);
    expect(await res.text()).toBe("");
    expect(t.log.forwards).toHaveLength(1);
    expect(t.log.forwards[0]!.signal.aborted).toBe(true);
  });
});

describe("S6-c: the priming forward is linked to the caller's signal and lets go of it", () => {
  /** A priming request whose signal's abort listeners are recorded as they are added and removed. */
  function watchedPrime(signal?: AbortSignal) {
    const req = new Request(vaultsUrl, { headers: { authorization: `Bearer ${PRIME_TOKEN}` }, ...(signal ? { signal } : {}) });
    const live = new Set<unknown>();
    const added: unknown[] = [];
    const add = req.signal.addEventListener.bind(req.signal);
    const remove = req.signal.removeEventListener.bind(req.signal);
    vi.spyOn(req.signal, "addEventListener").mockImplementation((type, fn, opts) => {
      if (type === "abort") {
        added.push(fn);
        live.add(fn);
      }
      add(type, fn, opts);
    });
    vi.spyOn(req.signal, "removeEventListener").mockImplementation((type, fn, opts) => {
      if (type === "abort") live.delete(fn);
      remove(type, fn, opts);
    });
    return { req, live, added };
  }

  it("a caller abort mid-forward aborts the forward, answers an empty 503 and removes the listener it added", async () => {
    vi.useFakeTimers();
    const t = hostFor({ vaults: () => new Promise<Response>(() => undefined) });
    const controller = new AbortController();
    const w = watchedPrime(controller.signal);
    const p = t.host.fetch(w.req);
    await vi.advanceTimersByTimeAsync(10);
    const forwarded = t.log.forwards[0]!;
    expect(w.added).toHaveLength(1);
    expect(w.live.size).toBe(1);
    controller.abort();
    expect(forwarded.signal.aborted).toBe(true);
    await vi.advanceTimersByTimeAsync(PRIME_FORWARD_LIMIT_MS);
    const res = await p;
    expect(res.status).toBe(503);
    expect(await res.text()).toBe("");
    expect(w.live.size).toBe(0);
  });

  it("the listener is removed after an answer inside the limit and after the limit cuts the forward off", async () => {
    vi.useFakeTimers();
    const ok = hostFor();
    const a = watchedPrime();
    const q = ok.host.fetch(a.req);
    await vi.advanceTimersByTimeAsync(10);
    expect((await q).status).toBe(200);
    expect(a.added).toHaveLength(1);
    expect(a.live.size).toBe(0);
    const hung = hostFor({ vaults: () => new Promise<Response>(() => undefined) });
    const b = watchedPrime();
    const r = hung.host.fetch(b.req);
    await vi.advanceTimersByTimeAsync(PRIME_FORWARD_LIMIT_MS + 10);
    expect((await r).status).toBe(503);
    expect(b.added).toHaveLength(1);
    expect(b.live.size).toBe(0);
  });

  it("an already-aborted caller signal sends the forward aborted and adds no listener", async () => {
    let seen: boolean | undefined;
    const t = hostFor({
      vaults: (req) => {
        seen = req.signal.aborted;
        return new Response(null, { status: 200 });
      },
    });
    const controller = new AbortController();
    controller.abort();
    const w = watchedPrime(controller.signal);
    const res = await t.host.fetch(w.req);
    expect(t.log.forwards).toHaveLength(1);
    expect(seen).toBe(true);
    expect(w.added).toHaveLength(0);
    // the scripted port answers regardless; its status comes back as today
    expect(res.status).toBe(200);
  });

  it("the heartbeat and health polls are still cut off at the default POLL_LIMIT_MS, not the priming limit", async () => {
    vi.useFakeTimers();
    const signals: AbortSignal[] = [];
    const t = hostFor({
      heartbeat: (n, req) => {
        signals.push(req.signal);
        return n === 0 ? new Promise<Response>(() => undefined) : okHeartbeat();
      },
      health: (n, req) => {
        signals.push(req.signal);
        return n === 0 ? new Promise<Response>(() => undefined) : readyHealth();
      },
    });
    const p = t.host.fetch(primeRequest());
    await vi.advanceTimersByTimeAsync(POLL_LIMIT_MS - 1);
    expect(signals[0]!.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(signals[0]!.aborted).toBe(true);
    await vi.advanceTimersByTimeAsync(POLL_LIMIT_MS);
    expect(signals[2]!.aborted).toBe(true);
    expect((await p).status).toBe(200);
  });
});

// ---------------------------------------------------------------------------
// VB-25: a fresh host (the Durable Object hibernated or was evicted, the container kept running) adopts the
// running container once: the timeout, one untokened /health, and warm when Connect is synced.

describe("VB-25: one-shot adoption by a fresh host", () => {
  const noToken = (t: { log: { requests: Request[] } }) => {
    for (const r of t.log.requests) {
      expect(r.headers.get("authorization")).toBeNull();
      expect(`${r.url} ${JSON.stringify([...r.headers])}`).not.toContain(PRIME_TOKEN);
    }
  };

  it("a fresh host's priming request on a running, synced container answers 204 and forwards nothing, and sends no request carrying authorization", async () => {
    const t = hostFor({ running: true });
    const res = await t.host.fetch(primeRequest());
    expect(res.status).toBe(204);
    expect(await res.text()).toBe("");
    expect([...res.headers]).toEqual([]);
    expect(t.log.forwards).toEqual([]);
    expect(t.log.started).toEqual([]);
    expect(t.log.timeouts).toEqual([600_000]);
    expect(t.log.calls).toEqual(["timeout", "port", "health"]);
    noToken(t);
    expect(await t.host.ready()).toBe("warm");
    expect((await t.host.fetch(primeRequest())).status).toBe(204);
    expect(t.log.calls).toEqual(["timeout", "port", "health"]);
  });

  it("a fresh host's concurrent ready and priming request share one adoption: one setInactivityTimeout and one /health in all", async () => {
    const gate = deferred();
    const t = hostFor({
      running: true,
      health: async () => {
        await gate.promise;
        return readyHealth();
      },
    });
    const first = t.host.ready();
    const prime = t.host.fetch(primeRequest());
    const second = t.host.ready();
    await vi.waitFor(() => expect(t.log.healths).toBe(1));
    gate.resolve();
    expect(await first).toBe("warm");
    expect(await second).toBe("warm");
    expect((await prime).status).toBe(204);
    expect(t.log.timeouts).toEqual([600_000]);
    expect(t.log.healths).toBe(1);
    expect(t.log.heartbeats).toBe(0);
    expect(t.log.forwards).toEqual([]);
    expect(t.log.started).toEqual([]);
    expect(t.handed).toEqual([]);
    noToken(t);
  });

  it("a fresh host over a running container that is not synced falls through to the start path: heartbeat, the forwarded priming request, cold", async () => {
    const t = hostFor({ running: true, syncOnToken: { token: PRIME_TOKEN } });
    const ready = t.host.ready();
    const prime = t.host.fetch(primeRequest());
    expect(await ready).toBe("cold");
    expect((await prime).status).toBe(200);
    expect(t.log.started).toEqual([]);
    // adoption (timeout, /health), then today's start path unchanged (timeout again, /heartbeat, ...)
    expect(t.log.calls.slice(0, 6)).toEqual(["timeout", "port", "health", "timeout", "port", "heartbeat"]);
    expect(t.log.calls.indexOf("forward /v1/vaults")).toBeGreaterThan(t.log.calls.indexOf("heartbeat"));
    expect(t.log.timeouts).toEqual([600_000, 600_000]);
    expect(t.log.heartbeats).toBe(1);
    expect(t.log.forwards.map((r) => r.headers.get("authorization"))).toEqual([`Bearer ${PRIME_TOKEN}`]);
    expect(t.handed).toHaveLength(1);
    expect(await t.host.ready()).toBe("warm");
  });

  it("a fresh host over a running container whose /health never answers gives up adoption at the poll limit and continues on the start path", async () => {
    vi.useFakeTimers();
    const t = hostFor({ running: true, health: (n) => (n === 0 ? new Promise<Response>(() => undefined) : readyHealth()) });
    const ready = t.host.ready();
    await vi.advanceTimersByTimeAsync(POLL_LIMIT_MS - 1);
    expect(t.log.calls).toEqual(["timeout", "port", "health"]);
    expect(t.handed).toEqual([]);
    await vi.advanceTimersByTimeAsync(1);
    expect(await ready).toBe("cold");
    expect(t.log.calls).toEqual(["timeout", "port", "health", "timeout", "port", "heartbeat", "health"]);
    expect(t.log.started).toEqual([]);
    expect(t.log.requests[0]!.signal.aborted).toBe(true);
    expect(t.handed).toHaveLength(1);
  });

  it("a fresh host whose setInactivityTimeout fails or hangs during adoption does not answer warm", async () => {
    // fails once: no /health for adoption, then the start path sets it again and polls: cold
    const failed = hostFor({ running: true, timeoutRejectsFirst: 1 });
    expect(await failed.host.ready()).toBe("cold");
    expect(failed.log.calls).toEqual(["timeout", "timeout", "port", "heartbeat", "health"]);
    // always fails: the start path rejects as today, and Connect was asked nothing
    const refusedAlways = hostFor({ running: true, timeoutRejects: true });
    expect((await errorOf(refusedAlways.host.ready())).message).toBe(NOT_READY_MESSAGE);
    expect(refusedAlways.log.requests).toEqual([]);
    const refusedPrime = hostFor({ running: true, timeoutRejects: true });
    expect((await refusedPrime.host.fetch(primeRequest())).status).toBe(503);
    expect(refusedPrime.log.requests).toEqual([]);
    // hangs once: adoption is cut off at the 1 s bound, then the start path: cold
    vi.useFakeTimers();
    const hung = hostFor({ running: true, timeoutHangs: 1 });
    const ready = hung.host.ready();
    await vi.advanceTimersByTimeAsync(POLL_LIMIT_MS - 1);
    expect(hung.log.calls).toEqual(["timeout"]);
    await vi.advanceTimersByTimeAsync(1);
    expect(await ready).toBe("cold");
    expect(hung.log.calls).toEqual(["timeout", "timeout", "port", "heartbeat", "health"]);
    expect(hung.log.started).toEqual([]);
  });

  /**
   * A fresh host over a running container whose first `/health` (the adoption's) waits on `stale`, then answers
   * ready: a stale answer. Every later `/health` is synced only once a priming request carried the token.
   */
  const staleAdoption = (s: Script = {}) => {
    const stale = deferred();
    let primed = false;
    const t = hostFor({
      running: true,
      ...s,
      health: async (n) => {
        if (n === 0) {
          await stale.promise;
          return readyHealth();
        }
        return json(primed ? READY_HEALTH : TOKEN_NEEDED_HEALTH);
      },
      vaults: (req) => {
        if (req.headers.get("authorization") === `Bearer ${PRIME_TOKEN}`) primed = true;
        return new Response("[]", { status: 200 });
      },
    });
    return { ...t, stale };
  };

  it("a start that began and failed while adoption's /health was in flight is not overwritten by the stale answer: the next ready is cold and the priming request is forwarded with the token", async () => {
    // timeout 1 is the adoption's (it succeeds), timeout 2 is the second caller's start (it fails fast)
    const t = staleAdoption({ timeoutRejectsAt: [2] });
    const ready = t.host.ready();
    const prime = t.host.fetch(primeRequest());
    await vi.waitFor(() => expect(t.log.healths).toBe(1));
    // the container stops; a second caller starts it again, and that start fails
    t.stop();
    expect((await errorOf(t.host.ready())).message).toBe(NOT_READY_MESSAGE);
    expect(t.log.calls).toEqual(["timeout", "port", "health", "start", "timeout"]);
    // the stale /health now answers ready: it must not mark the new, unsynced container warm
    t.stale.resolve();
    expect(await ready).toBe("cold");
    expect((await prime).status).toBe(200);
    expect(t.log.forwards.map((r) => r.headers.get("authorization"))).toEqual([`Bearer ${PRIME_TOKEN}`]);
    expect(t.log.started).toHaveLength(1);
    expect(await t.host.ready()).toBe("warm");
  });

  it("a caller that waited on an adoption which lost to a start that has since completed is answered warm, begins no second start and forwards no priming request", async () => {
    const t = staleAdoption();
    const waitingReady = t.host.ready();
    const waitingPrime = t.host.fetch(primeRequest());
    await vi.waitFor(() => expect(t.log.healths).toBe(1));
    // the container stops; a second caller starts it again, primes it with the token, and the start completes
    t.stop();
    const second = t.host.ready();
    const secondPrime = t.host.fetch(primeRequest());
    expect(await second).toBe("cold");
    expect((await secondPrime).status).toBe(200);
    const after = t.log.calls.length;
    // the adoption's stale /health answers now: it loses (a start began), but that start saw Connect synced
    t.stale.resolve();
    expect(await waitingReady).toBe("warm");
    expect((await waitingPrime).status).toBe(204);
    expect(t.log.calls.slice(after)).toEqual([]);
    expect(t.log.started).toHaveLength(1);
    expect(t.log.heartbeats).toBe(1);
    expect(t.log.forwards.map((r) => r.headers.get("authorization"))).toEqual([`Bearer ${PRIME_TOKEN}`]);
    expect(t.handed).toHaveLength(1);
  });

  it("a caller that waited on an adoption which lost to a completed start is not warm when the container has stopped since: it starts it again", async () => {
    const t = staleAdoption();
    const waitingReady = t.host.ready();
    const waitingPrime = t.host.fetch(primeRequest());
    await vi.waitFor(() => expect(t.log.healths).toBe(1));
    t.stop();
    const second = t.host.ready();
    expect((await t.host.fetch(primeRequest())).status).toBe(200);
    expect(await second).toBe("cold");
    // the completed start's container stops before the stale /health answers
    t.stop();
    t.stale.resolve();
    expect(await waitingReady).toBe("cold");
    expect((await waitingPrime).status).toBe(200);
    expect(t.log.started).toHaveLength(2);
    expect(t.log.forwards).toHaveLength(2);
  });

  it("a start still in flight when adoption's /health answers ready is not answered warm by the adoption, and the priming request is forwarded with the token", async () => {
    const heartbeat = deferred();
    const t = staleAdoption();
    const scriptedHeartbeat = t.container.getTcpPort.bind(t.container);
    t.container.getTcpPort = (port: number) => {
      const p = scriptedHeartbeat(port);
      return {
        fetch: async (input: Request | string, init?: RequestInit) => {
          const req = input instanceof Request && init === undefined ? input : new Request(input, init);
          if (new URL(req.url).pathname === "/heartbeat") await heartbeat.promise;
          return p.fetch(req);
        },
      };
    };
    const ready = t.host.ready();
    const prime = t.host.fetch(primeRequest());
    await vi.waitFor(() => expect(t.log.healths).toBe(1));
    // the container stops; a second caller starts it again, and that start is still waiting on /heartbeat
    t.stop();
    const second = t.host.ready();
    expect(t.log.started).toHaveLength(1);
    // the stale /health answers ready while the start is in flight
    t.stale.resolve();
    // let the adoption settle (its body read is microtasks only) before the start goes on
    await new Promise((r) => setTimeout(r, 10));
    heartbeat.resolve();
    expect(await ready).toBe("cold");
    expect(await second).toBe("cold");
    expect((await prime).status).toBe(200);
    expect(t.log.forwards.map((r) => r.headers.get("authorization"))).toEqual([`Bearer ${PRIME_TOKEN}`]);
    expect(t.log.started).toHaveLength(1);
  });

  it("a getTcpPort that throws during adoption is not warm and does not reject: the start path runs as today", async () => {
    const t = hostFor({ running: true });
    const real = t.container.getTcpPort.bind(t.container);
    let asked = 0;
    t.container.getTcpPort = (port: number) => {
      if (asked++ === 0) throw new Error("port refused");
      return real(port);
    };
    expect(await t.host.ready()).toBe("cold");
    expect(t.log.calls).toEqual(["timeout", "timeout", "port", "heartbeat", "health"]);
    expect(t.log.started).toEqual([]);
  });

  it("a host that has begun a start never adopts: after a failed start the next ready is cold", async () => {
    // a start whose timeout could not be set leaves the container running; the retry is a start, not an adoption
    const t = hostFor({ timeoutRejectsFirst: 1 });
    expect((await errorOf(t.host.ready())).message).toBe(NOT_READY_MESSAGE);
    expect(t.log.calls).toEqual(["start", "timeout"]);
    expect(await t.host.ready()).toBe("cold");
    expect(t.log.calls).toEqual(["start", "timeout", "timeout", "port", "heartbeat", "health"]);
    expect(t.log.started).toHaveLength(1);
    expect(await t.host.ready()).toBe("warm");
    // a failed adoption is not retried as one either: after it the start path owns the state
    let synced = false;
    const u = hostFor({ running: true, health: () => (synced ? readyHealth() : json(UNSYNCED_HEALTH)) });
    expect((await errorOf(u.host.ready())).message).toBe(NOT_READY_MESSAGE);
    synced = true;
    const before = u.log.calls.length;
    expect(await u.host.ready()).toBe("cold");
    expect(u.log.calls.slice(before)).toEqual(["timeout", "port", "heartbeat", "health"]);
    expect(u.log.started).toEqual([]);
  });

  it("adoption never starts the container and never reads OP_SESSION", async () => {
    let reads = 0;
    const env = {
      get OP_SESSION() {
        reads++;
        return CANARY;
      },
    };
    const t = hostFor({ running: true }, env);
    expect(await t.host.ready()).toBe("warm");
    expect((await t.host.fetch(primeRequest())).status).toBe(204);
    const primedFirst = hostFor({ running: true }, env);
    expect((await primedFirst.host.fetch(primeRequest())).status).toBe(204);
    expect(await primedFirst.host.ready()).toBe("warm");
    expect(reads).toBe(0);
    for (const x of [t, primedFirst]) {
      expect(x.log.started).toEqual([]);
      expect(x.log.calls).not.toContain("start");
      for (const r of x.log.requests) expect(`${r.url} ${JSON.stringify([...r.headers])}`).not.toContain(CANARY);
    }
  });

  it("a stopped container is never adopted: the start path runs with no extra /health first", async () => {
    const t = hostFor();
    expect(await t.host.ready()).toBe("cold");
    expect(t.log.calls).toEqual(["start", "timeout", "port", "heartbeat", "health"]);
    const primed = hostFor({ syncOnToken: { token: PRIME_TOKEN } });
    const ready = primed.host.ready();
    const prime = primed.host.fetch(primeRequest());
    expect(await ready).toBe("cold");
    expect((await prime).status).toBe(200);
    expect(primed.log.calls.slice(0, 4)).toEqual(["start", "timeout", "port", "heartbeat"]);
    expect(primed.log.timeouts).toEqual([600_000]);
  });

  it("a container that stops during adoption is not answered warm", async () => {
    const gate = deferred();
    const t = hostFor({
      running: true,
      health: async (n) => {
        if (n === 0) await gate.promise;
        return readyHealth();
      },
    });
    const ready = t.host.ready();
    const prime = t.host.fetch(primeRequest());
    await vi.waitFor(() => expect(t.log.healths).toBe(1));
    t.stop();
    gate.resolve();
    expect(await ready).toBe("cold");
    expect((await prime).status).toBe(200);
    // the start path found it stopped and started it once
    expect(t.log.started).toHaveLength(1);
    expect(t.log.calls.slice(0, 4)).toEqual(["timeout", "port", "health", "start"]);
  });
});

// ---------------------------------------------------------------------------
// Source tests

/** Lines of `src` with comments stripped (block and line), for the scans that must not be fooled by a comment. */
function codeOf(src: string): string {
  const sf = ts.createSourceFile("x.ts", src, ts.ScriptTarget.Latest, true);
  const printer = ts.createPrinter({ removeComments: true });
  return printer.printFile(sf);
}

describe("sources", () => {
  it("the source of both files contains OP_SESSION only where the start options are built, and no console call", () => {
    expect(CONTAINER_SRC).not.toMatch(/OP_SESSION/);
    const lines = HOST_SRC.split("\n")
      .map((l) => l.trim())
      .filter((l) => l.includes("OP_SESSION"));
    expect(lines).toEqual(["readonly OP_SESSION?: string;", "const session = env.OP_SESSION;", 'env: { OP_SESSION: session, OP_LOG_LEVEL: "warn" },']);
    // the two uses lie inside startOptions
    const fn = HOST_SRC.slice(HOST_SRC.indexOf("function startOptions("));
    const body = fn.slice(0, fn.indexOf("\n}\n"));
    expect(body).toContain("const session = env.OP_SESSION;");
    expect(body).toContain('env: { OP_SESSION: session, OP_LOG_LEVEL: "warn" },');
    for (const src of [HOST_SRC, CONTAINER_SRC, INDEX_SRC]) expect(src).not.toMatch(/\bconsole\b/);
  });

  it("getTcpPort is called only with API_PORT in both files, and API_PORT is declared once as 8080", () => {
    const args = [...codeOf(HOST_SRC).matchAll(/getTcpPort\s*\(([^)]*)\)/g)].map((m) => m[1]!.trim());
    // the interface's parameter declaration, and the calls
    expect(args.filter((a) => a !== "port: number")).toEqual(expect.arrayContaining(["API_PORT"]));
    expect(new Set(args.filter((a) => a !== "port: number"))).toEqual(new Set(["API_PORT"]));
    expect([...codeOf(CONTAINER_SRC).matchAll(/getTcpPort/g)]).toEqual([]);
    expect(HOST_SRC.match(/\bAPI_PORT\s*=/g)).toHaveLength(1);
    expect(HOST_SRC).toContain("export const API_PORT = 8080;");
    expect(codeOf(HOST_SRC).match(/\b8080\b/g)).toHaveLength(1);
    expect(CONTAINER_SRC).not.toMatch(/\b8080\b|\b8081\b|1122[01]/);
  });

  it("connect-host.ts imports nothing from the platform and names no Durable Object", () => {
    expect(HOST_SRC).not.toMatch(/cloudflare:/);
    expect(HOST_SRC).not.toMatch(/DurableObject/);
    expect(HOST_SRC).not.toMatch(/^import /m);
  });

  it("connect-container.ts declares one class with a private host, a constructor that only builds it, fetch and ready, and nothing else", () => {
    const sf = ts.createSourceFile("connect-container.ts", CONTAINER_SRC, ts.ScriptTarget.Latest, true);
    const statements = sf.statements;
    const imports = statements.filter(ts.isImportDeclaration).map((d) => (d.moduleSpecifier as ts.StringLiteral).text);
    expect(imports).toEqual(["cloudflare:workers", "./connect-host"]);
    const rest = statements.filter((s) => !ts.isImportDeclaration(s));
    expect(rest).toHaveLength(1);
    const cls = rest[0]!;
    if (!ts.isClassDeclaration(cls)) throw new Error("not a class");
    expect(cls.name?.text).toBe("ConnectContainer");
    expect(cls.modifiers?.map((m) => m.getText(sf))).toEqual(["export"]);
    const heritage = cls.heritageClauses?.map((h) => h.getText(sf));
    expect(heritage).toEqual(["extends DurableObject<HostEnv>"]);
    const members = cls.members.map((m) => {
      const name = m.name ? m.name.getText(sf) : ts.isConstructorDeclaration(m) ? "constructor" : "?";
      return `${ts.SyntaxKind[m.kind]} ${name}`;
    });
    expect(members).toEqual(["PropertyDeclaration #host", "Constructor constructor", "MethodDeclaration fetch", "MethodDeclaration ready"]);
    const ctor = cls.members.find(ts.isConstructorDeclaration)!;
    const ctorStatements = ctor.body!.statements.map((s) => s.getText(sf).replace(/\s+/g, " "));
    expect(ctorStatements).toHaveLength(2);
    expect(ctorStatements[0]).toBe("super(ctx, env);");
    expect(ctorStatements[1]).toMatch(/^this\.#host = new ConnectHost\(\{ container: ctx\.container as unknown as ContainerLike \| undefined, env, waitUntil: \(p\) => ctx\.waitUntil\(p\) \}\);$/);
    for (const m of cls.members.filter(ts.isMethodDeclaration)) {
      const body = m.body!.statements.map((s) => s.getText(sf));
      expect(body).toEqual([`return this.#host.${m.name.getText(sf)}(${m.name.getText(sf) === "fetch" ? "request" : ""});`]);
    }
    // no static members, no getters, no handlers
    expect(CONTAINER_SRC).not.toMatch(/\bstatic\b|\bget \w+\(|webSocket|alarm/i);
  });

  it("index.ts exports exactly the library entry and the container class", () => {
    const code = INDEX_SRC.split("\n").filter((l) => l.trim() !== "" && !/^\s*(\/\/|\/\*\*|\*)/.test(l));
    expect(code).toEqual(['export { ConsumerApi, default } from "@papers-please/vault/entry";', 'export { ConnectContainer } from "./connect-container";']);
    expect(INDEX_SRC.split("\n")[0]).toBe("// SPDX-License-Identifier: BUSL-1.1");
  });
});

describe("ports (R9)", () => {
  it("every scripted container in this file was only ever asked for port 8080", () => {
    expect(ALL_PORTS.length).toBeGreaterThan(20);
    expect(new Set(ALL_PORTS)).toEqual(new Set([8080]));
  });
});
