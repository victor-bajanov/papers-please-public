// SPDX-License-Identifier: BUSL-1.1
/**
 * What the vault's Connect Durable Object does with its container (plan C5,
 * C6, C9, C11, C13, N1, N3, N6; run decisions R2, R9, R10). Free of any
 * platform import, so it runs under the Node tests; `connect-container.ts`
 * is the thin class that holds one `ConnectHost`.
 *
 * `ready()`: start the container if it is not running (the image, instance
 * type `basic`, internet on, the session secret and `OP_LOG_LEVEL=warn`),
 * set the inactivity timeout, poll `/heartbeat` until it answers 200, then
 * `/health` until it answers 200 with `sqlite` ACTIVE, `sync` ACTIVE and
 * `account_data` AVAILABLE. Connect answers `/health` with 200 before it has
 * synced, so the body decides. Concurrent callers share one start; the start
 * is also handed to the object's `waitUntil`, so it finishes when the caller
 * (the port, at its 6.5 s limit) has given up. `"warm"` only when the
 * container is running and this object saw it ready, on an earlier call or
 * by adopting it (below); a failure is one fixed, value-free error and
 * clears the shared start for the next call.
 *
 * `ready()` has two phases (VB-24, R27): "up" (the container started, its
 * inactivity timeout set and `/heartbeat` answered 200) and "synced"
 * (`/health` as above). Connect does not sync until a request carries a
 * valid token (plan §16 R19), so on its own `ready()` would never pass; the
 * priming request below is what starts the sync.
 *
 * `fetch()`: the C5 allow-list first (anything else is 404 with an empty
 * body and never touches the container): `GET`, path exactly
 * `/v1/vaults/<26>/items` or `/v1/vaults/<26>/items/<26>` (26 of `[a-z0-9]`)
 * or exactly `/v1/vaults` (the priming request), on the parsed pathname,
 * no query string and no fragment (the adapter sends neither).
 * - The two item paths: `ready()` (a failure is 503, empty), then one
 *   request to port 8080 at `http://container<path>` carrying only the two
 *   headers the adapter sets, `authorization` and `accept`, with
 *   `redirect: "manual"`. A forward that throws is 503, empty. Connect's
 *   answer is returned as is.
 * - The priming request (R27): when this object has seen Connect synced
 *   and the container is still running, 204 and Connect is sent nothing.
 *   Otherwise it joins (or begins, with the same start options and
 *   timeout) the one shared start, waits for "up" only (a start that fails
 *   first is 503), forwards the request once as above, and answers an
 *   empty response with Connect's status alone: the body is cancelled
 *   unread and no header is kept, so nothing Connect said about the vaults
 *   leaves this object. A status outside 200..599, an answer that is not a
 *   response, or a forward that throws is 503. The forward has its own
 *   limit, `PRIME_FORWARD_LIMIT_MS`: at the limit (or when the caller
 *   aborts) the forwarded request is aborted and the answer is 503. Once a
 *   priming forward of the current start was answered exactly 200, every
 *   later priming request of that start is 204 with nothing sent, also
 *   before the sync is seen (one accepted priming per start, R27); a new
 *   start clears that, and no other status sets it. The token stays in the
 *   forwarded `authorization` header; nothing here reads it.
 *
 * Only port `API_PORT` is ever asked for: Connect's other listeners (the
 * sync server and the bus) bind every interface inside the container, so
 * this constant is the control (R9).
 *
 * Adoption (VB-25): the Durable Object hibernates after about 10 s idle (or
 * is evicted later), which throws this object's memory away, ready flag
 * included, while the container keeps running. A fresh object that finds
 * the container running, has not seen it synced and has begun no start
 * makes its one adoption, shared by concurrent `ready()` and priming
 * callers: it sets the inactivity timeout (1 s bound) and asks `/health`
 * once, bounded and capped like a poll and carrying no token. When both
 * succeeded, Connect is synced, this object has begun no start since it was
 * created (one still running or one that already failed alike) and the
 * container still runs, the ready flag is set: `ready()` answers `"warm"`
 * and the priming request is 204 with nothing sent. Anything else falls
 * through to the start path above, unchanged, with one exception: a caller
 * whose adoption lost to a start that has completed since (its ready flag
 * set, the container running) is warm as any later call would be, and does
 * not start again. Adoption never calls `start`,
 * never reads the session and keeps nothing beyond memory. An object
 * adopts at most once (a false answer stands and is not retried) and never
 * after it has begun a start.
 *
 * The inactivity timeout counts from the moment the Durable Object goes
 * idle, and each request it handles keeps the same container running, so a
 * warm call does not set it again. A restarted Durable Object starts without
 * one, and sets it again on adoption or on its start path.
 *
 * Nothing here keeps state beyond this object's memory, logs, or reads a
 * credential other than the session secret it passes to `start`.
 */

export const API_PORT = 8080;
/** C9: the container sleeps 10 minutes after the Durable Object's last request (the ceiling; `CONNECT_SLEEP_MS` may shorten it). */
export const INACTIVITY_MS = 600_000;
/** The shortest `CONNECT_SLEEP_MS` taken (one minute). */
const MIN_INACTIVITY_MS = 60_000;

/**
 * The inactivity timeout for this env: `CONNECT_SLEEP_MS` when it is plain
 * digits (no sign, no leading zero) naming 60000 to INACTIVITY_MS, else
 * INACTIVITY_MS. Only dev sets a shorter one (120000), so phase B's cold
 * runs wait minutes, not eleven; prod keeps C9's 600000. It can only shorten
 * the timeout, never lengthen it, so a bad value costs at most C9's price.
 */
export function inactivityMs(env: HostEnv): number {
  const raw: unknown = env.CONNECT_SLEEP_MS;
  if (typeof raw !== "string" || !/^[1-9][0-9]{4,5}$/.test(raw)) return INACTIVITY_MS;
  const ms = Number(raw);
  return ms >= MIN_INACTIVITY_MS && ms <= INACTIVITY_MS ? ms : INACTIVITY_MS;
}
/** C9, R2: the instance type, passed at start (the config cannot carry it). */
export const INSTANCE_TYPE = "basic";
/** Between two poll rounds. */
export const POLL_INTERVAL_MS = 200;
/** Each poll request, body included. */
export const POLL_LIMIT_MS = 1000;
/** Heartbeat and health rounds together. */
export const MAX_ROUNDS = 150;
/** The largest `/health` body read. */
export const MAX_HEALTH_BYTES = 64 * 1024;
/** The priming forward's own limit (VB-24 review S2): the adapter's per-call limit. */
export const PRIME_FORWARD_LIMIT_MS = 4000;
/** The one error `ready()` rejects with: it carries no value. */
export const NOT_READY_MESSAGE = "Connect is not ready";

export type Readiness = "warm" | "cold";

export interface StartOptions {
  image: string;
  instance: string;
  enableInternet: boolean;
  env: Record<string, string>;
}

/** The part of the Durable Object's container handle the host uses. */
export interface ContainerLike {
  readonly running: boolean;
  readonly images?: Readonly<Record<string, string>> | undefined;
  start(options: StartOptions): void;
  getTcpPort(port: number): { fetch(input: Request | string, init?: RequestInit): Promise<Response> };
  setInactivityTimeout(ms: number): Promise<void>;
}

/** What the host reads from the Worker env: the session secret (the only secret) and the inactivity timeout. */
export interface HostEnv {
  readonly OP_SESSION?: string;
  /** Dev's shorter inactivity timeout, in ms (see `inactivityMs`). */
  readonly CONNECT_SLEEP_MS?: string;
}

export interface HostDeps {
  container: ContainerLike | undefined;
  env: HostEnv;
  /** The Durable Object's `waitUntil`: the start outlives the call that began it. */
  waitUntil(promise: Promise<unknown>): void;
  /** The pause between poll rounds (default: a timer). */
  wait?(ms: number): Promise<void>;
}

type Port = ReturnType<ContainerLike["getTcpPort"]>;

const ITEMS_PATH = /^\/v1\/vaults\/[a-z0-9]{26}\/items(?:\/[a-z0-9]{26})?$/;
/** The priming request's one path (R27): the vault list, answered by status only. */
const PRIME_PATH = "/v1/vaults";
/** The headers the adapter sets (`transport.ts`); no other is forwarded. */
const FORWARDED_HEADERS = ["accept", "authorization"] as const;
/** The states Connect reports once synced (A7 README finding 1). */
const READY_STATES: ReadonlyMap<string, string> = new Map([
  ["sqlite", "ACTIVE"],
  ["sync", "ACTIVE"],
  ["account_data", "AVAILABLE"],
]);

function notReady(): Error {
  return new Error(NOT_READY_MESSAGE);
}

function empty(status: number): Response {
  return new Response(null, { status });
}

function timer(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isRunning(container: ContainerLike): boolean {
  try {
    return container.running === true;
  } catch {
    return false;
  }
}

function startOptions(container: ContainerLike, env: HostEnv): StartOptions {
  const session = env.OP_SESSION;
  if (typeof session !== "string" || session === "") throw notReady();
  const image = container.images?.connect;
  if (typeof image !== "string" || image === "") throw notReady();
  return {
    image,
    instance: INSTANCE_TYPE,
    enableInternet: true,
    env: { OP_SESSION: session, OP_LOG_LEVEL: "warn" },
  };
}

/** The allowed path of `request` (an item path or the priming path), or undefined (the caller answers 404). */
function allowedPath(request: Request): string | undefined {
  if (request.method !== "GET") return undefined;
  const raw = request.url;
  if (raw.includes("?") || raw.includes("#")) return undefined;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return undefined;
  }
  return ITEMS_PATH.test(url.pathname) || url.pathname === PRIME_PATH ? url.pathname : undefined;
}

/** The status of a priming answer, when it is a response with a status a `Response` can carry; else 503. */
function primeStatus(answer: unknown): number {
  if (!(answer instanceof Response)) return 503;
  let status: unknown;
  try {
    status = answer.status;
  } catch {
    status = undefined;
  }
  discard(answer);
  return typeof status === "number" && Number.isInteger(status) && status >= 200 && status <= 599 ? status : 503;
}

function forwardRequest(request: Request, path: string, signal: AbortSignal = request.signal): Request {
  const headers = new Headers();
  for (const name of FORWARDED_HEADERS) {
    const value = request.headers.get(name);
    if (value !== null) headers.set(name, value);
  }
  return new Request(`http://container${path}`, { method: "GET", headers, redirect: "manual", signal });
}

/**
 * `fn` with an abort signal, cut off (aborted, then rejected) after `ms`.
 * The signal also follows `parent`: aborted at once when `parent` already
 * is, else when it aborts; the listener on `parent` is removed on every exit.
 */
async function limited<T>(fn: (signal: AbortSignal) => Promise<T>, ms: number = POLL_LIMIT_MS, parent?: AbortSignal): Promise<T> {
  const controller = new AbortController();
  const onAbort = () => controller.abort();
  if (parent?.aborted) controller.abort();
  else parent?.addEventListener("abort", onAbort, { once: true });
  let handle: ReturnType<typeof setTimeout> | undefined;
  try {
    const limit = new Promise<never>((_, reject) => {
      handle = setTimeout(() => {
        controller.abort();
        reject(notReady());
      }, ms);
    });
    return await Promise.race([fn(controller.signal), limit]);
  } finally {
    clearTimeout(handle);
    parent?.removeEventListener("abort", onAbort);
  }
}

function discard(response: Response): void {
  try {
    void response.body?.cancel().catch(() => undefined);
  } catch {
    // the body is not read either way
  }
}

/** The body as UTF-8 text, or undefined when it is larger than `cap` or not UTF-8. */
async function readCapped(response: Response, cap: number): Promise<string | undefined> {
  const length = response.headers.get("content-length");
  if (length !== null && !(Number(length) <= cap)) {
    discard(response);
    return undefined;
  }
  const body = response.body;
  if (body === null) return "";
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > cap) {
      void reader.cancel().catch(() => undefined);
      return undefined;
    }
    chunks.push(value);
  }
  const all = new Uint8Array(size);
  let at = 0;
  for (const c of chunks) {
    all.set(c, at);
    at += c.byteLength;
  }
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(all);
  } catch {
    return undefined;
  }
}

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/**
 * Whether a `/health` body reports Connect synced: a JSON object whose
 * `dependencies` array names `sqlite`, `sync` and `account_data`, each in its
 * ready state. A service of the three named twice with different states, or
 * with a status that is not a string, is not ready; other entries are
 * ignored.
 */
export function isReadyHealth(text: string): boolean {
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    return false;
  }
  if (!isObject(body)) return false;
  const deps = body.dependencies;
  if (!Array.isArray(deps)) return false;
  const seen = new Map<string, string>();
  for (const d of deps) {
    if (!isObject(d)) continue;
    const service = d.service;
    if (typeof service !== "string" || !READY_STATES.has(service)) continue;
    const status = d.status;
    if (typeof status !== "string") return false;
    const before = seen.get(service);
    if (before !== undefined && before !== status) return false;
    seen.set(service, status);
  }
  for (const [service, state] of READY_STATES) if (seen.get(service) !== state) return false;
  return true;
}

async function heartbeatOk(port: Port): Promise<boolean> {
  try {
    return await limited(async (signal) => {
      const res = await port.fetch(new Request("http://container/heartbeat", { method: "GET", redirect: "manual", signal }));
      discard(res);
      return res.status === 200;
    });
  } catch {
    return false;
  }
}

async function healthReady(port: Port): Promise<boolean> {
  try {
    return await limited(async (signal) => {
      const res = await port.fetch(new Request("http://container/health", { method: "GET", redirect: "manual", signal }));
      if (res.status !== 200) {
        discard(res);
        return false;
      }
      const text = await readCapped(res, MAX_HEALTH_BYTES);
      return text !== undefined && isReadyHealth(text);
    });
  } catch {
    return false;
  }
}

/** One shared start: `up` settles once `/heartbeat` answered 200 (or the start failed first), `synced` once `/health` is ready. */
interface Start {
  readonly up: Promise<void>;
  readonly synced: Promise<void>;
}

export class ConnectHost {
  readonly #container: ContainerLike | undefined;
  readonly #env: HostEnv;
  readonly #waitUntil: (promise: Promise<unknown>) => void;
  readonly #wait: (ms: number) => Promise<void>;
  #starting: Start | undefined;
  #seenReady = false;
  /** The start whose priming forward was answered 200 (cleared by a new start). */
  #primedStart: Start | undefined;
  /** VB-25: set by this object's first start and never cleared: from then on it never adopts. */
  #begunStart = false;
  /** VB-25: this object's one adoption, shared by concurrent `ready()` and priming callers and never begun twice. */
  #adoption: Promise<boolean> | undefined;

  constructor(deps: HostDeps) {
    this.#container = deps.container;
    this.#env = deps.env;
    this.#waitUntil = deps.waitUntil;
    this.#wait = deps.wait ?? timer;
  }

  /** `"warm"` when the container was already running and seen ready; `"cold"` when this call started or joined a start. Rejects with NOT_READY_MESSAGE. */
  async ready(): Promise<Readiness> {
    const container = this.#container;
    if (container === undefined) throw notReady();
    // only an adoption is awaited: every other answer is synchronous, so the start path keeps its timing
    const warm = this.#warm(container);
    if (warm === true || (warm !== false && (await warm))) return "warm";
    const start = this.#start(container);
    try {
      await start.synced;
    } catch {
      throw notReady();
    }
    return "cold";
  }

  async fetch(request: Request): Promise<Response> {
    const path = allowedPath(request);
    if (path === undefined) return empty(404);
    if (path === PRIME_PATH) return this.#prime(request);
    try {
      await this.ready();
    } catch {
      return empty(503);
    }
    try {
      const container = this.#container;
      if (container === undefined) return empty(503);
      return await container.getTcpPort(API_PORT).fetch(forwardRequest(request, path));
    } catch {
      return empty(503);
    }
  }

  /** The priming request (R27): 204 once synced or once this start was primed; else after "up", one bounded forward whose status alone comes back. */
  async #prime(request: Request): Promise<Response> {
    const container = this.#container;
    if (container === undefined) return empty(503);
    const warm = this.#warm(container);
    if (warm === true || (warm !== false && (await warm))) return empty(204);
    if (this.#starting !== undefined && this.#primedStart === this.#starting) return empty(204);
    const start = this.#start(container);
    try {
      await start.up;
    } catch {
      return empty(503);
    }
    let answer: unknown;
    try {
      answer = await limited((signal) => container.getTcpPort(API_PORT).fetch(forwardRequest(request, PRIME_PATH, signal)), PRIME_FORWARD_LIMIT_MS, request.signal);
    } catch {
      return empty(503);
    }
    const status = primeStatus(answer);
    if (status === 200 && this.#starting === start) this.#primedStart = start;
    return empty(status);
  }

  /**
   * Whether Connect counts as warm for this call (VB-25): not when the
   * container is not running; yes once this object saw it synced (a start
   * clears that flag as it begins); not once this object has begun a start;
   * else this object's one adoption, begun by the first such caller and
   * shared by the rest (once settled, its answer stands: a false one is
   * never retried). Only the adoption is a promise. A caller whose
   * adoption answered false decides again from the flags as they are then:
   * a start that began meanwhile and has since completed set the ready flag
   * itself, so the caller is warm instead of starting again (the adoption's
   * own answer never sets it once a start has begun).
   */
  #warm(container: ContainerLike): boolean | Promise<boolean> {
    if (!isRunning(container)) return false;
    if (this.#seenReady) return true;
    if (this.#begunStart) return false;
    this.#adoption ??= this.#adopt(container);
    return this.#adoption.then((adopted) => adopted || (this.#seenReady && isRunning(container)));
  }

  /**
   * The adoption (VB-25): set the inactivity timeout this object has not set
   * yet, then one bounded, untokened `/health`. Warm only when both
   * succeeded, Connect is synced, no start began meanwhile and the container
   * still runs; then the ready flag is set. Never starts the container,
   * never reads the session, never rejects.
   */
  async #adopt(container: ContainerLike): Promise<boolean> {
    let synced: boolean;
    try {
      await limited(() => container.setInactivityTimeout(inactivityMs(this.#env)));
      synced = await healthReady(container.getTcpPort(API_PORT));
    } catch {
      return false;
    }
    // a start that began meanwhile (running or already failed) owns the state: this answer is stale
    if (!synced || this.#begunStart || !isRunning(container)) return false;
    this.#seenReady = true;
    return true;
  }

  /** The shared start, begun here when none is running (the ready flag is cleared and the start handed to `waitUntil`; this object no longer adopts). */
  #start(container: ContainerLike): Start {
    const running = this.#starting;
    if (running !== undefined) return running;
    this.#begunStart = true;
    this.#seenReady = false;
    this.#primedStart = undefined;
    let markUp!: () => void;
    let failUp!: (e: Error) => void;
    const up = new Promise<void>((resolve, reject) => {
      markUp = resolve;
      failUp = reject;
    });
    // a start nobody primes: its `up` is never awaited
    up.catch(() => undefined);
    const synced: Promise<void> = this.#startAndWait(container, markUp)
      .then(() => {
        this.#seenReady = true;
      })
      .finally(() => {
        if (this.#starting?.synced === synced) this.#starting = undefined;
      });
    // a start that fails before "up" fails it too (a no-op once up)
    synced.catch(() => failUp(notReady()));
    const start: Start = { up, synced };
    this.#starting = start;
    this.#waitUntil(synced.then(
      () => undefined,
      () => undefined,
    ));
    return start;
  }

  async #startAndWait(container: ContainerLike, markUp: () => void): Promise<void> {
    if (!isRunning(container)) container.start(startOptions(container, this.#env));
    // bounded like every other await here, so a hang cannot pin the shared start
    await limited(() => container.setInactivityTimeout(inactivityMs(this.#env)));
    const port = container.getTcpPort(API_PORT);
    let heartbeat = false;
    for (let round = 0; round < MAX_ROUNDS; round++) {
      if (round > 0) {
        await this.#wait(POLL_INTERVAL_MS);
        // a container that exited is not polled further; the next call starts it again
        if (!isRunning(container)) throw notReady();
      }
      if (!heartbeat) {
        heartbeat = await heartbeatOk(port);
        if (!heartbeat) continue;
        markUp();
      }
      if (await healthReady(port)) return;
    }
    throw notReady();
  }
}
