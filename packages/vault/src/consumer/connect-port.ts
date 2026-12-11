// SPDX-License-Identifier: BUSL-1.1
/**
 * The Connect port (plan C2, C6, C7): the one transport every adapter of a
 * request uses, and a `ready(limitMs)` that waits for the container before
 * any grant is verified.
 *
 * Shapes of `env.CONNECT`:
 * - a binding with a `fetch` function (a service binding, the test pools'
 *   fake): it is the transport, and `ready` is `"warm"` at once;
 * - else a namespace binding (deployed configs) whose by-name lookup
 *   yields the stub of the fixed instance name: that stub is the transport,
 *   and `ready` asks it;
 * - anything else builds nothing, which callers answer as `unavailable`.
 *
 * `fetch` is checked first because a service binding answers every property
 * name with an RPC method, the namespace lookup's name included; a namespace
 * has no `fetch`. This file is the only place in `src` that names a stub
 * (the approvals I10 scan): always by the constant, never by request input.
 *
 * `ready` never rejects: a stub that throws, rejects, answers anything but
 * `"warm"` or `"cold"`, or is still starting at the limit is `"timeout"`.
 * The container keeps starting after a timeout; its late outcome is
 * swallowed. Nothing here carries a credential or names an entry.
 *
 * Credentialed readiness (plan §15 "C6 readiness needs a token", R27):
 * Connect does not sync until a request carries a valid token, so a caller
 * hands `ready(limitMs, prime)` the adapter's priming request. The port asks
 * the stub for `ready()` first (not awaited) and meanwhile calls `prime()`,
 * at most `PRIME_MAX_TRIES` times, `PRIME_RETRY_MS` apart, stopping on a
 * 200 or 204, at once on a 401 or 403 (a rejected token is never retried),
 * when `ready()` settled or when the call answered. A `prime` that throws,
 * rejects or answers something that is not a number is a failed try. The
 * answer is still `ready()`'s, raced against `limitMs`; the port reads only
 * the status `prime` returns, and its own timers end with the call. The
 * service-binding shape never primes. With no `prime` it is the old
 * behaviour.
 */
/** What the adapter needs of a Connect transport (structurally the adapter's `Transport`; a `Fetcher` satisfies it). */
export interface ConnectTransport {
  fetch(request: Request): Promise<Response>;
}

/** A named stub of the `CONNECT` namespace: a transport that can also be asked to be ready (C6). */
export type ConnectStub = ConnectTransport & { ready(): Promise<"warm" | "cold"> };

/**
 * The `CONNECT` binding of `Env` (C2): a transport itself (a service
 * binding), or a namespace that yields a stub by name. Structural: no
 * platform storage type is named (V8).
 */
export type ConnectBinding = ConnectTransport | { getByName(name: string): ConnectStub };

/** One container per Connect server: the fixed instance name (C2). */
export const CONNECT_INSTANCE = "connect";
/** How long a caller waits for `ready` before answering `unavailable` (C6; cold start measured at 4.2–5.8 s). */
export const CONNECT_READY_MS = 6500;
/** The `retryAfterSeconds` hint of an `unavailable` answered on a ready timeout (C6). */
export const CONNECT_READY_RETRY_AFTER_S = 5;
/** After a `"cold"` ready, the wait before the single retry of an `unavailable` adapter call (C7). */
export const COLD_RETRY_DELAY_MS = 500;
/** No retry when less budget than this remains (C7). */
export const COLD_RETRY_MIN_BUDGET_MS = 600;
/** R27: at most this many priming requests per `ready` call. */
export const PRIME_MAX_TRIES = 8;
/** R27: the pause between two priming requests. */
export const PRIME_RETRY_MS = 250;

export type ConnectReadiness = "warm" | "cold" | "timeout";

/** The priming request (R27): resolves with the HTTP status Connect answered, 0 for no answer. */
export type ConnectPrime = () => Promise<number>;

export interface ConnectPort {
  transport: ConnectTransport;
  ready(limitMs: number, prime?: ConnectPrime): Promise<ConnectReadiness>;
}

type ReadyStub = ConnectTransport & { ready?: unknown };

/** The port over `binding`, or `undefined` when it has neither shape. */
export function connectPort(binding: ConnectBinding | unknown): ConnectPort | undefined {
  if (binding === null || (typeof binding !== "object" && typeof binding !== "function")) return undefined;
  try {
    if (typeof (binding as { fetch?: unknown }).fetch === "function") {
      const transport = binding as ConnectTransport;
      return { transport, ready: () => Promise.resolve("warm") };
    }
    const ns = binding as { getByName(name: string): unknown };
    if (typeof ns.getByName === "function") {
      const stub = ns.getByName(CONNECT_INSTANCE) as ReadyStub;
      if (stub === null || (typeof stub !== "object" && typeof stub !== "function")) return undefined;
      return { transport: stub, ready: (limitMs, prime) => readyWithin(stub, limitMs, prime) };
    }
  } catch {
    // a binding whose members throw builds nothing
  }
  return undefined;
}

/** Statuses that end priming: Connect answered with the token accepted, or refused it (never retried). */
const PRIME_DONE: ReadonlySet<number> = new Set([200, 204, 401, 403]);

/**
 * The stub's `ready()` raced against `limitMs`, with `prime` tried meanwhile
 * when given; the limit timer and the priming pause are cleared when the
 * call answers.
 */
function readyWithin(stub: ReadyStub, limitMs: number, prime?: unknown): Promise<ConnectReadiness> {
  // an invalid limit (not a finite number >= 0) never asks the stub, and never primes
  if (typeof limitMs !== "number" || !Number.isFinite(limitMs) || limitMs < 0) return Promise.resolve("timeout");
  let settled = false;
  // called as a method: a real stub's members are RPC paths, so `stub.ready.call` would be the remote method `ready.call`
  const asked: Promise<ConnectReadiness> = Promise.resolve()
    .then(() => (stub as { ready(): unknown }).ready())
    .then(
      (v) => (v === "warm" || v === "cold" ? v : "timeout"),
      () => "timeout" as const,
    )
    .finally(() => {
      settled = true;
    });
  let timer: ReturnType<typeof setTimeout> | undefined;
  const limit = new Promise<ConnectReadiness>((resolve) => {
    timer = setTimeout(() => resolve("timeout"), limitMs);
  });
  let pause: { handle: ReturnType<typeof setTimeout>; wake(): void } | undefined;
  const stopped = () => settled;
  if (typeof prime === "function") {
    // after `ready()` was asked (the microtask above runs first)
    void Promise.resolve()
      .then(() => primeLoop(prime as ConnectPrime, stopped, (p) => (pause = p)))
      .catch(() => undefined);
  }
  return Promise.race([asked, limit]).finally(() => {
    settled = true;
    clearTimeout(timer);
    if (pause !== undefined) {
      clearTimeout(pause.handle);
      pause.wake();
      pause = undefined;
    }
  });
}

/** One priming status: anything but a number from `prime` (a throw, a rejection) is 0. */
async function primeOnce(prime: ConnectPrime): Promise<number> {
  try {
    const status: unknown = await prime();
    return typeof status === "number" && Number.isFinite(status) ? status : 0;
  } catch {
    return 0;
  }
}

/** Primes until a status in PRIME_DONE, PRIME_MAX_TRIES tries, or `stopped()`; each pause is handed to `onPause` so the call can end it. */
async function primeLoop(prime: ConnectPrime, stopped: () => boolean, onPause: (p: { handle: ReturnType<typeof setTimeout>; wake(): void } | undefined) => void): Promise<void> {
  for (let tries = 0; tries < PRIME_MAX_TRIES; tries++) {
    if (stopped()) return;
    if (tries > 0) {
      await new Promise<void>((wake) => {
        const handle = setTimeout(() => {
          onPause(undefined);
          wake();
        }, PRIME_RETRY_MS);
        onPause({ handle, wake });
      });
      if (stopped()) return;
    }
    if (PRIME_DONE.has(await primeOnce(prime))) return;
  }
}
