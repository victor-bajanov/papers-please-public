// SPDX-License-Identifier: BUSL-1.1
/**
 * vault-stub-consumer-dev: the dev-only stub vault consumer for the phase-3
 * release check and the A29 measurement (plan Q43, Q37, P3-09). It models a
 * consumer Worker (design §5.10): APPROVALS reaches approvals-dev's
 * ProviderApi and VAULT reaches vault-dev's ConsumerApi, both with fixed
 * props, so tenant, provider and deployment come from the bindings, never
 * from a request.
 *
 * Every request needs `Authorization: Bearer <STUB_CONSUMER_KEY>`, compared
 * in constant time with the Worker secret the harness sets to a fresh random
 * value on each run. With no secret (or one shorter than 32 characters)
 * everything is refused.
 *
 *   POST /hello                                   both hellos
 *   POST /list    { session }                     VAULT.listEntries for the fixed host
 *   POST /request { session, ref, version? }      requestApproval with `release`
 *   POST /await   { session, approvalId, waitMs? } getApproval (waitMs ≤ 25000)
 *   POST /redeem  { session, ref, version? }      redeemGrant (decision path re-run)
 *   POST /release { session, grantId, ref, version? } VAULT.release → digests only
 *   POST /check   { session, grantId }            checkGrant
 *   POST /timing  { n? }                          Q37 per-leg timings (n 1..50, default 20)
 *
 * Caller obligations it models (§4.5, §5.10): the display shows the entry's
 * label (as the vault lists it) and the host; `requestDigest` covers the
 * entry `ref` and `version`; `/redeem` re-runs the whole decision path and
 * recomputes both digests; `release` is sent only once the approvals Worker
 * announces `RELEASE_FEATURE`; locators read with the value are re-checked
 * against the host. `/release` returns the field names and the SHA-256 of
 * each value, never a value, so the harness can check the right secret was
 * released without it leaving this Worker. Nothing is logged.
 *
 * Capability, target, host, principal, display, tier and grant are fixed
 * here; nothing else in a body is read. It imports only the contract: no
 * vault adapter or credential-naming code is bundled (config test).
 */
import {
  APPROVAL_CONTRACT,
  b64urlEncode,
  concat,
  displayDigestHex,
  hex,
  isReleaseRef,
  isReleaseVersion,
  LIMITS,
  locatorMatches,
  lp,
  opt,
  RELEASE_FEATURE,
  RELEASE_REFUSAL_CODES,
  sha256,
  utf8,
  VAULT_CONTRACT,
  type ApprovalRequest,
  type Caller,
  type ConsumerApi,
  type ConsumerEntry,
  type Display,
  type HelloResult,
  type Locator,
  type ProviderApi,
} from "@papers-please/contract";

export interface Env {
  APPROVALS: ProviderApi;
  VAULT: ConsumerApi;
  STUB_CONSUMER_KEY?: string;
}

/** Q43 fixed request content. */
export const DEPLOYMENT = "vault-stub-consumer-dev";
export const PRINCIPAL = "release-check";
export const CAPABILITY = "stub-consumer:release";
export const HOST = "release-check.example.com";
export const TARGET = { kind: "host", value: HOST } as const;
export const ACTION = `Release a test credential for ${HOST}`;
export const CLIENT_LABEL = "release-check harness";
export const HEADLINE = "Release a stored test credential";
export const MAX_WAIT_MS = 25_000;
/** Q37: samples per leg by default, and the most one call may take. */
export const TIMING_DEFAULT_N = 20;
export const TIMING_MAX_N = 50;
/** The session the timing route uses (it only picks the sessionRef). */
const TIMING_SESSION = "a29-timing";
const MIN_KEY_LENGTH = 32;
const REQUEST_DOMAIN = "stub-consumer-release-v1";

const SESSION_RE = /^[A-Za-z0-9_-]{1,64}$/;
const APPROVAL_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const GRANT_ID_RE = /^[A-Za-z0-9_-]{22}$/;
/** Errors whose message is a fixed papers-please code may be passed on; any other text is not. */
const FIXED_ERROR = /^papers-please(?: vault)?: [a-z_]{1,64}$/;

const encoder = new TextEncoder();

/**
 * SHA-256 hex of a released value. Uses `TextEncoder`, not the contract's
 * `utf8`, so a lone surrogate in a value is hashed (as U+FFFD) instead of
 * throwing.
 */
async function sha256HexOf(s: string): Promise<string> {
  return hex(await sha256(encoder.encode(s)));
}

/**
 * True when `header` is exactly `Bearer <secret>`. Both sides are hashed
 * first so the comparison is fixed length, then compared with
 * `timingSafeEqual`.
 */
export async function bearerMatches(header: string | null, secret: string | undefined): Promise<boolean> {
  if (typeof secret !== "string" || secret.length < MIN_KEY_LENGTH) return false;
  if (header === null || !header.startsWith("Bearer ")) return false;
  // Raw digests: timingSafeEqual needs ArrayBuffers.
  const [a, b] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(header.slice(7))),
    crypto.subtle.digest("SHA-256", encoder.encode(secret)),
  ]);
  return crypto.subtle.timingSafeEqual(a, b);
}

/** §4.2: SHA-256("papers-please-approval-session" ‖ session id)[0..8], 16 hex. */
export async function sessionRefOf(session: string): Promise<string> {
  return hex(await sha256(utf8(`papers-please-approval-session${session}`))).slice(0, LIMITS.sessionRefHex);
}

/**
 * Q43 `requestDigest` (§4.5: for a secret release it includes the entry
 * `ref` and `version`): SHA-256(LP("stub-consumer-release-v1") ‖
 * LP(deployment) ‖ LP(capability) ‖ LP(host) ‖ LP(ref) ‖ OPT(version)).
 */
export async function requestDigestHex(ref: string, version: string | undefined): Promise<string> {
  return hex(await sha256(concat(lp(REQUEST_DOMAIN), lp(DEPLOYMENT), lp(CAPABILITY), lp(HOST), lp(ref), opt(version))));
}

/** The approval page shows the entry's label, as the vault lists it, and the host (Q43). */
export function displayFor(entry: ConsumerEntry, version: string | undefined): Display {
  return {
    headline: HEADLINE,
    facts: { entry: entry.label, host: HOST, ...(version === undefined ? {} : { version }) },
  };
}

async function callerFor(session: string): Promise<Caller> {
  return { principal: PRINCIPAL, sessionRef: await sessionRefOf(session), clientLabel: CLIENT_LABEL };
}

/** Nearest-rank percentile of `samples` (NaN for none). */
export function percentile(samples: readonly number[], p: number): number {
  if (samples.length === 0) return Number.NaN;
  const sorted = [...samples].sort((a, b) => a - b);
  const rank = Math.max(1, Math.ceil((p / 100) * sorted.length));
  return sorted[Math.min(rank, sorted.length) - 1]!;
}

// ------------------------------------------------------------------ errors

class HttpError extends Error {
  constructor(
    readonly status: number,
    readonly body: { error: string },
  ) {
    super(body.error);
  }
}
const badRequest = () => new HttpError(400, { error: "bad request" });
const notFound = () => new HttpError(404, { error: "not found" });
const conflict = (error: string) => new HttpError(409, { error });

// ------------------------------------------------------------------ body fields

function own(body: object, key: string): unknown {
  const d = Object.getOwnPropertyDescriptor(body, key);
  return d && "value" in d ? d.value : undefined;
}

function sessionOf(body: object): string {
  const s = own(body, "session");
  if (typeof s !== "string" || !SESSION_RE.test(s)) throw badRequest();
  return s;
}

function refOf(body: object): { ref: string; version: string | undefined } {
  const ref = own(body, "ref");
  const version = own(body, "version");
  if (typeof ref !== "string" || !isReleaseRef(ref)) throw badRequest();
  if (version !== undefined && (typeof version !== "string" || !isReleaseVersion(version))) throw badRequest();
  return { ref, version };
}

function idOf(body: object, key: string, re: RegExp): string {
  const id = own(body, key);
  if (typeof id !== "string" || !re.test(id)) throw badRequest();
  return id;
}

function waitMsOf(body: object): number {
  const w = own(body, "waitMs");
  if (typeof w !== "number" || !Number.isFinite(w)) return MAX_WAIT_MS;
  return Math.min(MAX_WAIT_MS, Math.max(0, Math.floor(w)));
}

function timingNOf(body: object): number {
  const n = own(body, "n");
  if (n === undefined) return TIMING_DEFAULT_N;
  if (typeof n !== "number" || !Number.isInteger(n) || n < 1 || n > TIMING_MAX_N) throw badRequest();
  return n;
}

// ------------------------------------------------------------------ checks

function inRange(h: HelloResult | undefined, contract: number): h is HelloResult {
  return (
    typeof h === "object" &&
    h !== null &&
    typeof h.contract === "number" &&
    typeof h.minContract === "number" &&
    h.minContract <= contract &&
    contract <= h.contract
  );
}

function announcesRelease(h: HelloResult | undefined): boolean {
  return inRange(h, APPROVAL_CONTRACT) && Array.isArray(h.features) && h.features.includes(RELEASE_FEATURE);
}

/** The vault's served contract range must cover VAULT_CONTRACT before anything else is sent to it. */
async function vaultReady(env: Env): Promise<void> {
  if (!inRange(await env.VAULT.hello(), VAULT_CONTRACT)) throw conflict("vault contract mismatch");
}

/**
 * The decision path for one entry: the vault must list it for the host,
 * with a label and (when given) the same version. Re-run on every request
 * and redeem (§4.5 replay rule).
 */
async function decide(env: Env, session: string, ref: string, version: string | undefined) {
  await vaultReady(env);
  const caller = await callerFor(session);
  const listed = await env.VAULT.listEntries({ caller, host: HOST });
  const entries: unknown[] = Array.isArray(listed?.entries) ? listed.entries : [];
  const entry = entries.find((e): e is ConsumerEntry => {
    if (typeof e !== "object" || e === null) return false;
    const c = e as Partial<ConsumerEntry>;
    return (
      c.ref === ref &&
      typeof c.label === "string" &&
      c.label.length > 0 &&
      (version === undefined || c.version === version) &&
      Array.isArray(c.locators) &&
      locatorMatches(c.locators, HOST)
    );
  });
  if (entry === undefined) throw notFound();
  const display = displayFor(entry, version);
  const [requestDigest, displayDigest] = await Promise.all([requestDigestHex(ref, version), displayDigestHex(display, ACTION)]);
  return { caller, display, requestDigest, displayDigest };
}

async function buildRequest(env: Env, session: string, ref: string, version: string | undefined): Promise<ApprovalRequest> {
  const { caller, display, requestDigest, displayDigest } = await decide(env, session, ref, version);
  return {
    caller,
    capability: CAPABILITY,
    target: { ...TARGET },
    display,
    requestDigest,
    displayDigest,
    tier: 2,
    minTier: 2,
    grant: "once",
    channel: "push",
    action: ACTION,
    idempotencyKey: requestDigest + displayDigest + caller.sessionRef,
    release: version === undefined ? { ref } : { ref, version },
  };
}

interface ReleaseOutcome {
  ok: boolean;
  code?: string;
  fieldNames: string[];
  valueSha256: string[];
}

const refused = (code: string): ReleaseOutcome => ({ ok: false, code, fieldNames: [], valueSha256: [] });

function isLocators(x: unknown): x is Locator[] {
  return Array.isArray(x) && x.every((l) => typeof l === "object" && l !== null && typeof l.host === "string" && (l.match === "exact" || l.match === "subdomains"));
}

/**
 * Turns a `ConsumerApi.release` answer into names and digests. Values are
 * hashed and dropped here; a shape this does not recognise is a refusal.
 */
async function digestRelease(res: unknown): Promise<ReleaseOutcome> {
  if (typeof res !== "object" || res === null) return refused("unavailable");
  const r = res as Record<string, unknown>;
  if (r.ok === false) {
    const code = (RELEASE_REFUSAL_CODES as readonly unknown[]).includes(r.code) ? (r.code as string) : "unavailable";
    return refused(code);
  }
  if (r.ok !== true || !Array.isArray(r.fields) || !isLocators(r.locators)) return refused("unavailable");
  const fields = r.fields as unknown[];
  if (!fields.every((f) => typeof f === "object" && f !== null && typeof (f as { name?: unknown }).name === "string" && typeof (f as { value?: unknown }).value === "string")) {
    return refused("unavailable");
  }
  // The consumer re-checks the locators read with the value (§5.10).
  if (!locatorMatches(r.locators, HOST)) return refused("locator_mismatch");
  const named = fields as Array<{ name: string; value: string }>;
  return { ok: true, fieldNames: named.map((f) => f.name), valueSha256: await Promise.all(named.map((f) => sha256HexOf(f.value))) };
}

// ------------------------------------------------------------------ timing (Q37)

interface Leg {
  samples: number[];
  p50: number;
  p95: number;
}

function randomGrantId(): string {
  return b64urlEncode(crypto.getRandomValues(new Uint8Array(16)));
}

async function timed<T>(samples: number[], fn: () => Promise<T>): Promise<T> {
  const started = Date.now();
  const out = await fn();
  samples.push(Date.now() - started);
  return out;
}

async function timing(env: Env, n: number) {
  const caller = await callerFor(TIMING_SESSION);
  const raw = { vaultHello: [] as number[], list: [] as number[], refusedRelease: [] as number[], approvalsHello: [] as number[] };
  const refusedCodes: Record<string, number> = {};
  let listedEntries = 0;
  for (let i = 0; i < n; i++) {
    // (a) consumer → vault: props must pass the CONSUMERS check for hello to answer.
    await timed(raw.vaultHello, () => env.VAULT.hello());
    // (b) consumer → vault → Connect (metadata only).
    const listed = await timed(raw.list, () => env.VAULT.listEntries({ caller, host: HOST }));
    const entries = Array.isArray(listed?.entries) ? listed.entries : [];
    listedEntries = entries.length;
    const ref = typeof entries[0]?.ref === "string" ? entries[0].ref : "release-check-timing";
    // (c) consumer → vault → approvals verifier → refusal, for a grant id nobody holds.
    const res = await timed(raw.refusedRelease, () =>
      env.VAULT.release({ caller, grantId: randomGrantId(), capability: CAPABILITY, target: { ...TARGET }, ref }),
    );
    const code = typeof res === "object" && res !== null && res.ok === false && typeof res.code === "string" ? res.code : res?.ok === true ? "ok" : "unknown";
    refusedCodes[code] = (refusedCodes[code] ?? 0) + 1;
    // (d) consumer → approvals.
    await timed(raw.approvalsHello, () => env.APPROVALS.hello());
  }
  const leg = (samples: number[]): Leg => ({ samples, p50: percentile(samples, 50), p95: percentile(samples, 95) });
  return {
    n,
    legs: { vaultHello: leg(raw.vaultHello), list: leg(raw.list), refusedRelease: leg(raw.refusedRelease), approvalsHello: leg(raw.approvalsHello) },
    refusedCodes,
    listedEntries,
  };
}

// ------------------------------------------------------------------ routes

type Route = (env: Env, body: object) => Promise<unknown>;

const ROUTES: Record<string, Route> = {
  "/hello": async (env) => {
    const [approvals, vault] = await Promise.all([env.APPROVALS.hello(), env.VAULT.hello()]);
    return { approvals, vault, release: announcesRelease(approvals), contractsOk: inRange(approvals, APPROVAL_CONTRACT) && inRange(vault, VAULT_CONTRACT) };
  },
  "/list": async (env, body) => {
    const session = sessionOf(body);
    await vaultReady(env);
    return env.VAULT.listEntries({ caller: await callerFor(session), host: HOST });
  },
  "/request": async (env, body) => {
    const session = sessionOf(body);
    const { ref, version } = refOf(body);
    if (!announcesRelease(await env.APPROVALS.hello())) throw conflict("release not announced");
    return env.APPROVALS.requestApproval(await buildRequest(env, session, ref, version));
  },
  "/await": async (env, body) => {
    const session = sessionOf(body);
    const approvalId = idOf(body, "approvalId", APPROVAL_ID_RE);
    return env.APPROVALS.getApproval({ caller: await callerFor(session), approvalId, waitMs: waitMsOf(body) });
  },
  "/redeem": async (env, body) => {
    const session = sessionOf(body);
    const { ref, version } = refOf(body);
    const { caller, requestDigest, displayDigest } = await decide(env, session, ref, version);
    return env.APPROVALS.redeemGrant({ caller, capability: CAPABILITY, target: { ...TARGET }, requestDigest, displayDigest });
  },
  "/release": async (env, body) => {
    const session = sessionOf(body);
    const grantId = idOf(body, "grantId", GRANT_ID_RE);
    const { ref, version } = refOf(body);
    await vaultReady(env);
    const caller = await callerFor(session);
    let res: unknown;
    try {
      res = await env.VAULT.release({ caller, grantId, capability: CAPABILITY, target: { ...TARGET }, ref, ...(version === undefined ? {} : { version }) });
    } catch {
      // Never pass an exception's text on from the release path.
      throw new HttpError(502, { error: "rpc failed" });
    }
    return digestRelease(res);
  },
  "/check": async (env, body) => {
    const session = sessionOf(body);
    const grantId = idOf(body, "grantId", GRANT_ID_RE);
    return env.APPROVALS.checkGrant({ caller: await callerFor(session), grantId });
  },
  "/timing": async (env, body) => timing(env, timingNOf(body)),
};

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body ?? null), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
  });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (!(await bearerMatches(request.headers.get("Authorization"), env.STUB_CONSUMER_KEY))) {
      return json({ error: "forbidden" }, 403);
    }
    const path = new URL(request.url).pathname;
    const route = Object.hasOwn(ROUTES, path) ? ROUTES[path] : undefined;
    if (route === undefined) return json({ error: "not found" }, 404);
    if (request.method !== "POST") return json({ error: "method not allowed" }, 405);
    let body: unknown;
    try {
      body = await request.json();
    } catch {
      return json({ error: "bad request" }, 400);
    }
    if (typeof body !== "object" || body === null || Array.isArray(body)) return json({ error: "bad request" }, 400);
    try {
      return json(await route(env, body));
    } catch (err) {
      if (err instanceof HttpError) return json(err.body, err.status);
      const message = err instanceof Error ? err.message : "";
      return json({ error: FIXED_ERROR.test(message) ? message : "rpc failed" }, 502);
    }
  },
};
