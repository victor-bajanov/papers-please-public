// SPDX-License-Identifier: BUSL-1.1
/**
 * Helpers for the chain suite (P3-11): calls through the stub consumer's two
 * real bindings, the fake Connect tap's record, the tail Workers' captured
 * console lines and exceptions, and the release request a consumer builds
 * (§4.5, §5.10: the display shows the entry label and host, and
 * `requestDigest` covers the entry `ref` and `version`).
 *
 * The phase-1 enrolment, link and approval ceremonies come from
 * test/support/world.ts unchanged; its stub helpers address a binding
 * by name, so they work with the chain consumer's `/call` route.
 */
import { env } from "cloudflare:test";
import { displayDigestHex, type ApprovalRequest, type Display } from "@papers-please/contract";
import { hexOf } from "../../src/util/bytes";
import { lp, opt, sha256Hex } from "../../src/util/lp";
import { enrol, linkCodeFor, linkOnSite, subscribe, type PocStub, type User } from "../support/world";
import { SEED } from "./topology";

export type ConsumerBinding = "CHAIN_CONSUMER" | "CHAIN_CONSUMER_GHOST" | "CHAIN_CONSUMER_VIA_GHOST" | "CHAIN_CONSUMER_VIA_DOWN" | "CHAIN_CONSUMER_VIA_REPINNED";

/** The stub consumer's answer: the RPC's return or its error message, and the RPC's time measured inside the consumer. */
export type Envelope = { ok: true; value: unknown; ms: number } | { ok: false; error: string; ms: number };

function bindingOf(name: string): Fetcher {
  return (env as unknown as Record<string, Fetcher>)[name]!;
}

async function post(binding: string, path: string, body: unknown): Promise<Envelope> {
  const res = await bindingOf(binding).fetch(`https://consumer${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return (await res.json()) as Envelope;
}

/** ProviderApi `method` through the consumer's APPROVALS binding. */
export function approvalsCall(binding: ConsumerBinding, method: string, args?: unknown): Promise<Envelope> {
  return post(binding, "/call", { method, args });
}

/** ConsumerApi `method` through the consumer's VAULT binding. */
export function vaultCall(binding: ConsumerBinding, method: string, args?: unknown): Promise<Envelope> {
  return post(binding, "/vault", { method, args });
}

/** The value of a successful ConsumerApi call; throws with the error otherwise. */
export async function vaultOk<T = Record<string, unknown>>(binding: ConsumerBinding, method: string, args?: unknown): Promise<T> {
  const r = await vaultCall(binding, method, args);
  if (!r.ok) throw new Error(`vault ${method} failed: ${r.error}`);
  return r.value as T;
}

/** The value of a successful ProviderApi call; throws with the error otherwise. */
export async function approvalsOk<T = Record<string, unknown>>(binding: ConsumerBinding, method: string, args?: unknown): Promise<T> {
  const r = await approvalsCall(binding, method, args);
  if (!r.ok) throw new Error(`approvals ${method} failed: ${r.error}`);
  return r.value as T;
}

/** Asks the stub consumer to log `canary` (the consumers' tail positive control). */
export async function logCanary(canary: string): Promise<void> {
  const res = await bindingOf("CHAIN_CONSUMER").fetch("https://consumer/log-canary", { method: "POST", body: JSON.stringify({ canary }) });
  if (res.status !== 204) throw new Error(`log-canary: ${res.status}`);
}

/** Asks the stub consumer to leave a promise rejected with `canary` unhandled. */
export async function rejectCanary(canary: string): Promise<void> {
  const res = await bindingOf("CHAIN_CONSUMER").fetch("https://consumer/reject-canary", { method: "POST", body: JSON.stringify({ canary }) });
  if (res.status !== 204) throw new Error(`reject-canary: ${res.status}`);
}

/** Asks the tap to leave a promise rejected with `canary` unhandled, and to throw `canary` from its fetch handler. */
export async function tapFaultCanaries(rejected: string, thrown: string): Promise<void> {
  const rej = await bindingOf("CHAIN_TAP").fetch("https://tap.control/reject-canary", { method: "POST", body: JSON.stringify({ canary: rejected }) });
  if (rej.status !== 204) throw new Error(`tap reject-canary: ${rej.status}`);
  try {
    await bindingOf("CHAIN_TAP").fetch("https://tap.control/throw-canary", { method: "POST", body: JSON.stringify({ canary: thrown }) });
  } catch {
    // the throw surfaces to this caller as an error or a 500; only the tail matters here
  }
}

/** Asks the tap to log `canary` (the tap's tail positive control). */
export async function tapLogCanary(canary: string): Promise<void> {
  const res = await bindingOf("CHAIN_TAP").fetch("https://tap.control/log-canary", { method: "POST", body: JSON.stringify({ canary }) });
  if (res.status !== 204) throw new Error(`tap log-canary: ${res.status}`);
}

// ---------------------------------------------------------------------------
// The fake Connect tap

export interface TapRecord {
  method: string;
  path: string;
  status: number;
}

export async function tapLog(): Promise<TapRecord[]> {
  return (await (await bindingOf("CHAIN_TAP").fetch("https://tap.control/log")).json()) as TapRecord[];
}

export async function tapReset(): Promise<void> {
  await bindingOf("CHAIN_TAP").fetch("https://tap.control/reset", { method: "POST" });
}

/** Connect requests that read an item (and so a value): `/v1/vaults/<vault>/items/<item>`. */
export function itemFetches(log: TapRecord[]): TapRecord[] {
  return log.filter((r) => /^\/v1\/vaults\/[^/]+\/items\/[^/]+/.test(r.path));
}

/** Connect requests that list a vault's items (metadata only): `/v1/vaults/<vault>/items`. */
export function itemLists(log: TapRecord[]): TapRecord[] {
  return log.filter((r) => /^\/v1\/vaults\/[^/]+\/items$/.test(r.path));
}

// ---------------------------------------------------------------------------
// The tail Workers (one per group of chain Workers)

/** Which tail Worker to read: one per group of chain Workers (topology.ts `TAILS`). */
export type TailGroup = "CONSUMERS" | "VAULTS" | "FAKE_CONNECT" | "TAP" | "VERIFIER";

const TAIL_GROUPS: readonly TailGroup[] = ["CONSUMERS", "VAULTS", "FAKE_CONNECT", "TAP", "VERIFIER"];

export interface TailEvent {
  entrypoint: string | null;
  rpcMethod: string | null;
  outcome: string | null;
  logs: Array<{ level: string; message: string[] }>;
  exceptions: Array<{ name: string; message: string }>;
}

/** One group's tail events, oldest first. */
export async function tailEvents(group: TailGroup): Promise<TailEvent[]> {
  return (await (await bindingOf(`CHAIN_TAIL_${group}`).fetch("https://tail/events")).json()) as TailEvent[];
}

/** Every group's tail events, by group. */
export async function allTailEvents(): Promise<Record<TailGroup, TailEvent[]>> {
  const pairs = await Promise.all(TAIL_GROUPS.map(async (g) => [g, await tailEvents(g)] as const));
  return Object.fromEntries(pairs) as Record<TailGroup, TailEvent[]>;
}

export async function tailReset(): Promise<void> {
  await Promise.all(TAIL_GROUPS.map((g) => bindingOf(`CHAIN_TAIL_${g}`).fetch("https://tail/reset", { method: "POST" })));
}

/** Polls the tails until `ready` holds (a tail event arrives after its invocation ends); throws after `ms`. */
export async function waitForTails(ready: (byGroup: Record<TailGroup, TailEvent[]>) => boolean, ms = 10_000): Promise<Record<TailGroup, TailEvent[]>> {
  const until = Date.now() + ms;
  for (;;) {
    const byGroup = await allTailEvents();
    if (ready(byGroup)) return byGroup;
    if (Date.now() > until) {
      const shape = TAIL_GROUPS.map((g) => `${g}: ${byGroup[g].length} events, ${tailLines(byGroup[g]).length} lines`).join("; ");
      throw new Error(`tails not ready after ${ms} ms: ${shape}`);
    }
    await new Promise((r) => setTimeout(r, 50));
  }
}

/** Every console line and exception of `events`, one string each (message parts joined by a space). */
export function tailLines(events: TailEvent[]): string[] {
  return events.flatMap((e) => [...e.logs.map((l) => l.message.join(" ")), ...e.exceptions.map((x) => `${x.name}: ${x.message}`)]);
}

/** Every line of every group. */
export function allTailLines(byGroup: Record<TailGroup, TailEvent[]>): string[] {
  return TAIL_GROUPS.flatMap((g) => tailLines(byGroup[g]));
}

/** Polls every tail until its event count has stopped growing for `quietMs` (or `maxMs` passed); the settled events. */
export async function settledTails(quietMs = 300, maxMs = 5_000): Promise<Record<TailGroup, TailEvent[]>> {
  const until = Date.now() + maxMs;
  let last = -1;
  let stableSince = Date.now();
  for (;;) {
    const byGroup = await allTailEvents();
    const n = TAIL_GROUPS.reduce((k, g) => k + byGroup[g].length, 0);
    if (n !== last) {
      last = n;
      stableSince = Date.now();
    } else if (Date.now() - stableSince >= quietMs || Date.now() > until) {
      return byGroup;
    }
    await new Promise((r) => setTimeout(r, 50));
  }
}

// ---------------------------------------------------------------------------
// The runner's console (the approvals Worker runs in the runner isolate)

const CONSOLE_METHODS = ["log", "info", "warn", "error", "debug", "trace"] as const;

export interface RunnerConsole {
  /** Every line any console method printed while installed, in order. */
  readonly lines: string[];
  restore(): void;
}

/**
 * Records every console call in the runner isolate (the approvals Worker
 * included) and still prints it. Plain wrappers rather than `vi.spyOn`, so a
 * nested spy elsewhere cannot silently detach the recording.
 */
export function recordRunnerConsole(): RunnerConsole {
  const lines: string[] = [];
  const target = console as unknown as Record<string, (...a: unknown[]) => void>;
  const originals = CONSOLE_METHODS.map((m) => [m, target[m]!] as const);
  for (const [m, orig] of originals) {
    target[m] = (...a: unknown[]) => {
      lines.push(a.map((x) => (typeof x === "string" ? x : JSON.stringify(x))).join(" "));
      orig.apply(console, a);
    };
  }
  return {
    lines,
    restore: () => {
      for (const [m, orig] of originals) target[m] = orig;
    },
  };
}

/** The `AUDIT` lines among `lines` from index `from`, parsed. */
export function auditFrom(lines: readonly string[], from = 0): Array<Record<string, unknown>> {
  return lines
    .slice(from)
    .filter((l) => l.startsWith("AUDIT "))
    .map((l) => JSON.parse(l.slice(6)) as Record<string, unknown>);
}

/** Encodings of the seeded value a leak could take: as is, its distinctive tail, base64, base64url, hex and URI-encoded. */
export function valueForms(value: string = SEED.value): string[] {
  const bytes = new TextEncoder().encode(value);
  const b64 = btoa(String.fromCharCode(...bytes));
  return [value, value.slice(-20), b64, b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""), hexOf(bytes), encodeURIComponent(value)];
}

// ---------------------------------------------------------------------------
// The consumer's release request

export const CAPABILITY = "stub-consumer:release";
export const REUSE_CAPABILITY = "stub-consumer:reuse";
export const TARGET = { kind: "host", value: SEED.host } as const;
const ACTION = `Release a test credential for ${SEED.host}`;
const REQUEST_DOMAIN = "stub-consumer-release-v1";

/** SHA-256(LP(domain) ‖ LP(deployment) ‖ LP(capability) ‖ LP(host) ‖ LP(ref) ‖ OPT(version)), as Q43. */
async function requestDigest(capability: string, ref: string, version: string | undefined): Promise<string> {
  return sha256Hex(lp(REQUEST_DOMAIN), lp("browser-test"), lp(capability), lp(SEED.host), lp(ref), opt(version));
}

export interface ReleaseAsk {
  principal: string;
  sessionRef: string;
  capability?: string;
  ref?: string;
  version?: string;
  /** Ask for a reusable grant (with a matching tenant policy rule). */
  reuse?: boolean;
}

/** The ApprovalRequest the consumer sends for a release of `ref` at `version` (defaults: the seeded entry). */
export async function releaseRequest(a: ReleaseAsk): Promise<ApprovalRequest> {
  const capability = a.capability ?? CAPABILITY;
  const ref = a.ref ?? SEED.itemId;
  const version = a.version ?? SEED.version;
  const display: Display = { headline: "Release a stored test credential", facts: { entry: SEED.label, host: SEED.host, version } };
  const [rd, dd] = await Promise.all([requestDigest(capability, ref, version), displayDigestHex(display, ACTION)]);
  return {
    caller: { principal: a.principal, sessionRef: a.sessionRef, clientLabel: "chain suite" },
    capability,
    category: "read",
    target: { ...TARGET },
    display,
    reason: "The chain suite asked for the test credential.",
    requestDigest: rd,
    displayDigest: dd,
    tier: 2,
    minTier: 2,
    grant: a.reuse === true ? { maxReuseSeconds: 600 } : "once",
    channel: "push",
    action: ACTION,
    idempotencyKey: rd + dd + a.sessionRef,
    release: { ref, version },
  };
}

/** `ConsumerApi.release` arguments for `grantId`; override any field. */
export function releaseArgs(
  grantId: string,
  o: { principal: string; sessionRef: string; capability?: string; ref?: string; version?: string; host?: string },
): Record<string, unknown> {
  return {
    caller: { principal: o.principal, sessionRef: o.sessionRef },
    grantId,
    capability: o.capability ?? CAPABILITY,
    target: { kind: "host", value: o.host ?? SEED.host },
    ref: o.ref ?? SEED.itemId,
    version: o.version ?? SEED.version,
  };
}

/**
 * A new acme user, enrolled with a soft passkey, subscribed, and linked to `principal` for `browser-test`
 * through the chain consumer. `userId` (one of the topology's `USER_IDS`) gives the user the id the vault's
 * `SCOPES` pins (P3-14).
 */
export async function linkedThroughChain(subject: string, principal: string, sessionRef: string, userId?: string): Promise<User> {
  const u = await enrol("acme", { subject, email: `${subject}@example.test` }, "user", undefined, userId);
  await subscribe(u);
  const code = await linkCodeFor("CHAIN_CONSUMER" as PocStub, await releaseRequest({ principal, sessionRef }));
  const linked = await linkOnSite(u, code);
  if (linked.status !== 200) throw new Error(`link ${subject}: ${linked.status} ${await linked.text()}`);
  return u;
}

/** A well-formed grant id no grant has (22 base64url characters). */
export const UNKNOWN_GRANT = "UnknownGrantId00000000";
