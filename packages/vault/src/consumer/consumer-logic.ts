// SPDX-License-Identifier: BUSL-1.1
/**
 * The `ConsumerApi` logic (design §5.10 flow and checks; plan Q32; V2, V4,
 * V5, V7). The entrypoint class (`consumer-api.ts`) builds it per call with
 * `createConsumerApi(this.ctx.props, deps)`.
 *
 * Every method, `hello` included, first loads the whole config
 * (`deps.config()`, the memoised `loadConfig`) and only then checks the
 * binding's props against its `CONSUMERS` (P3-05 L4). A config that is not
 * valid as a whole throws `unavailable` and writes one `config.invalid` line
 * per isolate and config; a props mismatch throws `registry_mismatch` or
 * `contract_mismatch` and writes `consumer.registry-mismatch`. Tenant,
 * deployment and provider come only from that check (V7); arguments are
 * validated into fresh objects and unknown keys dropped (`validate.ts`).
 *
 * `release`, in order (Q32): props; arguments (`invalid_request`); the
 * caller's own scope (none: `no_grant`); the adapter for that scope over
 * its transport (none: `unavailable`, before the verify, so a once grant is
 * not used up, CR#2); the adapter's `canServe(ref, version)` (not `true`:
 * `unavailable`, also before the verify, MYTHOS L3); the Connect port's
 * `ready(CONNECT_READY_MS)` (plan C6: `"timeout"` is `unavailable` with a
 * 5 second hint, still before the verify, so a cold start costs time, never
 * a grant, N5); `verifyForRelease` with the
 * props-derived tenant and deployment and the scope's pinned `approverRef`
 * (P3-14; a throw or timeout: `unavailable`;
 * anything but a well-formed, unexpired `{ ok: true }`: `no_grant`); only
 * then `fetchEntry` (V5); then the value checks. A fetch that fails after a
 * successful verify is a refusal and nothing is undone: a once grant stays
 * burned (decision 60). Any unexpected throw after validation is
 * `unavailable` (V4).
 *
 * `releaseSet` (RS-11, plan RS24) follows the same order for a site release
 * set under one grant: props; arguments (`validateReleaseSetArgs`: the
 * suffix rule and strict order of RS4, `invalid_request`); the caller's
 * scope; the adapter; `canServe` for every entry; ready;
 * `verifySiteRelease` with the site as target and the entries (a missing
 * method, a throw or a timeout: `unavailable`); every entry fetched; every
 * entry checked against its own host (`locator_mismatch` per entry). It is
 * all or nothing: any refusal drops every value read and answers one code for
 * the whole set; `notAfter` is the smallest of every entry's and the grant's.
 * On both paths the value checks and the grant's expiry are read at one
 * instant after the last fetch, so a grant that expired during the fetches
 * releases nothing (`no_grant`) and an entry whose own limit passed is
 * `entry_inactive`.
 * One `vault.release-set` line per call, success or refusal.
 *
 * The verifier's one coded refusal, `too_many_live_hosts` (RS26), reaches the
 * consumer on both `release` and `releaseSet` with its `retryAfterSeconds`
 * clamped to a whole number of seconds in 1..`MAX_RETRY_AFTER` (rounded up);
 * a cap refusal without a numeric retry-after is malformed and, like every
 * other non-ok answer, `no_grant`.
 *
 * The ready step is credentialed (plan §15 "C6 readiness needs a token",
 * R27): `ready` carries `vault.prime(scope)` of the caller's resolved
 * scope, so the port can send Connect the one token-bearing request that
 * starts its sync; nothing primes before the checks above.
 *
 * `listEntries` waits for the same `ready` after its own checks (scope,
 * adapter, cursor) and before the adapter call; a timeout is `unavailable`
 * and Connect is sent nothing (C6, C8). A refused request never asks for
 * `ready`, and `hello` never does, so neither wakes the container. After a
 * `"cold"` ready, an adapter call that fails `unavailable` is retried once
 * after `COLD_RETRY_DELAY_MS`; the first attempt, the pause and the retry
 * share one adapter window, so a first attempt that left under
 * `COLD_RETRY_MIN_BUDGET_MS` of it is not retried and the pause ends with
 * the window (C7, R7, R30). Never after
 * `"warm"`, never for another code. The `vault.list` and `vault.release`
 * lines of a request that reached `ready` carry `connect` and `readyMs`
 * (C13).
 *
 * Nothing read from the vault, the verifier or the arguments reaches an
 * error or a log line: errors are the fixed refusals of `util/errors.ts`,
 * and each call writes one `AUDIT` line of digests and codes (V2). Released
 * values leave only in the return value.
 */
import {
  locatorMatches,
  RELEASE_SET_FEATURE,
  siteReleaseSetRefOf,
  VAULT_LIMITS,
  type ConsumerApi,
  type GrantVerifierApi,
  type HelloResult,
  type ListEntriesResult,
  type Locator,
  type ReleasedField,
  type ReleaseRefusalCode,
  type ReleaseResult,
  type ReleaseSetResult,
  type VerifyForReleaseArgs,
  type VerifySiteReleaseArgs,
} from "@papers-please/contract";
import type { ServingAdapter } from "../adapters/registry";
import { auditLine, type AuditCode, type AuditEntry } from "../audit/log-line";
import { checkConsumerProps, MIN_CONTRACT, SERVED_CONTRACT, type CheckedConsumer } from "../config/consumers";
import type { VaultConfig } from "../config/load";
import { configOrReport } from "../config/report-invalid";
import { scopeFor, type ResolvedScope } from "../config/scopes";
import type { Env } from "../env";
import { matchEntriesFrom, orderedLocators } from "../index/url-index";
import { utf8ByteLength } from "../util/bytes";
import { vaultRefusal, vaultRefusalCodeOf } from "../util/errors";
import { ownValue } from "../util/own";
import { C0_C1_CONTROL, isCleanText } from "../util/text";
import { freshVaultError, isUnavailableVaultError, MAX_RETRY_AFTER } from "../util/vault-error";
import { within } from "../util/within";
import type { AdapterPort } from "./adapter-port";
import { COLD_RETRY_DELAY_MS, COLD_RETRY_MIN_BUDGET_MS, CONNECT_READY_MS, CONNECT_READY_RETRY_AFTER_S, type ConnectReadiness } from "./connect-port";
import { decodeListCursor, encodeListCursor, type ListPosition } from "./list-cursor";
import { validateListArgs, validateReleaseArgs, validateReleaseSetArgs, type ValidReleaseArgs, type ValidReleaseSetArgs } from "./validate";

/** The methods the entrypoint serves; `releaseLease` is absent (Q39). */
export const CONSUMER_API_METHODS = ["hello", "listEntries", "release", "releaseSet"] as const;

export type ServedConsumerApi = Required<Pick<ConsumerApi, (typeof CONSUMER_API_METHODS)[number]>>;

/** Q32: the verifier call's limit. */
export const VERIFY_TIMEOUT_MS = 2000;
/** Q32: each adapter call's limit. */
export const ADAPTER_TIMEOUT_MS = 4000;

/**
 * How long past its own limit the logic waits for the port's `ready`, which
 * resolves `"timeout"` at the limit by itself (`connect-port.ts`); this only
 * bounds a port that breaks that promise.
 */
const READY_GRACE_MS = 250;

/** The longest lease a verifier answer may carry; above it the answer is not a grant (review L2). */
const MAX_LEASE_SECONDS = 3600;
/** Q32 "expiresAt: ISO": UTC, seconds, optional milliseconds, nothing `Date.parse` would also accept. */
const ISO_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{3})?Z$/;
const FIELD_KINDS: ReadonlySet<string> = new Set(["cookie", "header", "password", "text"]);
/**
 * A header or cookie value: printable ASCII only, an allow-list (MYTHOS R1).
 * Nothing that a Latin-1 serialiser could truncate into CR/LF (`čĊ`), no
 * U+2028, bidi override or fullwidth character. Empty matches here; an empty
 * or short value is refused by the `minValueLength` rule (`too_short`).
 */
const HEADER_VALUE = /^[\x20-\x7e]*$/;
/** RFC 9110 §5.6.2 `token` (1*tchar): a header field name. */
const HTTP_TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;

export interface ConsumerDeps {
  env: Pick<Env, "DEPLOYMENT_NAME" | "CONSUMERS" | "SCOPES" | "ISOLATION_POLICY">;
  /** The whole checked config, or null when any part is invalid (`loadConfig`). Called on every method. */
  config(): VaultConfig | null;
  /**
   * The adapter for a scope's kind, bound to the vault transport and a secret
   * port answering only for that scope's slot; undefined when it cannot be
   * built (unknown kind, no transport), which is `unavailable`. Its
   * `canServe(ref, version)` is asked before the verify (MYTHOS L3). Its own
   * `ready(limitMs)` is the Connect port's (R5): the same transport.
   */
  adapterFor: AdapterPort;
  /**
   * `verifySiteRelease` is optional here: an approvals build from before
   * #70 lacks it at run time, and a set release then answers `unavailable`
   * before anything is fetched (D43).
   */
  verifier: Pick<GrantVerifierApi, "verifyForRelease"> & Partial<Pick<GrantVerifierApi, "verifySiteRelease">>;
  now(): number;
  /** Lets an abandoned (timed-out) call settle quietly after the answer. */
  waitUntil(p: Promise<unknown>): void;
  /** Overrides of `VERIFY_TIMEOUT_MS`, `ADAPTER_TIMEOUT_MS` and `CONNECT_READY_MS` (tests). */
  timeouts?: { verifyMs?: number; adapterMs?: number; readyMs?: number };
}

/** Configs already reported invalid in this isolate (one `config.invalid` line each). */
const reportedInvalid = new Set<string>();

/** The deployment a props object claims, for the mismatch line only (the audit line drops a malformed name). */
function claimedDeployment(props: unknown): string | undefined {
  try {
    const d = ownValue(props, "deployment");
    return typeof d === "string" ? d : undefined;
  } catch {
    return undefined;
  }
}

/**
 * A verifier answer rebuilt from its contract fields; null unless it is ok,
 * well-formed and unexpired at `now`: `leaseSeconds` an integer 0..3600 and
 * `expiresAt` a strict ISO UTC timestamp (review L2).
 */
function grantOf(r: unknown, now: number): { leaseSeconds: number; expiresAtMs: number } | null {
  if (typeof r !== "object" || r === null || Array.isArray(r)) return null;
  if (ownValue(r, "ok") !== true) return null;
  const leaseSeconds = ownValue(r, "leaseSeconds");
  const expiresAt = ownValue(r, "expiresAt");
  if (typeof leaseSeconds !== "number" || !Number.isSafeInteger(leaseSeconds) || leaseSeconds < 0 || leaseSeconds > MAX_LEASE_SECONDS) return null;
  if (typeof expiresAt !== "string" || !ISO_UTC.test(expiresAt)) return null;
  const expiresAtMs = Date.parse(expiresAt);
  if (!Number.isFinite(expiresAtMs) || expiresAtMs <= now) return null;
  return { leaseSeconds, expiresAtMs };
}

type Refusal = Extract<ReleaseResult, { ok: false }>;

/**
 * The refusal for a verifier answer that is not a grant (RS26): a
 * well-formed `too_many_live_hosts` passes with its `retryAfterSeconds`
 * clamped to a whole number of seconds in 1..`MAX_RETRY_AFTER`, rounded up
 * so the consumer never retries early; everything else, a cap refusal
 * without a numeric retry-after included, is `no_grant`. Only own data
 * properties are read.
 */
function verifierRefusal(r: unknown): Refusal {
  if (typeof r !== "object" || r === null || Array.isArray(r)) return { ok: false, code: "no_grant" };
  if (ownValue(r, "ok") !== false || ownValue(r, "code") !== "too_many_live_hosts") return { ok: false, code: "no_grant" };
  const retry = ownValue(r, "retryAfterSeconds");
  if (typeof retry !== "number" || Number.isNaN(retry)) return { ok: false, code: "no_grant" };
  return { ok: false, code: "too_many_live_hosts", retryAfterSeconds: Math.min(MAX_RETRY_AFTER, Math.max(1, Math.ceil(retry))) };
}

/**
 * A release refusal for an adapter error (Q32 step 5): the error is first
 * sanitised as the adapter's own errors are (`freshVaultError`), and only
 * that clean code is mapped.
 */
function fetchRefusal(e: unknown): Refusal {
  const { code, retryAfterSeconds } = freshVaultError(e);
  if (code === "not_found") return { ok: false, code: "not_found" };
  if (code === "expired") return { ok: false, code: "entry_inactive" };
  if (code === "throttled" && retryAfterSeconds !== undefined) return { ok: false, code: "unavailable", retryAfterSeconds };
  return { ok: false, code: "unavailable" };
}

/** A value check's refusal: never the verifier's cap code. */
type Checked = { ok: true; fields: ReleasedField[]; locators: Locator[]; notAfter?: number } | { ok: false; code: Exclude<ReleaseRefusalCode, "too_many_live_hosts"> };

/**
 * The vault Worker's own checks on what the adapter read (Q32 step 6), into
 * fresh objects. `version` is the one asked for, if any; `host` is the
 * normalised host the value is released for (validate.ts), which its
 * locators must cover: for a set, each entry's own host.
 */
function checkMaterial(m: unknown, host: string, version: string | undefined, now: number): Checked {
  if (typeof m !== "object" || m === null || Array.isArray(m)) return { ok: false, code: "unavailable" };
  if (version !== undefined && ownValue(m, "version") !== version) return { ok: false, code: "not_found" };
  const notAfter = ownValue(m, "notAfter");
  if (notAfter !== undefined) {
    if (typeof notAfter !== "number" || !Number.isFinite(notAfter)) return { ok: false, code: "unavailable" };
    if (notAfter <= now) return { ok: false, code: "entry_inactive" };
  }
  // ordered as listEntries orders them
  const locators = orderedLocators(ownValue(m, "locators"), host);
  if (!locatorMatches(locators, host)) return { ok: false, code: "locator_mismatch" };

  const raw = ownValue(m, "fields");
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > VAULT_LIMITS.fieldsPerRelease) return { ok: false, code: "unavailable" };
  const fields: ReleasedField[] = [];
  /** Names folded to lower case: names that differ only in case are duplicates, whatever the adapter (P3-13 W1). */
  const names = new Set<string>();
  for (const f of raw as unknown[]) {
    const name = ownValue(f, "name");
    const value = ownValue(f, "value");
    const kind = ownValue(f, "kind");
    if (!isCleanText(name, VAULT_LIMITS.fieldName)) {
      return { ok: false, code: "unavailable" };
    }
    const folded = name.toLowerCase();
    if (names.has(folded) || typeof value !== "string") return { ok: false, code: "unavailable" };
    if (kind !== undefined && (typeof kind !== "string" || !FIELD_KINDS.has(kind))) return { ok: false, code: "unavailable" };
    // A header or cookie the consumer will put on a request: no control
    // character in its name, a value of printable ASCII only (no CR/LF
    // injection, directly or by Latin-1 truncation), and a header name is an
    // RFC 9110 token (MYTHOS L2, R1). Reserved names (Host, Cookie, …) are
    // the phase-5 consumer's to refuse.
    if (kind === "header" || kind === "cookie") {
      if (C0_C1_CONTROL.test(name) || !HEADER_VALUE.test(value)) return { ok: false, code: "unavailable" };
      if (kind === "header" && !HTTP_TOKEN.test(name)) return { ok: false, code: "unavailable" };
    }
    names.add(folded);
    const field: ReleasedField = { name, value };
    if (kind !== undefined) field.kind = kind as NonNullable<ReleasedField["kind"]>;
    fields.push(field);
  }
  if (fields.some((f) => f.value.length < VAULT_LIMITS.minValueLength)) return { ok: false, code: "too_short" };
  if (fields.some((f) => utf8ByteLength(f.value) > VAULT_LIMITS.maxValueBytes)) return { ok: false, code: "unavailable" };
  return notAfter === undefined ? { ok: true, fields, locators } : { ok: true, fields, locators, notAfter };
}

/** Builds the API for one binding's props; every call reloads the config and re-checks the props. */
export function createConsumerApi(props: unknown, deps: ConsumerDeps): ServedConsumerApi {
  const { env } = deps;
  const verifyMs = deps.timeouts?.verifyMs ?? VERIFY_TIMEOUT_MS;
  const adapterMs = deps.timeouts?.adapterMs ?? ADAPTER_TIMEOUT_MS;
  const readyLimitMs = deps.timeouts?.readyMs ?? CONNECT_READY_MS;

  const audit = (entry: AuditEntry): Promise<void> => auditLine(env, entry).catch(() => undefined);

  /** Config first (P3-05 L4), then props (V7). */
  async function identify(): Promise<{ consumer: CheckedConsumer; config: VaultConfig }> {
    const config = await configOrReport(() => deps.config(), () => [env.CONSUMERS, env.SCOPES, env.ISOLATION_POLICY], reportedInvalid, env);
    if (config === null) throw vaultRefusal("unavailable");
    try {
      return { consumer: checkConsumerProps(config, props), config };
    } catch (e) {
      const code = vaultRefusalCodeOf(e);
      const claimed = claimedDeployment(props);
      await audit(claimed === undefined ? { event: "consumer.registry-mismatch", code } : { event: "consumer.registry-mismatch", consumer: claimed, code });
      throw vaultRefusal(code);
    }
  }

  function adapter(resolved: ResolvedScope): ServingAdapter | undefined {
    try {
      return deps.adapterFor(resolved.kind, resolved.scope);
    } catch {
      return undefined;
    }
  }

  /**
   * Waits for the Connect port (C6), primed with `vault.prime` of the
   * caller's resolved scope (R27), and records the outcome and the wait on
   * `line` (C13). Never throws: a port whose `ready` throws, rejects, does
   * not settle or answers anything else is `"timeout"`.
   */
  async function awaitReady(line: AuditEntry, vault: ServingAdapter, resolved: ResolvedScope): Promise<ConnectReadiness> {
    const t0 = deps.now();
    // R27: the caller's own scope primes Connect's sync; the token stays inside the adapter
    const prime = (): Promise<number> => vault.prime(resolved.scope);
    let outcome: unknown;
    try {
      outcome = await within(() => deps.adapterFor.ready(readyLimitMs, prime), readyLimitMs + READY_GRACE_MS, deps.waitUntil);
    } catch {
      outcome = "timeout";
    }
    const connect: ConnectReadiness = outcome === "warm" || outcome === "cold" ? outcome : "timeout";
    line.connect = connect;
    line.readyMs = deps.now() - t0;
    return connect;
  }

  /**
   * One adapter call inside one adapter window. After a `"cold"` ready, a
   * `VaultError` whose own code is exactly `unavailable` is tried once more
   * after `COLD_RETRY_DELAY_MS`, inside the same window (C7, R7), and only
   * while at least `COLD_RETRY_MIN_BUDGET_MS` of that window is left when the
   * first attempt fails (C7, R30); the pause ends with the window, and then
   * the first failure stands. Anything else
   * thrown (a plain `Error`, another code, a lookalike) is answered at once,
   * never retried (R7: "never for another code").
   */
  function adapterCall<T>(call: () => Promise<T>, connect: ConnectReadiness): Promise<T> {
    return within(
      async (limit) => {
        try {
          return await call();
        } catch (e) {
          if (connect !== "cold" || !isUnavailableVaultError(e)) throw e;
          if (limit.remaining() < COLD_RETRY_MIN_BUDGET_MS) throw e;
          if (!(await limit.pause(COLD_RETRY_DELAY_MS))) throw e;
          return await call();
        }
      },
      adapterMs,
      deps.waitUntil,
      () => deps.now(),
    );
  }

  return {
    async hello(): Promise<HelloResult> {
      const { consumer } = await identify();
      await audit({ event: "vault.hello", consumer: consumer.deployment, code: "ok" });
      return { contract: SERVED_CONTRACT, minContract: MIN_CONTRACT, features: [RELEASE_SET_FEATURE] };
    },

    async listEntries(raw): Promise<ListEntriesResult> {
      const { consumer, config } = await identify();
      const started = deps.now();
      const line: AuditEntry = { event: "vault.list", consumer: consumer.deployment };
      let code: AuditCode = "unavailable";
      try {
        const args = validateListArgs(raw);
        Object.assign(line, { principal: args.caller.principal, sessionRef: args.caller.sessionRef, host: args.host });
        const resolved = scopeFor(config.scopes, consumer.deployment, args.caller.principal);
        if (resolved === null) {
          code = "ok";
          line.count = 0;
          return { entries: [] };
        }
        const vault = adapter(resolved);
        if (vault === undefined) throw vaultRefusal("unavailable");
        // CR#3: the consumer's cursor is the vault's own, pinned to this scope and host.
        const binding = { deployment: consumer.deployment, principal: args.caller.principal, host: args.host };
        let position: ListPosition = { o: 0 };
        if (args.cursor !== undefined) {
          const decoded = await decodeListCursor(binding, args.cursor);
          if (decoded === null) throw vaultRefusal("unavailable");
          position = decoded;
        }
        // C6, C8: after every check, before Connect is sent anything
        const connect = await awaitReady(line, vault, resolved);
        if (connect === "timeout") throw vaultRefusal("unavailable");
        let listed: unknown;
        try {
          listed = await adapterCall(() => vault.listEntries(resolved.scope, position.c), connect);
        } catch {
          throw vaultRefusal("unavailable");
        }
        const entries = ownValue(listed, "entries");
        if (!Array.isArray(entries)) throw vaultRefusal("unavailable");
        const page = matchEntriesFrom(entries, args.host, deps.now(), position.o);
        const out: ListEntriesResult = { entries: page.entries };
        const adapterNext = ownValue(listed, "cursor");
        if (adapterNext !== undefined && (typeof adapterNext !== "string" || adapterNext === "" || adapterNext.length > VAULT_LIMITS.cursor)) {
          throw vaultRefusal("unavailable");
        }
        // More matches on this adapter page resume inside it; otherwise the adapter's next page.
        let next: ListPosition | null = null;
        if (page.next !== undefined) next = position.c === undefined ? { o: page.next } : { c: position.c, o: page.next };
        else if (adapterNext !== undefined) next = { c: adapterNext, o: 0 };
        if (next !== null) {
          const cursor = await encodeListCursor(binding, next);
          // never drop what is left: a position that cannot be carried refuses the page
          if (cursor === null) throw vaultRefusal("unavailable");
          out.cursor = cursor;
        }
        code = "ok";
        line.count = out.entries.length;
        return out;
      } catch (e) {
        code = vaultRefusalCodeOf(e);
        throw vaultRefusal(code);
      } finally {
        line.code = code;
        line.ms = deps.now() - started;
        await audit(line);
      }
    },

    async release(raw): Promise<ReleaseResult> {
      const { consumer, config } = await identify();
      const started = deps.now();
      const line: AuditEntry = { event: "vault.release", consumer: consumer.deployment };
      let args: ValidReleaseArgs;
      try {
        args = validateReleaseArgs(raw);
      } catch {
        line.code = "invalid_request";
        await audit(line);
        throw vaultRefusal("invalid_request");
      }
      Object.assign(line, {
        principal: args.caller.principal,
        sessionRef: args.caller.sessionRef,
        grantId: args.grantId,
        ref: args.ref,
        host: args.target.value,
      });
      let result: ReleaseResult;
      try {
        result = await releaseChecked(consumer, config, args, line);
      } catch {
        result = { ok: false, code: "unavailable" };
      }
      line.code = result.ok ? "ok" : result.code;
      if (result.ok) line.count = result.fields.length;
      line.ms = deps.now() - started;
      await audit(line);
      return result;
    },

    async releaseSet(raw): Promise<ReleaseSetResult> {
      const { consumer, config } = await identify();
      const started = deps.now();
      const line: AuditEntry = { event: "vault.release-set", consumer: consumer.deployment };
      let args: ValidReleaseSetArgs;
      let setRef: string;
      try {
        args = validateReleaseSetArgs(raw);
        setRef = await siteReleaseSetRefOf(args.target.value, args.entries);
      } catch {
        line.code = "invalid_request";
        await audit(line);
        throw vaultRefusal("invalid_request");
      }
      // RS27: the set ref, the site and the host count, on every line from here; never a host
      Object.assign(line, {
        principal: args.caller.principal,
        sessionRef: args.caller.sessionRef,
        grantId: args.grantId,
        setRef,
        site: args.target.value,
        count: args.entries.length,
      });
      let result: ReleaseSetResult;
      try {
        result = await releaseSetChecked(consumer, config, args, line);
      } catch {
        result = { ok: false, code: "unavailable" };
      }
      line.code = result.ok ? "ok" : result.code;
      line.ms = deps.now() - started;
      await audit(line);
      return result;
    },
  };

  /**
   * The steps before the verify (Q32 steps 3 to 3c), shared by both release
   * paths: the caller's own scope, the adapter, `canServe` for every
   * `(ref, version)`, and the ready wait. A refusal here spends no grant.
   */
  async function beforeVerify(
    consumer: CheckedConsumer,
    config: VaultConfig,
    principal: string,
    wanted: ReadonlyArray<{ ref: string; version?: string }>,
    line: AuditEntry,
  ): Promise<{ ok: true; resolved: ResolvedScope; vault: ServingAdapter; connect: ConnectReadiness } | Refusal> {
    // step 3: the caller's own scope
    const resolved = scopeFor(config.scopes, consumer.deployment, principal);
    if (resolved === null) return { ok: false, code: "no_grant" };

    // The adapter and its transport are built before the verify (CR#2): with no
    // CONNECT binding or an unknown kind the answer is unavailable and a once
    // grant is not used up. Nothing is read from the vault until after the verify.
    const vault = adapter(resolved);
    if (vault === undefined) return { ok: false, code: "unavailable" };
    // A ref or version this adapter would refuse whatever the vault holds (for
    // Connect: not a 26-character id, not an integer version) is unavailable
    // before the verify too, so it does not use up a once grant (MYTHOS L3).
    // Only `true` counts; a throw is unavailable. A set asks for every entry.
    for (const w of wanted) {
      let servable: unknown;
      try {
        servable = vault.canServe(w.ref, w.version);
      } catch {
        servable = false;
      }
      if (servable !== true) return { ok: false, code: "unavailable" };
    }

    // C6, N5: the container is ready before the verifier is called; a timeout
    // spends no grant and the same approval works on the next try.
    const connect = await awaitReady(line, vault, resolved);
    if (connect === "timeout") return { ok: false, code: "unavailable", retryAfterSeconds: CONNECT_READY_RETRY_AFTER_S };
    return { ok: true, resolved, vault, connect };
  }

  /** Step 5: one entry's fetch (V5), only ever after a verified grant. */
  async function fetchOne(vault: ServingAdapter, resolved: ResolvedScope, ref: string, version: string | undefined, connect: ConnectReadiness): Promise<{ ok: true; material: unknown } | Refusal> {
    const opts: { version?: string } = version === undefined ? {} : { version };
    try {
      return { ok: true, material: await adapterCall(() => vault.fetchEntry(resolved.scope, ref, opts), connect) };
    } catch (e) {
      return fetchRefusal(e);
    }
  }

  async function releaseSetChecked(consumer: CheckedConsumer, config: VaultConfig, args: ValidReleaseSetArgs, line: AuditEntry): Promise<ReleaseSetResult> {
    const ready = await beforeVerify(consumer, config, args.caller.principal, args.entries, line);
    if (!ready.ok) return ready;
    const { resolved, vault, connect } = ready;

    // step 4: verify the set, with identity from props only (V7)
    const verifySiteRelease = deps.verifier.verifySiteRelease;
    if (typeof verifySiteRelease !== "function") return { ok: false, code: "unavailable" };
    const verifyArgs: VerifySiteReleaseArgs = {
      tenant: consumer.tenant,
      deployment: consumer.deployment,
      principal: args.caller.principal,
      sessionRef: args.caller.sessionRef,
      grantId: args.grantId,
      capability: args.capability,
      target: { kind: args.target.kind, value: args.target.value },
      entries: args.entries.map((e) => (e.version === undefined ? { host: e.host, ref: e.ref } : { host: e.host, ref: e.ref, version: e.version })),
      approverRef: resolved.approverRef,
    };
    let answer: unknown;
    try {
      answer = await within(() => verifySiteRelease.call(deps.verifier, verifyArgs), verifyMs, deps.waitUntil);
    } catch {
      return { ok: false, code: "unavailable" };
    }
    const grant = grantOf(answer, deps.now());
    if (grant === null) return verifierRefusal(answer);

    // step 5: every entry fetched, only now (V5); the first failure refuses the set
    const materials: unknown[] = [];
    for (const e of args.entries) {
      const fetched = await fetchOne(vault, resolved, e.ref, e.version, connect);
      if (!fetched.ok) return fetched;
      materials.push(fetched.material);
    }

    // step 6: every entry checked against its own host, at one instant read
    // after the last fetch; one failure refuses the whole set. An entry whose
    // own limit has passed is entry_inactive (checkMaterial); a grant that
    // expired while the entries were fetched is no_grant (review F1).
    const at = deps.now();
    const out: Array<{ host: string; ref: string; fields: ReleasedField[]; locators: Locator[] }> = [];
    let notAfter = grant.expiresAtMs;
    for (const [i, e] of args.entries.entries()) {
      const checked = checkMaterial(materials[i], e.host, e.version, at);
      if (!checked.ok) return { ok: false, code: checked.code };
      out.push({ host: e.host, ref: e.ref, fields: checked.fields, locators: checked.locators });
      if (checked.notAfter !== undefined) notAfter = Math.min(notAfter, checked.notAfter);
    }
    if (grant.expiresAtMs <= at) return { ok: false, code: "no_grant" };

    // step 7: all or nothing, in the request's order, one lease
    return { ok: true, entries: out, leaseSeconds: grant.leaseSeconds, notAfter };
  }

  async function releaseChecked(consumer: CheckedConsumer, config: VaultConfig, args: ValidReleaseArgs, line: AuditEntry): Promise<ReleaseResult> {
    const ready = await beforeVerify(consumer, config, args.caller.principal, [args], line);
    if (!ready.ok) return ready;
    const { resolved, vault, connect } = ready;

    // step 4: verify, with identity from props only (V7)
    const verifyArgs: VerifyForReleaseArgs = {
      tenant: consumer.tenant,
      deployment: consumer.deployment,
      principal: args.caller.principal,
      sessionRef: args.caller.sessionRef,
      grantId: args.grantId,
      capability: args.capability,
      target: { kind: args.target.kind, value: args.target.value },
      ref: args.ref,
      // P3-14: the approver this scope was provisioned for; any other linked user is refused.
      // It sits beside the adapter's scope (`scopeFor`), so it never reaches an adapter.
      approverRef: resolved.approverRef,
    };
    if (args.version !== undefined) verifyArgs.version = args.version;
    let answer: unknown;
    try {
      answer = await within(() => deps.verifier.verifyForRelease(verifyArgs), verifyMs, deps.waitUntil);
    } catch {
      return { ok: false, code: "unavailable" };
    }
    const grant = grantOf(answer, deps.now());
    if (grant === null) return verifierRefusal(answer);

    // step 5: only now, the fetch (V5)
    const fetched = await fetchOne(vault, resolved, args.ref, args.version, connect);
    if (!fetched.ok) return fetched;

    // step 6: the vault Worker's own checks, at one instant read after the
    // fetch; a grant that expired during the fetch releases nothing (review F1)
    const at = deps.now();
    const checked = checkMaterial(fetched.material, args.target.value, args.version, at);
    if (!checked.ok) return { ok: false, code: checked.code };
    if (grant.expiresAtMs <= at) return { ok: false, code: "no_grant" };

    // step 7
    const notAfter = checked.notAfter === undefined ? grant.expiresAtMs : Math.min(checked.notAfter, grant.expiresAtMs);
    return { ok: true, fields: checked.fields, locators: checked.locators, leaseSeconds: grant.leaseSeconds, notAfter };
  }
}
