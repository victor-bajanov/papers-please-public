// SPDX-License-Identifier: BUSL-1.1
/**
 * Release grants in the user object (§5.10 "What verifyForRelease checks",
 * Q29, Q30; V6).
 *
 * An approval created with `release: { ref, version? }` keeps, in its own
 * row (columns `releaseRef`, `releaseWindowMs`, written by `createApproval`
 * with the record):
 *
 *   releaseRef = hex(SHA-256(LP("papers-please-release-v1") ‖ LP(ref) ‖ OPT(version)))
 *
 * and the release window resolved from the tenant policy at create. The
 * decide transition copies both onto the grant (`grant.releaseRef`, and the
 * window end `approvedAt + window` in `grant.releaseNotAfter`; the grant's
 * own redeem/check expiry stays the tenant's `onceGrantSeconds`, default 5
 * minutes and never above the window, CR#1, item 107). Columns, not side
 * tables: `USER_SCHEMA` (src/storage/migrate.ts) adds them to an existing
 * object with `ALTER TABLE … ADD COLUMN` (P3-17, plan item 112).
 *
 * `verifyForRelease` is one UPDATE in one transaction: the grant must match
 * the whole binding (deployment, principal, session, capability, target
 * key) and the `releaseRef` exactly, come from an approval recorded at tier
 * 2 or above (at least passkey; P3-16, so a grant minted at tier 1 before the floor never
 * releases, and one whose approval row is gone fails closed), be
 * unrevoked, be before its release
 * window end (`releaseNotAfter`, not the once-grant redeem expiry), and be
 * either a redeemed `once` grant not yet released, or `reusable`. It sets
 * `releasedAt` (the first one is kept) and writes a
 * `grant.verified-for-release` history and outbox row in the same
 * transaction, so two concurrent verifies of one `once` grant give exactly
 * one `ok` (V6). Every refusal but the live-hosts cap (below), malformed input included, is `{ ok: false }`
 * and never a throw (G6). `verifyForRelease` sees only the digest of the
 * vault entry's `ref` and `version`, never the entry itself.
 *
 * For the approval page only, `createApproval` also stores the plain `ref`
 * and optional `version` it received (columns `releaseEntryRef`,
 * `releaseEntryVersion` of the approval row), so the page can name the
 * entry being released (Mythos final I1; amends item 76, where only the
 * digest was kept). Nothing that decides or verifies reads them; they go
 * with the approval row when it is tidied.
 *
 * The approver pin (P3-14, plan item 106): the input carries the
 * `approverRef` the vault's scope entry was provisioned for, and
 * `releaseRpc` refuses it unless it is this object's own user's
 * (`approverRefOf(who)`), before the transaction, so a mismatch marks,
 * records and logs nothing and a `once` grant stays usable (the own ref is
 * memoised per object instance, `ownApproverRef`). A principal
 * relinked to another user therefore releases nothing until the vault's scope entry pins
 * the new user.
 *
 * The live-hosts cap (RS-07; #70 D3-D5, RS13-RS18, RS30): the input carries
 * the tenant's `liveHostsCap` (an integer in 1..`LIVE_HOSTS_MAX`; missing or
 * out of range refuses, fail closed). Inside the same transaction, after the
 * UPDATE has matched and marked the grant, the verify counts the distinct
 * hosts the provider session (deployment, principal, sessionRef) holds live
 * (`liveHostsOf`, excluding this grant) together with this grant's own
 * `releaseHosts` (a single release's host, or a set's entry hosts); a grant
 * without a readable host list, live or being released, counts as one host
 * of its own, except on a site verify: there the verifier passes the set's
 * hosts (`siteHosts`, bound by the set ref), the grant's stored list must be
 * exactly those, and otherwise the verify throws `unavailable` rather than
 * count up to 16 hosts as one (SEC-PP finding 2). Over the cap, the
 * transaction rolls back (no `releasedAt`, no
 * history or outbox row, a `once` grant stays usable) and the verify answers
 * `{ ok: false, code: "too_many_live_hosts", retryAfterSeconds }`, where the
 * retry-after is the earliest live lease end after which enough of the other
 * live grants have ended for this grant's hosts to fit (hosts it shares with
 * them counted once), in whole seconds, at least 1 and at most
 * `RETRY_AFTER_NONE_SECONDS` (3600), which also answers a grant whose own
 * hosts alone exceed the cap (RS16). 3600 means "not within the hour, or
 * never". The retry-after is advice for a new request, not a promise about
 * the refused grant: the consumer revokes it and asks again with a new
 * approval, so the grant's own release deadline does not bound it. A
 * released grant counts until `MAX(expiresAt, releaseNotAfter, releasedAt +
 * lease)`, `releaseNotAfter` being the `notAfter` this verify answers. Since a
 * Durable Object runs one transaction at a time, of two verifies that fit
 * the cap alone but not together the first wins and the second is refused
 * (D5). Counting after the UPDATE means a grant that does not match answers
 * the plain `{ ok: false }`, never the cap refusal. The single release and
 * the site set release both come here (RS17); a device release does not:
 * `deviceRelease` (device-service.ts) has its own statement, its grants sit on
 * the `pp-device` deployment and carry no hosts, so the provider cap never
 * counts nor refuses them (invariant 7).
 */
import { isApproverRef, RELEASE_SET_LIMITS, type VerifyForReleaseResult } from "@papers-please/contract";
import { isDeploymentName } from "../naming";
import { refusal } from "../util/errors";
import { isId } from "../util/ids";
import { lp, opt, sha256Hex } from "../util/lp";
import { effects, publish, type ServiceDeps } from "./approvals";
import { ownApproverRef } from "./approver-ref";
import { isReleaseDigest } from "./grant-terms";
import { ensureSchema as ensureGrantSchema, isReleaseHosts, LEASE_SECONDS, liveLeasesOf, releaseHostsOf, type LiveLease } from "./grants";
import { grantUseEvent, recordEvent, type GrantUseRow } from "./history";
import { LIVE_HOSTS_MAX } from "./limits";
import { bindWho } from "./meta";
import type { UserState } from "./state";

/** The domain-separation label of `releaseRef` (Q30). */
export const RELEASE_REF_DOMAIN = "papers-please-release-v1";

/** The `actor.issuer` of a release event: the subject is the verifier deployment. */
export const VERIFIER_ACTOR_ISSUER = "papers-please:verifier";

/** What the verifier asks (P3-03 builds it from validated arguments; `targetKey` and `releaseRef` are digests). */
export interface VerifyReleaseInput {
  /** The verifying vault deployment, from the verifier's `ctx.props` after the `VERIFIERS` check (P3-03); recorded, not matched. */
  verifier: string;
  deployment: string;
  principal: string;
  sessionRef: string;
  grantId: string;
  capability: string;
  targetKey: string;
  releaseRef: string;
  /** The approver the vault's scope entry pins (P3-14); must be this object's user's `approverRef`. */
  approverRef: string;
  /**
   * The tenant's `limits.liveReleasedHostsPerSession` at this verify (RS18, RS20): the most distinct hosts the
   * session may hold live once this grant is released. Required, an integer in 1..`LIVE_HOSTS_MAX`.
   */
  liveHostsCap: number;
  /**
   * A site verify only (`verifySiteRelease`): the set's hosts, which the verifier holds bound by the set ref it
   * passes as `releaseRef` (2..16 `normaliseHost`-stable hosts in strict byte order). The matched grant's stored
   * `releaseHosts` must read back as exactly these; otherwise the grant cannot be counted and the verify throws
   * `unavailable` (SEC-PP finding 2). Absent for a single release.
   */
  siteHosts?: string[];
}

/**
 * The largest retry-after of a cap refusal, the contract's ceiling (`too_many_live_hosts`, 1..3600): "not within
 * the hour, or never". It is the answer when room for the grant's hosts opens only an hour or more from now, and when
 * no wait can make room (the grant's own hosts alone exceed the cap) (RS16).
 */
export const RETRY_AFTER_NONE_SECONDS = 3600;

/**
 * The `releaseRef` of a vault entry `(ref, version)`. Length-prefixed, so
 * `("ab", "c")` and `("a", "bc")` differ, and an absent version differs from
 * an empty one. Only types are checked here; `VAULT_LIMITS` is the caller's
 * check. Throws `invalid_request` on a non-string.
 */
export async function releaseRefOf(ref: string, version?: string): Promise<string> {
  if (typeof ref !== "string" || (version !== undefined && typeof version !== "string")) throw refusal("invalid_request");
  return sha256Hex(lp(RELEASE_REF_DOMAIN), lp(ref), opt(version));
}

/**
 * The one statement that verifies and marks a release grant (Q29): the whole
 * binding and the `releaseRef` exactly, unrevoked, before `releaseNotAfter`,
 * from an approval recorded at tier 2 or above (P3-16; the subquery is fully
 * qualified because `approval` has its own `releaseRef` column), and a
 * redeemed unreleased `once` grant or a `reusable` one. Bound
 * `(now, grantId, deployment, principal, sessionRef, capability, targetKey,
 * releaseRef, now)`; exported for the query-plan test (it finds the grant by
 * primary key, and the approval by primary key).
 */
export const VERIFY_RELEASE_SQL = `UPDATE "grant" SET releasedAt = COALESCE(releasedAt, ?)
  WHERE grantId = ? AND deployment = ? AND principal = ? AND sessionRef = ? AND capability = ? AND targetKey = ?
    AND releaseRef = ? AND revokedAt IS NULL AND releaseNotAfter > ?
    AND EXISTS (SELECT 1 FROM approval a WHERE a.approvalId = "grant".approvalId AND a.tier >= 2)
    AND ((mode = 'once' AND consumedAt IS NOT NULL AND releasedAt IS NULL) OR mode = 'reusable')
  RETURNING approvalRef, deployment, capability, targetKey, sessionRef, releaseNotAfter, releaseHosts`;

const isStr = (x: unknown): x is string => typeof x === "string" && x.length > 0;

/** A fresh copy of the checked fields of `a`, or null. Reads each field once; a throwing getter is null. */
function checked(a: unknown): VerifyReleaseInput | null {
  if (typeof a !== "object" || a === null || Array.isArray(a)) return null;
  const o = a as Record<string, unknown>;
  const out = {
    verifier: o.verifier,
    deployment: o.deployment,
    principal: o.principal,
    sessionRef: o.sessionRef,
    grantId: o.grantId,
    capability: o.capability,
    targetKey: o.targetKey,
    releaseRef: o.releaseRef,
    approverRef: o.approverRef,
    liveHostsCap: o.liveHostsCap,
    siteHosts: o.siteHosts,
  };
  if (!isStr(out.deployment) || !isStr(out.principal) || !isStr(out.sessionRef) || !isStr(out.capability) || !isStr(out.targetKey)) return null;
  if (!isDeploymentName(out.verifier)) return null;
  if (!isId(out.grantId) || !isReleaseDigest(out.releaseRef)) return null;
  if (typeof out.approverRef !== "string" || !isApproverRef(out.approverRef)) return null;
  if (!Number.isSafeInteger(out.liveHostsCap) || (out.liveHostsCap as number) < 1 || (out.liveHostsCap as number) > LIVE_HOSTS_MAX) return null;
  if (out.siteHosts === undefined) {
    delete out.siteHosts;
    return out as VerifyReleaseInput;
  }
  // a set's hosts, copied by index from a length read once (never through an iterator), then checked: 2..16,
  // normalised, strict byte order, no holes
  const raw = out.siteHosts;
  if (!Array.isArray(raw)) return null;
  const length = raw.length;
  if (length < RELEASE_SET_LIMITS.minEntries || length > RELEASE_SET_LIMITS.maxEntries) return null;
  const siteHosts: unknown[] = [];
  for (let i = 0; i < length; i++) {
    if (!Object.hasOwn(raw, i)) return null;
    siteHosts.push(raw[i]);
  }
  if (!isReleaseHosts(siteHosts)) return null;
  return { ...(out as VerifyReleaseInput), siteHosts };
}

/**
 * Thrown inside the verify transaction when the release would take the session over its cap, so the
 * transaction rolls back; the verify's `catch` turns this one sentinel into the coded refusal (RS15).
 */
class LiveHostsExceeded {
  constructor(readonly retryAfterSeconds: number) {}
}

/**
 * Thrown inside the verify transaction when a site grant's stored `releaseHosts` cannot be counted (unreadable, or
 * not the set's hosts), so the transaction rolls back; the verify answers it with a throw of `unavailable` (a fault,
 * fail closed), never by counting the grant as one host while it releases up to 16 (SEC-PP finding 2).
 */
class UncountableSiteGrant {}

/** The live distinct hosts of `leases` with `own`; a lease or `own` without a host list is one host of its own. */
function liveCount(leases: readonly LiveLease[], own: readonly string[] | null): number {
  const hosts = new Set(own ?? []);
  let legacy = own === null ? 1 : 0;
  for (const l of leases) {
    if (l.hosts === null) legacy++;
    else for (const h of l.hosts) hosts.add(h);
  }
  return hosts.size + legacy;
}

/**
 * The retry-after of a cap refusal (RS16): the earliest lease end after which the leases still live leave room for
 * this grant's hosts (a host it shares with a live lease is counted once, as in the check), in whole seconds, at
 * least 1 and at most `RETRY_AFTER_NONE_SECONDS`; that ceiling too when no end makes room (the grant's own hosts
 * alone exceed the cap). It is advice for a new request, not a promise about this grant: the consumer revokes the
 * refused grant and asks again with a new approval, so this grant's own release deadline does not bound it.
 */
function retryAfterOf(leases: readonly LiveLease[], own: readonly string[] | null, cap: number, now: number): number {
  const ends = [...new Set(leases.map((l) => l.endMs))].sort((x, y) => x - y);
  for (const end of ends) {
    if (liveCount(leases.filter((l) => l.endMs > end), own) <= cap) {
      return Math.min(RETRY_AFTER_NONE_SECONDS, Math.max(1, Math.ceil((end - now) / 1000)));
    }
  }
  return RETRY_AFTER_NONE_SECONDS;
}

/**
 * The hosts this grant counts as (RS14): its stored `releaseHosts`. On a site verify (`siteHosts` given) they must
 * read back as exactly the set's hosts, else `UncountableSiteGrant` is thrown (SEC-PP finding 2); on a single
 * release, an unreadable value is null, which counts as one host of its own (fail closed for one host).
 */
function ownHostsOf(stored: unknown, siteHosts: readonly string[] | undefined): string[] | null {
  const own = releaseHostsOf(stored);
  if (siteHosts === undefined) return own;
  if (own === null || own.length !== siteHosts.length || own.some((h, i) => h !== siteHosts[i])) throw new UncountableSiteGrant();
  return own;
}

/**
 * The cap check (RS14-RS16), run inside the verify transaction after the UPDATE marked `grantId`: throws
 * `LiveHostsExceeded` when the session's live distinct hosts with this grant's own would exceed `cap`, and
 * `UncountableSiteGrant` when a site grant's own hosts cannot be counted (`ownHostsOf`).
 */
function enforceLiveHostsCap(sql: SqlStorage, v: VerifyReleaseInput, ownHosts: unknown, now: number): void {
  const own = ownHostsOf(ownHosts, v.siteHosts);
  // the binding matched the UPDATE exactly, so the caller's strings are the row's
  const leases = liveLeasesOf(sql, { deployment: v.deployment, principal: v.principal, sessionRef: v.sessionRef }, v.grantId, now);
  if (liveCount(leases, own) <= v.liveHostsCap) return;
  throw new LiveHostsExceeded(retryAfterOf(leases, own, v.liveHostsCap, now));
}

const REFUSED: VerifyForReleaseResult = Object.freeze({ ok: false }) as VerifyForReleaseResult;

/**
 * Verifies and marks a release grant (Q29; see the module comment). Returns
 * `{ ok: true, leaseSeconds, expiresAt }`, `{ ok: false, code:
 * "too_many_live_hosts", retryAfterSeconds }` over the live-hosts cap
 * (RS-07), or exactly `{ ok: false }`. It throws only `unavailable`, for a site verify whose matched grant's hosts
 * cannot be counted (a fault, SEC-PP finding 2; nothing is marked). `owner` is the `approverRef` of the user whose storage this is
 * (required: there is no way to skip the pin, Mythos SP L4); any other
 * `approverRef`, or an `owner` that is not a pin, is refused before the
 * transaction. The object binding is the caller's check (`releaseRpc`, the
 * only path the user object exposes).
 */
export async function verifyForRelease(
  storage: DurableObjectStorage,
  a: VerifyReleaseInput,
  now: number,
  owner: string,
): Promise<VerifyForReleaseResult> {
  return (await verify(storage, a, now, async () => owner)).result;
}

/**
 * `verifyForRelease`, also returning the checked copy it used (so the caller
 * never re-reads `a`). `ownerOf` gives this object's own `approverRef`; it
 * runs inside the try, so a digest fault is `{ ok: false }` (review I2).
 */
async function verify(
  storage: DurableObjectStorage,
  a: unknown,
  now: number,
  ownerOf: () => Promise<string>,
): Promise<{ result: VerifyForReleaseResult; v: VerifyReleaseInput | null }> {
  try {
    const v = checked(a);
    if (v === null || !Number.isSafeInteger(now)) return { result: { ...REFUSED }, v: null };
    // P3-14: the vault pinned another user; nothing is marked, recorded or logged
    const owner: unknown = await ownerOf();
    if (typeof owner !== "string" || !isApproverRef(owner) || v.approverRef !== owner) return { result: { ...REFUSED }, v: null };
    const result = storage.transactionSync((): VerifyForReleaseResult => {
      ensureGrantSchema(storage);
      // `releaseNotAfter` is the release's own limit: the window end (once) or the grant's expiry (reusable), CR#1
      const rows = storage.sql
        .exec<GrantUseRow & { releaseNotAfter: number; releaseHosts: string | null } & Record<string, SqlStorageValue>>(
          VERIFY_RELEASE_SQL,
          now,
          v.grantId,
          v.deployment,
          v.principal,
          v.sessionRef,
          v.capability,
          v.targetKey,
          v.releaseRef,
          now,
        )
        .toArray();
      if (rows.length !== 1) return { ...REFUSED };
      const row = rows[0]!;
      // RS15: counted after the UPDATE, in its transaction; over the cap the throw rolls the mark back
      enforceLiveHostsCap(storage.sql, v, row.releaseHosts, now);
      // the matched row's stored values, not the caller's strings (as recordRedeem in grants.ts, plan item 105). The
      // tenant chain stores no grantRef column (contentOf unchanged, deferred) and links the grant by approvalRef.
      recordEvent(
        storage.sql,
        grantUseEvent(row, "grant.verified-for-release", v.grantId, now, {
          state: "released",
          // who released: reaches the tenant chain through the existing actor column (review L2)
          actor: { issuer: VERIFIER_ACTOR_ISSUER, subject: v.verifier },
        }),
      );
      return { ok: true, leaseSeconds: LEASE_SECONDS, expiresAt: new Date(row.releaseNotAfter).toISOString() };
    });
    return { result, v };
  } catch (e) {
    // fail closed: the transaction rolled back, nothing was marked
    if (e instanceof LiveHostsExceeded) {
      return { result: { ok: false, code: "too_many_live_hosts", retryAfterSeconds: e.retryAfterSeconds }, v: null };
    }
    // a site grant that cannot be counted is a fault, not a refusal: the verifier answers it `unavailable`
    if (e instanceof UncountableSiteGrant) throw refusal("unavailable");
    return { result: { ...REFUSED }, v: null };
  }
}

/** The release method the UserDO exposes (one-line delegation). */
export interface ReleaseRpc {
  verifyForRelease(a: VerifyReleaseInput): Promise<VerifyForReleaseResult>;
}

/**
 * Checks the object binding (Q18) first, so a wrong object throws
 * `wrong_object`. On `ok` it writes the `AUDIT` line (refs only) and
 * forwards the outbox row to the tenant chain, arming the alarm when the
 * forward fails (review M2).
 */
export function releaseRpc(state: UserState, deps: ServiceDeps = {}): ReleaseRpc {
  return {
    verifyForRelease: async (a) => {
      bindWho(state);
      const { result: r, v } = await verify(state.storage, a, state.now(), () => ownApproverRef(state));
      if (r.ok && v !== null) {
        const fx = effects();
        fx.lines.push({
          event: "grant.verified-for-release",
          tenant: state.who.tenant,
          userId: state.who.userId,
          caller: v.deployment,
          verifier: v.verifier,
          capability: v.capability,
          sessionRef: v.sessionRef,
          targetKey: v.targetKey,
          grantId: v.grantId,
        });
        // `verify` recorded one history and outbox row; publish forwards it, arming the alarm if that fails
        fx.recorded++;
        publish(state, fx, deps);
      }
      return r;
    },
  };
}
