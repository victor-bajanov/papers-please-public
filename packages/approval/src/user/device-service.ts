// SPDX-License-Identifier: BUSL-1.1
/**
 * The UserDO's `pp` device service (phase 4b P4B-09; PROTOCOL §6, §8, §12,
 * §13.5–§13.8; plan D7–D10, D16, D18, D23, D26, D32, D33, D44, D47; B3, B5,
 * B7, B8). The row in this object is authoritative for every operation on
 * one of the owner's devices; the TenantDO's index only routes a `keyid`
 * here (D12).
 *
 * **Enrolled-device calls** (`approvals`, `approvals/get`,
 * `approvals/cancel`, `release`) take `verified = { keyid, nonce, created }`
 * from the contract verifier (the caller verified the signature) and, in
 * this order, before anything else:
 *
 * 1. record the nonce in this object's store (`recordNonce`, per-key limit
 *    `USER_NONCE_PER_KEY`, this object's own clock), in a transaction:
 *    `replayed`/`full` → `{ http: 401, reason: "invalid_signature" }`,
 *    `stale` → `{ http: 401, reason: "stale" }` (never a throw); a refusal
 *    that follows still spends the nonce (a replayed refusal gains
 *    nothing);
 * 2. this object's own device row must be active (`isActive`, D19): else
 *    `{ http: 403 }` (the handler's index lookup is only routing);
 * 3. for an `approvalId` operation, ownership (B8): the approval must be a
 *    device approval (D47: `deviceId IS NOT NULL`, `deployment =
 *    "pp-device"`) whose `deviceId` is `keyid`; a foreign, non-device,
 *    malformed or missing id all answer `not_found` from the same branch,
 *    after the same nonce and device steps, before any read of the
 *    approval's state, expiry or grant. The nonce and device steps depend
 *    on the key only, never on the approval, so nothing an attacker can
 *    vary by approvalId changes them.
 *
 * `createDeviceApproval` then checks the body (exactly `binding` and
 * `requestDigest`, plus the revision 3 `review`, SR-D3), `binding.deviceId == keyid`, validates the binding in
 * this isolate with the tenant's current `allowCodeLoadingPassEnv` (D44,
 * E6), reads the script state (D65: an unavailable `script` entry, or one
 * off PROTOCOL §10.3's grammar, is `invalid_request`), recomputes `requestDigest` (`digest_mismatch`), builds the Display
 * from the binding and this object's device row (D10) and runs it through
 * `validateDisplay`, derives the context state (D32), applies the device
 * policy (D23, D25, D31, D32, D65: `refused`/`policy` with one `device.refused`
 * line naming the rule only), resolves the terms with the D9 mapping, and
 * creates the approval through `createApproval` with `deviceRelease`.
 *
 * Script review (plan 2026-12-19 SR-D2, SR-D3, SR-D8, SR-D9, SR-D10; card
 * S1): after the request digest, `ingestReview` runs again here over the
 * binding this isolate validated (the handler's screen ran first; a value
 * crossing RPC is not trusted): `review` and `binding.intent` together or
 * not at all, and SR-D8's recomputation. A refusal is `invalid_request` with
 * one `device.refused` line carrying the code only. The intent becomes the
 * request's `reason` (so `displaySnapshotDigest` covers it, SR-D2), and the
 * checked material with the trigger's verdict, over this object's own device
 * row's assurance (SR-D9), goes to `createApprovalFor` as `input.review`.
 */
import {
  WAIT_MS_MAX,
  b64urlDecode,
  intentOf,
  isApprovalId,
  isDeviceId,
  isP256Point,
  isUnmasked,
  releaseSetRefOf,
  PP_CAPABILITY,
  PP_DEPLOYMENT,
  PP_PROVIDER,
  PP_TARGET_KIND,
  buildDeviceDisplay,
  requestDigestHex,
  sessionRefOf,
  validateBinding,
  type ApprovalState,
  type Binding,
  type DeviceReleaseEntry,
  type DirectoryUser,
  type NoteEntryLabelsResult,
  type RequestResult,
} from "@papers-please/contract";
import type { AuthenticationResponseJSON, PublicKeyCredentialRequestOptionsJSON } from "@simplewebauthn/server";
import { auditLine, type AuditEntry, type DeviceAuditCode, type DeviceAuditEntry, type DeviceRefusal } from "../audit/log-line";
import { ensureApprovalDeviceIndex } from "../storage/migrate";
import { targetKey as targetKeyOf } from "../display/target";
import { bindingDigestOf, isDigestHex } from "../passkeys/challenge";
import { authenticationOptions } from "../passkeys/webauthn";
import type { DeviceDirectoryRpc, EnrolmentInfo } from "../tenant/device-directory";
import { utf8 } from "../util/bytes";
import { isUserCode } from "../util/ids";
import { isPlainRecord } from "../util/record";
import { ref12Sync, sha256Hex } from "../util/lp";
import { contextStateOf, deleteDeviceBinding, readDeviceBinding, scriptStateOf, sweepDeviceBindings } from "../device/binding-state";
import { checkDevicePolicy } from "../device/device-policy";
import type { ScriptState } from "../device/states";
import { recordNonce, USER_NONCE_PER_KEY } from "../device/nonce-store";
import { hasExactly, hasMembers, strictJsonObject } from "../device/strict-body";
import { validateDisplay } from "../display/validate";
import { isDeploymentName, tenantStub } from "../naming";
import { resolveDevicePolicy, resolveReviewPolicy, resolveStandingPolicy, resolveTerms, validatePolicy, type ReviewPolicy, type StandingPolicy, type TenantPolicy, type Terms } from "../tenant/policy";

/** The tenant's review section, or null when it cannot be read (the create path then fails closed: no unattended decision). */
function reviewPolicyOrNull(policy: TenantPolicy): ReviewPolicy | null {
  try {
    return resolveReviewPolicy(policy);
  } catch {
    return null;
  }
}
import { isRefusal, refusal } from "../util/errors";
import { deviceColumnsOf, effects, expireIfDueInTx, publish, recordApprovalEvent, rowById, signDeviceOf, transition, type DeviceColumns, type Effects, type ServiceDeps, type StoredApproval } from "./approvals";
import { ownApproverRef } from "./approver-ref";
import { createApprovalFor, recordTierRefusal } from "./create-service";
import { ingestReview, reviewInputOf } from "../review/ingest";
import { checkEntryLabels, storeEntryLabels } from "./entry-labels";
import { ensureSchema as ensureGrantSchema, revoke as revokeGrant } from "./grants";
import { grantUseEvent, recordEvent, type GrantUseRow } from "./history";
import { GRANT_REF, USE_LIST } from "./history-sql";
import { VERIFIER_ACTOR_ISSUER } from "./release";
import { commitAssertionInTx, usableCredentialIds, verifyUserAssertion, type AssertionRefusal } from "./credentials";
import { DEVICE_EXPIRY_DAYS, deleteDevice, getDevice, hasDeviceRow, insertDevice, isActive, listDevices, markDeviceActivated, parseAllowedRefs, revokeDevice, setAllowedRefs, unrevokedDeviceIds, type DeviceExpiryDays, type DeviceRow, type DeviceSummary } from "./devices";
import { bindWho } from "./meta";
import { challengeFor, isCurrentPasskeyCeremony, mint, type NonceBinding } from "./nonces";
import { armStandingAlarm, revokeForDeviceInTx } from "./standing";
import type { UserState } from "./state";
import { waitForChange } from "./waiters";

// ---------------------------------------------------------------------------
// Shared shapes

/** What the contract verifier established about a device request (PROTOCOL §9.3). */
export interface VerifiedDeviceCall {
  /** The verified `keyid`: the device id. */
  keyid: string;
  /** The §9.1 nonce (22 base64url characters). */
  nonce: string;
  /** The signature's `created`, Unix seconds. */
  created: number;
}

/**
 * An HTTP-level answer (PROTOCOL §13.9): 401 `stale` or `invalid_signature`
 * from the nonce step, 403 `revoked` from the device step.
 */
export type DeviceHttpRefusal = { http: 401; reason: "invalid_signature" | "stale" } | { http: 403 };

/** The TenantDO device-directory methods this service calls (P4B-06), on this user's tenant. */
export type DeviceTenantPort = Pick<DeviceDirectoryRpc, "lookupEnrolment" | "claimEnrolment" | "activateDevice" | "revokeDevice" | "revokeUserDevices">;

export const DEVICE_TENANT_METHODS = ["lookupEnrolment", "claimEnrolment", "activateDevice", "revokeDevice", "revokeUserDevices"] as const satisfies readonly (keyof DeviceTenantPort)[];

/** Test and wiring seams; production passes nothing but `ServiceDeps`. */
export interface DeviceServiceDeps extends ServiceDeps {
  /** The tenant's device directory; this user's tenant object (via `tenantStub`) by default. */
  deviceTenant?: DeviceTenantPort;
  /** TESTS ONLY: observes the create input (production: `createApprovalFor` itself). */
  createApprovalFor?: typeof createApprovalFor;
}

/** The tenant port of `deps`, or this user's tenant object (server-derived `who`, G1). */
export function deviceTenantOf(state: UserState, deps: DeviceServiceDeps): DeviceTenantPort {
  if (deps.deviceTenant !== undefined) return deps.deviceTenant;
  // Built from the stub (as history.ts does), not tenant-do.ts: importing the object class would pull
  // `cloudflare:workers` into every module that reaches this one (the node test config loads them).
  const tenant = state.who.tenant;
  const stub = tenantStub(state.env, tenant) as unknown as Record<string, (tenant: string, ...a: unknown[]) => Promise<unknown>>;
  const out: Record<string, (...a: unknown[]) => Promise<unknown>> = {};
  for (const m of DEVICE_TENANT_METHODS) out[m] = (...a: unknown[]) => stub[m]!(tenant, ...a);
  return out as unknown as DeviceTenantPort;
}

// ---------------------------------------------------------------------------
// Steps 1 and 2: the nonce and the device row

/**
 * Inside a transaction: records the request's nonce, then reads this
 * object's own row of `keyid`. Returns the active row, or the HTTP answer.
 * A malformed `verified` is a caller bug and throws `invalid_request`.
 */
export function admitInTx(state: UserState, v: VerifiedDeviceCall): DeviceRow | DeviceHttpRefusal {
  if (v === null || typeof v !== "object") throw refusal("invalid_request");
  const { keyid, nonce, created } = v;
  const outcome = recordNonce(state.storage.sql, keyid, nonce, created, state.now(), USER_NONCE_PER_KEY);
  if (outcome === "stale") return { http: 401, reason: "stale" };
  if (outcome !== "recorded") return { http: 401, reason: "invalid_signature" };
  const row = getDevice(state, keyid);
  // a row that no longer parses reads as null: inactive (403), never "unknown" (P4B-07 note 3)
  if (row === null || !isActive(row, state.now())) return { http: 403 };
  return row;
}

export function isHttp(x: unknown): x is DeviceHttpRefusal {
  return typeof x === "object" && x !== null && "http" in x;
}

/**
 * One `device.refused` line (refs, the rule name and a fixed code only, B7),
 * after the commit. `code` is `policy` unless told (a signing refusal may be
 * `algorithm_not_allowed` or `bad_data`, with no rule for the latter).
 */
export function refusedLine(state: UserState, keyid: string, rule: DeviceRefusal | null, code: DeviceAuditCode = "policy"): void {
  const entry: DeviceAuditEntry = { event: "device.refused", tenant: state.who.tenant, deviceId: keyid, userId: state.who.userId, ...(rule !== null ? { refusal: rule } : {}), code };
  state.waitUntil(auditLine(state.env, entry, state.now()).catch(() => {}));
}

// ---------------------------------------------------------------------------
// approvals

export interface CreateDeviceApprovalArgs {
  verified: VerifiedDeviceCall;
  /** The `approvals` body as strictly parsed by the handler: exactly `{ binding, requestDigest }`, plus the revision 3 `review` (SR-D3). */
  body: unknown;
  /** The tenant from `TENANTS` (server-derived). */
  tenant: { slug: string; host: string };
  /** The tenant's current policy (`currentPolicy()`); validated again here. */
  policy: TenantPolicy;
  /** The owner's directory row, as `requestApproval` reads it (active). */
  approver: DirectoryUser;
  /** Whether the owner is stale (§3.6): no push. */
  approverStale: boolean;
}

/** PROTOCOL §13.5's answers (design §4.2 `RequestResult` minus `link_required`, plus `refused`), or an HTTP answer. */
export type DeviceApprovalsResult =
  | Exclude<RequestResult, { status: "link_required" }>
  | { status: "refused"; code: "invalid_request" | "policy" | "digest_mismatch" }
  | DeviceHttpRefusal;

/** A fresh refusal object (a plain object: it crosses RPC). */
function refused(code: "invalid_request" | "policy" | "digest_mismatch"): DeviceApprovalsResult {
  return { status: "refused", code };
}

/** The tenant policy, validated again (a value received over RPC), or a throw `unavailable` (fail closed). */
export function currentPolicyOf(p: unknown): TenantPolicy {
  try {
    return validatePolicy(p);
  } catch {
    throw refusal("unavailable");
  }
}

/** The approval the device asked for (see the module comment). */
export async function createDeviceApproval(state: UserState, a: CreateDeviceApprovalArgs, deps: DeviceServiceDeps = {}): Promise<DeviceApprovalsResult> {
  if (a === null || typeof a !== "object") throw refusal("invalid_request");
  const { verified, body, tenant, approver, approverStale } = a;
  const admitted = state.storage.transactionSync(() => {
    const r = admitInTx(state, verified);
    if (!isHttp(r)) sweepDeviceBindings(state.storage.sql, state.now());
    return r;
  });
  if (isHttp(admitted)) return { ...admitted };
  const row = admitted;
  const keyid = row.deviceId;

  // the body: exactly the two members, plus the revision 3 review (the handler already refused others; checked again here)
  if (!isPlainRecord(body) || !hasMembers(body, ["binding", "requestDigest"], ["review"])) return refused("invalid_request");
  const { binding: rawBinding, requestDigest } = body;
  if (!isDigestHex(requestDigest)) return refused("invalid_request");
  if (!isPlainRecord(rawBinding) || rawBinding.deviceId !== keyid) return refused("invalid_request");

  const policy = currentPolicyOf(a.policy);
  const devicePolicy = resolveDevicePolicy(policy);
  const v = validateBinding(rawBinding, { allowCodeLoadingPassEnv: devicePolicy.allowCodeLoadingPassEnv });
  if (!v.ok) {
    if (v.code === "policy") {
      refusedLine(state, keyid, "pass_env");
      return refused("policy");
    }
    return refused("invalid_request");
  }
  const binding = v.binding;
  if (binding.deviceId !== keyid) return refused("invalid_request");
  // D65: the script entry by PROTOCOL §10.3's grammar; an unavailable one (pp never sends it) or one off the grammar is invalid_request
  let scriptState: ScriptState;
  try {
    scriptState = scriptStateOf(binding);
  } catch (e) {
    if (isRefusal(e, "invalid_request")) return refused("invalid_request");
    throw e;
  }
  if ((await requestDigestHex(binding)) !== requestDigest) return refused("digest_mismatch");

  // SR-D3, SR-D8: review and intent together, the material recomputed against this isolate's binding
  const ingest = await ingestReview(binding, body);
  if (!ingest.ok) {
    refusedLine(state, keyid, null, "invalid_request");
    return refused("invalid_request");
  }
  const intent = intentOf(binding);
  // SR-D9, SR-D10: the trigger over this object's own row (its assurance is never the client's word)
  const review = reviewInputOf(binding, ingest, row.assurance);

  // D10: the server builds the Display from the binding and its own row, then the existing validator checks it
  const shown = await buildDeviceDisplay(binding, { name: row.name, assurance: row.assurance });
  if (!shown.ok) return refused("invalid_request");
  let display;
  let action: string;
  try {
    ({ display, action } = await validateDisplay(shown.display, shown.action, shown.displayDigest));
  } catch {
    return refused("invalid_request");
  }

  const contextState = contextStateOf(binding);
  const rule = checkDevicePolicy({ binding, device: row, policy, contextState, scriptState, now: state.now() });
  if (rule === "device_inactive") return { http: 403 };
  if (rule !== null) {
    refusedLine(state, keyid, rule);
    return refused("policy");
  }

  const sessionRef = await sessionRefOf(binding.deviceId, binding.recipientKey);
  let terms: Terms;
  try {
    terms = resolveTerms(policy, { deployment: PP_DEPLOYMENT, capability: PP_CAPABILITY, tier: 2, minTier: 2, grant: "once" });
  } catch (e) {
    if (!isRefusal(e, "unsupported_tier")) throw e;
    // a tenant rule raising pp:run to tier 3 (or naming a co-approver): refused, recorded as any tier-3 refusal (Q12)
    recordTierRefusal(state, { deployment: PP_DEPLOYMENT, capability: PP_CAPABILITY, sessionRef, provider: PP_PROVIDER }, deps);
    return refused("policy");
  }
  // standing approvals (Card E, SA-R3): the current section, or null when it cannot be read (an `unavailable` exclusion, SA-R27)
  let standingPolicy: StandingPolicy | null;
  try {
    standingPolicy = resolveStandingPolicy(policy);
  } catch {
    standingPolicy = null;
  }

  let result: Awaited<ReturnType<typeof createApprovalFor>>;
  try {
    result = await (deps.createApprovalFor ?? createApprovalFor)(
      state,
      {
        request: {
          caller: { principal: keyid, sessionRef },
          capability: PP_CAPABILITY,
          target: { kind: PP_TARGET_KIND, value: keyid },
          display,
          requestDigest,
          displayDigest: shown.displayDigest,
          tier: 2,
          minTier: 2,
          grant: "once",
          channel: "push",
          action,
          idempotencyKey: requestDigest + shown.displayDigest + sessionRef,
          // SR-D2: the intent is the record's reason, covered by displaySnapshotDigest
          ...(intent !== undefined ? { reason: intent } : {}),
        },
        deployment: PP_DEPLOYMENT,
        provider: PP_PROVIDER,
        terms,
        limits: policy.limits,
        approver,
        approverStale,
        tenant,
        deviceRelease: { binding, contextState, scriptState },
        review,
        // script review (SR-D13, SR-D25; card S3): the current section, or null when it cannot be read (fails closed there)
        reviewPolicy: reviewPolicyOrNull(policy),
        standing: { policy: standingPolicy, alwaysAsk: terms.alwaysAsk, device: { assurance: row.assurance } },
      },
      deps,
    );
  } catch (e) {
    if (isRefusal(e, "invalid_request")) return refused("invalid_request");
    throw e;
  }
  // revoked or expired while the digests were computed (D33): nothing was inserted, no push
  if (result.status === "device_inactive") return { http: 403 };
  // the device's owner is known, so a link can never be asked for; anything else is a bug (fail closed)
  if (result.status === "link_required") throw refusal("unavailable");
  return { ...result };
}

// ---------------------------------------------------------------------------
// Step 3: ownership (B8)

/**
 * Inside a transaction: the approval `approvalId` when it is a device
 * approval of `keyid` (D47: its D35 columns name `keyid` and its row is
 * `deployment = "pp-device"`, `principal = keyid`), else null. A malformed
 * id, a missing row, a non-device row, another device's row and a damaged
 * device part all give null from here, before the approval's state or
 * expiry is read.
 */
function ownedInTx(state: UserState, keyid: string, approvalId: unknown): StoredApproval | null {
  return ownedParts(state.storage.sql, keyid, approvalId)?.rec ?? null;
}

/**
 * `ownedInTx`'s check, also giving the device columns it read: the id's
 * grammar, the device columns of a release approval or the device of a
 * signing one (SB16; a throw gives null), that device, then the row
 * (outside that try: its throw reaches the caller) and its deployment and
 * principal. Null when not owned. `device` is null for a signing approval:
 * a caller that needs a release approval refuses it (SB22).
 */
export function ownedParts(sql: SqlStorage, keyid: string, approvalId: unknown): { rec: StoredApproval; device: DeviceColumns | null } | null {
  if (typeof approvalId !== "string" || !isApprovalId(approvalId)) return null;
  let device: DeviceColumns | null;
  let owner: string | null;
  try {
    device = deviceColumnsOf(sql, approvalId);
    owner = device !== null ? device.deviceId : signDeviceOf(sql, approvalId);
  } catch {
    return null;
  }
  if (owner === null || owner !== keyid) return null;
  const rec = rowById(sql, approvalId);
  if (rec === null || rec.deployment !== PP_DEPLOYMENT || rec.principal !== keyid) return null;
  // a release approval has no signing facts and a signing one no release columns (both checked on read too)
  if ((device === null) !== (rec.signRequest !== undefined)) return null;
  return { rec, device };
}

/** The owned approval as it is now (expired when due), in its own transaction; null when not owned. */
function readOwned(state: UserState, keyid: string, approvalId: string, deps: ServiceDeps): StoredApproval | null {
  const fx = effects();
  const rec = state.storage.transactionSync(() => {
    const owned = ownedInTx(state, keyid, approvalId);
    return owned === null ? null : expireIfDueInTx(state, owned, state.now(), fx);
  });
  publish(state, fx, deps);
  return rec;
}

// ---------------------------------------------------------------------------
// approvals/get

export interface DeviceGetApprovalArgs {
  verified: VerifiedDeviceCall;
  approvalId: string;
  /** An integer 0..25 000 (the handler range-checks it, D44; checked again here). */
  waitMs: number;
}

/** PROTOCOL §13.6's answer, or an HTTP answer. */
export type DeviceGetApprovalResult = { status: ApprovalState | "not_found"; expiresAt?: string } | DeviceHttpRefusal;

/** Long-poll rounds at most: a wake-up without a state change waits again rather than answering early. */
const MAX_WAIT_ROUNDS = 8;

/**
 * `approvals/get` (PROTOCOL §13.6). The nonce is recorded before the wait,
 * in the transaction of the first read; the long poll then waits on the
 * approval's waiters and answers only on a state change, expiry, or the end
 * of `waitMs` (a wake-up without a change waits again, so a polling device
 * does not burn its nonce budget, P4B-03 review). Every answer comes from a
 * fresh owned read.
 */
export async function deviceGetApproval(state: UserState, a: DeviceGetApprovalArgs, deps: DeviceServiceDeps = {}): Promise<DeviceGetApprovalResult> {
  if (a === null || typeof a !== "object") throw refusal("invalid_request");
  const { verified, approvalId, waitMs } = a;
  if (typeof waitMs !== "number" || !Number.isSafeInteger(waitMs) || waitMs < 0 || waitMs > WAIT_MS_MAX) throw refusal("invalid_request");
  const fx = effects();
  const first = state.storage.transactionSync((): StoredApproval | DeviceHttpRefusal | null => {
    const admitted = admitInTx(state, verified);
    if (isHttp(admitted)) return admitted;
    const owned = ownedInTx(state, admitted.deviceId, approvalId);
    return owned === null ? null : expireIfDueInTx(state, owned, state.now(), fx);
  });
  publish(state, fx, deps);
  if (isHttp(first)) return { ...first };
  if (first === null) return { status: "not_found" };
  const keyid = verified.keyid;
  let rec: StoredApproval = first;
  const deadline = state.now() + waitMs;
  for (let round = 0; rec.state === "pending" && round < MAX_WAIT_ROUNDS; round++) {
    const left = deadline - state.now();
    if (left <= 0) break;
    const end = await waitForChange(state, rec.approvalId, left, rec.expiresAt);
    const now = readOwned(state, keyid, rec.approvalId, deps);
    if (now === null) return { status: "not_found" };
    rec = now;
    if (end === "timeout") break;
  }
  return { status: rec.state, expiresAt: new Date(rec.expiresAt).toISOString() };
}

// ---------------------------------------------------------------------------
// approvals/cancel

export interface DeviceCancelApprovalArgs {
  verified: VerifiedDeviceCall;
  approvalId: string;
}

/** PROTOCOL §13.7's answer (the state after the call), or an HTTP answer. */
export type DeviceCancelApprovalResult = { status: ApprovalState | "not_found" } | DeviceHttpRefusal;

/** Inside a transaction: cancels an owned pending approval; returns its state after the call. */
function cancelInTx(state: UserState, rec: StoredApproval, fx: Effects): ApprovalState {
  const now = state.now();
  const a = expireIfDueInTx(state, rec, now, fx);
  if (a.state !== "pending") return a.state;
  const sql = state.storage.sql;
  if (!transition(sql, a.approvalId, "cancelled", now)) return rowById(sql, a.approvalId)?.state ?? "cancelled";
  recordApprovalEvent(sql, state.who, { ...a, state: "cancelled", decidedAt: now }, "cancelled", now, fx);
  deleteDeviceBinding(sql, a.approvalId);
  return "cancelled";
}

/** `approvals/cancel` (PROTOCOL §13.7): nonce, device, ownership and the cancel in one transaction. */
export function deviceCancelApproval(state: UserState, a: DeviceCancelApprovalArgs, deps: DeviceServiceDeps = {}): DeviceCancelApprovalResult {
  if (a === null || typeof a !== "object") throw refusal("invalid_request");
  const { verified, approvalId } = a;
  const fx = effects();
  const out = state.storage.transactionSync((): DeviceCancelApprovalResult => {
    const admitted = admitInTx(state, verified);
    if (isHttp(admitted)) return { ...admitted };
    const owned = ownedInTx(state, admitted.deviceId, approvalId);
    if (owned === null) return { status: "not_found" };
    return { status: cancelInTx(state, owned, fx) };
  });
  publish(state, fx, deps);
  return out;
}

// ---------------------------------------------------------------------------
// release

export interface DeviceReleaseArgs {
  verified: VerifiedDeviceCall;
  /**
   * The exact request body bytes as canonical base64url (`VerifyDeviceReleaseArgs.body`), the bytes whose
   * `content-digest` the signature covered. Parsed here exactly as the vault re-parses them.
   */
  body: string;
  /** The tenant's current policy (`currentPolicy()`), for the D23 re-check; validated again here. */
  policy: TenantPolicy;
  /** The verifying vault deployment (from its `ctx.props`, checked against `VERIFIERS`): recorded as the release's actor. */
  verifier: string;
}

/**
 * `VerifyDeviceReleaseResult` minus `tenant` (P4B-11 adds it): on `ok: true`
 * the grant is marked consumed and released, and every member comes from
 * the stored approval, never from the request.
 */
export type DeviceReleaseResult =
  | { ok: true; deviceId: string; approvalId: string; requestDigest: string; recipientKey: string; approverRef: string; entries: DeviceReleaseEntry[] }
  | { ok: false; code: "no_grant" | "not_found" | "policy" | "unavailable" }
  | { ok: false; http: 400 }
  | ({ ok: false } & DeviceHttpRefusal);

/** The three members of a `release` body (PROTOCOL §13.8). */
interface ReleaseBody {
  approvalId: string;
  requestDigest: string;
  recipientKey: string;
}

const RELEASE_MEMBERS = ["approvalId", "requestDigest", "recipientKey"] as const;

/**
 * The body exactly as the vault reads it after `ok: true` (P4B-08: UTF-8
 * with `fatal`, the BOM kept so it fails the parse, `parseStrictJson`,
 * exactly the three members), plus the member grammars. Null for anything
 * else, which answers 400 before anything is marked, so a signed but odd
 * body can never burn a grant the vault then refuses to use.
 */
function parseReleaseBody(body: unknown): ReleaseBody | null {
  if (typeof body !== "string") return null;
  const bytes = b64urlDecode(body);
  if (bytes === null) return null;
  const o = strictJsonObject(bytes, RELEASE_MEMBERS);
  if (o === null) return null;
  const { approvalId, requestDigest, recipientKey } = o;
  if (typeof approvalId !== "string" || !isApprovalId(approvalId)) return null;
  if (!isDigestHex(requestDigest)) return null;
  if (typeof recipientKey !== "string") return null;
  const point = b64urlDecode(recipientKey);
  if (point === null || !isP256Point(point)) return null;
  return { approvalId, requestDigest, recipientKey };
}

/** What the release needs that cannot be computed inside the transaction (digests are async). */
type Prepared =
  | { kind: "none" }
  | { kind: "missing" }
  | { kind: "damaged" }
  | { kind: "policy" }
  | { kind: "ready"; binding: Binding; releaseRef: string };

/**
 * Before the transaction, for an approval the key owns (read-only; the
 * transaction checks ownership again): its stored binding validated again
 * in this isolate with the current `allowCodeLoadingPassEnv` (D44), checked
 * against the row's `requestDigest`, and its stored set's `releaseRef`.
 * For anything not owned it does nothing (`none`), so a foreign and a
 * missing approval take the same path.
 */
async function prepareRelease(state: UserState, keyid: string, approvalId: string, allowCodeLoadingPassEnv: boolean): Promise<Prepared> {
  const sql = state.storage.sql;
  let owned: ReturnType<typeof ownedParts>;
  try {
    owned = ownedParts(sql, keyid, approvalId);
  } catch {
    return { kind: "none" };
  }
  if (owned === null || owned.device === null) return { kind: "none" };
  const { rec, device } = owned;
  const raw = readDeviceBinding(sql, approvalId);
  if (raw === null) return { kind: "missing" };
  const v = validateBinding(raw, { allowCodeLoadingPassEnv });
  if (!v.ok) return v.code === "policy" ? { kind: "policy" } : { kind: "damaged" };
  // H1 (#77 NM4): the stored binding and the stored masking column (what the page showed) must agree, as S4 checks for timed
  if ((isUnmasked(v.binding) ? "off" : "on") !== device.masking) return { kind: "damaged" };
  try {
    const [digest, releaseRef] = await Promise.all([requestDigestHex(v.binding), releaseSetRefOf(device.entries)]);
    if (digest !== rec.requestDigest || v.binding.deviceId !== keyid || v.binding.recipientKey !== device.recipientKey) return { kind: "damaged" };
    return { kind: "ready", binding: v.binding, releaseRef };
  } catch {
    return { kind: "damaged" };
  }
}

/**
 * D26: the one statement that redeems and releases a device's `once` grant.
 * Bound `(now, now, approvalId, keyid, now, now, releaseRef)`.
 */
export const DEVICE_RELEASE_SQL = `UPDATE "grant" SET consumedAt = ?, releasedAt = ?
  WHERE approvalId = ? AND deployment = 'pp-device' AND principal = ? AND mode = 'once'
    AND consumedAt IS NULL AND releasedAt IS NULL AND revokedAt IS NULL
    AND expiresAt > ? AND releaseNotAfter > ? AND releaseRef = ?
    AND EXISTS (SELECT 1 FROM approval a WHERE a.approvalId = "grant".approvalId AND a.tier >= 2)
  RETURNING grantId, approvalRef, deployment, capability, targetKey, sessionRef`;

function released(code: "no_grant" | "not_found" | "policy" | "unavailable"): DeviceReleaseResult {
  return { ok: false, code };
}

/**
 * `release` (PROTOCOL §13.8; D26), called by `verifyDeviceRelease` after
 * the signature verified. In one transaction, in this order: the nonce,
 * the device row (step 1, 2), the body (400), ownership (`not_found`, B8),
 * `requestDigest` and `recipientKey` equal to the approval's (`no_grant`),
 * the approval `approved` (`no_grant`), the stored binding (gone:
 * `no_grant`; damaged: `unavailable`), the D23 policy re-check with the
 * current tenant policy and this object's current row (`policy`, one
 * `device.refused` line), then the single UPDATE: a row returned marks the
 * grant consumed and released, writes `grant.redeemed` and
 * `grant.verified-for-release` (refs only) and drops the stored binding;
 * none is `no_grant`. Every refusal marks nothing. The answer's members
 * come from the stored row.
 */
export async function deviceRelease(state: UserState, a: DeviceReleaseArgs, deps: DeviceServiceDeps = {}): Promise<DeviceReleaseResult> {
  if (a === null || typeof a !== "object") throw refusal("invalid_request");
  const { verified, verifier } = a;
  if (!isDeploymentName(verifier)) throw refusal("invalid_request");
  const keyid: unknown = verified?.keyid;
  const parsed = parseReleaseBody(a.body);
  let policy: TenantPolicy | null = null;
  let allowCodeLoadingPassEnv = false;
  try {
    policy = currentPolicyOf(a.policy);
    allowCodeLoadingPassEnv = resolveDevicePolicy(policy).allowCodeLoadingPassEnv;
  } catch {
    policy = null;
  }
  const prepared: Prepared =
    parsed !== null && policy !== null && typeof keyid === "string" && isDeviceId(keyid)
      ? await prepareRelease(state, keyid, parsed.approvalId, allowCodeLoadingPassEnv)
      : { kind: "none" };
  const approverRef = await ownApproverRef(state);

  const fx = effects();
  let rule: DeviceRefusal | null = null;
  const out = state.storage.transactionSync((): DeviceReleaseResult => {
    const admitted = admitInTx(state, verified);
    if (isHttp(admitted)) return { ok: false, ...admitted };
    if (parsed === null) return { ok: false, http: 400 };
    const sql = state.storage.sql;
    const owned = ownedParts(sql, admitted.deviceId, parsed.approvalId);
    if (owned === null) return released("not_found");
    const { rec, device } = owned;
    // SB22, D14: a signing approval is never spent as a release
    if (device === null) return released("no_grant");
    if (parsed.requestDigest !== rec.requestDigest || parsed.recipientKey !== device.recipientKey) return released("no_grant");
    if (rec.state !== "approved") return released("no_grant");
    if (policy === null) return released("unavailable");
    if (prepared.kind === "none" || prepared.kind === "missing") return released("no_grant");
    if (prepared.kind === "damaged") return released("unavailable");
    if (prepared.kind === "policy") {
      rule = "pass_env";
      return released("policy");
    }
    // H1: and again against the column as this transaction reads it (prepareRelease awaited in between)
    if ((isUnmasked(prepared.binding) ? "off" : "on") !== device.masking) return released("unavailable");
    if (rec.release === undefined || rec.release.releaseRef !== prepared.releaseRef) return released("unavailable");
    const now = state.now();
    const verdict = checkDevicePolicy({ binding: prepared.binding, device: admitted, policy, contextState: device.contextState, scriptState: device.scriptState, now });
    // expired since admission: the device answer (403), as createDeviceApproval gives, never `policy` and no line
    if (verdict === "device_inactive") return { ok: false, http: 403 };
    rule = verdict;
    if (rule !== null) return released("policy");
    ensureGrantSchema(state.storage);
    const rows = sql
      .exec<GrantUseRow & { grantId: string } & Record<string, SqlStorageValue>>(DEVICE_RELEASE_SQL, now, now, rec.approvalId, admitted.deviceId, now, now, rec.release.releaseRef)
      .toArray();
    if (rows.length !== 1) return released("no_grant");
    const row = rows[0]!;
    recordEvent(sql, grantUseEvent(row, "grant.redeemed", row.grantId, now, { state: "once" }));
    recordEvent(sql, grantUseEvent(row, "grant.verified-for-release", row.grantId, now, { state: "released", actor: { issuer: VERIFIER_ACTOR_ISSUER, subject: verifier } }));
    fx.recorded += 2;
    fx.lines.push({
      event: "grant.verified-for-release",
      tenant: state.who.tenant,
      userId: state.who.userId,
      caller: row.deployment,
      verifier,
      capability: row.capability,
      sessionRef: row.sessionRef,
      targetKey: row.targetKey,
      grantId: row.grantId,
    });
    deleteDeviceBinding(sql, rec.approvalId);
    return {
      ok: true,
      deviceId: device.deviceId,
      approvalId: rec.approvalId,
      requestDigest: rec.requestDigest,
      recipientKey: device.recipientKey,
      approverRef,
      entries: device.entries.map((e) => (Object.hasOwn(e, "version") ? { name: e.name, ref: e.ref, version: e.version as string, field: e.field } : { name: e.name, ref: e.ref, field: e.field })),
    };
  });
  publish(state, fx, deps);
  if (rule !== null && typeof keyid === "string") refusedLine(state, keyid, rule);
  return out;
}

// ---------------------------------------------------------------------------
// Entry labels (approval redesign card C, §2.1 #2)

/** `noteEntryLabels`' arguments in the user object: the tenant and owner were resolved by the verifier logic. */
export interface NoteEntryLabelsUserArgs {
  approvalId: string;
  deviceId: string;
  /** The calling vault deployment (from its `ctx.props`, checked against `VERIFIERS`): must be the one that verified the release. */
  verifier: string;
  labels: { ref: string; label: string }[];
}

const NOTE_MEMBERS = ["approvalId", "deviceId", "verifier", "labels"] as const;

/**
 * Whether `verifier` is the deployment recorded as having verified this
 * device approval's grant for release: the grant has `releasedAt` set and
 * its `grant.verified-for-release` history row names `verifier` as actor.
 */
function releasedBy(storage: DurableObjectStorage, approvalId: string, verifier: string): boolean {
  ensureGrantSchema(storage);
  const sql = storage.sql;
  const grants = sql
    .exec<{ grantId: string }>(`SELECT grantId FROM "grant" WHERE approvalId = ? AND deployment = 'pp-device' AND releasedAt IS NOT NULL`, approvalId)
    .toArray();
  if (grants.length !== 1) return false;
  const rows = sql
    .exec<{ subject: SqlStorageValue }>(
      `SELECT json_extract(entry, '$.actor.subject') AS subject FROM history
        WHERE event IN (${USE_LIST}) AND event = 'grant.verified-for-release' AND ${GRANT_REF} = ?`,
      ref12Sync(grants[0]!.grantId),
    )
    .toArray();
  return rows.length > 0 && rows.every((r) => r.subject === verifier);
}

/**
 * After a device release, the vault's report of each released entry's
 * vault entry title (via `GrantVerifierApi.noteEntryLabels`). Display-only
 * (C8): the labels are stored for the approval page and nothing that decides
 * or verifies reads them. All or nothing, and only when every check holds:
 * the arguments are exactly the three members, the approval is a device
 * approval of `deviceId` (`ownedParts`, B8) in state `approved`, 1 to
 * `fieldsPerRelease` distinct labels, each ref one of that approval's
 * entries, each label not visibly blank, clean and at most
 * `VAULT_LIMITS.label` units, and the approval's grant released by
 * `verifier`: `releasedAt` set and its `grant.verified-for-release` row
 * naming that deployment (review finding 1: no other vault deployment,
 * and no report before the release). Anything else, a damaged row included, is `{ ok: false }` with no
 * detail, no line and no history row; a label is never logged.
 */
export async function noteEntryLabels(state: UserState, a: NoteEntryLabelsUserArgs): Promise<NoteEntryLabelsResult> {
  if (!isPlainRecord(a)) return { ok: false };
  const names = Object.getOwnPropertyNames(a);
  if (names.length !== NOTE_MEMBERS.length || !NOTE_MEMBERS.every((m) => names.includes(m))) return { ok: false };
  const read = (k: (typeof NOTE_MEMBERS)[number]): unknown => {
    const d = Object.getOwnPropertyDescriptor(a, k);
    return d !== undefined && "value" in d ? d.value : undefined;
  };
  const approvalId = read("approvalId");
  const deviceId = read("deviceId");
  const verifier = read("verifier");
  if (typeof approvalId !== "string" || !isApprovalId(approvalId) || typeof deviceId !== "string" || !isDeviceId(deviceId)) return { ok: false };
  if (typeof verifier !== "string" || !isDeploymentName(verifier)) return { ok: false };
  const labels = checkEntryLabels(read("labels"));
  if (labels === null) return { ok: false };
  try {
    return state.storage.transactionSync((): NoteEntryLabelsResult => {
      const sql = state.storage.sql;
      const owned = ownedParts(sql, deviceId, approvalId);
      // a signing approval releases no entry, so it has no label to note
      if (owned === null || owned.device === null || owned.rec.state !== "approved") return { ok: false };
      const refs = new Set(owned.device.entries.map((e) => e.ref));
      if (!labels.every((l) => refs.has(l.ref))) return { ok: false };
      if (!releasedBy(state.storage, approvalId, verifier)) return { ok: false };
      storeEntryLabels(sql, labels, state.now());
      return { ok: true };
    });
  } catch {
    return { ok: false };
  }
}

// ---------------------------------------------------------------------------
// Enrolment on /devices (D18) and the allow-list

/** The `enrol-device` and `device-allow` binding versions (inside the digest, so a future shape never collides). */
const ENROL_BINDING_V = "pp-enrol-device-v1";
const ALLOW_BINDING_V = "pp-device-allow-v1";

/** The assertion ceremony a /devices page starts: the purpose nonce and the WebAuthn request options. */
export interface DeviceCeremony {
  ok: true;
  nonce: string;
  options: PublicKeyCredentialRequestOptionsJSON;
}

function checkIdentityRef(x: unknown): string {
  if (!isDigestHex(x)) throw refusal("invalid_request");
  return x;
}

/** A D18 allow-list (`[]`, ≤ 64 vault refs, or `["*"]`), or `invalid_request`. */
function allowListOf(x: unknown): string[] {
  const list = parseAllowedRefs(x);
  if (list === null) throw refusal("invalid_request");
  return list;
}

/** A D19 expiry choice (`null`, 30, 90, 365), or `invalid_request`. */
function expiryOf(x: unknown): DeviceExpiryDays | null {
  if (x === null) return null;
  if (typeof x === "number" && (DEVICE_EXPIRY_DAYS as readonly number[]).includes(x)) return x as DeviceExpiryDays;
  throw refusal("invalid_request");
}

/**
 * The `enrol-device` binding digest (D18; P4B-03/P4B-06 notes): what the
 * owner confirms with the passkey, all from the tenant's pending record
 * (never from browser input) plus the owner's allow-list and expiry
 * choice, and the code's SHA-256.
 */
async function enrolBindingDigest(info: EnrolmentInfo, code: string, allowedRefs: readonly string[], expiryDays: DeviceExpiryDays | null): Promise<string> {
  return bindingDigestOf({
    v: ENROL_BINDING_V,
    deviceId: info.deviceId,
    publicKey: info.publicKey,
    name: info.name,
    assurance: info.assurance,
    platform: info.platform,
    allowedRefs: [...allowedRefs],
    expiryDays,
    codeHash: await sha256Hex(utf8(code)),
  });
}

function allowBindingDigest(deviceId: string, allowedRefs: readonly string[]): Promise<string> {
  return bindingDigestOf({ v: ALLOW_BINDING_V, deviceId, allowedRefs: [...allowedRefs] });
}

/** Mints the purpose nonce and builds the options (the admin-service pattern). */
async function ceremony(state: UserState, purpose: "enrol-device" | "device-allow", identityRef: string, bindingDigest: string, rpID: string, allow: string[]): Promise<DeviceCeremony> {
  const binding: NonceBinding = { purpose, identityRef, bindingDigest };
  const nonce = mint(state.storage.sql, binding, state.now());
  const c = await challengeFor(state, binding, nonce);
  return { ok: true, nonce, options: await authenticationOptions({ rpID, challenge: c.bytes, allowCredentialIds: allow }) };
}

/** A finished passkey assertion for `binding`, or the refusal (nothing is spent on a refusal). */
async function verifyFor(
  state: UserState,
  p: { rpID: string; origin: string; nonce: string; assertion: AuthenticationResponseJSON },
  binding: NonceBinding,
): Promise<{ ok: true; credentialId: string; newCounter: number } | { ok: false; reason: AssertionRefusal }> {
  const c = await challengeFor(state, binding, p.nonce);
  const v = await verifyUserAssertion(state, { response: p.assertion, challenge: c.b64url, origin: p.origin, rpID: p.rpID, nonce: p.nonce, expect: binding });
  if (!v.ok) return { ok: false, reason: v.reason };
  return { ok: true, credentialId: v.credentialId, newCounter: v.newCounter };
}

export interface EnrolDeviceBeginArgs {
  /** hex(SHA-256(LP(issuer) ‖ LP(subject))) of the signed-in identity (Q10). */
  identityRef: string;
  rpID: string;
  /** The user code `pp enrol` printed. */
  code: string;
  allowedRefs: readonly string[];
  expiryDays: DeviceExpiryDays | null;
}

export type EnrolDeviceBeginResult = DeviceCeremony | { ok: false; reason: "no_passkey" | "invalid_code" };

/**
 * `/devices/pp/begin`: looks the code up (one of its 5 lookups, never a
 * claim, so a cancelled passkey prompt does not kill the code) and starts
 * an `enrol-device` assertion bound to the pending record, the allow-list,
 * the expiry and the code (`enrolBindingDigest`).
 */
export async function enrolDeviceBegin(state: UserState, p: EnrolDeviceBeginArgs, deps: DeviceServiceDeps = {}): Promise<EnrolDeviceBeginResult> {
  if (p === null || typeof p !== "object") throw refusal("invalid_request");
  const identityRef = checkIdentityRef(p.identityRef);
  const allowedRefs = allowListOf(p.allowedRefs);
  const expiryDays = expiryOf(p.expiryDays);
  const code = p.code;
  const allow = usableCredentialIds(state);
  if (allow.length === 0) return { ok: false, reason: "no_passkey" };
  if (!isUserCode(code)) return { ok: false, reason: "invalid_code" };
  const info = await deviceTenantOf(state, deps).lookupEnrolment({ code, userId: state.who.userId });
  if (info === null) return { ok: false, reason: "invalid_code" };
  const digest = await enrolBindingDigest(info, code, allowedRefs, expiryDays);
  return ceremony(state, "enrol-device", identityRef, digest, p.rpID, allow);
}

export interface EnrolDeviceFinishArgs extends EnrolDeviceBeginArgs {
  origin: string;
  nonce: string;
  assertion: AuthenticationResponseJSON;
}

export type EnrolDeviceFinishResult =
  | { ok: true; deviceId: string }
  | { ok: false; reason: "invalid_code" | "too_many_attempts" | AssertionRefusal | "rejected" | "too_many_devices" | "device_exists" | "not_claimed" | "unavailable" };

const INSERT_REFUSED = Symbol("insert-refused");

/**
 * `/devices/pp/finish` (D18), in this order across the objects: the
 * TenantDO's `claimEnrolment` (single use; the record comes from the
 * tenant, never the browser), the passkey assertion over that record's
 * binding digest, this object's row (in the transaction that spends the
 * passkey nonce), then the TenantDO's `activateDevice`, only after the
 * assertion verified and the row exists. Any failure after the claim
 * leaves the device unenrolled (the claim is spent: the owner starts
 * again); an activation that fails after the row was written revokes the
 * row (fail closed). `device.enrolled` goes to history (refs only) and one
 * line once the index is active.
 */
export async function enrolDeviceFinish(state: UserState, p: EnrolDeviceFinishArgs, deps: DeviceServiceDeps = {}): Promise<EnrolDeviceFinishResult> {
  if (p === null || typeof p !== "object") throw refusal("invalid_request");
  const identityRef = checkIdentityRef(p.identityRef);
  const allowedRefs = allowListOf(p.allowedRefs);
  const expiryDays = expiryOf(p.expiryDays);
  const code = p.code;
  if (!isUserCode(code)) return { ok: false, reason: "invalid_code" };
  // a finish with no live ceremony would only burn the claim: refused before the tenant is asked
  if (!isCurrentPasskeyCeremony(state.storage.sql, p.nonce, state.now())) return { ok: false, reason: "replay" };
  const port = deviceTenantOf(state, deps);
  let claim: Awaited<ReturnType<DeviceTenantPort["claimEnrolment"]>>;
  try {
    claim = await port.claimEnrolment({ code, userId: state.who.userId });
  } catch {
    return { ok: false, reason: "unavailable" };
  }
  if (!claim.ok) return { ok: false, reason: claim.reason };
  const binding: NonceBinding = { purpose: "enrol-device", identityRef, bindingDigest: await enrolBindingDigest(claim, code, allowedRefs, expiryDays) };
  const v = await verifyFor(state, p, binding);
  if (!v.ok) return { ok: false, reason: v.reason };

  let row: DeviceRow;
  let refusedAs: "too_many_devices" | "device_exists" | null = null;
  try {
    row = state.storage.transactionSync(() => {
      commitAssertionInTx(state.storage.sql, { nonce: p.nonce, expect: binding, credentialId: v.credentialId, newCounter: v.newCounter, now: state.now() });
      const r = insertDevice(state, {
        deviceId: claim.deviceId,
        publicKey: claim.publicKey,
        name: claim.name,
        assurance: claim.assurance,
        platform: claim.platform,
        assertionRef: v.credentialId,
        expiryDays,
        allowedRefs,
      });
      if (!r.ok) {
        refusedAs = r.code;
        throw INSERT_REFUSED;
      }
      return r.device;
    });
  } catch (e) {
    if (e === INSERT_REFUSED && refusedAs !== null) return { ok: false, reason: refusedAs };
    if (isRefusal(e)) return { ok: false, reason: "rejected" };
    throw e;
  }

  let activated = false;
  let reason: "not_claimed" | "unavailable" = "unavailable";
  try {
    const a = await port.activateDevice({ deviceId: row.deviceId, userId: state.who.userId, publicKey: row.publicKey, expiresAt: row.expiresAt });
    activated = a.ok;
    if (!a.ok) reason = a.reason;
  } catch {
    activated = false;
  }
  if (!activated) {
    // Our row first (synchronous: the device is unusable from here on, even if the tenant did activate and
    // only its answer was lost), deleted so the owner can enrol the same key again (it was never activated,
    // D52); a refused or failed delete falls back to revoking it (fail closed).
    try {
      if (!deleteDevice(state, row.deviceId)) revokeDevice(state, row.deviceId);
    } catch {
      try {
        revokeDevice(state, row.deviceId);
      } catch {
        // a broken clock: the row stays, unusable only if no index row routes to it
      }
    }
    // then the tenant, best effort: revokes an index row a lost answer left active, or drops our claim (P4B-06)
    try {
      await port.revokeDevice({ deviceId: row.deviceId, userId: state.who.userId });
    } catch {
      // the row here is gone or revoked: every device call this object answers is 403 either way
    }
    return { ok: false, reason };
  }
  try {
    markDeviceActivated(state, row.deviceId);
  } catch {
    // a broken clock: the stamp only guards deleteDevice, which runs in the branch above alone
  }
  await recordDeviceEvent(state, "device.enrolled", [row.deviceId], deps);
  return { ok: true, deviceId: row.deviceId };
}

/**
 * `device.enrolled` / `device.revoked` (D34, D49): one history and outbox
 * row per device (refs only: the device target's digest, never its id,
 * name or key, B7) and one `DeviceAuditEntry` line each.
 */
async function recordDeviceEvent(state: UserState, event: "device.enrolled" | "device.revoked", deviceIds: readonly string[], deps: ServiceDeps): Promise<void> {
  if (deviceIds.length === 0) return;
  const keys = await deviceTargetKeys(deviceIds);
  const fx = effects();
  state.storage.transactionSync(() => {
    for (const id of deviceIds) recordDeviceEventInTx(state, event, keys.get(id)!, fx);
  });
  publish(state, fx, deps);
  deviceEventLines(state, event, deviceIds);
}

/** The device targets' digests (`targetKey`), computed before the transaction that records them (digests are async). */
async function deviceTargetKeys(deviceIds: readonly string[]): Promise<Map<string, string>> {
  const keys = await Promise.all(deviceIds.map((value) => targetKeyOf({ kind: PP_TARGET_KIND, value })));
  return new Map(deviceIds.map((id, i) => [id, keys[i]!]));
}

/** Inside a transaction: one device event's history and outbox row (refs only, B7). */
function recordDeviceEventInTx(state: UserState, event: "device.enrolled" | "device.revoked", targetKey: string, fx: Effects): void {
  recordEvent(state.storage.sql, { event, ts: state.now(), deployment: PP_DEPLOYMENT, targetKey });
  fx.recorded++;
}

/** After the commit: one `DeviceAuditEntry` line per device. */
function deviceEventLines(state: UserState, event: "device.enrolled" | "device.revoked", deviceIds: readonly string[]): void {
  for (const deviceId of deviceIds) {
    const entry: DeviceAuditEntry = { event, tenant: state.who.tenant, deviceId, userId: state.who.userId };
    state.waitUntil(auditLine(state.env, entry, state.now()).catch(() => {}));
  }
}

export interface AllowDeviceBeginArgs {
  identityRef: string;
  rpID: string;
  deviceId: string;
  allowedRefs: readonly string[];
}

export type AllowDeviceBeginResult = DeviceCeremony | { ok: false; reason: "not_found" | "no_passkey" };

/** `/devices/pp/allow/begin`: a `device-allow` assertion bound to the device and the exact new list (D18). */
export async function allowDeviceBegin(state: UserState, p: AllowDeviceBeginArgs, _deps: DeviceServiceDeps = {}): Promise<AllowDeviceBeginResult> {
  if (p === null || typeof p !== "object") throw refusal("invalid_request");
  const identityRef = checkIdentityRef(p.identityRef);
  const allowedRefs = allowListOf(p.allowedRefs);
  const row = getDevice(state, p.deviceId);
  if (row === null || !isActive(row, state.now())) return { ok: false, reason: "not_found" };
  const allow = usableCredentialIds(state);
  if (allow.length === 0) return { ok: false, reason: "no_passkey" };
  return ceremony(state, "device-allow", identityRef, await allowBindingDigest(row.deviceId, allowedRefs), p.rpID, allow);
}

export interface AllowDeviceFinishArgs extends AllowDeviceBeginArgs {
  origin: string;
  nonce: string;
  assertion: AuthenticationResponseJSON;
}

export type AllowDeviceFinishResult = { ok: true } | { ok: false; reason: AssertionRefusal | "rejected" | "not_found" };

/**
 * `/devices/pp/allow/finish`: verifies the assertion, then spends the nonce
 * and stores the list in one transaction. A device that became inactive
 * meanwhile answers `not_found` with the nonce spent (the list is not
 * stored).
 */
export async function allowDeviceFinish(state: UserState, p: AllowDeviceFinishArgs, _deps: DeviceServiceDeps = {}): Promise<AllowDeviceFinishResult> {
  if (p === null || typeof p !== "object") throw refusal("invalid_request");
  const identityRef = checkIdentityRef(p.identityRef);
  const allowedRefs = allowListOf(p.allowedRefs);
  if (typeof p.deviceId !== "string" || !isDeviceId(p.deviceId)) return { ok: false, reason: "not_found" };
  const binding: NonceBinding = { purpose: "device-allow", identityRef, bindingDigest: await allowBindingDigest(p.deviceId, allowedRefs) };
  const v = await verifyFor(state, p, binding);
  if (!v.ok) return { ok: false, reason: v.reason };
  try {
    const stored = state.storage.transactionSync(() => {
      commitAssertionInTx(state.storage.sql, { nonce: p.nonce, expect: binding, credentialId: v.credentialId, newCounter: v.newCounter, now: state.now() });
      return setAllowedRefs(state, p.deviceId, allowedRefs);
    });
    return stored ? { ok: true } : { ok: false, reason: "not_found" };
  } catch (e) {
    if (isRefusal(e)) return { ok: false, reason: "rejected" };
    throw e;
  }
}

/** The owner's devices, public fields only, as plain objects (Workers RPC refuses null prototypes). */
export function listOwnDevices(state: UserState): DeviceSummary[] {
  return listDevices(state).map((d) => ({ ...d, allowedRefs: [...d.allowedRefs] }));
}

// ---------------------------------------------------------------------------
// Revocation (D33)

/** `revokedBy` of a grant revoked with its device, and the `detail` of an approval cancelled with it. */
export const DEVICE_REVOKED_BY = "device-revoked";

/**
 * Inside a transaction: cancels every pending approval of `deviceId` (a due
 * one is expired instead), drops its stored bindings, and revokes every
 * unrevoked grant with `deployment = 'pp-device' AND principal = deviceId`.
 * Returns how many approvals and grants it changed.
 */
function cascadeInTx(state: UserState, deviceId: string, fx: Effects): number {
  const sql = state.storage.sql;
  ensureApprovalDeviceIndex(sql);
  ensureGrantSchema(state.storage);
  const now = state.now();
  let changed = 0;
  const ids = sql
    .exec<{ approvalId: string }>("SELECT approvalId FROM approval WHERE deviceId = ? AND deployment = 'pp-device'", deviceId)
    .toArray()
    .map((r) => r.approvalId);
  for (const id of ids) {
    const rec = rowById(sql, id);
    if (rec !== null && rec.state === "pending") {
      const a = expireIfDueInTx(state, rec, now, fx);
      if (a.state === "pending" && transition(sql, id, "cancelled", now)) {
        recordApprovalEvent(sql, state.who, { ...a, state: "cancelled", decidedAt: now }, "cancelled", now, fx, { detail: DEVICE_REVOKED_BY });
        changed++;
      }
    }
    deleteDeviceBinding(sql, id);
  }
  const grants = sql.exec<{ grantId: string }>(`SELECT grantId FROM "grant" WHERE deployment = 'pp-device' AND principal = ? AND revokedAt IS NULL`, deviceId).toArray();
  for (const g of grants) if (revokeGrant(state.storage, g.grantId, DEVICE_REVOKED_BY, now)) changed++;
  return changed;
}

export type RevokeOwnDeviceResult = { ok: true; changed: boolean } | { ok: false; reason: "not_found" | "unavailable" };

/**
 * `/devices/pp/revoke` (D33): this object's row, then the tenant index,
 * then the device's pending approvals and its grants, in that order; the
 * next request from the device is 403. Partial failures fail closed:
 *
 * - the row's revoke throws (a broken clock, P4B-07 note 12): nothing else
 *   is touched and the answer is `unavailable` (the device stays as it
 *   was; retry);
 * - the tenant index fails: the row is already revoked, so every call this
 *   object answers for the device is 403 (and the handler routes it here);
 *   the approvals and grants are still cancelled and revoked, and the
 *   answer is `unavailable` so the page retries (a retry is idempotent);
 * - the approvals and grants step throws: row (and index) revoked, so no
 *   grant can be released (release needs an active row): `unavailable`.
 *
 * `device.revoked` goes to history (refs only) and one line only when this
 * call revoked the row.
 */
export async function revokeOwnDevice(state: UserState, deviceId: string, deps: DeviceServiceDeps = {}): Promise<RevokeOwnDeviceResult> {
  if (typeof deviceId !== "string" || !isDeviceId(deviceId)) return { ok: false, reason: "not_found" };
  // a row that no longer parses is still this user's device: hasDeviceRow finds it, revokeDevice works on it
  if (!hasDeviceRow(state, deviceId)) return { ok: false, reason: "not_found" };
  const targetKey = (await deviceTargetKeys([deviceId])).get(deviceId)!;
  // device.revoked is recorded in the transaction that revokes the row, so a later failure (or eviction) cannot lose it (D34)
  const revokeFx = effects();
  let rowChanged: boolean;
  try {
    rowChanged = state.storage.transactionSync(() => {
      const changed = revokeDevice(state, deviceId);
      if (changed) recordDeviceEventInTx(state, "device.revoked", targetKey, revokeFx);
      // the device's standing approvals end in the device change's own transaction (plan 2026-12-08 §4.5, Card D1)
      revokeForDeviceInTx(state, revokeFx, deviceId, "device", state.now());
      return changed;
    });
  } catch {
    return { ok: false, reason: "unavailable" };
  }
  publish(state, revokeFx, deps);
  // the revoked standing rows' tidy deadline (rev-d1 finding 2)
  await armStandingAlarm(state);
  if (rowChanged) deviceEventLines(state, "device.revoked", [deviceId]);
  let indexOk = true;
  let indexChanged = false;
  try {
    indexChanged = (await deviceTenantOf(state, deps).revokeDevice({ deviceId, userId: state.who.userId })).revoked === true;
  } catch {
    indexOk = false;
  }
  const fx = effects();
  let cascaded: number;
  try {
    cascaded = state.storage.transactionSync(() => cascadeInTx(state, deviceId, fx));
  } catch {
    return { ok: false, reason: "unavailable" };
  }
  publish(state, fx, deps);
  if (!indexOk) return { ok: false, reason: "unavailable" };
  return { ok: true, changed: rowChanged || indexChanged || cascaded > 0 };
}

/**
 * Deprovision's device half (D33, run before the grants are revoked):
 * every unrevoked row of this user, then the tenant's `revokeUserDevices`
 * (always, even with no row: it also drops enrolments this user claimed
 * but never activated). The approvals and grants are failed and revoked by
 * deprovision itself. A tenant failure is written as one fixed
 * `rpc.refused` line and does not stop deprovision: every row here is
 * revoked, so every device call this object answers is 403; re-running
 * deprovision repeats the tenant half.
 */
export async function revokeEveryDevice(state: UserState, deps: DeviceServiceDeps = {}, opts: { standingCascade?: boolean } = {}): Promise<number> {
  const live = unrevokedDeviceIds(state);
  const keys = await deviceTargetKeys(live);
  // each device.revoked row in the transaction that revokes its row (D34); a row revoked meanwhile is skipped by revokeDevice
  const fx = effects();
  const revoked = state.storage.transactionSync(() =>
    unrevokedDeviceIds(state).filter((id) => {
      if (!revokeDevice(state, id)) return false;
      // its standing approvals end in the same transaction (plan 2026-12-08 §4.5, Card D1)
      // (deprovision passes `standingCascade: false` only when the standing store already failed, and ends the rows itself)
      if (opts.standingCascade !== false) revokeForDeviceInTx(state, fx, id, "device", state.now());
      const targetKey = keys.get(id);
      // a device enrolled during the digest await: revoked all the same; its key is computed below, outside (rare)
      if (targetKey !== undefined) recordDeviceEventInTx(state, "device.revoked", targetKey, fx);
      return true;
    }),
  );
  publish(state, fx, deps);
  const late = revoked.filter((id) => !keys.has(id));
  if (late.length > 0) await recordDeviceEvent(state, "device.revoked", late, deps);
  deviceEventLines(state, "device.revoked", revoked.filter((id) => keys.has(id)));
  try {
    await deviceTenantOf(state, deps).revokeUserDevices(state.who.userId);
  } catch {
    const line: AuditEntry = { event: "rpc.refused", tenant: state.who.tenant, userId: state.who.userId, route: "revokeUserDevices", code: "unavailable" };
    state.waitUntil(auditLine(state.env, line, state.now()).catch(() => {}));
  }
  return revoked.length;
}

// ---------------------------------------------------------------------------
// RPC surface (user-do.ts delegates one line per method)

export interface DeviceServiceRpc {
  /** `approvals` (PROTOCOL §13.5), after the handler verified the request. */
  createDeviceApproval(a: CreateDeviceApprovalArgs): Promise<DeviceApprovalsResult>;
  /** `approvals/get` (PROTOCOL §13.6). */
  deviceGetApproval(a: DeviceGetApprovalArgs): Promise<DeviceGetApprovalResult>;
  /** `approvals/cancel` (PROTOCOL §13.7). */
  deviceCancelApproval(a: DeviceCancelApprovalArgs): Promise<DeviceCancelApprovalResult>;
  /** `release` (PROTOCOL §13.8, D26), for `verifyDeviceRelease`. */
  deviceRelease(a: DeviceReleaseArgs): Promise<DeviceReleaseResult>;
  /** `/devices/pp/begin`. */
  enrolDeviceBegin(p: EnrolDeviceBeginArgs): Promise<EnrolDeviceBeginResult>;
  /** `/devices/pp/finish`. */
  enrolDeviceFinish(p: EnrolDeviceFinishArgs): Promise<EnrolDeviceFinishResult>;
  /** `/devices/pp/allow/begin`. */
  allowDeviceBegin(p: AllowDeviceBeginArgs): Promise<AllowDeviceBeginResult>;
  /** `/devices/pp/allow/finish`. */
  allowDeviceFinish(p: AllowDeviceFinishArgs): Promise<AllowDeviceFinishResult>;
  /** `/devices`: the owner's devices, public fields only. */
  listOwnDevices(): Promise<DeviceSummary[]>;
  /** `/devices/pp/revoke` (D33). */
  revokeOwnDevice(deviceId: string): Promise<RevokeOwnDeviceResult>;
  /** The vault's entry labels after a release (approval redesign card C), for `GrantVerifierApi.noteEntryLabels`. Display-only. */
  noteEntryLabels(a: NoteEntryLabelsUserArgs): Promise<NoteEntryLabelsResult>;
}

/** Every method checks the object binding (Q18) first. */
export function deviceServiceRpc(state: UserState, deps: DeviceServiceDeps = {}): DeviceServiceRpc {
  const guard = async <R>(fn: () => R | Promise<R>): Promise<R> => {
    bindWho(state);
    return fn();
  };
  return {
    createDeviceApproval: (a) => guard(() => createDeviceApproval(state, a, deps)),
    deviceGetApproval: (a) => guard(() => deviceGetApproval(state, a, deps)),
    deviceCancelApproval: (a) => guard(() => deviceCancelApproval(state, a, deps)),
    deviceRelease: (a) => guard(() => deviceRelease(state, a, deps)),
    enrolDeviceBegin: (p) => guard(() => enrolDeviceBegin(state, p, deps)),
    enrolDeviceFinish: (p) => guard(() => enrolDeviceFinish(state, p, deps)),
    allowDeviceBegin: (p) => guard(() => allowDeviceBegin(state, p, deps)),
    allowDeviceFinish: (p) => guard(() => allowDeviceFinish(state, p, deps)),
    listOwnDevices: () => guard(() => listOwnDevices(state)),
    revokeOwnDevice: (deviceId) => guard(() => revokeOwnDevice(state, deviceId, deps)),
    noteEntryLabels: (a) => guard(() => noteEntryLabels(state, a)),
  };
}
