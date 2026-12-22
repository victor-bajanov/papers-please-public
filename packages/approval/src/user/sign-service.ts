// SPDX-License-Identifier: BUSL-1.1
/**
 * The UserDO's signing service (`pp ssh-agent` and `pp ssh-sign`; plan SB7,
 * SB16, SB16a, SB17, SB20, SB22; card D8, D10-D16, D18). The owner's object
 * is authoritative, as for `pp run` (device-service.ts), whose nonce,
 * device and ownership steps it shares.
 *
 * `createSignApproval` serves `approvals/sign` (PROTOCOL §13.10), in this
 * order; each step refuses before the next runs:
 *
 *  1. the nonce and this object's device row (`admitInTx`): 401 / 403;
 *  2. the body: exactly `{ sign, requestDigest }`, a hex digest
 *     (`invalid_request`);
 *  3. `readSignRequest` (`invalid_request`, or `bad_data` for a bind count
 *     outside 1..8);
 *  4. `requestDigest` recomputed with `keyid` as the device
 *     (`digest_mismatch`);
 *  5. the tenant's signing policy (D8, D18), validated again here: signing
 *     on (`policy`, line `sign_disabled`); the device row's assurance at
 *     least `sign.minAssurance` (`policy`, `assurance`); the entry within
 *     the device's allow-list, as for `pp run` (`policy`, `allow_list`;
 *     review decision, P6); every §6.4 check
 *     with the tenant's algorithm list (`checkSignRequest`:
 *     `algorithm_not_allowed` with line `sign_algorithm`, or `bad_data`); a
 *     forwarded login, or a hash-only SSHSIG that came through agent
 *     forwarding (SB28a), only with `sign.allowForwarded` (`policy`,
 *     `sign_forwarded`). A hash-only SSHSIG (no message) is stored with its
 *     hash and hops and is never offered or matched as a standing approval. These run on every request, before the standing
 *     step (SB16a), so a matching standing row never decides a request they
 *     refuse;
 *  6. the Display from the facts and this object's device row
 *     (`buildSignDisplay`), through `validateDisplay`, with the vault title
 *     stored for the request's own `(entryRef, fingerprint)`
 *     (`signKeyLabelOf`; plan 2026-12-18 ssh key title) in its `key` fact
 *     and in `signRequest.keyLabel`. Any fault reading or using the title
 *     builds the Display without it (today's display); only an untitled
 *     Display that fails is `invalid_request`. A title the `key` fact would
 *     cut is first shortened by code point to the longest prefix, ended in
 *     `…`, that the fact carries whole (`fittedTitle`), so `keyLabel` is
 *     exactly the text the Display's digest covers. A note landing between an
 *     `approvals/sign` and an identical retry gives the retry a titled
 *     Display, so a new idempotency key and a second approval (rare; one
 *     extra prompt, never a weaker one; plan §2.2);
 *  7. the terms (`pp:ssh-sign`, tier 2, `once`; a rule raising it to tier 3
 *     is `policy`, recorded as any tier-3 refusal) and the approval through
 *     `createApprovalFor` with the SB16 mapping and the standing input, whose
 *     ceilings are SB20's (`sign.usesPerHour` with the standing section's
 *     `maxDays` and `minNotify`). A git SSHSIG over a commit or tag also
 *     passes its message (`gitMessageText`, SR-D24, SR-D35), which the insert
 *     transaction stores in `approval.signMessage` for the page; every other
 *     request passes none.
 *
 * Each refusal after step 4 writes one `device.refused` line: refs, the
 * rule and the fixed code only (B7). Nothing from the request (user name,
 * repo, git details, data, message, signature) reaches a line, the history
 * or the tenant chain.
 *
 * `deviceSign` (for `verifyDeviceSign`, P9; SB22, D14) takes the verified
 * call, the exact `sign` request body and the current policy. In one
 * transaction: the nonce and the device row; the body (exactly `{
 * approvalId, requestDigest, sign }`, a sign request that reads, else 400);
 * ownership (`not_found`, B8); a signing approval (any other is `no_grant`);
 * the body's digest and the digest recomputed from its bytes both equal to
 * the approval's (`no_grant`); the approval `approved` (`no_grant`); the
 * policy again (S6, D8: enabled, assurance, the allow-list, algorithm, the checks, forwarding)
 * and the derived facts equal to the stored ones (`unavailable`); then the
 * one UPDATE that consumes the live, unconsumed `once` grant
 * (`DEVICE_SIGN_SQL`; none: `no_grant`). Every refusal consumes nothing. The
 * answer's members come from the stored approval.
 *
 * `noteSignKeyLabel` (for `GrantVerifierSignApi.noteSignKeyLabel`; plan
 * 2026-12-18 ssh key title, §2.1, §2.2) stores the vault title the vault
 * reported after it signed: only for a signing approval of that device, in
 * state `approved`, whose `once` grant that very verifier consumed
 * (`signedBy`), under the `(entryRef, key.fingerprint)` read from the
 * approval record, never from the arguments. Display-only (C8). Anything
 * else is a bare `{ ok: false }`: no line, no history row; the title never
 * reaches a line.
 */
import {
  b64urlDecode,
  buildSignDisplay,
  checkSignRequest,
  gitMessageText,
  isApprovalId,
  isDeviceId,
  LIMITS,
  PP_DEPLOYMENT,
  PP_PROVIDER,
  PP_SIGN_CAPABILITY,
  q,
  readSignRequest,
  SIGN_REQUEST_MAX,
  signRequestDigestHex,
  SSH_SIGN_TARGET_KIND,
  type DirectoryUser,
  type GitMessage,
  type NoteSignKeyLabelResult,
  type RequestResult,
  type SignApprovalsRefusalCode,
  type SignFacts,
  type SignRequest,
  type SshsigFacts,
} from "@papers-please/contract";
import type { DeviceRefusal } from "../audit/log-line";
import { hasExactly, strictJsonObject } from "../device/strict-body";
import { validateDisplay } from "../display/validate";
import { isDigestHex } from "../passkeys/challenge";
import { isDeploymentName } from "../naming";
import type { StandingCeilings } from "../standing/spec";
import { meetsAssurance, resolveSignPolicy, resolveStandingPolicy, resolveTerms, type SignPolicy, type StandingPolicy, type TenantPolicy, type Terms } from "../tenant/policy";
import { isRefusal, refusal } from "../util/errors";
import { isPlainRecord } from "../util/record";
import { ref12Sync } from "../util/lp";
import { ensureUserSchema } from "../storage/migrate";
import { effects, publish, type StoredApproval, type StoredSignRequest } from "./approvals";
import { ownApproverRef } from "./approver-ref";
import { createApprovalFor, recordTierRefusal, signSessionRefOf } from "./create-service";
import { admitInTx, currentPolicyOf, isHttp, ownedParts, refusedLine, type DeviceHttpRefusal, type DeviceServiceDeps, type VerifiedDeviceCall } from "./device-service";
import { getDevice, refAllowed, type DeviceRow } from "./devices";
import { isUsableLabel, signKeyLabelOf, storeSignKeyLabel } from "./entry-labels";
import { ensureSchema as ensureGrantSchema } from "./grants";
import { grantUseEvent, recordEvent, type GrantUseRow } from "./history";
import { GRANT_REF, USE_LIST } from "./history-sql";
import { bindWho } from "./meta";
import { VERIFIER_ACTOR_ISSUER } from "./release";
import type { UserState } from "./state";

// ---------------------------------------------------------------------------
// The policy (D8, D18)

/**
 * The SB20 ceilings of a signing standing approval under `policy`: the
 * standing section's `maxDays` and `minNotify` with the sign section's
 * `usesPerHour` (D16). Null when either section does not validate. The one
 * definition for the matcher (`chooseRow`), creation (`validateSpec`) and
 * use (`effectiveLimits`).
 */
export function signCeilingsOf(policy: TenantPolicy): StandingCeilings | null {
  try {
    const standing = resolveStandingPolicy(policy);
    const sign = resolveSignPolicy(policy);
    return { maxDays: standing.maxDays, minNotify: standing.minNotify, usesPerHour: sign.usesPerHour };
  } catch {
    return null;
  }
}

/** The parts of the device row the signing policy reads. */
type SignDevice = Pick<DeviceRow, "assurance" | "allowedRefs">;

/** A policy refusal of a signing request: the answer's code and the line's rule. */
type PolicyVerdict = { code: "policy" | "algorithm_not_allowed" | "bad_data"; rule: DeviceRefusal | null };

/**
 * The signing policy and the §6.4 checks (step 5, and again in `deviceSign`):
 * the derived facts, or the refusal. Checked in the order enabled, assurance,
 * the device's entry allow-list (as `pp run`'s release, line `allow_list`),
 * the checks (algorithm first), forwarding. `device` is this object's row
 * (null: none, which no check passes).
 */
async function signVerdict(sign: SignRequest, rules: SignPolicy, device: SignDevice | null): Promise<{ ok: true; facts: SignFacts } | ({ ok: false } & PolicyVerdict)> {
  if (rules.enabled !== true) return { ok: false, code: "policy", rule: "sign_disabled" };
  if (device === null || !meetsAssurance(device.assurance, rules.minAssurance)) return { ok: false, code: "policy", rule: "assurance" };
  if (!refAllowed(device, sign.entryRef)) return { ok: false, code: "policy", rule: "allow_list" };
  const checked = await checkSignRequest(sign, rules.algorithms);
  if (!checked.ok) return checked.code === "algorithm_not_allowed" ? { ok: false, code: "algorithm_not_allowed", rule: "sign_algorithm" } : { ok: false, code: "bad_data", rule: null };
  const f = checked.facts;
  // a forwarded login, or a hash-only SSHSIG that came through agent forwarding (SB28a)
  const forwarded = f.purpose === "login" ? f.login.forwarded : f.sshsig.hashOnly === true && f.sshsig.forwarded;
  if (forwarded && rules.allowForwarded !== true) return { ok: false, code: "policy", rule: "sign_forwarded" };
  return { ok: true, facts: f };
}

/** The sign section of a policy received over RPC, or a throw `unavailable` (fail closed). */
function signPolicyOf(policy: TenantPolicy): SignPolicy {
  return resolveSignPolicy(policy);
}

// ---------------------------------------------------------------------------
// approvals/sign

export interface CreateSignApprovalArgs {
  verified: VerifiedDeviceCall;
  /** The `approvals/sign` body as strictly parsed by the handler: exactly `{ sign, requestDigest }`. */
  body: unknown;
  /** The tenant from `TENANTS` (server-derived). */
  tenant: { slug: string; host: string };
  /** The tenant's current policy (`currentPolicy()`); validated again here. */
  policy: TenantPolicy;
  /** The owner's directory row (active). */
  approver: DirectoryUser;
  /** Whether the owner is stale (§3.6): no push. */
  approverStale: boolean;
}

/** PROTOCOL §13.10's answers, or an HTTP answer. */
export type SignApprovalsResult = Exclude<RequestResult, { status: "link_required" }> | { status: "refused"; code: SignApprovalsRefusalCode } | DeviceHttpRefusal;

function refused(code: SignApprovalsRefusalCode): SignApprovalsResult {
  return { status: "refused", code };
}

/** The approval a device asked for to sign (see the module comment). */
export async function createSignApproval(state: UserState, a: CreateSignApprovalArgs, deps: DeviceServiceDeps = {}): Promise<SignApprovalsResult> {
  if (a === null || typeof a !== "object") throw refusal("invalid_request");
  const { verified, body, tenant, approver, approverStale } = a;
  const admitted = state.storage.transactionSync(() => admitInTx(state, verified));
  if (isHttp(admitted)) return { ...admitted };
  const row = admitted;
  const keyid = row.deviceId;

  // 2. the body (the handler already refused other members; checked again here)
  if (!isPlainRecord(body) || !hasExactly(body, ["sign", "requestDigest"])) return refused("invalid_request");
  const requestDigest: unknown = body.requestDigest;
  if (!isDigestHex(requestDigest)) return refused("invalid_request");
  // 3. the strict reader
  const read = readSignRequest(body.sign);
  if (!read.ok) return refused(read.code);
  const sign = read.sign;
  // 4. the digest, with this device
  if ((await signRequestDigestHex(keyid, sign)) !== requestDigest) return refused("digest_mismatch");

  // 5. the policy (D8, D18): a section that does not validate is `unavailable` (fail closed)
  const policy = currentPolicyOf(a.policy);
  const rules = signPolicyOf(policy);
  const verdict = await signVerdict(sign, rules, row);
  if (!verdict.ok) {
    refusedLine(state, keyid, verdict.rule, verdict.code);
    return refused(verdict.code);
  }
  const facts = verdict.facts;

  // 6. the Display from the facts and this object's device row, through the existing validator; with the vault title
  // stored for this (entryRef, fingerprint) when there is one, and without it on any fault reading or using it
  const deviceLabel = { name: row.name, assurance: row.assurance };
  const untitled = await shownSign(facts, deviceLabel, undefined);
  if (untitled === null) return refused("invalid_request");
  const built = (await titledSign(facts, deviceLabel, untitled, storedKeyLabelOf(state, facts))) ?? untitled;
  const { display, action, displayDigest } = built;

  // 7. the terms and the approval
  const sessionRef = await signSessionRefOf(keyid, requestDigest);
  let terms: Terms;
  try {
    terms = resolveTerms(policy, { deployment: PP_DEPLOYMENT, capability: PP_SIGN_CAPABILITY, tier: 2, minTier: 2, grant: "once" });
  } catch (e) {
    if (!isRefusal(e, "unsupported_tier")) throw e;
    recordTierRefusal(state, { deployment: PP_DEPLOYMENT, capability: PP_SIGN_CAPABILITY, sessionRef, provider: PP_PROVIDER }, deps);
    return refused("policy");
  }
  let standingPolicy: StandingPolicy | null;
  try {
    standingPolicy = resolveStandingPolicy(policy);
  } catch {
    standingPolicy = null;
  }

  let result: Awaited<ReturnType<typeof createApprovalFor>>;
  try {
    result = await createApprovalFor(
      state,
      {
        request: {
          caller: { principal: keyid, sessionRef },
          capability: PP_SIGN_CAPABILITY,
          target: { kind: SSH_SIGN_TARGET_KIND, value: facts.key.fingerprint },
          display,
          requestDigest,
          displayDigest,
          tier: 2,
          minTier: 2,
          grant: "once",
          channel: "push",
          action,
          idempotencyKey: requestDigest + displayDigest + sessionRef,
        },
        deployment: PP_DEPLOYMENT,
        provider: PP_PROVIDER,
        terms,
        limits: policy.limits,
        approver,
        approverStale,
        tenant,
        signRequest: {
          deviceId: keyid,
          facts,
          publicKey: sign.publicKey,
          ...(built.keyLabel !== undefined ? { keyLabel: built.keyLabel } : {}),
          signMessage: signMessageOf(sign, facts),
        },
        standing: { policy: standingPolicy, alwaysAsk: terms.alwaysAsk, device: { assurance: row.assurance }, sign: { usesPerHour: rules.usesPerHour } },
      },
      deps,
    );
  } catch (e) {
    if (isRefusal(e, "invalid_request")) return refused("invalid_request");
    throw e;
  }
  // revoked or expired while the digests were computed (D33): nothing was inserted, no push
  if (result.status === "device_inactive") return { http: 403 };
  if (result.status === "link_required") throw refusal("unavailable");
  return { ...result };
}

/**
 * The message of a git SSHSIG over a commit or tag (SR-D24, SR-D35), for the
 * page: `gitMessageText` of the bytes the request carried, which the facts
 * already bind (`messageDigest`). Null for a login, a hash-only SSHSIG,
 * another namespace, or git data that is neither (`facts.sshsig.git` null).
 */
function signMessageOf(sign: SignRequest, facts: SignFacts): GitMessage | null {
  if (facts.purpose !== "sshsig" || facts.sshsig.hashOnly === true || facts.sshsig.git === null) return null;
  const message = sign.purpose === "sshsig" ? sign.sshsig.message : undefined;
  if (message === undefined) return null;
  try {
    const bytes = b64urlDecode(message);
    return bytes === null ? null : gitMessageText(bytes);
  } catch {
    return null;
  }
}

/** The vault title stored for the facts' own `(entryRef, fingerprint)`, or null: none, damaged, or any fault. */
function storedKeyLabelOf(state: UserState, facts: SignFacts): string | null {
  try {
    const sql = state.storage.sql;
    ensureUserSchema(sql);
    return signKeyLabelOf(sql, facts.entryRef, facts.key.fingerprint);
  } catch {
    return null;
  }
}

/** The contract's quoting of a title in the `key` fact (`buildSignDisplay`): `q`, always visibly delimited. */
function quotedTitle(t: string): string {
  const v = q(t);
  return v.startsWith("'") || v.startsWith("$'") ? v : `'${v}'`;
}

/** The titled `key` fact for `title` after the untitled one, as the contract writes it before its cut. */
const titledKeyFact = (untitledKey: string, title: string): string => `${untitledKey}, vault title ${quotedTitle(title)}`;

/**
 * The title the `key` fact can carry whole (CR finding 1): `stored` itself
 * when its titled fact is within `LIMITS.display.factValue`, else the
 * longest code-point prefix of it ending in `…` whose fact is, always a
 * usable label; null when none is. The stored and shown `keyLabel` is then
 * exactly the text the Display (and so its digest) carries.
 */
function fittedTitle(untitledKey: string, stored: string): string | null {
  const fits = (t: string): boolean => titledKeyFact(untitledKey, t).length <= LIMITS.display.factValue && isUsableLabel(t);
  if (fits(stored)) return stored;
  const cps = [...stored];
  for (let n = cps.length - 1; n >= 1; n--) {
    const t = cps.slice(0, n).join("") + "…";
    if (fits(t)) return t;
  }
  return null;
}

/**
 * The titled Display for `stored` (fitted by `fittedTitle`), or null: no
 * title, none that fits, a build that fails, or a `key` fact that is not
 * exactly the untitled one plus the whole quoted title (so never a cut one).
 */
async function titledSign(facts: SignFacts, device: { name: string; assurance: string }, untitled: ShownSign, stored: string | null): Promise<ShownSign | null> {
  if (stored === null) return null;
  try {
    const untitledKey = (untitled.display as { facts: Record<string, string> }).facts.key;
    if (typeof untitledKey !== "string") return null;
    const title = fittedTitle(untitledKey, stored);
    if (title === null) return null;
    const shown = await shownSign(facts, device, title);
    if (shown === null || (shown.display as { facts: Record<string, string> }).facts.key !== titledKeyFact(untitledKey, title)) return null;
    return shown;
  } catch {
    return null;
  }
}

type ShownSign = { display: Awaited<ReturnType<typeof validateDisplay>>["display"]; action: string; displayDigest: string; keyLabel: string | undefined };

/** The validated Display of `facts`, with `keyLabel` in its key fact when given; null when it does not build or validate. */
async function shownSign(facts: SignFacts, device: { name: string; assurance: string }, keyLabel: string | undefined): Promise<ShownSign | null> {
  try {
    const shown = keyLabel === undefined ? await buildSignDisplay(facts, device) : await buildSignDisplay(facts, device, keyLabel);
    const { display, action } = await validateDisplay(shown.display, shown.action, shown.displayDigest);
    return { display, action, displayDigest: shown.displayDigest, keyLabel };
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// deviceSign (SB22)

export interface DeviceSignArgs {
  verified: VerifiedDeviceCall;
  /**
   * The exact `sign` request body bytes as canonical base64url (as
   * `VerifyDeviceReleaseArgs.body`), the bytes whose `content-digest` the
   * signature covered: `{ approvalId, requestDigest, sign }`.
   */
  body: string;
  /** The tenant's current policy (`currentPolicy()`), for the S6 re-check; validated again here. */
  policy: TenantPolicy;
  /** The verifying vault deployment (from its `ctx.props`, checked against `VERIFIERS`): recorded as the use's actor. */
  verifier: string;
}

/** What `verifyDeviceSign` needs, every member from the stored approval (SB22). */
export interface DeviceSignOk {
  ok: true;
  deviceId: string;
  approvalId: string;
  requestDigest: string;
  approverRef: string;
  entryRef: string;
  entryVersion?: string;
  /** The key blob the approval was for (canonical base64url): the vault checks the entry's key against it. */
  publicKey: string;
  algorithm: string;
  purpose: "login" | "sshsig";
}

export type DeviceSignResult =
  | DeviceSignOk
  | { ok: false; code: "no_grant" | "not_found" | "policy" | "unavailable" | "bad_data" | "algorithm_not_allowed" }
  | { ok: false; http: 400 }
  | ({ ok: false } & DeviceHttpRefusal);

const SIGN_BODY_MEMBERS = ["approvalId", "requestDigest", "sign"] as const;

/** Longest unpadded base64url text of `n` bytes. */
const maxChars = (n: number): number => Math.floor(n / 3) * 4 + (n % 3 === 0 ? 0 : (n % 3) + 1);

interface SignCallBody {
  approvalId: string;
  requestDigest: string;
  sign: SignRequest;
}

/** The body as the vault reads it (UTF-8 `fatal`, strict JSON, exactly three members), within `SIGN_REQUEST_MAX`; null for anything else. */
function parseSignBody(body: unknown): SignCallBody | null {
  if (typeof body !== "string" || body.length > maxChars(SIGN_REQUEST_MAX)) return null;
  const bytes = b64urlDecode(body);
  if (bytes === null || bytes.length > SIGN_REQUEST_MAX) return null;
  const o = strictJsonObject(bytes, SIGN_BODY_MEMBERS);
  if (o === null) return null;
  const { approvalId, requestDigest } = o;
  if (typeof approvalId !== "string" || !isApprovalId(approvalId) || !isDigestHex(requestDigest)) return null;
  const read = readSignRequest(o.sign);
  if (!read.ok) return null;
  return { approvalId, requestDigest, sign: read.sign };
}

/**
 * The one statement that consumes a signing approval's `once` grant (D14,
 * the `DEVICE_RELEASE_SQL` pattern): only a live, unconsumed, unreleased,
 * unrevoked `pp:ssh-sign` grant of this device with no release binding, of a
 * tier-2 approval. Bound `(now, approvalId, keyid, now)`.
 */
export const DEVICE_SIGN_SQL = `UPDATE "grant" SET consumedAt = ?
  WHERE approvalId = ? AND deployment = 'pp-device' AND capability = 'pp:ssh-sign' AND principal = ? AND mode = 'once'
    AND consumedAt IS NULL AND releasedAt IS NULL AND revokedAt IS NULL AND releaseRef IS NULL
    AND expiresAt > ?
    AND EXISTS (SELECT 1 FROM approval a WHERE a.approvalId = "grant".approvalId AND a.tier >= 2)
  RETURNING grantId, approvalRef, deployment, capability, targetKey, sessionRef`;

/** Whether the facts derived from the body are the ones the approval stored (the digest binds them; a difference is damage). */
function sameFacts(rec: StoredApproval, facts: SignFacts, publicKey: string): boolean {
  const g = rec.signRequest;
  if (g === undefined) return false;
  return (
    g.entryRef === facts.entryRef &&
    g.entryVersion === facts.entryVersion &&
    g.publicKey === publicKey &&
    g.key.fingerprint === facts.key.fingerprint &&
    g.algorithm === facts.algorithm &&
    g.purpose === facts.purpose &&
    (facts.purpose !== "login" || g.login?.forwarded === facts.login.forwarded) &&
    (facts.purpose !== "sshsig" || sameSshsig(g.sshsig, facts.sshsig))
  );
}

/** A hash-only SSHSIG (SB28a) stays hash-only, with the same hash and forwarding; a message-bearing one stays so. */
function sameSshsig(g: StoredSignRequest["sshsig"], f: SshsigFacts): boolean {
  if (g === undefined) return false;
  if (f.hashOnly !== true) return g.hashOnly !== true;
  return g.hashOnly === true && g.hash === f.hash && g.forwarded === f.forwarded && g.hops.length === f.hops.length && g.hops.every((h, i) => h.fingerprint === f.hops[i]!.fingerprint);
}

type Prepared = { kind: "none" } | { kind: "digest"; digest: string; verdict: Awaited<ReturnType<typeof signVerdict>> | null };

/** `deviceSign` (see the module comment). */
export async function deviceSign(state: UserState, a: DeviceSignArgs, deps: DeviceServiceDeps = {}): Promise<DeviceSignResult> {
  if (a === null || typeof a !== "object") throw refusal("invalid_request");
  const { verified, verifier } = a;
  if (!isDeploymentName(verifier)) throw refusal("invalid_request");
  const keyid: unknown = verified?.keyid;
  const parsed = parseSignBody(a.body);
  let rules: SignPolicy | null = null;
  try {
    rules = signPolicyOf(currentPolicyOf(a.policy));
  } catch {
    rules = null;
  }
  // the async half before the transaction: the digest of the bytes, and the checks under the current policy against
  // this object's device row as it is now (the transaction reads the row again and decides on that read)
  let prepared: Prepared = { kind: "none" };
  if (parsed !== null && typeof keyid === "string" && isDeviceId(keyid)) {
    const digest = await signRequestDigestHex(keyid, parsed.sign);
    prepared = { kind: "digest", digest, verdict: rules === null ? null : await signVerdict(parsed.sign, rules, deviceOf(state, keyid)) };
  }
  const approverRef = await ownApproverRef(state);

  const fx = effects();
  let line: PolicyVerdict | null = null;
  const out = state.storage.transactionSync((): DeviceSignResult => {
    const admitted = admitInTx(state, verified);
    if (isHttp(admitted)) return { ok: false, ...admitted };
    if (parsed === null || prepared.kind !== "digest") return { ok: false, http: 400 };
    const sql = state.storage.sql;
    const owned = ownedParts(sql, admitted.deviceId, parsed.approvalId);
    if (owned === null) return { ok: false, code: "not_found" };
    const { rec } = owned;
    // SB22, D14: only a signing approval; a release approval is never spent as a signature
    if (owned.device !== null || rec.signRequest === undefined || rec.capability !== PP_SIGN_CAPABILITY) return { ok: false, code: "no_grant" };
    if (parsed.requestDigest !== rec.requestDigest || prepared.digest !== rec.requestDigest) return { ok: false, code: "no_grant" };
    if (rec.state !== "approved") return { ok: false, code: "no_grant" };
    if (rules === null || prepared.verdict === null) return { ok: false, code: "unavailable" };
    // the policy again (S6, D8), and the assurance once more on the device row read in this transaction
    const v = prepared.verdict;
    if (!v.ok) {
      line = v;
      return { ok: false, code: v.code };
    }
    if (!meetsAssurance(admitted.assurance, rules.minAssurance)) {
      line = { code: "policy", rule: "assurance" };
      return { ok: false, code: "policy" };
    }
    if (!refAllowed(admitted, parsed.sign.entryRef)) {
      line = { code: "policy", rule: "allow_list" };
      return { ok: false, code: "policy" };
    }
    if (!sameFacts(rec, v.facts, parsed.sign.publicKey)) return { ok: false, code: "unavailable" };
    const now = state.now();
    ensureGrantSchema(state.storage);
    const rows = sql.exec<GrantUseRow & { grantId: string } & Record<string, SqlStorageValue>>(DEVICE_SIGN_SQL, now, rec.approvalId, admitted.deviceId, now).toArray();
    if (rows.length !== 1) return { ok: false, code: "no_grant" };
    const g = rows[0]!;
    recordEvent(sql, grantUseEvent(g, "grant.redeemed", g.grantId, now, { state: "once", actor: { issuer: VERIFIER_ACTOR_ISSUER, subject: verifier } }));
    fx.recorded += 1;
    fx.lines.push({
      event: "grant.redeemed",
      tenant: state.who.tenant,
      userId: state.who.userId,
      caller: g.deployment,
      verifier,
      capability: g.capability,
      sessionRef: g.sessionRef,
      targetKey: g.targetKey,
      grantId: g.grantId,
    });
    const s = rec.signRequest;
    return {
      ok: true,
      deviceId: admitted.deviceId,
      approvalId: rec.approvalId,
      requestDigest: rec.requestDigest,
      approverRef,
      entryRef: s.entryRef,
      ...(s.entryVersion !== undefined ? { entryVersion: s.entryVersion } : {}),
      publicKey: s.publicKey,
      algorithm: s.algorithm,
      purpose: s.purpose,
    };
  });
  publish(state, fx, deps);
  const l = line as PolicyVerdict | null;
  if (l !== null && typeof keyid === "string") refusedLine(state, keyid, l.rule, l.code);
  return out;
}

/** This object's device row's assurance for `keyid`, read outside a transaction (the transaction reads it again); null when none. */
function deviceOf(state: UserState, keyid: string): SignDevice | null {
  try {
    return getDevice(state, keyid);
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// noteSignKeyLabel (plan 2026-12-18 ssh key title)

/** `noteSignKeyLabel`'s arguments in the user object: the tenant and owner were resolved by the verifier logic. */
export interface NoteSignKeyLabelUserArgs {
  approvalId: string;
  deviceId: string;
  /** The calling vault deployment (from its `ctx.props`, checked against `VERIFIERS`): must be the one that consumed the grant. */
  verifier: string;
  /** The vault entry's title, as the vault cleaned it. */
  label: string;
}

const NOTE_SIGN_MEMBERS = ["approvalId", "deviceId", "verifier", "label"] as const;

/**
 * When `verifier` consumed this signing approval's `once` grant (its
 * `consumedAt`), or null when it is not the deployment recorded as having
 * done so: the grant has `consumedAt` set and its `grant.redeemed` history
 * row names `verifier` as actor (`releasedBy`'s pattern, device-service.ts).
 */
function signedBy(storage: DurableObjectStorage, approvalId: string, verifier: string): number | null {
  ensureGrantSchema(storage);
  const sql = storage.sql;
  const grants = sql
    .exec<{ grantId: string; consumedAt: SqlStorageValue }>(
      `SELECT grantId, consumedAt FROM "grant" WHERE approvalId = ? AND deployment = 'pp-device' AND capability = 'pp:ssh-sign' AND mode = 'once' AND consumedAt IS NOT NULL`,
      approvalId,
    )
    .toArray();
  if (grants.length !== 1) return null;
  const consumedAt = grants[0]!.consumedAt;
  if (typeof consumedAt !== "number" || !Number.isSafeInteger(consumedAt)) return null;
  const rows = sql
    .exec<{ issuer: SqlStorageValue; subject: SqlStorageValue }>(
      `SELECT json_extract(entry, '$.actor.issuer') AS issuer, json_extract(entry, '$.actor.subject') AS subject FROM history
        WHERE event IN (${USE_LIST}) AND event = 'grant.redeemed' AND ${GRANT_REF} = ?`,
      ref12Sync(grants[0]!.grantId),
    )
    .toArray();
  return rows.length > 0 && rows.every((r) => r.issuer === VERIFIER_ACTOR_ISSUER && r.subject === verifier) ? consumedAt : null;
}

/** `noteSignKeyLabel` (see the module comment). */
export async function noteSignKeyLabel(state: UserState, a: NoteSignKeyLabelUserArgs): Promise<NoteSignKeyLabelResult> {
  if (!isPlainRecord(a)) return { ok: false };
  const names = Object.getOwnPropertyNames(a);
  if (names.length !== NOTE_SIGN_MEMBERS.length || !NOTE_SIGN_MEMBERS.every((m) => names.includes(m))) return { ok: false };
  const read = (k: (typeof NOTE_SIGN_MEMBERS)[number]): unknown => {
    const d = Object.getOwnPropertyDescriptor(a, k);
    return d !== undefined && "value" in d ? d.value : undefined;
  };
  const approvalId = read("approvalId");
  const deviceId = read("deviceId");
  const verifier = read("verifier");
  const label = read("label");
  if (typeof approvalId !== "string" || !isApprovalId(approvalId) || typeof deviceId !== "string" || !isDeviceId(deviceId)) return { ok: false };
  if (typeof verifier !== "string" || !isDeploymentName(verifier)) return { ok: false };
  if (!isUsableLabel(label)) return { ok: false };
  try {
    return state.storage.transactionSync((): NoteSignKeyLabelResult => {
      const sql = state.storage.sql;
      const owned = ownedParts(sql, deviceId, approvalId);
      if (owned === null) return { ok: false };
      const { rec } = owned;
      // a signing approval only (a release approval's key is no signing key), approved, spent by this verifier
      if (owned.device !== null || rec.signRequest === undefined || rec.capability !== PP_SIGN_CAPABILITY || rec.state !== "approved") return { ok: false };
      const consumedAt = signedBy(state.storage, approvalId, verifier);
      if (consumedAt === null) return { ok: false };
      // ref and fingerprint from the approval record, never from the arguments; a note of an older signature than the
      // stored one's, or an unchanged label, writes nothing (security review L2, L3) and still answers ok
      storeSignKeyLabel(sql, rec.signRequest.entryRef, rec.signRequest.key.fingerprint, label, consumedAt, state.now());
      return { ok: true };
    });
  } catch {
    return { ok: false };
  }
}

// ---------------------------------------------------------------------------
// RPC

export interface SignServiceRpc {
  /** `approvals/sign` (PROTOCOL §13.10). */
  createSignApproval(a: CreateSignApprovalArgs): Promise<SignApprovalsResult>;
  /** `verifyDeviceSign`'s user half (SB22): consumes the signing approval's grant. */
  deviceSign(a: DeviceSignArgs): Promise<DeviceSignResult>;
  /** `noteSignKeyLabel`'s user half (plan 2026-12-18 ssh key title): display-only. */
  noteSignKeyLabel(a: NoteSignKeyLabelUserArgs): Promise<NoteSignKeyLabelResult>;
}

/** Every method checks the object binding (Q18) first. */
export function signServiceRpc(state: UserState, deps: DeviceServiceDeps = {}): SignServiceRpc {
  const guard = async <R>(fn: () => R | Promise<R>): Promise<R> => {
    bindWho(state);
    return fn();
  };
  return {
    createSignApproval: (a) => guard(() => createSignApproval(state, a, deps)),
    deviceSign: (a) => guard(() => deviceSign(state, a, deps)),
    noteSignKeyLabel: (a) => guard(() => noteSignKeyLabel(state, a)),
  };
}
