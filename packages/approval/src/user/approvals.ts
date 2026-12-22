// SPDX-License-Identifier: BUSL-1.1
/**
 * Approval records and their state machine (§5.1 `approval`, §5.2).
 *
 *   pending ─► approved | denied | expired | cancelled | failed
 *
 * Every transition is one synchronous SQLite transaction (`UPDATE … WHERE
 * state = 'pending'`), so on the single-threaded object the first valid
 * transition wins and every later one finds a terminal state. Expiry is
 * checked against the clock on every read and every decision: a read after
 * `expiresAt` moves `pending → expired` in that read's own transaction (Y8);
 * the alarm only tidies up and wakes waiters.
 *
 * Reads for a caller (RPC) are filtered by `(deployment, principal,
 * sessionRef)` so another deployment's, principal's or session's approval
 * is indistinguishable from an unknown id (G6); the owner's site view is
 * filtered by nothing else, because every row in this object is the
 * owner's own.
 *
 * Columns beyond §5.1: `approverUserId`, `approvalRef` (= ref12(approvalId),
 * the key logs join on, §5.9), `idempotencyKey` (Q10's stored key),
 * `action`, `minTier`, `notified`, and `policy`, a snapshot of the tenant
 * limits and T1 session age taken at create (so expiry and decisions use
 * the terms the approval was created under, and never need the tenant
 * object). `coApproval` is kept for §5.1 fidelity and unused (Q12).
 *
 * A release approval (§5.10, Q30) also keeps, in nullable columns added by
 * `USER_SCHEMA` step 1 (P3-17, plan item 112): `releaseRef` and
 * `releaseWindowMs`, read by the decide transition; and the plain vault
 * entry `releaseEntryRef`/`releaseEntryVersion`, read only for the owner's
 * approval page (item 110), never by decide or verify, never logged or
 * forwarded. All four are NULL on a plain approval and on a phase-1 row.
 *
 * A site release set approval (plan 2026-12-13-provider-release-set RS22,
 * RS29) keeps its set ref and window in `releaseRef` / `releaseWindowMs` and
 * its sorted entries `[{host, ref, version?}]` as JSON in `siteEntries`
 * (`USER_SCHEMA` step 6), never with a single `releaseEntry*`. Its target is
 * `{ kind: "site", value: <site> }`, and its entries pass
 * `checkSiteReleaseSet` against that site, on write and on read.
 *
 * A signing approval (`pp ssh-agent`, plan SB16) keeps the facts it was
 * created with as JSON in `signRequest` (`USER_SCHEMA` step 7; never the
 * data, the message or a signature) and its device in `deviceId`, with the
 * other D35 columns NULL. It is a `pp-device` approval with capability
 * `pp:ssh-sign` and target `ssh-sign:<key fingerprint>`; a row whose column
 * and those fields disagree is damaged and fails closed (`unavailable`).
 * A git signing approval (an SSHSIG with a commit or tag) also keeps the
 * object's message in `signMessage`, `signMessageLength` and
 * `signMessageEncoding` (`USER_SCHEMA` step 10, SR-D24, SR-D35;
 * `gitMessageText`: the text cut to `GIT_MESSAGE_MAX` units, its uncut
 * length, `'other'` for a non-UTF-8 encoding header), written in the create
 * transaction by `writeSignMessage`, for the page only: never in
 * `signRequest`, history or the chain. NULL on every other row, and nulled
 * by `tidy` `SIGN_MESSAGE_RETENTION_MS` after the approval ended. Any other
 * combination is damage (`unavailable`).
 */
import {
  checkSiteReleaseSet,
  GIT_MESSAGE_MAX,
  isDeviceId,
  isReleaseRef,
  isReleaseVersion,
  PP_DEPLOYMENT,
  PP_SIGN_CAPABILITY,
  RELEASE_SET_LIMITS,
  SIGN_LIMITS,
  SITE_TARGET_KIND,
  SSH_SIGN_TARGET_KIND,
  SSHSIG_HASHES,
  USERAUTH_METHODS,
  type ApprovalRecord,
  type ApprovalState,
  type DeviceReleaseEntry,
  type GetApprovalResult,
  type GrantSpec,
  type SiteReleaseEntry,
} from "@papers-please/contract";
import { auditLine, type AuditEntry, type ReviewAuditEntry } from "../audit/log-line";
import { deleteReviewsInTx, readReview, reviewFactsOf, type ReviewFacts, type ReviewPath } from "./review-store";
import { CONTEXT_STATES, isScriptState, type ContextState, type ScriptState } from "../device/states";
import { canonicalJson } from "../util/canonical-json";
import { ensureApprovalDeviceIndex, ensureUserSchema } from "../storage/migrate";
import { refusal } from "../util/errors";
import { isId } from "../util/ids";
import { lp, opt, sha256Hex } from "../util/lp";
import { RELEASE_ENTRY_KEYS } from "../rpc/validate-request";
import { isReleaseRow, MAX_REUSE_SECONDS, onceLifeMsOf } from "./grant-terms";
import { isUsableLabel } from "./entry-labels";
import { flushAndRearm, recordEvent, type AuditPort, type HistoryEvent } from "./history";
import * as limits from "./limits";
import type { UserState } from "./state";
import { clampWait, notifyChange, waitForChange } from "./waiters";

/*
 * Retention of terminal rows is the deployment's `APPROVAL_RETENTION_DAYS`
 * (`approvalRetentionMs(env)`, P1-02), passed in by the alarm. Invariant: it
 * must outlive every grant an approval can mint (the longest reusable grant,
 * `MAX_REUSE_SECONDS`) plus a day, so a live grant's approval row is never
 * tidied away first. The config parser enforces it (its floor,
 * `MIN_RETENTION_DAYS`, is that bound); a missing or invalid value is a
 * config failure, and then nothing is tidied (fail closed, no default).
 */

export const TERMINAL_STATES = ["approved", "denied", "expired", "cancelled", "failed"] as const;
export type TerminalState = (typeof TERMINAL_STATES)[number];

export const SNAPSHOT_DOMAIN = "papers-please-snapshot-v1";
export const IDEMPOTENCY_DOMAIN = "papers-please-idem-v1";

/** The policy terms an approval keeps from its creation. */
export interface ApprovalPolicySnapshot {
  limits: limits.LimitsPolicy;
  /**
   * The tenant's once-grant life at create (item 107), used when the
   * approval is approved. Absent on an approval created before item 107:
   * the grant then gets `onceLifeMsOf(undefined, release window)`. Kept here, not in `grantSpec`,
   * because `GrantSpec` and the Q10 snapshot digest over it are contract.
   */
  onceGrantSeconds?: number;
}

/** A release approval's binding (Q30): the `releaseRef` digest and the window resolved at create. */
export interface ApprovalRelease {
  releaseRef: string;
  windowMs: number;
}

/** The vault entry a release approval names, as the request carried it (shown on the approval page only). */
export interface ReleaseEntry {
  ref: string;
  version?: string;
}

export interface StoredApproval extends ApprovalRecord {
  approverUserId: string;
  approvalRef: string;
  idempotencyKey: string;
  notified: number;
  policy: ApprovalPolicySnapshot;
  /** Present only for a release approval (columns `releaseRef`, `releaseWindowMs`). */
  release?: ApprovalRelease;
  /**
   * The plain vault entry, for the approval page only (Mythos final I1,
   * columns `releaseEntryRef`, `releaseEntryVersion`). Nothing that decides
   * or verifies reads it. Set only with `release`.
   */
  releaseEntry?: ReleaseEntry;
  /**
   * A site release set's entries (RS22, column `siteEntries`), in strict
   * host byte order. Set only with `release` (whose `releaseRef` is the set
   * ref), never with `releaseEntry`, and only on a `site` target.
   */
  siteEntries?: SiteReleaseEntry[];
  /**
   * A signing approval's facts (plan SB16, column `signRequest`): set exactly
   * on a `pp-device` approval with capability `pp:ssh-sign` and target kind
   * `ssh-sign`, whose target value is `key.fingerprint`.
   */
  signRequest?: StoredSignRequest;
  /**
   * A git signing approval's commit or tag message (SR-D24, SR-D35; columns
   * `signMessage`, `signMessageLength`, `signMessageEncoding`): only with
   * `signRequest` of an SSHSIG whose `git` is set; absent when the row has
   * none (NULL, or purged). Display-only: nothing that decides, matches or
   * digests reads it.
   */
  signMessage?: StoredSignMessage;
}

/** A stored git message (SR-D35): `text` cut to `GIT_MESSAGE_MAX` units (`""` for an empty message), `length` before the cut, `utf8` false for a non-UTF-8 encoding header. */
export interface StoredSignMessage {
  text: string;
  length: number;
  utf8: boolean;
}

/** The owner's view of an approval (pages): the record without internal keys. */
export type ApprovalView = ApprovalRecord & {
  approverUserId: string;
  approvalRef: string;
  notified: number;
  /** The redeem/check life a `once` grant from this approval gets (item 107, `onceLifeMsOf`). */
  onceGrantSeconds: number;
  /**
   * Present only for a release approval (Mythos final I1): the vault entry
   * the request named (null on an approval stored before the entry was
   * kept) and the release window in seconds after approval.
   */
  release?: ReleaseViewPart;
  /** Present only for a site release set approval (RS29): what the page lists, from the stored entries. */
  siteRelease?: SiteReleaseViewPart;
  /** Present only for a signing approval (plan SB16): the stored facts, for the page. */
  sign?: StoredSignRequest;
  /** Present only for a git signing approval with a stored message (SR-D24, SR-D35): the message, for the page. */
  signMessage?: StoredSignMessage;
};

/** What the approval page states about a release. */
export interface ReleaseViewPart {
  ref: string | null;
  version: string | null;
  windowSeconds: number;
}

/** What the approval page states about a site release set (RS29): the site, every entry, the window in seconds. */
export interface SiteReleaseViewPart {
  site: string;
  entries: SiteReleaseEntry[];
  windowSeconds: number;
}

// ---------------------------------------------------------------------------
// A signing approval's stored facts (plan SB16, SB16a)

/** A key or host key as stored: OpenSSH's SHA-256 fingerprint and the key type. */
export interface StoredKeyFacts {
  fingerprint: string;
  type: string;
}

/**
 * What a signing approval keeps (column `signRequest`, SB16, SB16a): the
 * facts `checkSignRequest` derived, the request's public key blob (for the
 * vault's key check, P9) and, for a login, the method; for an SSHSIG, the
 * git kind with its details, and the repo with `origin` only when the request
 * had one. Never `data`, the message or a signature. `keyLabel`, only when
 * set, is the vault entry title the vault reported after it last signed with
 * this `(entryRef, key.fingerprint)` (plan 2026-12-18 ssh key title), the
 * same string as in the Display's `key` fact; display-only (C8).
 */
export interface StoredSignRequest {
  entryRef: string;
  entryVersion?: string;
  /** Canonical unpadded base64url of the key blob, as the request carried it. */
  publicKey: string;
  key: StoredKeyFacts;
  algorithm: string;
  purpose: "login" | "sshsig";
  login?: { user: string; method: string; destination: StoredKeyFacts; hops: StoredKeyFacts[]; forwarded: boolean };
  sshsig?: StoredSshsigMessage | StoredSshsigHashOnly;
  keyLabel?: string;
}

/** The stored facts of an SSHSIG that carried its message. */
export interface StoredSshsigMessage {
  hashOnly?: undefined;
  namespace: string;
  hashAlgorithm: string;
  /** Lower-case hex SHA-256 of the message. */
  messageDigest: string;
  repo?: { root: string; origin?: string };
  git: { kind: "commit"; author: string; firstLine: string; parents: string[] } | { kind: "tag"; tagName: string; object: string } | null;
}

/**
 * The stored facts of a hash-only SSHSIG (SB28a): the hash the blob carries
 * in full (lower-case hex, the length of `hashAlgorithm`), the binds' host
 * keys and whether it was forwarded. No message digest, repo or git details.
 */
export interface StoredSshsigHashOnly {
  hashOnly: true;
  namespace: string;
  hashAlgorithm: string;
  hash: string;
  hops: StoredKeyFacts[];
  forwarded: boolean;
}

const SIGN_FINGERPRINT = /^SHA256:[A-Za-z0-9+/]{43}$/;
const SIGN_KEY_TYPE = /^[\x21-\x7e]{1,64}$/;
const SIGN_REF = /^[A-Za-z0-9._~-]{1,128}$/;
const SIGN_VERSION = /^[A-Za-z0-9._-]{1,64}$/;
const SIGN_B64URL = /^[A-Za-z0-9_-]+$/;
const SIGN_HEX64 = /^[0-9a-f]{64}$/;
const SIGN_HEX = /^[0-9a-f]+$/;
const SIGN_GIT_HASH = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
const SIGN_NAMESPACE = /^[\x21-\x7e]{1,64}$/;
const SIGN_LONE_SURROGATE = /\p{Cs}/u;
const SIGN_CONTROL = /[\u0000-\u001f\u007f-\u009f]/;

class Damaged extends Error {}
const damaged = (): never => {
  throw new Damaged();
};

/** A plain JSON object with exactly the keys `required` plus any of `optional`. */
function signObj(v: unknown, required: readonly string[], optional: readonly string[] = []): Record<string, unknown> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return damaged();
  const o = v as Record<string, unknown>;
  for (const k of Object.keys(o)) if (!required.includes(k) && !optional.includes(k)) damaged();
  for (const k of required) if (!Object.hasOwn(o, k)) damaged();
  return o;
}

function signText(v: unknown, max: number, min = 1): string {
  if (typeof v !== "string" || v.length < min || v.length > max || SIGN_LONE_SURROGATE.test(v)) return damaged();
  return v;
}

function signKeyFacts(v: unknown): StoredKeyFacts {
  const o = signObj(v, ["fingerprint", "type"]);
  if (typeof o.fingerprint !== "string" || !SIGN_FINGERPRINT.test(o.fingerprint)) damaged();
  if (typeof o.type !== "string" || !SIGN_KEY_TYPE.test(o.type)) damaged();
  return { fingerprint: o.fingerprint as string, type: o.type as string };
}

function signRepoText(v: unknown): string {
  const t = signText(v, SIGN_LIMITS.repoText);
  if (SIGN_CONTROL.test(t) || new TextEncoder().encode(t).length > SIGN_LIMITS.repoText) damaged();
  return t;
}

function signGit(v: unknown): StoredSshsigMessage["git"] {
  if (v === null) return null;
  const kind = typeof v === "object" && v !== null ? (v as Record<string, unknown>).kind : undefined;
  if (kind === "commit") {
    const o = signObj(v, ["kind", "author", "firstLine", "parents"]);
    if (!Array.isArray(o.parents) || o.parents.length > SIGN_LIMITS.gitParents) damaged();
    const parents = (o.parents as unknown[]).map((h) => (typeof h === "string" && SIGN_GIT_HASH.test(h) ? h : damaged()));
    return { kind, author: signText(o.author, SIGN_LIMITS.gitText, 0), firstLine: signText(o.firstLine, SIGN_LIMITS.gitText, 0), parents };
  }
  if (kind === "tag") {
    const o = signObj(v, ["kind", "tagName", "object"]);
    if (typeof o.object !== "string" || !SIGN_GIT_HASH.test(o.object)) damaged();
    return { kind, tagName: signText(o.tagName, SIGN_LIMITS.gitTagName), object: o.object as string };
  }
  return damaged();
}

function signRecordOf(v: unknown): StoredSignRequest {
  const o = signObj(v, ["entryRef", "publicKey", "key", "algorithm", "purpose"], ["entryVersion", "login", "sshsig", "keyLabel"]);
  const { entryRef, entryVersion, publicKey, algorithm, purpose } = o;
  if (typeof entryRef !== "string" || !SIGN_REF.test(entryRef)) damaged();
  if (Object.hasOwn(o, "entryVersion") && (typeof entryVersion !== "string" || !SIGN_VERSION.test(entryVersion))) damaged();
  if (typeof publicKey !== "string" || !SIGN_B64URL.test(publicKey) || publicKey.length > Math.ceil((SIGN_LIMITS.publicKey * 4) / 3)) damaged();
  if (typeof algorithm !== "string" || !SIGN_KEY_TYPE.test(algorithm)) damaged();
  const key = signKeyFacts(o.key);
  // the vault title, the same rule as the sign_key_label store's (isUsableLabel)
  if (Object.hasOwn(o, "keyLabel") && !isUsableLabel(o.keyLabel)) damaged();
  const base = {
    entryRef: entryRef as string,
    ...(Object.hasOwn(o, "entryVersion") ? { entryVersion: entryVersion as string } : {}),
    publicKey: publicKey as string,
    key,
    algorithm: algorithm as string,
    ...(Object.hasOwn(o, "keyLabel") ? { keyLabel: o.keyLabel as string } : {}),
  };
  if (purpose === "login" && Object.hasOwn(o, "login") && !Object.hasOwn(o, "sshsig")) {
    const l = signObj(o.login, ["user", "method", "destination", "hops", "forwarded"]);
    if (typeof l.method !== "string" || !(USERAUTH_METHODS as readonly string[]).includes(l.method)) damaged();
    if (!Array.isArray(l.hops) || l.hops.length > SIGN_LIMITS.binds - 1 || typeof l.forwarded !== "boolean") damaged();
    const hops = (l.hops as unknown[]).map(signKeyFacts);
    // forwarded exactly when there are hops (SB11)
    if (l.forwarded !== hops.length > 0) damaged();
    const user = signText(l.user, SIGN_LIMITS.user);
    return { ...base, purpose, login: { user, method: l.method as string, destination: signKeyFacts(l.destination), hops, forwarded: l.forwarded as boolean } };
  }
  if (purpose === "sshsig" && Object.hasOwn(o, "sshsig") && !Object.hasOwn(o, "login") && typeof o.sshsig === "object" && o.sshsig !== null && Object.hasOwn(o.sshsig, "hashOnly")) {
    // SB28a: hash-only, exactly its own members
    const x = signObj(o.sshsig, ["hashOnly", "namespace", "hashAlgorithm", "hash", "hops", "forwarded"]);
    if (x.hashOnly !== true) damaged();
    if (typeof x.namespace !== "string" || !SIGN_NAMESPACE.test(x.namespace)) damaged();
    if (typeof x.hashAlgorithm !== "string" || !(SSHSIG_HASHES as readonly string[]).includes(x.hashAlgorithm)) damaged();
    const hashLen = x.hashAlgorithm === "sha256" ? 64 : 128;
    if (typeof x.hash !== "string" || x.hash.length !== hashLen || !SIGN_HEX.test(x.hash)) damaged();
    if (!Array.isArray(x.hops) || x.hops.length > SIGN_LIMITS.binds || typeof x.forwarded !== "boolean") damaged();
    const hops = (x.hops as unknown[]).map(signKeyFacts);
    // forwarded exactly when there are hops (every bind of a hash-only request is a forwarding hop)
    if (x.forwarded !== hops.length > 0) damaged();
    return { ...base, purpose, sshsig: { hashOnly: true, namespace: x.namespace as string, hashAlgorithm: x.hashAlgorithm as string, hash: x.hash as string, hops, forwarded: x.forwarded as boolean } };
  }
  if (purpose === "sshsig" && Object.hasOwn(o, "sshsig") && !Object.hasOwn(o, "login")) {
    const x = signObj(o.sshsig, ["namespace", "hashAlgorithm", "messageDigest", "git"], ["repo"]);
    if (typeof x.namespace !== "string" || !SIGN_NAMESPACE.test(x.namespace)) damaged();
    if (typeof x.hashAlgorithm !== "string" || !(SSHSIG_HASHES as readonly string[]).includes(x.hashAlgorithm)) damaged();
    if (typeof x.messageDigest !== "string" || !SIGN_HEX64.test(x.messageDigest)) damaged();
    let repo: { root: string; origin?: string } | undefined;
    if (Object.hasOwn(x, "repo")) {
      // a repo is the git namespace's only (D15)
      if (x.namespace !== "git") damaged();
      const r = signObj(x.repo, ["root"], ["origin"]);
      const root = signRepoText(r.root);
      if (!root.startsWith("/")) damaged();
      repo = Object.hasOwn(r, "origin") ? { root, origin: signRepoText(r.origin) } : { root };
    }
    const git = signGit(x.git);
    if (git !== null && x.namespace !== "git") damaged();
    return {
      ...base,
      purpose,
      sshsig: { namespace: x.namespace as string, hashAlgorithm: x.hashAlgorithm as string, messageDigest: x.messageDigest as string, ...(repo !== undefined ? { repo } : {}), git },
    };
  }
  return damaged();
}

/**
 * A signing approval's stored facts read back from their JSON, as a fresh
 * plain value: exactly the members of `StoredSignRequest`, each within its
 * grammar and bound, the purpose's own section only. Null for anything else
 * (the caller fails closed).
 */
export function readStoredSignRequest(json: unknown): StoredSignRequest | null {
  if (typeof json !== "string") return null;
  try {
    return signRecordOf(JSON.parse(json));
  } catch {
    return null;
  }
}

/** The caller's binding (§4.2 `Caller` plus the server-derived deployment). */
export interface CallerBinding {
  deployment: string;
  principal: string;
  sessionRef: string;
}

/** Test and wiring seams; production passes nothing. */
export interface ServiceDeps {
  /** Where outbox rows go; the tenant object by default. */
  auditPort?: AuditPort;
  /** The push transport; global `fetch` by default. */
  fetch?: (r: Request) => Promise<Response>;
}

// ---------------------------------------------------------------------------
// Schema and rows

/**
 * Brings the table to the current schema (`USER_SCHEMA`, P3-17): one
 * version-row read when current. Run on every call, never memoised: a memo
 * set inside a transaction that later rolls back would outlive the table.
 */
function ensureSchema(sql: SqlStorage): void {
  ensureUserSchema(sql);
}

interface SqlRow extends Record<string, SqlStorageValue> {
  approvalId: string;
  approvalRef: string;
  approverUserId: string;
  idempotencyKey: string;
  deployment: string;
  provider: string;
  capability: string;
  category: string | null;
  targetKind: string;
  targetValue: string;
  targetKey: string;
  sessionRef: string;
  principal: string;
  clientLabel: string | null;
  display: string;
  action: string;
  reason: string | null;
  requestDigest: string;
  displayDigest: string;
  tier: number;
  minTier: number;
  policyVersion: number;
  grantSpec: string;
  policy: string;
  channel: string;
  state: string;
  createdAt: number;
  expiresAt: number;
  decidedAt: number | null;
  decidedBy: string | null;
  displaySnapshotDigest: string;
  notified: number;
  releaseRef: string | null;
  releaseWindowMs: number | null;
  releaseEntryRef: string | null;
  releaseEntryVersion: string | null;
  siteEntries: string | null;
  signRequest: string | null;
  signMessage: string | null;
  signMessageLength: number | null;
  signMessageEncoding: string | null;
}

/**
 * `entries` as a valid site release set on `site`, copied to plain objects,
 * or null: an array whose every entry is an object with exactly the keys
 * `host`, `ref` and optionally `version` (own properties only, RS9), and
 * which `checkSiteReleaseSet` accepts (2..16 entries, normalised hosts under
 * the site in strict byte order, refs and versions in the vault grammar).
 */
function siteEntriesOf(site: string, entries: unknown): SiteReleaseEntry[] | null {
  // the length is checked before any entry is read, so a huge array is never walked
  if (!Array.isArray(entries) || entries.length > RELEASE_SET_LIMITS.maxEntries) return null;
  const copies: SiteReleaseEntry[] = [];
  for (let i = 0; i < entries.length; i++) {
    const e: unknown = Object.hasOwn(entries, i) ? entries[i] : undefined;
    if (typeof e !== "object" || e === null || Array.isArray(e)) return null;
    if (!Reflect.ownKeys(e).every((k) => typeof k === "string" && RELEASE_ENTRY_KEYS.has(k))) return null;
    const o = e as Record<string, unknown>;
    // own members only, each read once into a plain copy; only the copies are checked and kept
    const own = (k: string): unknown => (Object.hasOwn(o, k) ? o[k] : undefined);
    copies.push({ host: own("host"), ref: own("ref"), ...(Object.hasOwn(o, "version") ? { version: own("version") } : {}) } as SiteReleaseEntry);
  }
  return checkSiteReleaseSet(site, copies).ok ? copies : null;
}

function fromSql(r: SqlRow): StoredApproval {
  const out: StoredApproval = {
    approvalId: r.approvalId,
    approvalRef: r.approvalRef,
    approverUserId: r.approverUserId,
    idempotencyKey: r.idempotencyKey,
    deployment: r.deployment,
    provider: r.provider,
    capability: r.capability,
    category: r.category,
    targetKind: r.targetKind,
    targetValue: r.targetValue,
    targetKey: r.targetKey,
    sessionRef: r.sessionRef,
    principal: r.principal,
    clientLabel: r.clientLabel,
    display: JSON.parse(r.display) as ApprovalRecord["display"],
    action: r.action,
    reason: r.reason,
    requestDigest: r.requestDigest,
    displayDigest: r.displayDigest,
    tier: r.tier as ApprovalRecord["tier"],
    minTier: r.minTier as ApprovalRecord["minTier"],
    policyVersion: r.policyVersion,
    grantSpec: JSON.parse(r.grantSpec) as GrantSpec,
    policy: JSON.parse(r.policy) as ApprovalPolicySnapshot,
    channel: "push",
    state: r.state as ApprovalState,
    createdAt: r.createdAt,
    expiresAt: r.expiresAt,
    decidedAt: r.decidedAt,
    decidedBy: r.decidedBy === null ? null : (JSON.parse(r.decidedBy) as ApprovalRecord["decidedBy"]),
    displaySnapshotDigest: r.displaySnapshotDigest,
    notified: r.notified,
  };
  // `insertApproval` writes both binding columns or neither, and an entry only with them; any other mix is a
  // damaged row and fails closed rather than reading as a plain approval (Mythos P317 L1)
  if (r.releaseEntryRef === null && r.releaseEntryVersion !== null) throw refusal("unavailable");
  if (r.releaseRef !== null && r.releaseWindowMs !== null) {
    out.release = { releaseRef: r.releaseRef, windowMs: r.releaseWindowMs };
    if (r.releaseEntryRef !== null) out.releaseEntry = r.releaseEntryVersion === null ? { ref: r.releaseEntryRef } : { ref: r.releaseEntryRef, version: r.releaseEntryVersion };
  } else if (r.releaseRef !== null || r.releaseWindowMs !== null || r.releaseEntryRef !== null) {
    throw refusal("unavailable");
  }
  // a set row (RS22): only with the release binding, never with a single entry, only on a site target, and its
  // entries must read back as a valid set on that site; anything else is damaged (fail closed)
  if (r.siteEntries !== null && r.siteEntries !== undefined) {
    if (out.release === undefined || out.releaseEntry !== undefined || r.targetKind !== SITE_TARGET_KIND) throw refusal("unavailable");
    let parsed: unknown;
    try {
      parsed = JSON.parse(r.siteEntries);
    } catch {
      throw refusal("unavailable");
    }
    const entries = siteEntriesOf(r.targetValue, parsed);
    if (entries === null) throw refusal("unavailable");
    out.siteEntries = entries;
  } else if (r.targetKind === SITE_TARGET_KIND && out.release !== undefined) {
    // a site row with a release binding is always a set (RS8): without its entries it is damaged or partly written,
    // not a single release with no entry, and fails closed here rather than when it is approved (CR-PP finding 5).
    // A site row with every release column NULL is a plain approval the build before step 6 stored (it accepted any
    // target kind): it reads as one, so it still lists, expires and fails (SEC-PP finding 1). No release means no
    // grant hosts; it carries no stored set, so `timedOfferOf` offers nothing for it and no standing spec (which
    // names a set with `releases` for kind `site`) matches it.
    throw refusal("unavailable");
  }
  // a signing row (SB16): its facts only with its own mapping, and that mapping only with its facts (fail closed)
  const signShaped = r.deployment === PP_DEPLOYMENT && (r.capability === PP_SIGN_CAPABILITY || r.targetKind === SSH_SIGN_TARGET_KIND);
  if (r.signRequest !== null && r.signRequest !== undefined) {
    if (!signShaped || out.release !== undefined || r.siteEntries !== null) throw refusal("unavailable");
    const sign = readStoredSignRequest(r.signRequest);
    if (sign === null || r.capability !== PP_SIGN_CAPABILITY || r.targetKind !== SSH_SIGN_TARGET_KIND || r.targetValue !== sign.key.fingerprint) throw refusal("unavailable");
    out.signRequest = sign;
  } else if (signShaped) {
    throw refusal("unavailable");
  }
  // a git signing row's message (SR-D24): only on a row whose stored facts carry git details, only such text
  if (r.signMessage !== null && r.signMessage !== undefined) {
    const m = { text: r.signMessage, length: r.signMessageLength, utf8: r.signMessageEncoding === null };
    if (!isSignMessage(m) || (r.signMessageEncoding !== null && r.signMessageEncoding !== "other") || !hasGitDetails(out.signRequest)) throw refusal("unavailable");
    out.signMessage = m;
  } else if ((r.signMessageLength ?? null) !== null || (r.signMessageEncoding ?? null) !== null) {
    throw refusal("unavailable");
  }
  return out;
}

/**
 * The `signRequest` column of `a`: NULL for every approval but a signing
 * one; for a signing one (SB16) its facts as canonical JSON, which must read
 * back (`readStoredSignRequest`) and agree with the row's mapping
 * (`pp-device`, `pp:ssh-sign`, `ssh-sign:<key fingerprint>`, no release).
 * Anything else throws `invalid_request`.
 */
function signColumn(a: StoredApproval): string | null {
  const shaped = a.deployment === PP_DEPLOYMENT && (a.capability === PP_SIGN_CAPABILITY || a.targetKind === SSH_SIGN_TARGET_KIND);
  if (a.signRequest === undefined) {
    if (shaped) throw refusal("invalid_request");
    return null;
  }
  if (!shaped || a.capability !== PP_SIGN_CAPABILITY || a.targetKind !== SSH_SIGN_TARGET_KIND || a.release !== undefined || a.siteEntries !== undefined) {
    throw refusal("invalid_request");
  }
  let json: string;
  try {
    json = JSON.stringify(a.signRequest);
  } catch {
    throw refusal("invalid_request");
  }
  const back = readStoredSignRequest(json);
  if (back === null || back.key.fingerprint !== a.targetValue) throw refusal("invalid_request");
  return JSON.stringify(back);
}

/**
 * The release columns of `a`, checked: all NULL for a plain approval; for a
 * release approval a `releaseRef` digest and a window within the tenant
 * policy's bounds (`isReleaseRow`), and, when given, an entry within
 * `VAULT_LIMITS`; for a site release set (RS22), no entry, a `site` target
 * and set entries `siteEntriesOf` accepts on that site, stored as JSON in
 * the fifth column. Anything else throws `invalid_request`.
 */
function releaseColumns(a: StoredApproval): [string | null, number | null, string | null, string | null, string | null] {
  const { release, releaseEntry, siteEntries } = a;
  if (release === undefined) {
    if (releaseEntry !== undefined || siteEntries !== undefined) throw refusal("invalid_request");
    return [null, null, null, null, null];
  }
  if (!isReleaseRow(release)) throw refusal("invalid_request");
  if (siteEntries !== undefined) {
    // a set (RS22): never with a single entry, only on a site target, and a valid set on that site
    if (releaseEntry !== undefined || a.targetKind !== SITE_TARGET_KIND || typeof a.targetValue !== "string") throw refusal("invalid_request");
    const entries = siteEntriesOf(a.targetValue, siteEntries);
    if (entries === null) throw refusal("invalid_request");
    return [release.releaseRef, release.windowMs, null, null, JSON.stringify(entries)];
  }
  if (releaseEntry === undefined) return [release.releaseRef, release.windowMs, null, null, null];
  if (typeof releaseEntry !== "object" || releaseEntry === null) throw refusal("invalid_request");
  const { ref, version } = releaseEntry;
  if (!isReleaseRef(ref) || (version !== undefined && !isReleaseVersion(version))) throw refusal("invalid_request");
  return [release.releaseRef, release.windowMs, ref, version ?? null, null];
}

/** SQLite's message for a second row with an existing `approvalId` (the primary key). */
const DUPLICATE_ID = /\bUNIQUE constraint failed: approval\.approvalId\b/;

/**
 * Inserts a new pending record (create service, battery), with its release
 * columns (`releaseColumns`: a bad release or entry throws
 * `invalid_request`). A duplicate id throws `invalid_request` too; any other
 * insert failure (a storage fault) throws `unavailable`.
 */
export function insertApproval(sql: SqlStorage, a: StoredApproval): void {
  ensureSchema(sql);
  if (a.state !== "pending" || !isId(a.approvalId)) throw refusal("invalid_request");
  const release = releaseColumns(a);
  const sign = signColumn(a);
  try {
      sql.exec(
      `INSERT INTO approval (approvalId, approvalRef, approverUserId, idempotencyKey, deployment, provider, capability, category,
         targetKind, targetValue, targetKey, sessionRef, principal, clientLabel, display, action, reason, requestDigest,
         displayDigest, tier, minTier, policyVersion, grantSpec, policy, channel, state, createdAt, expiresAt, decidedAt,
         decidedBy, coApproval, displaySnapshotDigest, notified, releaseRef, releaseWindowMs, releaseEntryRef, releaseEntryVersion, siteEntries,
         signRequest)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'push', 'pending', ?, ?, NULL, NULL, NULL, ?, ?, ?, ?, ?, ?, ?, ?)`,
      a.approvalId,
      a.approvalRef,
      a.approverUserId,
      a.idempotencyKey,
      a.deployment,
      a.provider,
      a.capability,
      a.category,
      a.targetKind,
      a.targetValue,
      a.targetKey,
      a.sessionRef,
      a.principal,
      a.clientLabel,
      JSON.stringify(a.display),
      a.action,
      a.reason,
      a.requestDigest,
      a.displayDigest,
      a.tier,
      a.minTier,
      a.policyVersion,
      JSON.stringify(a.grantSpec),
      JSON.stringify(a.policy),
      a.createdAt,
      a.expiresAt,
      a.displaySnapshotDigest,
      a.notified,
      ...release,
      sign,
    );
  } catch (e) {
    // a duplicate id is the caller's error; anything else is a storage fault, surfaced as retryable `unavailable`
    // (Mythos P317 I2). Never a raw SQLite message either way.
    throw refusal(e instanceof Error && DUPLICATE_ID.test(e.message) ? "invalid_request" : "unavailable");
  }
}

/** The raw row (no expiry check): for code already inside a transaction. */
export function rowById(sql: SqlStorage, approvalId: string): StoredApproval | null {
  ensureSchema(sql);
  if (!isId(approvalId)) return null;
  const r = sql.exec<SqlRow>("SELECT * FROM approval WHERE approvalId = ?", approvalId).toArray()[0];
  return r === undefined ? null : fromSql(r);
}

/**
 * Moves `approvalId` from pending to `to` (with `decidedAt = now`); returns
 * whether it moved. A terminal row never moves again; `pending` is not a
 * target. Synchronous: call inside the transition's transaction.
 */
export function transition(
  sql: SqlStorage,
  approvalId: string,
  to: TerminalState,
  now: number,
  decidedBy: ApprovalRecord["decidedBy"] = null,
): boolean {
  ensureSchema(sql);
  if (!(TERMINAL_STATES as readonly string[]).includes(to)) throw refusal("invalid_request");
  return (
    sql
      .exec(
        "UPDATE approval SET state = ?, decidedAt = ?, decidedBy = ? WHERE approvalId = ? AND state = 'pending' RETURNING approvalId",
        to,
        now,
        decidedBy === null ? null : JSON.stringify(decidedBy),
        approvalId,
      )
      .toArray().length === 1
  );
}

/** Records the push count of a new approval. */
/**
 * SA-R31 for a held approval (SR-D15, sec-S3 MAJOR-1): when its standing
 * row decides it after the review, the still-pending row is narrowed to a
 * `once` grant spec with that form's snapshot digest, so record and grant
 * agree. Until then it keeps the terms a person would be offered. True
 * when exactly the pending row was changed.
 */
export function narrowToOnceInTx(sql: SqlStorage, approvalId: string, onceSnapshotDigest: string): boolean {
  ensureSchema(sql);
  const r = sql.exec("UPDATE approval SET grantSpec = ?, displaySnapshotDigest = ? WHERE approvalId = ? AND state = 'pending'", JSON.stringify({ mode: "once" }), onceSnapshotDigest, approvalId);
  return r.rowsWritten === 1;
}

export function setNotified(sql: SqlStorage, approvalId: string, notified: number): void {
  ensureSchema(sql);
  sql.exec("UPDATE approval SET notified = ? WHERE approvalId = ?", Math.max(0, Math.floor(notified)), approvalId);
}

// ---------------------------------------------------------------------------
// Events: history/outbox in the transaction, log lines and wake-ups after it

/** What a committed transaction still has to do: wake waiters, write log lines, forward the outbox. */
export interface Effects {
  changed: string[];
  /** The `AUDIT` lines to write after the commit (a script review event's has its own fixed fields, SR-D21). */
  lines: (AuditEntry | ReviewAuditEntry)[];
  recorded: number;
}

export function effects(): Effects {
  return { changed: [], lines: [], recorded: 0 };
}

/** The canonical-JSON-able snapshot of what the approver is shown (tenant audit, own history). */
export function snapshotOf(a: StoredApproval): Record<string, unknown> {
  return {
    action: a.action,
    display: a.display,
    deployment: a.deployment,
    provider: a.provider,
    capability: a.capability,
    category: a.category,
    target: { kind: a.targetKind, value: a.targetValue },
    sessionRef: a.sessionRef,
    principal: a.principal,
    clientLabel: a.clientLabel,
    tier: a.tier,
    grantSpec: a.grantSpec,
    createdAt: a.createdAt,
    expiresAt: a.expiresAt,
    displaySnapshotDigest: a.displaySnapshotDigest,
  };
}

const EVENT_OF: Record<TerminalState | "pending", HistoryEvent["event"]> = {
  pending: "approval.created",
  approved: "approval.approved",
  denied: "approval.denied",
  expired: "approval.expired",
  cancelled: "approval.cancelled",
  failed: "approval.failed",
};

export interface EventExtras {
  actor?: HistoryEvent["actor"];
  detail?: string;
  /** Include the display snapshot and the reason (create only). */
  withContent?: boolean;
  outcome?: AuditEntry["outcome"];
}

/**
 * NM10: true when `approvalId` is a device release approval (D47: a
 * `deviceId` under `pp-device`, not a signing one) whose stored flag is
 * `'off'`. Read from the column, never from the caller; a provider or
 * signing row is never unmasked.
 */
function storedUnmasked(sql: SqlStorage, approvalId: string): boolean {
  ensureUserSchema(sql);
  const r = sql
    .exec<{ masking: string | null; deviceId: string | null; deployment: string; signRequest: string | null }>(
      "SELECT masking, deviceId, deployment, signRequest FROM approval WHERE approvalId = ?",
      approvalId,
    )
    .toArray()[0];
  return r !== undefined && r.masking === "off" && r.deviceId !== null && r.deployment === PP_DEPLOYMENT && r.signRequest === null;
}

/**
 * Records the event for `a` now being in `state` (history + outbox, in the
 * caller's transaction) and queues its `AUDIT` line, which carries digests
 * only (G9). A device approval stored unmasked carries the fixed flag
 * `displaySnapshot: { masking: "off" }` on every event (NM10): a flag, never
 * request text (B7). The `AUDIT` line is unchanged.
 */
/** The issuer of a standing approval's decision (`standing.ts` `STANDING_ISSUER`, repeated here to keep this module below it). */
const STANDING_DECIDER = "papers-please:standing";

/**
 * SR-D21, SR-D39: what an event of `a` carries about its review. `facts`
 * (the chain object, with the decision path of a human decision) on
 * `approval.approved`, `approval.denied`, `approval.expired`,
 * `approval.cancelled`, and on `approval.created` of an out-of-scope row
 * (its result is final at creation). `omitReason` whenever the approval has
 * a review row, or its row cannot be read: the intent lives only on the
 * approval row and is purged with it. Never throws.
 */
function reviewPartOf(sql: SqlStorage, a: StoredApproval, state: TerminalState | "pending", actor: HistoryEvent["actor"] | undefined): { omitReason: boolean; facts?: ReviewFacts } {
  let row;
  try {
    row = readReview(sql, a.approvalId);
  } catch {
    return { omitReason: true };
  }
  if (row === null) return { omitReason: false };
  if (state === "failed" || (state === "pending" && row.state !== "out-of-scope")) return { omitReason: true };
  let path: ReviewPath | undefined;
  const plain = reviewFactsOf(row).review;
  if (state === "denied") path = "human-declined";
  else if (state === "approved") {
    if (actor?.issuer === STANDING_DECIDER) path = "standing-decided";
    else path = plain.dangerous ? "human-approved-dangerous" : plain.result === "incomplete" || plain.result === "contradicts" ? "human-approved-red" : "human-approved";
  }
  return { omitReason: true, facts: reviewFactsOf(row, path) };
}

export function recordApprovalEvent(
  sql: SqlStorage,
  who: UserState["who"],
  a: StoredApproval,
  state: TerminalState | "pending",
  now: number,
  fx: Effects,
  extras: EventExtras = {},
): void {
  const event = EVENT_OF[state];
  const review = reviewPartOf(sql, a, state, extras.actor);
  const reviewSnap = review.facts !== undefined ? { ...review.facts } : {};
  const unmasked = !extras.withContent && a.deployment === PP_DEPLOYMENT && a.signRequest === undefined && storedUnmasked(sql, a.approvalId);
  const snapshot: Record<string, unknown> | undefined = extras.withContent
    ? { ...snapshotOf(a), ...reviewSnap }
    : unmasked || review.facts !== undefined
      ? { ...(unmasked ? { masking: "off" } : {}), ...reviewSnap }
      : undefined;
  const entry: HistoryEvent = {
    event,
    ts: now,
    approvalId: a.approvalId,
    approvalRef: a.approvalRef,
    deployment: a.deployment,
    capability: a.capability,
    targetKey: a.targetKey,
    sessionRef: a.sessionRef,
    tier: a.tier,
    policyVersion: a.policyVersion,
    state,
    ...(extras.actor !== undefined ? { actor: extras.actor } : {}),
    ...(extras.detail !== undefined ? { detail: extras.detail } : {}),
    // only a pp-device, non-signing approval can be unmasked: a provider or signing one issues no query (CR finding 2);
    // the reason only on the created event of an approval without a review (SR-D39: with one it is the intent)
    ...(snapshot !== undefined ? { displaySnapshot: snapshot } : {}),
    ...(extras.withContent && a.reason !== null && !review.omitReason ? { reason: a.reason } : {}),
  };
  recordEvent(sql, entry);
  fx.recorded++;
  fx.changed.push(a.approvalId);
  fx.lines.push({
    event,
    tenant: who.tenant,
    userId: who.userId,
    provider: a.provider,
    caller: a.deployment,
    capability: a.capability,
    state,
    channel: "push",
    tier: a.tier,
    policyVersion: a.policyVersion,
    approvalId: a.approvalId,
    sessionRef: a.sessionRef,
    targetKey: a.targetKey,
    ...(extras.outcome !== undefined ? { outcome: extras.outcome } : {}),
  });
}

/**
 * After the commit: wake waiters, write the log lines, forward the outbox
 * (arming the alarm for the retry when the forward fails, `flushAndRearm`).
 * Never throws.
 */
export function publish(state: UserState, fx: Effects, deps: ServiceDeps = {}): void {
  for (const id of new Set(fx.changed)) notifyChange(state, id);
  const now = state.now();
  for (const line of fx.lines) state.waitUntil(auditLine(state.env, line, now).catch(() => {}));
  if (fx.recorded > 0) state.waitUntil(flushAndRearm(state, deps.auditPort));
  fx.changed = [];
  fx.lines = [];
  fx.recorded = 0;
}

// ---------------------------------------------------------------------------
// Expiry

/** Inside a transaction: if `a` is pending and due, expire it. Returns the row as it now is. */
export function expireIfDueInTx(state: UserState, a: StoredApproval, now: number, fx: Effects): StoredApproval {
  if (a.state !== "pending" || now < a.expiresAt) return a;
  const sql = state.storage.sql;
  if (!transition(sql, a.approvalId, "expired", now)) return rowById(sql, a.approvalId) ?? a;
  // Only an approval that reached a device counts towards the expired streak: one
  // never pushed (pushes paused, stale user, every push failed) could not have been
  // ignored, and counting it would keep extending the pause forever (code review 1).
  if (a.notified > 0) limits.recordExpired(state.storage, a.policy.limits, now);
  const moved: StoredApproval = { ...a, state: "expired", decidedAt: now };
  recordApprovalEvent(sql, state.who, moved, "expired", now, fx);
  return moved;
}

/** Inside a transaction: expires every due pending approval; returns how many. */
export function expireDueInTx(state: UserState, now: number, fx: Effects): number {
  const sql = state.storage.sql;
  ensureSchema(sql);
  const due = sql.exec<SqlRow>("SELECT * FROM approval WHERE state = 'pending' AND expiresAt <= ? ORDER BY expiresAt, approvalId", now).toArray();
  let n = 0;
  for (const r of due) {
    const a = readable(r);
    if (a === null) {
      // a due row it cannot read is expired by id rather than stopping the sweep, which would leave every other
      // due row pending and make each later create fail (SEC-PP finding 1)
      if (endUnreadableInTx(state, r, "expired", now, fx)) n++;
    } else if (expireIfDueInTx(state, a, now, fx).state === "expired") {
      n++;
    }
  }
  return n;
}

/** `r` read by `fromSql`, or null when it cannot be read (a damaged row). */
function readable(r: SqlRow): StoredApproval | null {
  try {
    return fromSql(r);
  } catch {
    return null;
  }
}

/**
 * Inside a transaction: moves the pending row `r`, which `fromSql` cannot
 * read, to `to` by id, and records the event from its plain columns only,
 * with `detail` (default `unreadable`). It does not count towards the
 * expired streak: its policy cannot be read. Returns whether it moved.
 */
function endUnreadableInTx(state: UserState, r: SqlRow, to: "expired" | "failed", now: number, fx: Effects, detail = "unreadable"): boolean {
  const sql = state.storage.sql;
  if (!transition(sql, r.approvalId, to, now)) return false;
  const bare = {
    approvalId: r.approvalId,
    approvalRef: r.approvalRef,
    deployment: r.deployment,
    provider: r.provider,
    capability: r.capability,
    targetKey: r.targetKey,
    sessionRef: r.sessionRef,
    tier: r.tier,
    policyVersion: r.policyVersion,
  } as StoredApproval;
  recordApprovalEvent(sql, state.who, bare, to, now, fx, { detail });
  return true;
}

/** Expires every due pending approval (the alarm); returns how many. */
export function expireDue(state: UserState, deps: ServiceDeps = {}): number {
  const fx = effects();
  const n = state.storage.transactionSync(() => expireDueInTx(state, state.now(), fx));
  publish(state, fx, deps);
  return n;
}

/** Reads one row by `find` in a transaction that expires it when due. */
function readExpiring(state: UserState, find: (sql: SqlStorage) => StoredApproval | null, deps: ServiceDeps): StoredApproval | null {
  const fx = effects();
  const now = state.now();
  const rec = state.storage.transactionSync(() => {
    const a = find(state.storage.sql);
    return a === null ? null : expireIfDueInTx(state, a, now, fx);
  });
  publish(state, fx, deps);
  return rec;
}

function byCaller(sql: SqlStorage, b: CallerBinding & { approvalId: string }): StoredApproval | null {
  ensureSchema(sql);
  if (!isId(b?.approvalId)) return null;
  for (const v of [b.deployment, b.principal, b.sessionRef]) if (typeof v !== "string" || v.length === 0) return null;
  const r = sql
    .exec<SqlRow>(
      "SELECT * FROM approval WHERE approvalId = ? AND deployment = ? AND principal = ? AND sessionRef = ?",
      b.approvalId,
      b.deployment,
      b.principal,
      b.sessionRef,
    )
    .toArray()[0];
  return r === undefined ? null : fromSql(r);
}

// ---------------------------------------------------------------------------
// Reads

/** The owner's view of one of their approvals (site), expiring it when due; null when unknown. */
export function getForOwner(state: UserState, approvalId: string, deps: ServiceDeps = {}): StoredApproval | null {
  return readExpiring(state, (sql) => rowById(sql, approvalId), deps);
}

/** A caller's read: null unless the approval belongs to this deployment, principal and session (G6). */
export function getForCaller(state: UserState, b: CallerBinding & { approvalId: string }, deps: ServiceDeps = {}): StoredApproval | null {
  return readExpiring(state, (sql) => byCaller(sql, b), deps);
}

/** Open approvals of the owner, oldest first (due ones are expired first). */
export function listPending(state: UserState, deps: ServiceDeps = {}): StoredApproval[] {
  const fx = effects();
  const now = state.now();
  const rows = state.storage.transactionSync(() => {
    expireDueInTx(state, now, fx);
    return state.storage.sql
      .exec<SqlRow>("SELECT * FROM approval WHERE state = 'pending' ORDER BY createdAt, approvalId")
      .toArray()
      .map(fromSql);
  });
  publish(state, fx, deps);
  return rows;
}

const MAX_WAIT_ROUNDS = 8;

/**
 * `getApproval` (§4.2): the caller's approval state, long-polling up to
 * `waitMs` (≤ 25 s) while it is pending. Every answer comes from a fresh
 * read with the expiry check; the wait only decides when to read.
 */
export async function getApproval(
  state: UserState,
  a: CallerBinding & { approvalId: string; waitMs?: number },
  deps: ServiceDeps = {},
): Promise<GetApprovalResult> {
  let rec = getForCaller(state, a, deps);
  if (rec === null) return { status: "not_found" };
  const deadline = state.now() + clampWait(a.waitMs);
  for (let round = 0; rec.state === "pending" && round < MAX_WAIT_ROUNDS; round++) {
    const left = deadline - state.now();
    if (left <= 0) break;
    const end = await waitForChange(state, rec.approvalId, left, rec.expiresAt);
    rec = getForCaller(state, a, deps);
    if (rec === null) return { status: "not_found" };
    if (end === "timeout") break;
  }
  return { status: rec.state, expiresAt: new Date(rec.expiresAt).toISOString() };
}

/** Open approvals and the earliest expiry among them (for the limits check). */
export function openStats(sql: SqlStorage, now: number): { count: number; nextExpiresAt: number | null } {
  ensureSchema(sql);
  const r = sql
    .exec<{ n: number; m: number | null }>("SELECT COUNT(*) AS n, MIN(expiresAt) AS m FROM approval WHERE state = 'pending' AND expiresAt > ?", now)
    .one();
  return { count: r.n, nextExpiresAt: r.m };
}

/** The open (pending, unexpired) approval with this stored idempotency key, if any. */
export function findOpenByIdempotency(sql: SqlStorage, key: string, now: number): StoredApproval | null {
  ensureSchema(sql);
  const r = sql
    .exec<SqlRow>(
      "SELECT * FROM approval WHERE idempotencyKey = ? AND state = 'pending' AND expiresAt > ? ORDER BY createdAt LIMIT 1",
      key,
      now,
    )
    .toArray()[0];
  return r === undefined ? null : fromSql(r);
}

// ---------------------------------------------------------------------------
// Caller and owner transitions

/** `cancelApproval` (§4.2): the creator session only, pending only; answers the state after the call. */
export function cancel(
  state: UserState,
  b: CallerBinding & { approvalId: string },
  deps: ServiceDeps = {},
): { status: ApprovalState | "not_found" } {
  const fx = effects();
  const now = state.now();
  const status = state.storage.transactionSync((): ApprovalState | "not_found" => {
    const sql = state.storage.sql;
    const found = byCaller(sql, b);
    if (found === null) return "not_found";
    const a = expireIfDueInTx(state, found, now, fx);
    if (a.state !== "pending") return a.state;
    if (!transition(sql, a.approvalId, "cancelled", now)) return rowById(sql, a.approvalId)?.state ?? "not_found";
    recordApprovalEvent(sql, state.who, { ...a, state: "cancelled", decidedAt: now }, "cancelled", now, fx);
    return "cancelled";
  });
  publish(state, fx, deps);
  return { status };
}

const FAIL_REASON = /^[a-z][a-z0-9_-]{0,63}$/;

/**
 * Fails every pending approval (deprovision, policy removed, provider
 * unregistered, §5.2); a due one is expired instead. Returns how many failed.
 */
export function failAll(state: UserState, reason: string, deps: ServiceDeps = {}): number {
  if (typeof reason !== "string" || !FAIL_REASON.test(reason)) throw refusal("invalid_request");
  const fx = effects();
  const now = state.now();
  const n = state.storage.transactionSync(() => {
    const sql = state.storage.sql;
    ensureSchema(sql);
    expireDueInTx(state, now, fx);
    const open = sql.exec<SqlRow>("SELECT * FROM approval WHERE state = 'pending' ORDER BY createdAt").toArray();
    let failed = 0;
    for (const r of open) {
      const a = readable(r);
      if (a === null) {
        // one row it cannot read does not stop the others failing (SEC-PP finding 1)
        if (endUnreadableInTx(state, r, "failed", now, fx, reason)) failed++;
        continue;
      }
      if (!transition(sql, a.approvalId, "failed", now)) continue;
      recordApprovalEvent(sql, state.who, { ...a, state: "failed", decidedAt: now }, "failed", now, fx, { detail: reason });
      failed++;
    }
    return failed;
  });
  publish(state, fx, deps);
  return n;
}

// ---------------------------------------------------------------------------
// Alarm support

/**
 * The next time approvals need the alarm: the earliest pending expiry, the
 * earliest git signing message's purge time (SR-D35), or the earliest
 * terminal row's tidy time under `retentionMs`. With the
 * retention unknown (`null`, a config failure) only pending expiries count,
 * so an untidyable row never pulls the alarm forward.
 */
export function nextDeadline(sql: SqlStorage, retentionMs: number | null): number | null {
  ensureSchema(sql);
  const r = sql
    .exec<{ p: number | null; t: number | null; m: number | null }>(
      `SELECT (SELECT MIN(expiresAt) FROM approval WHERE state = 'pending') AS p,
              (SELECT MIN(decidedAt) FROM approval WHERE state <> 'pending') AS t,
              (SELECT MIN(decidedAt) FROM approval WHERE state <> 'pending' AND signMessage IS NOT NULL) AS m`,
    )
    .one();
  const tidyAt = r.t !== null && validRetention(retentionMs) ? r.t + retentionMs : null;
  // a git signing message's purge (SR-D35), with or without a valid row retention
  const purgeAt = r.m !== null ? r.m + SIGN_MESSAGE_RETENTION_MS : null;
  const xs = [r.p, tidyAt, purgeAt].filter((x): x is number => x !== null);
  return xs.length === 0 ? null : Math.min(...xs);
}

function validRetention(ms: unknown): ms is number {
  return Number.isSafeInteger(ms) && (ms as number) > 0;
}

/** The shortest retention `tidy` accepts: the longest reusable grant plus one day (defence in depth; the parser enforces it too). */
const MIN_TIDY_RETENTION_MS = MAX_REUSE_SECONDS * 1000 + 86_400_000;

/** How long a git signing approval's message is kept after the approval ended (SR-D35: as reviewed content, spec §5.7). */
export const SIGN_MESSAGE_RETENTION_MS = 30 * 86_400_000;

/**
 * Nulls the message columns of every approval that ended at least
 * `SIGN_MESSAGE_RETENTION_MS` ago (SR-D35); the row, its facts and its
 * digests stay. The page then shows no message block.
 */
export function purgeSignMessages(sql: SqlStorage, now: number): void {
  ensureSchema(sql);
  sql.exec(
    `UPDATE approval SET signMessage = NULL, signMessageLength = NULL, signMessageEncoding = NULL
      WHERE signMessage IS NOT NULL AND state <> 'pending' AND decidedAt IS NOT NULL AND decidedAt + ? <= ?`,
    SIGN_MESSAGE_RETENTION_MS,
    now,
  );
}

/**
 * Deletes terminal rows `retentionMs` after their transition, release
 * columns and all, with their review rows and stored review contents
 * (SR-D52); returns their ids. Run it in one transaction. First it nulls
 * the git signing messages that are due (`purgeSignMessages`). A retention that is not a whole number of milliseconds at least
 * `MIN_TIDY_RETENTION_MS` deletes nothing and throws `registry_mismatch` (a
 * config failure), so no approval row is removed while a grant it issued can
 * still be redeemed; inside a transaction that throw also rolls back the
 * message purge, which is why the alarm runs `purgeSignMessages` as its own
 * step before this one.
 */
export function tidy(sql: SqlStorage, now: number, retentionMs: number): string[] {
  ensureSchema(sql);
  // first: a git signing message is request content, kept 30 days after its approval ended (SR-D35); a caller with no
  // transaction keeps this purge even when the retention below is refused
  purgeSignMessages(sql, now);
  if (!validRetention(retentionMs) || retentionMs < MIN_TIDY_RETENTION_MS) throw refusal("registry_mismatch");
  const ids = sql
    .exec<{ approvalId: string }>(
      "DELETE FROM approval WHERE state <> 'pending' AND decidedAt IS NOT NULL AND decidedAt + ? <= ? RETURNING approvalId",
      retentionMs,
      now,
    )
    .toArray()
    .map((r) => r.approvalId);
  // a review row and its stored contents go with their approval (SR-D52); the caller's transaction covers both
  deleteReviewsInTx(sql, ids);
  return ids;
}

// ---------------------------------------------------------------------------
// Views and canonical digests (Q10)

/**
 * The owner's view: the record without the stored idempotency key, policy
 * snapshot and release columns. `onceGrantSeconds` is the life a `once`
 * grant from it gets (`onceLifeMsOf`, as the decide transition mints it),
 * so a legacy release approval whose window is under 300 s shows that
 * window. A release approval's view carries `release`: its window and its
 * plain vault entry (null on an approval stored without one), for the page.
 * A site release set's view also carries `siteRelease` (RS29): the site,
 * every stored entry and the window; its `release` part names no single
 * entry (ref and version null).
 */
export function toView(a: StoredApproval): ApprovalView {
  const { idempotencyKey: _k, policy, release, releaseEntry, siteEntries, signRequest, ...view } = a;
  const out: ApprovalView = { ...view, onceGrantSeconds: onceLifeMsOf(policy.onceGrantSeconds, release?.windowMs) / 1000 };
  if (signRequest !== undefined) out.sign = structuredClone(signRequest);
  if (release !== undefined) {
    out.release = { ref: releaseEntry?.ref ?? null, version: releaseEntry?.version ?? null, windowSeconds: release.windowMs / 1000 };
    if (siteEntries !== undefined) out.siteRelease = { site: a.targetValue, entries: siteEntries.map((e) => ({ ...e })), windowSeconds: release.windowMs / 1000 };
  }
  return out;
}

/** Q10: hex(SHA-256(LP("papers-please-idem-v1") ‖ LP(deployment) ‖ LP(principal) ‖ LP(requestDigest) ‖ LP(displayDigest) ‖ LP(sessionRef))). */
export function idempotencyKeyOf(p: {
  deployment: string;
  principal: string;
  requestDigest: string;
  displayDigest: string;
  sessionRef: string;
}): Promise<string> {
  return sha256Hex(lp(IDEMPOTENCY_DOMAIN), lp(p.deployment), lp(p.principal), lp(p.requestDigest), lp(p.displayDigest), lp(p.sessionRef));
}

/**
 * Q10's `displaySnapshotDigest`: SHA-256 over LP("papers-please-snapshot-v1")
 * ‖ LP(displayDigest) ‖ LP(tenant) ‖ LP(deployment) ‖ LP(provider) ‖
 * LP(capability) ‖ LP(targetKind) ‖ LP(targetValue) ‖ LP(sessionRef) ‖
 * OPT(clientLabel) ‖ OPT(reason) ‖ LP(tier) ‖ LP(grantSpecJson) ‖
 * LP(createdAt) ‖ LP(expiresAt). `tier`, `createdAt` and `expiresAt` (ms) are
 * decimal strings; `grantSpecJson` is the canonical JSON of the stored
 * `GrantSpec` (`{"mode":"once"}` or `{"mode":"reusable","reuseSeconds":n}`).
 */
export function displaySnapshotDigestOf(p: {
  displayDigest: string;
  tenant: string;
  deployment: string;
  provider: string;
  capability: string;
  targetKind: string;
  targetValue: string;
  sessionRef: string;
  clientLabel: string | null;
  reason: string | null;
  tier: number;
  grantSpec: GrantSpec;
  createdAt: number;
  expiresAt: number;
}): Promise<string> {
  return sha256Hex(
    lp(SNAPSHOT_DOMAIN),
    lp(p.displayDigest),
    lp(p.tenant),
    lp(p.deployment),
    lp(p.provider),
    lp(p.capability),
    lp(p.targetKind),
    lp(p.targetValue),
    lp(p.sessionRef),
    opt(p.clientLabel ?? undefined),
    opt(p.reason ?? undefined),
    lp(String(p.tier)),
    lp(canonicalJson(p.grantSpec)),
    lp(String(p.createdAt)),
    lp(String(p.expiresAt)),
  );
}

// ---------------------------------------------------------------------------
// The D35 device columns (D35, D47, D64)

/** The D35 columns of a device approval, as read back. */
export interface DeviceColumns {
  deviceId: string;
  /** In name byte order, each `{ name, ref, version?, field }` (D8). */
  entries: DeviceReleaseEntry[];
  recipientKey: string;
  contextState: ContextState;
  /** D65; a device row without it is damaged. */
  scriptState: ScriptState;
  /** NM4: `"off"` only when the validated binding asked for unmasked output; stored `'off'` or NULL (every older row: masked). */
  masking: "on" | "off";
}

interface DeviceColumnRow extends Record<string, SqlStorageValue> {
  deployment: string;
  deviceId: string | null;
  deviceEntries: string | null;
  recipientKey: string | null;
  contextState: string | null;
  scriptState: string | null;
  signRequest: string | null;
  masking: string | null;
}

const DEVICE_COLUMNS_SQL = "SELECT deployment, deviceId, deviceEntries, recipientKey, contextState, scriptState, signRequest, masking FROM approval WHERE approvalId = ?";

/** NM4: the stored masking flag, NULL as masked; any other stored value is damaged (`unavailable`). */
function maskingOfColumn(v: string | null): "on" | "off" {
  if (v === null) return "on";
  if (v === "off") return "off";
  throw refusal("unavailable");
}

/**
 * The device of a signing approval (SB16): `deviceId` set, the other four
 * D35 columns NULL, under `pp-device`. Throws `unavailable` for a signing
 * row whose device part is anything else.
 */
function signDeviceOfRow(r: DeviceColumnRow): string {
  const others = [r.deviceEntries, r.recipientKey, r.contextState, r.scriptState].some((x) => x !== null);
  if (others || r.deployment !== PP_DEPLOYMENT || typeof r.deviceId !== "string" || !isDeviceId(r.deviceId)) throw refusal("unavailable");
  return r.deviceId;
}

/**
 * The D35 columns of `approvalId` when it is a device release approval (D47:
 * `deviceId IS NOT NULL` and `deployment = "pp-device"`), else null; null
 * too for a signing approval (whose device is `signDeviceOf`'s). A row
 * with a half-set or unreadable device part, or a `deviceId` under another
 * deployment, is damaged and throws `unavailable` (fail closed).
 * Synchronous: usable inside a transaction.
 */
export function deviceColumnsOf(sql: SqlStorage, approvalId: string): DeviceColumns | null {
  ensureUserSchema(sql);
  const r = sql.exec<DeviceColumnRow>(DEVICE_COLUMNS_SQL, approvalId).toArray()[0];
  if (r === undefined) return null;
  if (r.signRequest !== null) {
    signDeviceOfRow(r);
    return null;
  }
  const set = [r.deviceId, r.deviceEntries, r.recipientKey, r.contextState, r.scriptState].filter((x) => x !== null).length;
  if (set === 0) return null;
  if (set !== 5 || r.deployment !== PP_DEPLOYMENT || typeof r.deviceId !== "string" || !isDeviceId(r.deviceId)) throw refusal("unavailable");
  if (!(CONTEXT_STATES as readonly string[]).includes(r.contextState as string)) throw refusal("unavailable");
  if (!isScriptState(r.scriptState)) throw refusal("unavailable");
  // NM4: `masking` is not one of the five: NULL is a masked device row
  const masking = maskingOfColumn(r.masking);
  let entries: unknown;
  try {
    entries = JSON.parse(r.deviceEntries as string);
  } catch {
    throw refusal("unavailable");
  }
  if (!Array.isArray(entries) || entries.length === 0) throw refusal("unavailable");
  // each entry an object with a non-empty string ref: the limits key on it (D64, review N2)
  for (const e of entries) {
    if (typeof e !== "object" || e === null || typeof (e as { ref?: unknown }).ref !== "string" || (e as { ref: string }).ref.length === 0) throw refusal("unavailable");
  }
  return { deviceId: r.deviceId as string, entries: entries as DeviceReleaseEntry[], recipientKey: r.recipientKey as string, contextState: r.contextState as ContextState, scriptState: r.scriptState, masking };
}

/**
 * The requesting device of `approvalId` when it is a signing approval
 * (SB16: `signRequest` set), else null. A signing row whose device part is
 * not exactly a valid `deviceId` under `pp-device` throws `unavailable`.
 * Synchronous: usable inside a transaction.
 */
export function signDeviceOf(sql: SqlStorage, approvalId: string): string | null {
  ensureUserSchema(sql);
  const r = sql.exec<DeviceColumnRow>(DEVICE_COLUMNS_SQL, approvalId).toArray()[0];
  if (r === undefined || r.signRequest === null) return null;
  return signDeviceOfRow(r);
}

/**
 * Whether `v` is a message `gitMessageText` can return: `text` of at most
 * `GIT_MESSAGE_MAX` UTF-16 units; `length` a non-negative integer, equal to
 * the text's when not cut, over `GIT_MESSAGE_MAX` when cut; `utf8` a
 * boolean; and `cut`, when present, agreeing with the length.
 */
function isSignMessage(v: unknown): v is StoredSignMessage {
  if (v === null || typeof v !== "object") return false;
  const { text, length, utf8, cut } = v as { text?: unknown; length?: unknown; utf8?: unknown; cut?: unknown };
  if (typeof text !== "string" || text.length > GIT_MESSAGE_MAX || typeof utf8 !== "boolean") return false;
  if (typeof length !== "number" || !Number.isSafeInteger(length) || length < 0) return false;
  const isCut = length > GIT_MESSAGE_MAX;
  if (cut !== undefined && cut !== isCut) return false;
  return isCut || length === text.length;
}

/** Whether `sign` is the stored facts of an SSHSIG over a git commit or tag (the only rows with a message). */
function hasGitDetails(sign: StoredSignRequest | undefined): boolean {
  const x = sign?.purpose === "sshsig" ? sign.sshsig : undefined;
  return x !== undefined && x.hashOnly !== true && x.git !== null;
}

/**
 * Writes the commit or tag message of a just-inserted git signing approval
 * (`signMessage`, `signMessageLength`, `signMessageEncoding`; SR-D24,
 * SR-D35). Synchronous: called inside the create transaction, after
 * `insertApproval`, so the message is there whenever the row is. Throws
 * `invalid_request` unless the row exists, its stored facts are an SSHSIG
 * with git details, its message is still NULL, and `message` is one
 * `gitMessageText` can return.
 */
export function writeSignMessage(sql: SqlStorage, approvalId: string, message: StoredSignMessage & { cut?: boolean }): void {
  if (!isSignMessage(message)) throw refusal("invalid_request");
  const rows = sql.exec<{ signRequest: string | null; signMessage: string | null }>("SELECT signRequest, signMessage FROM approval WHERE approvalId = ?", approvalId).toArray();
  if (rows.length !== 1 || rows[0]!.signRequest === null || rows[0]!.signMessage !== null) throw refusal("invalid_request");
  if (!hasGitDetails(readStoredSignRequest(rows[0]!.signRequest) ?? undefined)) throw refusal("invalid_request");
  sql.exec(
    "UPDATE approval SET signMessage = ?, signMessageLength = ?, signMessageEncoding = ? WHERE approvalId = ?",
    message.text,
    message.length,
    message.utf8 ? null : "other",
    approvalId,
  );
}

/**
 * Writes the device of a just-inserted signing approval (`deviceId` only).
 * Synchronous: called inside the create transaction, after `insertApproval`.
 */
export function writeSignDevice(sql: SqlStorage, approvalId: string, deviceId: string): void {
  if (!isDeviceId(deviceId)) throw refusal("invalid_request");
  // checked by reading, not by `rowsWritten`: that counts index writes too once the deviceId index exists
  const rows = sql.exec<{ deviceId: string | null; signRequest: string | null }>("SELECT deviceId, signRequest FROM approval WHERE approvalId = ?", approvalId).toArray();
  if (rows.length !== 1 || rows[0]!.signRequest === null || rows[0]!.deviceId !== null) throw refusal("unavailable");
  sql.exec("UPDATE approval SET deviceId = ? WHERE approvalId = ?", deviceId, approvalId);
}

/**
 * Writes the D35 columns of a just-inserted device approval. Synchronous:
 * `createApprovalFor` calls it inside the create transaction, after
 * `insertApproval` and before `storeDeviceBinding`.
 */
export function writeDeviceColumns(sql: SqlStorage, approvalId: string, cols: DeviceColumns): void {
  // NM4: `'off'` or NULL, never a default for a missing flag
  if (cols.masking !== "on" && cols.masking !== "off") throw refusal("invalid_request");
  sql.exec(
    "UPDATE approval SET deviceId = ?, deviceEntries = ?, recipientKey = ?, contextState = ?, scriptState = ?, masking = ? WHERE approvalId = ?",
    cols.deviceId,
    JSON.stringify(cols.entries),
    cols.recipientKey,
    cols.contextState,
    cols.scriptState,
    cols.masking === "off" ? "off" : null,
    approvalId,
  );
}

/** The other pending `pp-device` approvals of `deviceId`, leaving out `exceptId` (D64). Synchronous. */
export function pendingDeviceApprovalIds(sql: SqlStorage, deviceId: string, exceptId: string): string[] {
  ensureApprovalDeviceIndex(sql);
  return sql
    .exec<{ approvalId: string }>("SELECT approvalId FROM approval WHERE deviceId = ? AND deployment = 'pp-device' AND state = 'pending' AND approvalId != ?", deviceId, exceptId)
    .toArray()
    .map((r) => r.approvalId);
}
