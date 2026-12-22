// SPDX-License-Identifier: Apache-2.0
/**
 * The vault release contract (design §5.10, plan Q26). Additive to the
 * provider contract: it reuses `Caller` and `HelloResult` and changes neither.
 * Versioned like the provider contract (§4.3) with its own `VAULT_CONTRACT`.
 */
import type { Caller, HelloResult } from "./provider.js";
import type { ReleaseSetEntry } from "./pp/digest.js";
import type { SiteReleaseEntry } from "./release-set.js";
import { UNAUTHORIZED_REASONS } from "./pp/wire.js";
import type { SignPurpose, SshSignAlgorithm } from "./ssh/limits.js";

/**
 * The vault release contract version. Consumers state it in `props.contract`,
 * and so does the vault in its verifier binding. 2: `verifyForRelease` carries
 * `approverRef` (P3-14), so an approvals build that would ignore the pin
 * (contract 1) refuses a pinned vault with `contract_mismatch`. 3: the
 * approvals entrypoint also implements `GrantVerifierSignApi` (ssh-agent plan
 * SB21), so a signing vault facing an approvals build that cannot verify a
 * sign request is refused with `contract_mismatch`, never misserved.
 */
export const VAULT_CONTRACT = 3;

/**
 * The `ProviderApi.hello().features` flag that announces the approvals Worker
 * accepts `ApprovalRequest.release` (§4.3). A caller must see it before it
 * sends `release`.
 */
export const RELEASE_FEATURE = "release";

/**
 * Props on the vault Worker's binding to the approvals Worker's
 * `GrantVerifierApi`; never an argument. Cross-checked against `VERIFIERS`.
 */
export interface VerifierProps {
  contract: number;
  deployment: string;
}

/** Where an entry may be used. Matching rules: `locatorMatches` (Q33). */
export interface Locator {
  host: string;
  match: "exact" | "subdomains";
}

/** Metadata of one entry, as `ConsumerApi.listEntries` returns it. Never a value. */
export interface ConsumerEntry {
  /** Opaque to the consumer; bounded by `VAULT_LIMITS.refPattern`. */
  ref: string;
  /** Bounded by `VAULT_LIMITS.versionPattern`. */
  version?: string;
  /** For the approval page only; never shown to the model. ≤ `VAULT_LIMITS.label`. */
  label: string;
  locators: Locator[];
}

export interface ListEntriesArgs {
  caller: Caller;
  host: string;
  cursor?: string;
}

export interface ListEntriesResult {
  entries: ConsumerEntry[];
  cursor?: string;
}

export interface ReleaseArgs {
  caller: Caller;
  grantId: string;
  capability: string;
  target: { kind: "host"; value: string };
  ref: string;
  version?: string;
}

export const RELEASE_REFUSAL_CODES = Object.freeze([
  "no_grant",
  "not_found",
  "locator_mismatch",
  "entry_inactive",
  "too_short",
  "unavailable",
  /**
   * The release would take the provider session over its tenant's cap on live
   * released hosts (papers-please #70 D3, RS26). Always with
   * `retryAfterSeconds`, an integer in 1..3600 (the vault clamps it to that
   * range): when the earliest live lease ends. A consumer on an older
   * contract maps the unknown code to `unavailable`.
   */
  "too_many_live_hosts",
] as const);

export type ReleaseRefusalCode = (typeof RELEASE_REFUSAL_CODES)[number];

export interface ReleasedField {
  name: string;
  value: string;
  kind?: "cookie" | "header" | "password" | "text";
}

export type ReleaseResult =
  | {
      ok: true;
      fields: ReleasedField[];
      /** As read with the value; the consumer re-checks them with `locatorMatches`. */
      locators: Locator[];
      leaseSeconds: number;
      /** Epoch milliseconds after which the value must not be held. */
      notAfter?: number;
    }
  | { ok: false; code: Exclude<ReleaseRefusalCode, "too_many_live_hosts">; retryAfterSeconds?: number }
  /** `retryAfterSeconds` is required here: an integer in 1..3600, clamped by the vault. */
  | { ok: false; code: "too_many_live_hosts"; retryAfterSeconds: number };

/**
 * `ConsumerApi.releaseSet`'s arguments (RS25): the site and the exact entries
 * the set grant was approved for, in the request's order. Identity comes from
 * props, never from these.
 */
export interface ReleaseSetArgs {
  caller: Caller;
  grantId: string;
  capability: string;
  target: { kind: "site"; value: string };
  entries: SiteReleaseEntry[];
}

/**
 * A set release is all or nothing (RS24, RS25): either every entry's fields,
 * in the request's entry order, each with its locators for the consumer to
 * re-check against its own host, or one refusal for the whole set (the
 * `ReleaseResult` refusal shape).
 */
export type ReleaseSetResult =
  | {
      ok: true;
      entries: { host: string; ref: string; fields: ReleasedField[]; locators: Locator[] }[];
      leaseSeconds: number;
      /** Epoch milliseconds after which no value of the set may be held. */
      notAfter?: number;
    }
  | Extract<ReleaseResult, { ok: false }>;

export interface ReleaseLeaseArgs {
  caller: Caller;
  grantId: string;
}

/**
 * Vault Worker entrypoint for consumers. Identity from `ctx.props`
 * (`BindingProps`, same shape as §4.2), cross-checked against the vault
 * Worker's `CONSUMERS` var; no argument carries a tenant, deployment or
 * provider.
 */
export interface ConsumerApi {
  hello(): Promise<HelloResult>;
  /** Metadata only, from the requesting principal's own scope. Never a value. */
  listEntries(a: ListEntriesArgs): Promise<ListEntriesResult>;
  /** Release under a grant. Refused unless the approvals Worker confirms it. */
  release(a: ReleaseArgs): Promise<ReleaseResult>;
  /** Give back a dynamic vault lease early (purge, revoke, session end). Not served in phase 3 (Q39). */
  releaseLease?(a: ReleaseLeaseArgs): Promise<void>;
  /**
   * Release a site release set under one grant (papers-please #70). Served
   * when `hello().features` lists `RELEASE_SET_FEATURE`; a vault from before
   * 0.6.0 lacks it.
   */
  releaseSet?(a: ReleaseSetArgs): Promise<ReleaseSetResult>;
}

export interface VerifyForReleaseArgs {
  /** The consumer's tenant, from the consumer's props after the vault Worker's `CONSUMERS` check. */
  tenant: string;
  /** The consumer's deployment, from the consumer's props after the vault Worker's `CONSUMERS` check. */
  deployment: string;
  principal: string;
  sessionRef: string;
  grantId: string;
  capability: string;
  target: { kind: string; value: string };
  ref: string;
  version?: string;
  /**
   * The approver the consumer's `SCOPES` entry was provisioned for (P3-14,
   * plan item 106): the approvals Worker's `approverRef` of the user, 32
   * lower-case hex (`isApproverRef`). The verify is refused unless the
   * principal's linked user has exactly this ref, so a relinked principal
   * cannot release the previous user's vault.
   */
  approverRef: string;
}

/**
 * `verifySiteRelease`'s arguments: `VerifyForReleaseArgs` with the site as
 * target and the set's entries in place of one ref and version. The
 * approvals Worker recomputes the set ref from these (RS17).
 */
export interface VerifySiteReleaseArgs extends Omit<VerifyForReleaseArgs, "target" | "ref" | "version"> {
  target: { kind: "site"; value: string };
  entries: SiteReleaseEntry[];
}

/**
 * Every refusal is exactly `{ ok: false }` (G6), except the cap on live
 * released hosts (RS26): `too_many_live_hosts` with `retryAfterSeconds`, an
 * integer the vault clamps to 1..3600 before it answers the consumer. The bare refusal
 * types `code` and `retryAfterSeconds` as `never`, so a cap refusal without
 * its retry-after, or any other code, does not compile.
 */
export type VerifyForReleaseResult =
  | { ok: true; leaseSeconds: number; expiresAt: string }
  | { ok: false; code?: never; retryAfterSeconds?: never }
  | { ok: false; code: "too_many_live_hosts"; retryAfterSeconds: number };

/**
 * A `pp` device's `POST /device/v1/release` as the vault Worker received it
 * (phase 4b D3): the vault parses nothing it trusts before the approvals
 * Worker has verified the request, so it forwards the raw parts. A header the
 * request lacked is left out. Identity (the vault deployment) comes from
 * props, never from these arguments.
 */
export interface VerifyDeviceReleaseArgs {
  /** The host the request was routed on, to pick the tenant; the signature uses the tenant's configured host (D14). */
  host: string;
  method: string;
  /** The raw request target's path, as delivered. */
  rawPath: string;
  /** The raw query, `""` when the URL had none (any `?` is refused). */
  query: string;
  contentDigest?: string;
  signatureInput?: string;
  signature?: string;
  /** Base64url of the exact body bytes. */
  body: string;
  /** `CF-Connecting-IP`, or `unknown`, for the rate limit (D17). */
  clientAddress: string;
}

/** One entry the device's approval releases: the variable, the vault entry and the field (decoded). */
export type DeviceReleaseEntry = ReleaseSetEntry;

/** `verifyDeviceRelease`'s refusal codes (the vault answers them as `{ ok: false, code }`). */
export const VERIFY_DEVICE_RELEASE_CODES = Object.freeze(["no_grant", "not_found", "policy", "unavailable"] as const);
/** The HTTP statuses `verifyDeviceRelease` can ask the vault to answer with (PROTOCOL.md §13.9). */
export const VERIFY_DEVICE_RELEASE_HTTP = Object.freeze([400, 401, 403, 404, 405, 413, 429] as const);
/** The reasons of a 401. */
export const VERIFY_DEVICE_RELEASE_REASONS = UNAUTHORIZED_REASONS;

/**
 * `ok: true`: the request verified, the grant is marked released, and these
 * are the entries to fetch with the owner's `approverRef` scope. Otherwise a
 * release refusal code, or an HTTP-level refusal.
 */
export type VerifyDeviceReleaseResult =
  | {
      ok: true;
      tenant: string;
      deviceId: string;
      approvalId: string;
      requestDigest: string;
      recipientKey: string;
      approverRef: string;
      entries: DeviceReleaseEntry[];
    }
  | { ok: false; code: (typeof VERIFY_DEVICE_RELEASE_CODES)[number] }
  | {
      ok: false;
      http: (typeof VERIFY_DEVICE_RELEASE_HTTP)[number];
      reason?: (typeof VERIFY_DEVICE_RELEASE_REASONS)[number];
      retryAfterSeconds?: number;
    };

/**
 * Approvals Worker entrypoint for the vault Worker only. Identity from
 * `ctx.props` (`VerifierProps`) of the vault Worker, cross-checked against
 * the approvals Worker's `VERIFIERS` var.
 */
export interface GrantVerifierApi {
  verifyForRelease(a: VerifyForReleaseArgs): Promise<VerifyForReleaseResult>;
  /**
   * Phase 4b (D3): verifies a device's `release` request and marks its grant.
   * Required in the type (D43). An approvals build from before phase 4b
   * lacks it at run time: the RPC then throws, and the vault treats a
   * missing method, a throw or a malformed answer as `unavailable` (fail
   * closed; `VAULT_CONTRACT` stays 2, D6).
   */
  verifyDeviceRelease(a: VerifyDeviceReleaseArgs): Promise<VerifyDeviceReleaseResult>;
  /**
   * Vault-backend VB-23: the read-only pre-check of a device's `release`
   * request, with the same arguments. It runs `verifyDeviceRelease`'s steps
   * in the same order up to the owner's object (tenant by host, the shape
   * checks, the rate limit, the signature with the tenant's key lookup, the
   * device's status and the policy read) and stops there: it never addresses
   * the owner, records no nonce and marks no grant, so the same request then
   * passes `verifyDeviceRelease`. It does not look at the grant. Required in
   * the type (D43); a build without it throws at run time, and the vault
   * treats that as `unavailable` (`VAULT_CONTRACT` stays 2, D6).
   */
  checkDeviceRequest(a: VerifyDeviceReleaseArgs): Promise<CheckDeviceRequestResult>;
  /**
   * Approval redesign (§2.1 #2): after a successful device release, the vault
   * reports the vault entry title of each released entry, so the approval page
   * can name the entry on later approvals for the same ref. Display-only:
   * nothing that decides or verifies reads a label. Sent only after the 200
   * answer is built, never on a refusal, and never awaited by the device.
   * Required in the type (D43); a build without it throws at run time, and
   * the vault ignores that (`VAULT_CONTRACT` stays 2, D6).
   */
  noteEntryLabels(a: NoteEntryLabelsArgs): Promise<NoteEntryLabelsResult>;
  /**
   * Papers-please #70: verifies a site release set against its grant and
   * marks the grant released, subject to the live-hosts cap, as
   * `verifyForRelease` does for one host. Required in the type (D43); an
   * approvals build without it throws at run time, and the vault treats that
   * as `unavailable` (`VAULT_CONTRACT` stays 2).
   */
  verifySiteRelease(a: VerifySiteReleaseArgs): Promise<VerifyForReleaseResult>;
}

/** `verifyDeviceSign`'s refusal codes (the vault answers them as `{ ok: false, code }`). */
export const VERIFY_DEVICE_SIGN_CODES = Object.freeze(["no_grant", "not_found", "policy", "unavailable", "algorithm_not_allowed", "bad_data"] as const);

/**
 * `ok: true`: the sign request verified (device request, strict body, digest,
 * the contract's checks against the approval's facts), and its `once` grant
 * is consumed. The vault re-runs `checkSignRequest` on the body and requires
 * these fields to equal its own reading before it reads the key (SB23).
 * Otherwise a sign refusal code, or the same HTTP-level refusals as
 * `verifyDeviceRelease`.
 */
export type VerifyDeviceSignResult =
  | {
      ok: true;
      tenant: string;
      deviceId: string;
      approvalId: string;
      requestDigest: string;
      approverRef: string;
      entryRef: string;
      entryVersion?: string;
      /** Base64url of the key blob the approval is for. */
      publicKey: string;
      algorithm: SshSignAlgorithm;
      purpose: SignPurpose;
    }
  | { ok: false; code: (typeof VERIFY_DEVICE_SIGN_CODES)[number] }
  | Extract<Extract<VerifyDeviceReleaseResult, { ok: false }>, { http: number }>;

/**
 * The approvals Worker's sign verifier (D14, plan SB21, SB22), served by the
 * same entrypoint as `GrantVerifierApi`; the vault's `VERIFIER` binding is
 * typed `GrantVerifierApi & GrantVerifierSignApi`. Kept apart so an
 * approvals build implementing `GrantVerifierApi` alone still compiles.
 * `verifyDeviceSign` takes the raw `POST /device/v1/sign` request as
 * `verifyDeviceRelease` does its own, accepts only a `pp:ssh-sign` /
 * `ssh-sign` approval, and consumes its grant; `verifyDeviceRelease` refuses
 * such an approval (`no_grant`). An approvals build without it throws at run
 * time; the vault treats that as `unavailable`, and `VAULT_CONTRACT` 3 makes
 * an older build refuse the vault's binding first.
 */
export interface GrantVerifierSignApi {
  verifyDeviceSign(a: VerifyDeviceReleaseArgs): Promise<VerifyDeviceSignResult>;
  /**
   * SSH key title (plan 2026-12-18 §2.1): after a 200 sign answer, the vault
   * reports the title of the vault item that just signed (its own Connect
   * read, cleaned), so the approval page can name the key on later approvals
   * for the same (entry, key fingerprint). The approvals Worker takes the
   * entry and fingerprint from the stored approval, never from these
   * arguments, and accepts it only for a signing approval whose grant this
   * verifier consumed. Display-only: nothing that decides or verifies reads
   * it. Sent only after a 200 sign, never on a refusal, and never awaited.
   * Required in the type (D43); an approvals build without it throws at run
   * time, and the vault ignores that (`VAULT_CONTRACT` stays 3, D6).
   */
  noteSignKeyLabel(a: NoteSignKeyLabelArgs): Promise<NoteSignKeyLabelResult>;
}

/**
 * `noteSignKeyLabel`'s arguments: the signed approval (from
 * `verifyDeviceSign`'s answer) and the cleaned title of the item that signed
 * (1..`VAULT_LIMITS.label`). No ref and no fingerprint: the approvals Worker
 * reads both from the approval. Identity (the vault deployment) comes from
 * props, never from these.
 */
export interface NoteSignKeyLabelArgs {
  tenant: string;
  deviceId: string;
  approvalId: string;
  label: string;
}

/** Accepted (stored) or not; no detail either way. */
export type NoteSignKeyLabelResult = { ok: true } | { ok: false };

/**
 * `noteEntryLabels`'s arguments: the released approval (from
 * `verifyDeviceRelease`'s answer) and one cleaned label per distinct ref.
 * Identity (the vault deployment) comes from props, never from these.
 */
export interface NoteEntryLabelsArgs {
  tenant: string;
  deviceId: string;
  approvalId: string;
  labels: { ref: string; label: string }[];
}

/** Accepted (all labels stored) or not; no detail either way. */
export type NoteEntryLabelsResult = { ok: true } | { ok: false };

/**
 * `checkDeviceRequest`'s answer: `{ ok: true }` and nothing else on a pass,
 * otherwise exactly the refusal `verifyDeviceRelease` gives for the same step.
 */
export type CheckDeviceRequestResult = { ok: true } | Extract<VerifyDeviceReleaseResult, { ok: false }>;

/** Pattern text only: a RegExp object would be shared mutable state (`compile`). */
const REF_PATTERN = "^(?!\\.+$)[A-Za-z0-9._:-]{1,128}$";
const VERSION_PATTERN = "^(?!\\.+$)[A-Za-z0-9._-]{1,64}$";
const APPROVER_REF_PATTERN = "^[0-9a-f]{32}$";

/**
 * Field bounds of the vault release contract (Q26). Separate from `LIMITS`,
 * which is frozen. Lengths are in UTF-16 code units unless stated otherwise.
 * Every value is a number or a string; check `ref` and `version` with
 * `isReleaseRef` and `isReleaseVersion`.
 */
export const VAULT_LIMITS = Object.freeze({
  ref: 128,
  /** `ref` is 1..128 of `[A-Za-z0-9._:-]` and not dots only (`.`, `..`, …). */
  refPattern: REF_PATTERN,
  version: 64,
  /** `version` is 1..64 of `[A-Za-z0-9._-]` and not dots only. */
  versionPattern: VERSION_PATTERN,
  label: 200,
  host: 253,
  locatorsPerEntry: 16,
  entriesPerPage: 200,
  cursor: 512,
  fieldsPerRelease: 16,
  fieldName: 128,
  /** Every released value is at least this long, so it can be scrubbed. */
  minValueLength: 8,
  /** Bytes of UTF-8 per released value. */
  maxValueBytes: 16384,
  /** `approverRef` (P3-14) is exactly 32 lower-case hex characters. */
  approverRefPattern: APPROVER_REF_PATTERN,
} as const);

export type VaultLimits = typeof VAULT_LIMITS;

const REF = new RegExp(REF_PATTERN);
const VERSION = new RegExp(VERSION_PATTERN);
const APPROVER_REF = new RegExp(APPROVER_REF_PATTERN);

/** Whether `s` is a valid `ref` (`VAULT_LIMITS.refPattern`). */
export const isReleaseRef: (s: string) => boolean = Object.freeze(function isReleaseRef(s: string): boolean {
  return typeof s === "string" && REF.test(s);
});

/** Whether `s` is a valid `version` (`VAULT_LIMITS.versionPattern`). */
export const isReleaseVersion: (s: string) => boolean = Object.freeze(function isReleaseVersion(s: string): boolean {
  return typeof s === "string" && VERSION.test(s);
});

/** Whether `s` is a valid `approverRef` (`VAULT_LIMITS.approverRefPattern`, P3-14). */
export const isApproverRef: (s: string) => boolean = Object.freeze(function isApproverRef(s: string): boolean {
  return typeof s === "string" && APPROVER_REF.test(s);
});
