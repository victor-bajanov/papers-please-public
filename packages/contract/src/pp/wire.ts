// SPDX-License-Identifier: Apache-2.0
/**
 * The `pp` DeviceApi wire contract (clients/pp/PROTOCOL.md §3, §12, §13;
 * plan D9, D15; ssh-agent plan SB7, SB8): the nine exact targets, the members of each request body,
 * the response shapes, the refusal and HTTP error codes, the id grammars, and
 * how a device request maps onto an approval. Vectors: wire/*.json.
 *
 * Grammars are pattern text plus frozen predicates, never exported RegExp
 * objects (shared mutable state, `compile`).
 */
import type { ApprovalState } from "../provider.js";
import type { Assurance, Platform } from "./binding.js";
import type { SignRequest } from "../ssh/sign-request.js";

/**
 * The DeviceApi contract version `hello` announces as `contract` (revision 2: the binding's
 * `masking` member, plan NM12; revision 3: the binding's `intent` and the `approvals` body's
 * `review` member, script-review plan SR-D3).
 */
export const DEVICE_CONTRACT = 3;
/** The oldest contract this server still serves, `hello`'s `minContract`: a revision 1 client keeps working. */
export const MIN_DEVICE_CONTRACT = 1;
/** The `hello` feature `pp` requires. */
export const PP_FEATURE = "pp-v1";

/** The nine raw request targets, compared byte for byte (no normalisation, no percent-decoding). The last two sign (SB7). */
export const DEVICE_TARGETS = Object.freeze([
  "/device/v1/hello",
  "/device/v1/enrol",
  "/device/v1/enrol/status",
  "/device/v1/approvals",
  "/device/v1/approvals/get",
  "/device/v1/approvals/cancel",
  "/device/v1/release",
  "/device/v1/approvals/sign",
  "/device/v1/sign",
] as const);
export type DeviceTarget = (typeof DEVICE_TARGETS)[number];

/** Whether `path` is exactly one of `DEVICE_TARGETS`. */
export function isDeviceTarget(path: string): path is DeviceTarget {
  return typeof path === "string" && (DEVICE_TARGETS as readonly string[]).includes(path);
}

/** The required members of each request body, all of them; with `DEVICE_OPTIONAL_MEMBERS`, any other member is `invalid_request`. */
export const DEVICE_REQUEST_MEMBERS = Object.freeze({
  "/device/v1/hello": Object.freeze([] as const),
  "/device/v1/enrol": Object.freeze(["publicKey", "name", "assurance", "platform"] as const),
  "/device/v1/enrol/status": Object.freeze([] as const),
  "/device/v1/approvals": Object.freeze(["binding", "requestDigest"] as const),
  "/device/v1/approvals/get": Object.freeze(["approvalId", "waitMs"] as const),
  "/device/v1/approvals/cancel": Object.freeze(["approvalId"] as const),
  "/device/v1/release": Object.freeze(["approvalId", "requestDigest", "recipientKey"] as const),
  "/device/v1/approvals/sign": Object.freeze(["sign", "requestDigest"] as const),
  "/device/v1/sign": Object.freeze(["approvalId", "requestDigest", "sign"] as const),
} satisfies Record<DeviceTarget, readonly string[]>);

/**
 * Revision 3 (SR-D3): members a body may also carry. `approvals`' `review` is present exactly when
 * `binding.intent` is (both absent: a revision 1/2 body, served as before); that pairing is the
 * handler's rule. Any member in neither list is `invalid_request`.
 */
export const DEVICE_OPTIONAL_MEMBERS = Object.freeze({
  "/device/v1/hello": Object.freeze([] as const),
  "/device/v1/enrol": Object.freeze([] as const),
  "/device/v1/enrol/status": Object.freeze([] as const),
  "/device/v1/approvals": Object.freeze(["review"] as const),
  "/device/v1/approvals/get": Object.freeze([] as const),
  "/device/v1/approvals/cancel": Object.freeze([] as const),
  "/device/v1/release": Object.freeze([] as const),
  "/device/v1/approvals/sign": Object.freeze([] as const),
  "/device/v1/sign": Object.freeze([] as const),
} satisfies Record<DeviceTarget, readonly string[]>);

/** Request bodies at most this many bytes; the server stops reading at one more. */
export const REQUEST_MAX = 65536;
/**
 * The two sign targets' bodies at most this many bytes (1.75 MiB, plan SB8):
 * a 1 MiB message, 64 KiB of data and 8 binds at their caps fit with margin.
 */
export const SIGN_REQUEST_MAX = 1_835_008;
/**
 * `/device/v1/approvals` bodies at most this many bytes (SR-D5, the sign cap): 1 MiB of script text
 * as base64url, the review records and the binding fit. Every other target keeps its cap.
 */
export const APPROVALS_REQUEST_MAX = 1_835_008;
/** `approvals/get`'s `waitMs` is 0 to this. */
export const WAIT_MS_MAX = 25000;

/** Plan D9: how a device request maps onto the approval model. */
export const PP_DEPLOYMENT = "pp-device";
export const PP_PROVIDER = "pp";
export const PP_CAPABILITY = "pp:run";
export const PP_TARGET_KIND = "device";
/** Signing approvals (D14, SB16): their own capability and target kind, so a sign grant is never a release grant. */
export const PP_SIGN_CAPABILITY = "pp:ssh-sign";
export const SSH_SIGN_TARGET_KIND = "ssh-sign";

/** 16 random bytes as unpadded base64url, as the approvals service issues them. */
export const APPROVAL_ID_PATTERN = "^[A-Za-z0-9_-]{21}[AQgw]$";
/** Design §3.3: 8 characters of the unambiguous alphabet. */
export const USER_CODE_PATTERN = "^[ABCDEFGHJKMNPQRSTVWXYZ23456789]{8}$";

const APPROVAL_ID = new RegExp(APPROVAL_ID_PATTERN);
const USER_CODE = new RegExp(USER_CODE_PATTERN);

/** Whether `s` is an approvalId (`APPROVAL_ID_PATTERN`). */
export const isApprovalId: (s: string) => boolean = Object.freeze(function isApprovalId(s: string): boolean {
  return typeof s === "string" && APPROVAL_ID.test(s);
});

/** Whether `s` is a user code (`USER_CODE_PATTERN`). */
export const isUserCode: (s: string) => boolean = Object.freeze(function isUserCode(s: string): boolean {
  return typeof s === "string" && USER_CODE.test(s);
});

/** Design §4.2's approval states, as `approvals/get` and `approvals/cancel` report them. */
export const DEVICE_APPROVAL_STATES = Object.freeze(["pending", "approved", "denied", "expired", "failed", "cancelled"] as const satisfies readonly ApprovalState[]);

export const ENROL_REFUSAL_CODES = Object.freeze(["invalid_request", "policy"] as const);
export type EnrolRefusalCode = (typeof ENROL_REFUSAL_CODES)[number];

export const APPROVALS_REFUSAL_CODES = Object.freeze(["invalid_request", "policy", "digest_mismatch"] as const);
export type ApprovalsRefusalCode = (typeof APPROVALS_REFUSAL_CODES)[number];

/** `approvals/sign`'s refusals (PROTOCOL.md §13.10). */
export const SIGN_APPROVALS_REFUSAL_CODES = Object.freeze(["invalid_request", "policy", "digest_mismatch", "bad_data", "algorithm_not_allowed"] as const);
export type SignApprovalsRefusalCode = (typeof SIGN_APPROVALS_REFUSAL_CODES)[number];

/** `release`'s `{ ok: false, code }` (PROTOCOL.md §13.8). */
export const DEVICE_RELEASE_CODES = Object.freeze(["no_grant", "not_found", "entry_inactive", "too_short", "unavailable", "policy"] as const);
export type DeviceReleaseCode = (typeof DEVICE_RELEASE_CODES)[number];

/** `sign`'s `{ ok: false, code }` (PROTOCOL.md §13.11): the release codes and the four of signing. */
export const DEVICE_SIGN_CODES = Object.freeze([...DEVICE_RELEASE_CODES, "algorithm_not_allowed", "key_mismatch", "bad_data", "not_signing_key"] as const);
export type DeviceSignCode = (typeof DEVICE_SIGN_CODES)[number];

/** HTTP-level errors (PROTOCOL.md §13.9): the body's `error` and its status (`unavailable`: any 5xx, 503 when sent). */
export const DEVICE_HTTP_ERRORS = Object.freeze({
  invalid_request: 400,
  unauthorized: 401,
  revoked: 403,
  not_found: 404,
  method_not_allowed: 405,
  too_large: 413,
  rate_limited: 429,
  unavailable: 503,
} as const);
export type DeviceHttpError = keyof typeof DEVICE_HTTP_ERRORS;

/** The `reason` of a 401 (PROTOCOL.md §13.9). */
export const UNAUTHORIZED_REASONS = Object.freeze(["unknown_device", "stale", "invalid_signature"] as const);
export type UnauthorizedReason = (typeof UNAUTHORIZED_REASONS)[number];

export type DeviceHttpErrorBody =
  | { error: "unauthorized"; reason: UnauthorizedReason }
  | { error: "rate_limited" | "unavailable"; retryAfterSeconds?: number }
  | { error: "invalid_request" | "revoked" | "not_found" | "method_not_allowed" | "too_large" };

// ---------------------------------------------------------------- requests and responses (200 bodies)

export type HelloRequest = Record<string, never>;
export interface HelloResponse {
  contract: number;
  minContract: number;
  features: string[];
}

export interface EnrolRequest {
  /** Base64url of the 65-byte uncompressed P-256 point. */
  publicKey: string;
  name: string;
  assurance: Assurance;
  platform: Platform;
}
export type EnrolResponse =
  | { status: "pending"; userCode: string; expiresAt: string; pollAfterSeconds: number }
  | { status: "rate_limited"; retryAfterSeconds: number }
  | { status: "refused"; code: EnrolRefusalCode };

export type EnrolStatusRequest = Record<string, never>;
export type EnrolStatusResponse =
  | { status: "pending" }
  | { status: "enrolled"; serverKey: string; serverKeyId: string }
  | { status: "expired" };

export interface ApprovalsRequest {
  /** Checked with `validateBinding`. */
  binding: unknown;
  requestDigest: string;
  /** Revision 3: present exactly when `binding.intent` is; read with `validateReviewMember`, then `checkReviewAgainstBinding`. */
  review?: unknown;
}
export type ApprovalsResponse =
  | { status: "pending"; approvalId: string; action: string; expiresAt: string; tier: number; url: string; notified: number }
  | { status: "not_enrolled"; enrolUrl: string }
  | { status: "cooling_down" | "rate_limited" | "session_locked"; retryAfterSeconds: number }
  | { status: "refused"; code: ApprovalsRefusalCode };

export interface ApprovalsGetRequest {
  approvalId: string;
  /** 0 to `WAIT_MS_MAX`. */
  waitMs: number;
}
export interface ApprovalsGetResponse {
  status: ApprovalState | "not_found";
  expiresAt?: string;
  retryAfterSeconds?: number;
}

export interface ApprovalsCancelRequest {
  approvalId: string;
}
export interface ApprovalsCancelResponse {
  status: ApprovalState | "not_found";
}

export interface ReleaseRequest {
  approvalId: string;
  requestDigest: string;
  /** Base64url of this run's 65-byte HPKE recipient point. */
  recipientKey: string;
}
export interface ReleasedValue {
  name: string;
  /** Base64url of the 65-byte HPKE encapsulated key. */
  enc: string;
  /** Base64url of the AES-128-GCM ciphertext. */
  ct: string;
}
export type ReleaseResponse =
  | { ok: true; leaseSeconds: number; values: ReleasedValue[]; serverSignature: string }
  | { ok: false; code: DeviceReleaseCode; retryAfterSeconds?: number };

/** `approvals/sign` (PROTOCOL.md §13.10): `sign` is read with `readSignRequest`. */
export interface SignApprovalsRequest {
  sign: unknown;
  requestDigest: string;
}
/** As `approvals`' answer, with the sign refusal codes. */
export type SignApprovalsResponse = Exclude<ApprovalsResponse, { status: "refused" }> | { status: "refused"; code: SignApprovalsRefusalCode };

/** `sign` (PROTOCOL.md §13.11). */
export interface SignRequestBody {
  approvalId: string;
  requestDigest: string;
  sign: SignRequest | unknown;
}
export type SignResponse =
  /** `signature`: base64url of the SSH signature blob (string algorithm ‖ string signature). */
  | { ok: true; signature: string }
  | { ok: false; code: DeviceSignCode; retryAfterSeconds?: number };
